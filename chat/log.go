// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package chat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"

	"github.com/a2al/a2al"
	"github.com/fxamacker/cbor/v2"
)

const (
	messagesLogFileName = "messages.log"
	legacyLogFileName   = "log.cbor"

	chatLogHeaderSize = 8
	chatLogMaxFrame   = 8 * 1024 * 1024

	chatFrameRec  uint8 = 1 // full message record (Rec)
	chatFrameSent uint8 = 2 // compact MarkSent status update (Epoch, Seq)
	chatFrameMeta uint8 = 3 // log metadata header (Epoch, Next, optional BaseIdx/PrunedMaxSeq)
)

// chatLogFrame is the CBOR payload inside each framed record of messages.log:
//
//	[4B big-endian payloadLen][4B big-endian CRC32-IEEE][CBOR chatLogFrame]
type chatLogFrame struct {
	Type         uint8             `cbor:"1,keyasint"`
	Rec          *recWire          `cbor:"2,keyasint,omitempty"`
	Epoch        uint64            `cbor:"3,keyasint,omitempty"`
	Seq          uint64            `cbor:"4,keyasint,omitempty"`
	Next         uint64            `cbor:"5,keyasint,omitempty"`
	BaseIdx      uint64            `cbor:"6,keyasint,omitempty"`
	PrunedMaxSeq []prunedWatermark `cbor:"7,keyasint,omitempty"`
}

// prunedWatermark records the highest pruned inbound Seq per (Author, Epoch) so
// re-delivered messages below a prune boundary still deduplicate cleanly.
type prunedWatermark struct {
	Author []byte `cbor:"1,keyasint"`
	Epoch  uint64 `cbor:"2,keyasint"`
	MaxSeq uint64 `cbor:"3,keyasint"`
}

type inDedupKey struct {
	author a2al.Address
	epoch  uint64
	seq    uint64
}

type outKey struct {
	epoch uint64
	seq   uint64
}

type prunedKey struct {
	author a2al.Address
	epoch  uint64
}

// PruneResult summarizes an explicit local chat log prune operation.
type PruneResult struct {
	Pruned     int    // number of records removed from messages.log
	BaseIdx    uint64 // new pruned prefix length (oldest remaining record has Idx = BaseIdx+1)
	Total      uint64 // logical total log length (monotonic across prunes)
	Remaining  int    // number of records still stored locally
	KeptUnsent bool   // true if the cut stopped early to preserve one or more StatusLocal records
}

// recMeta is the lightweight in-memory index record for one stored chat message.
// Message bodies, filenames, and grants stay on disk in messages.log and are
// fetched via ReadAt only when Read, Unsent, or legacy epoch=0 conflict checks
// need them.
type recMeta struct {
	Epoch  uint64
	Seq    uint64
	Author a2al.Address
	offset int64 // byte offset of CBOR payload in messages.log (after 8B header)
	size   int32 // byte length of CBOR payload
	isIn   bool  // DirIn when true, DirOut when false
	sent   bool  // meaningful when !isIn: StatusSent when true, StatusLocal when false
}

func newPeerLog() *peerLog {
	return &peerLog{
		next:         1,
		inDedup:      make(map[inDedupKey][]int),
		outIndex:     make(map[outKey]int),
		prunedMaxSeq: make(map[prunedKey]uint64),
	}
}

func (s *Store) messagesLogPath(peer a2al.Address) string {
	return filepath.Join(s.peerDir(peer), messagesLogFileName)
}

func (s *Store) legacyLogPath(peer a2al.Address) string {
	return filepath.Join(s.peerDir(peer), legacyLogFileName)
}

func recToWire(r Rec) recWire {
	w := recWire{
		Epoch:          r.Epoch,
		Seq:            r.Seq,
		Dir:            r.Dir,
		TS:             r.TS,
		Kind:           r.Kind,
		Body:           r.Body,
		Name:           r.Name,
		Size:           r.Size,
		Status:         r.Status,
		Grant:          r.Grant,
		LegacyConflict: r.LegacyConflict,
	}
	if r.Ref != ([32]byte{}) {
		w.Ref = r.Ref[:]
	}
	if r.Author != (a2al.Address{}) {
		w.Author = r.Author[:]
	}
	return w
}

func wireToRec(w recWire) Rec {
	r := Rec{
		Epoch:          w.Epoch,
		Seq:            w.Seq,
		Dir:            w.Dir,
		TS:             w.TS,
		Kind:           w.Kind,
		Body:           w.Body,
		Name:           w.Name,
		Size:           w.Size,
		Status:         w.Status,
		Grant:          w.Grant,
		LegacyConflict: w.LegacyConflict,
	}
	if len(w.Ref) == 32 {
		copy(r.Ref[:], w.Ref)
	}
	if len(w.Author) == len(a2al.Address{}) {
		copy(r.Author[:], w.Author)
	}
	return r
}

func encodeLogFrame(frame chatLogFrame) ([]byte, []byte, error) {
	payload, err := cbor.Marshal(frame)
	if err != nil {
		return nil, nil, err
	}
	if len(payload) > chatLogMaxFrame {
		return nil, nil, fmt.Errorf("chat: log frame %d bytes exceeds limit %d", len(payload), chatLogMaxFrame)
	}
	buf := make([]byte, chatLogHeaderSize+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(buf[4:8], crc32.ChecksumIEEE(payload))
	copy(buf[chatLogHeaderSize:], payload)
	return buf, payload, nil
}

// appendFrameLocked appends one framed CBOR record to peer's messages.log via
// positioned WriteAt and closes the file immediately so no OS file handles are
// retained across calls. Returns the payload offset (after the 8B header) and
// payload byte length.
func (s *Store) appendFrameLocked(peer a2al.Address, pl *peerLog, frame chatLogFrame) (offset int64, size int32, err error) {
	buf, payload, err := encodeLogFrame(frame)
	if err != nil {
		return 0, 0, err
	}
	if pl.logEnd == 0 {
		if err := os.MkdirAll(s.peerDir(peer), 0o700); err != nil {
			return 0, 0, err
		}
	}
	path := s.messagesLogPath(peer)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = f.Close() }()

	writePos := pl.logEnd
	if _, err := f.WriteAt(buf, writePos); err != nil {
		_ = f.Truncate(writePos)
		return 0, 0, err
	}
	pl.logEnd = writePos + int64(len(buf))
	return writePos + chatLogHeaderSize, int32(len(payload)), nil
}

// migrateLegacyLogLocked converts a legacy single-file log.cbor into framed
// messages.log atomically via tmp+rename, then removes log.cbor best-effort.
func (s *Store) migrateLegacyLogLocked(peer a2al.Address, legacyPath, msgPath string) error {
	b, err := os.ReadFile(legacyPath)
	if err != nil {
		return err
	}
	var lf logFile
	if err := cbor.Unmarshal(b, &lf); err != nil {
		return err
	}
	if err := os.MkdirAll(s.peerDir(peer), 0o700); err != nil {
		return err
	}
	tmpPath := msgPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	writeOne := func(frame chatLogFrame) error {
		buf, _, err := encodeLogFrame(frame)
		if err != nil {
			return err
		}
		_, err = f.Write(buf)
		return err
	}
	var writeErr error
	if lf.Epoch != 0 || lf.Next > 1 {
		writeErr = writeOne(chatLogFrame{
			Type:  chatFrameMeta,
			Epoch: lf.Epoch,
			Next:  lf.Next,
		})
	}
	for i := range lf.Recs {
		if writeErr != nil {
			break
		}
		w := lf.Recs[i]
		writeErr = writeOne(chatLogFrame{
			Type: chatFrameRec,
			Rec:  &w,
		})
	}
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if err := os.Rename(tmpPath, msgPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Remove(legacyPath)
	return nil
}

// loadMessagesLogLocked scans messages.log to populate peerLog's lightweight
// in-memory index (without retaining message bodies). Any truncated or
// CRC-corrupt tail frame is truncated cleanly.
func (s *Store) loadMessagesLogLocked(peer a2al.Address, msgPath string) (*peerLog, error) {
	f, err := os.Open(msgPath)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	fileSize := info.Size()

	pl := newPeerLog()
	var pos int64
	var lastGoodPos int64
	var hdr [chatLogHeaderSize]byte
	var hasLegacyOut, peerSupportsEpoch bool
	var hasMeta bool
	var metaEpoch, metaNext uint64

	for pos < fileSize {
		if _, err := f.ReadAt(hdr[:], pos); err != nil {
			break
		}
		payloadLen := int(binary.BigEndian.Uint32(hdr[:4]))
		expectedCRC := binary.BigEndian.Uint32(hdr[4:8])
		if payloadLen <= 0 || payloadLen > chatLogMaxFrame {
			break
		}
		end := pos + chatLogHeaderSize + int64(payloadLen)
		if end > fileSize {
			break
		}
		payload := make([]byte, payloadLen)
		if _, err := f.ReadAt(payload, pos+chatLogHeaderSize); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != expectedCRC {
			break
		}
		var frame chatLogFrame
		if err := cbor.Unmarshal(payload, &frame); err != nil {
			break
		}

		switch frame.Type {
		case chatFrameMeta:
			hasMeta = true
			metaEpoch = frame.Epoch
			metaNext = frame.Next
			pl.epoch = frame.Epoch
			if frame.Next > 0 {
				pl.next = frame.Next
			}
			pl.baseIdx = frame.BaseIdx
			for _, wm := range frame.PrunedMaxSeq {
				if len(wm.Author) != len(a2al.Address{}) {
					continue
				}
				var author a2al.Address
				copy(author[:], wm.Author)
				pk := prunedKey{author: author, epoch: wm.Epoch}
				if wm.MaxSeq > pl.prunedMaxSeq[pk] {
					pl.prunedMaxSeq[pk] = wm.MaxSeq
				}
				if wm.MaxSeq > pl.maxInSeq {
					pl.maxInSeq = wm.MaxSeq
				}
				if wm.Epoch != 0 {
					peerSupportsEpoch = true
				}
			}
		case chatFrameRec:
			if frame.Rec == nil {
				break
			}
			w := *frame.Rec
			var author a2al.Address
			if len(w.Author) == len(a2al.Address{}) {
				copy(author[:], w.Author)
			}
			isIn := w.Dir == DirIn
			sent := !isIn && w.Status == StatusSent
			meta := recMeta{
				Epoch:  w.Epoch,
				Seq:    w.Seq,
				Author: author,
				offset: pos + chatLogHeaderSize,
				size:   int32(payloadLen),
				isIn:   isIn,
				sent:   sent,
			}
			pl.indexRecordLocked(peer, meta)
			if !isIn {
				if w.Epoch == 0 {
					hasLegacyOut = true
				}
				if w.Epoch != 0 && w.Epoch != pl.epoch {
					pl.epoch = w.Epoch
					pl.next = w.Seq + 1
				} else if w.Epoch == pl.epoch && w.Seq >= pl.next {
					pl.next = w.Seq + 1
				}
			} else if w.Epoch != 0 {
				peerSupportsEpoch = true
			}
		case chatFrameSent:
			pl.applySentLocked(frame.Epoch, frame.Seq)
		default:
			// Forward compatibility: skip CRC-valid unknown future frame types
			// rather than truncating subsequent valid records on downgrade.
		}

		lastGoodPos = end
		pos = end
	}

	_ = f.Close()

	if lastGoodPos < fileSize {
		if err := os.Truncate(msgPath, lastGoodPos); err != nil {
			return nil, fmt.Errorf("chat: truncate corrupt log tail: %w", err)
		}
	}
	if hasMeta && pl.epoch == metaEpoch && pl.next < metaNext {
		pl.next = metaNext
	}
	if pl.next == 0 {
		pl.next = 1
	}
	pl.logEnd = lastGoodPos
	pl.legacyEpoch = pl.epoch == 0 && (pl.next > 1 || hasLegacyOut) && !peerSupportsEpoch
	return pl, nil
}

func (pl *peerLog) indexRecordLocked(peer a2al.Address, m recMeta) {
	idx := len(pl.metas)
	pl.metas = append(pl.metas, m)
	if m.isIn {
		author := m.Author
		if author == (a2al.Address{}) {
			author = peer
		}
		k := inDedupKey{author: author, epoch: m.Epoch, seq: m.Seq}
		pl.inDedup[k] = append(pl.inDedup[k], idx)
		if m.Seq > pl.maxInSeq {
			pl.maxInSeq = m.Seq
		}
	} else {
		ok := outKey{epoch: m.Epoch, seq: m.Seq}
		if _, exists := pl.outIndex[ok]; !exists {
			pl.outIndex[ok] = idx
		}
		if !m.sent {
			pl.unsent = append(pl.unsent, idx)
		}
	}
}

func (pl *peerLog) applySentLocked(epoch, seq uint64) bool {
	idx, ok := pl.outIndex[outKey{epoch: epoch, seq: seq}]
	if !ok || pl.metas[idx].sent {
		return false
	}
	pl.metas[idx].sent = true
	for i, u := range pl.unsent {
		if u == idx {
			pl.unsent = append(pl.unsent[:i], pl.unsent[i+1:]...)
			break
		}
	}
	return true
}

func (pl *peerLog) totalLen() uint64 {
	return pl.baseIdx + uint64(len(pl.metas))
}

func readRecAt(f *os.File, m recMeta) (Rec, error) {
	buf := make([]byte, m.size)
	if _, err := f.ReadAt(buf, m.offset); err != nil {
		return Rec{}, err
	}
	var frame chatLogFrame
	if err := cbor.Unmarshal(buf, &frame); err != nil {
		return Rec{}, err
	}
	if frame.Type != chatFrameRec || frame.Rec == nil {
		return Rec{}, errors.New("chat: unexpected non-record frame at indexed offset")
	}
	r := wireToRec(*frame.Rec)
	if !m.isIn {
		if m.sent {
			r.Status = StatusSent
		} else {
			r.Status = StatusLocal
		}
	}
	return r, nil
}

func sortedPrunedWatermarks(m map[prunedKey]uint64) []prunedWatermark {
	if len(m) == 0 {
		return nil
	}
	keys := make([]prunedKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b prunedKey) int {
		if c := bytes.Compare(a.author[:], b.author[:]); c != 0 {
			return c
		}
		if a.epoch < b.epoch {
			return -1
		}
		if a.epoch > b.epoch {
			return 1
		}
		return 0
	})
	out := make([]prunedWatermark, 0, len(keys))
	for _, k := range keys {
		auth := make([]byte, len(k.author))
		copy(auth, k.author[:])
		out = append(out, prunedWatermark{
			Author: auth,
			Epoch:  k.epoch,
			MaxSeq: m[k],
		})
	}
	return out
}

// rewritePrunedLogLocked rewrites peer's messages.log atomically, dropping
// pl.metas[:dropCount] while preserving (epoch, next, baseIdx, prunedMaxSeq)
// and every kept record (with StatusSent projected into kept outbound frames).
func (s *Store) rewritePrunedLogLocked(peer a2al.Address, pl *peerLog, dropCount int, newWatermarks map[prunedKey]uint64) (*peerLog, error) {
	msgPath := s.messagesLogPath(peer)
	tmpPath := msgPath + ".tmp"
	if err := os.MkdirAll(s.peerDir(peer), 0o700); err != nil {
		return nil, err
	}

	var src *os.File
	if dropCount < len(pl.metas) {
		var err error
		src, err = os.Open(msgPath)
		if err != nil {
			return nil, err
		}
	}

	dst, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		if src != nil {
			_ = src.Close()
		}
		return nil, err
	}

	writeOne := func(frame chatLogFrame) error {
		buf, _, err := encodeLogFrame(frame)
		if err != nil {
			return err
		}
		_, err = dst.Write(buf)
		return err
	}

	newBase := pl.baseIdx + uint64(dropCount)
	writeErr := writeOne(chatLogFrame{
		Type:         chatFrameMeta,
		Epoch:        pl.epoch,
		Next:         pl.next,
		BaseIdx:      newBase,
		PrunedMaxSeq: sortedPrunedWatermarks(newWatermarks),
	})

	for i := dropCount; i < len(pl.metas) && writeErr == nil; i++ {
		r, rerr := readRecAt(src, pl.metas[i])
		if rerr != nil {
			writeErr = rerr
			break
		}
		w := recToWire(r)
		writeErr = writeOne(chatLogFrame{
			Type: chatFrameRec,
			Rec:  &w,
		})
	}

	if src != nil {
		_ = src.Close()
	}
	closeErr := dst.Close()
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, writeErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, closeErr
	}
	if err := os.Rename(tmpPath, msgPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return s.loadMessagesLogLocked(peer, msgPath)
}
