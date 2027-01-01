// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

type blobEntry struct {
	BlobID        string `json:"blob_id"`
	From          string `json:"from"`
	To            string `json:"to,omitempty"`
	Inbound       bool   `json:"inbound,omitempty"`
	TotalSize     int64  `json:"total_size"`
	WrittenBytes  int64  `json:"written_bytes"`
	ReadTokenHash string `json:"read_token_hash"`
	Committed     bool   `json:"committed"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

type blobIndexFile struct {
	Blobs map[string]*blobEntry `json:"blobs,omitempty"`
}

// BlobPutSession represents an admitted, write-locked streaming upload to a
// box's .part file. Callers MUST call Finish or Interrupt exactly once.
type BlobPutSession struct {
	store     *HostStore
	ownerHex  string
	blobHex   string
	writeKey  string
	inbound   bool
	auth      *protocol.CustodyAuth
	offset    int64
	length    int64
	totalSize int64
	partPath  string
	blobPath  string
	file      *os.File
	closed    bool
}

// File returns the open .part file positioned at Offset ready for streaming writes.
func (s *BlobPutSession) File() *os.File { return s.file }

// Length returns the exact ciphertext byte count expected on the wire for this put.
func (s *BlobPutSession) Length() int64 { return s.length }

// Offset returns the starting byte offset of this put.
func (s *BlobPutSession) Offset() int64 { return s.offset }

// TotalSize returns the full ciphertext byte size of the blob.
func (s *BlobPutSession) TotalSize() int64 { return s.totalSize }

// BlobGetHandle represents an admitted read-only stream of a committed blob.
type BlobGetHandle struct {
	File      *os.File
	Offset    int64
	WantLen   int64
	TotalSize int64
	ExpiresAt int64
}

func (s *HostStore) ownerBlobDir(ownerHex string) string {
	return filepath.Join(s.dir, "blobs", ownerHex)
}

func (s *HostStore) blobIndexPath(ownerHex string) string {
	return filepath.Join(s.ownerBlobDir(ownerHex), "index.json")
}

func (s *HostStore) blobPartPath(ownerHex, blobHex string) string {
	return filepath.Join(s.ownerBlobDir(ownerHex), blobHex+".part")
}

func (s *HostStore) blobFinalPath(ownerHex, blobHex string) string {
	return filepath.Join(s.ownerBlobDir(ownerHex), blobHex+".blob")
}

func blobWriteKey(ownerHex, blobHex string) string {
	return ownerHex + "|" + blobHex
}

// peekBlobIndexLocked loads an existing blob index without creating directories or files.
func (s *HostStore) peekBlobIndexLocked(ownerHex string) (*blobIndexFile, error) {
	if idx, ok := s.blobIndexes[ownerHex]; ok {
		return idx, nil
	}
	b, err := os.ReadFile(s.blobIndexPath(ownerHex))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var idx blobIndexFile
	if err := json.Unmarshal(b, &idx); err != nil {
		return nil, err
	}
	if idx.Blobs == nil {
		idx.Blobs = make(map[string]*blobEntry)
	}
	s.blobIndexes[ownerHex] = &idx
	return &idx, nil
}

// ensureBlobIndexLocked loads or allocates a blob index for ownerHex (used only on admitted writes).
func (s *HostStore) ensureBlobIndexLocked(ownerHex string) (*blobIndexFile, error) {
	idx, err := s.peekBlobIndexLocked(ownerHex)
	if err != nil {
		return nil, err
	}
	if idx != nil {
		return idx, nil
	}
	idx = &blobIndexFile{Blobs: make(map[string]*blobEntry)}
	s.blobIndexes[ownerHex] = idx
	return idx, nil
}

func (s *HostStore) saveBlobIndexLocked(ownerHex string, idx *blobIndexFile) error {
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.blobIndexPath(ownerHex), b)
}

func (s *HostStore) wipeOwnerBlobsLocked(ownerHex string) {
	delete(s.blobIndexes, ownerHex)
	_ = os.RemoveAll(s.ownerBlobDir(ownerHex))
}

func (s *HostStore) sweepBlobsLocked(ownerHex string, idx *blobIndexFile, nowUnix int64) bool {
	if idx == nil || len(idx.Blobs) == 0 {
		return false
	}
	changed := false
	for blobHex, e := range idx.Blobs {
		if e == nil {
			delete(idx.Blobs, blobHex)
			changed = true
			continue
		}
		if _, active := s.activeBlobWrites[blobWriteKey(ownerHex, blobHex)]; active {
			continue
		}
		expired := e.ExpiresAt > 0 && e.ExpiresAt <= nowUnix
		stalePart := !e.Committed && e.UpdatedAt > 0 && e.UpdatedAt+BlobStalePartTTLSec <= nowUnix
		if expired || stalePart {
			_ = os.Remove(s.blobPartPath(ownerHex, blobHex))
			_ = os.Remove(s.blobFinalPath(ownerHex, blobHex))
			delete(idx.Blobs, blobHex)
			changed = true
		}
	}
	return changed
}

func (s *HostStore) peekBlobUsageLocked(ownerHex string, nowUnix int64) (ownerBytes, inboundBytes int64) {
	idx, err := s.peekBlobIndexLocked(ownerHex)
	if err != nil || idx == nil {
		return 0, 0
	}
	if s.sweepBlobsLocked(ownerHex, idx, nowUnix) {
		_ = s.saveBlobIndexLocked(ownerHex, idx)
	}
	for _, e := range idx.Blobs {
		if e == nil || !e.Committed {
			continue
		}
		if e.Inbound {
			inboundBytes += e.TotalSize
		} else {
			ownerBytes += e.TotalSize
		}
	}
	return ownerBytes, inboundBytes
}

func cloneAuth(a *protocol.CustodyAuth) *protocol.CustodyAuth {
	if a == nil {
		return nil
	}
	return &protocol.CustodyAuth{
		Kind: a.Kind,
		Data: append([]byte(nil), a.Data...),
	}
}

// BeginBlobPut validates admission, per-(owner, blob) write lock, dual-pool quotas,
// and FIFO eviction for a streaming CustodyOpBlobPut request.
//
// On CustodyOK, a non-nil *BlobPutSession is returned and the caller must stream
// exact Length bytes into session.File() then invoke Finish or Interrupt.
// On CustodyDuplicate, session is nil and dupResp holds the committed metadata.
func (s *HostStore) BeginBlobPut(
	boxOwner, caller a2al.Address,
	req protocol.CustodyReq,
) (session *BlobPutSession, resp protocol.CustodyResp) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.cfg.Enabled {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	ownerHex := hex.EncodeToString(boxOwner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}

	// Strict wire validation: BlobPut carries ReadTokenHash (32B), NEVER plaintext ReadToken.
	if len(req.BlobID) != BlobIDSize || len(req.ReadTokenHash) != 32 || len(req.ReadToken) > 0 {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	if req.TotalSize < BlobTagSize || req.Length <= 0 || req.Offset < 0 || req.Offset > req.TotalSize-req.Length {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}

	isOwner := caller == boxOwner
	var toStr string
	if isOwner {
		if s.cfg.DefaultMaxBlobBytes <= 0 || s.cfg.DefaultMaxBlobSize <= 0 {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		if req.TotalSize > s.cfg.DefaultMaxBlobSize {
			return nil, protocol.CustodyResp{Code: protocol.CustodyTooLarge}
		}
		if len(req.To) == len(a2al.Address{}) {
			var toAddr a2al.Address
			copy(toAddr[:], req.To)
			toStr = toAddr.String()
		} else if len(req.To) != 0 {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
	} else {
		// Inbound friend bearer upload: NEVER open to anonymous PoW, MUST target boxOwner.
		if meta.Policy == PolicyOwnerOnly ||
			s.cfg.DefaultMaxInboundBlobBytes <= 0 ||
			s.cfg.DefaultMaxInboundBlobSize <= 0 ||
			s.cfg.DefaultMaxInboundPerSenderBytes <= 0 {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		if req.Auth != nil && req.Auth.Kind == protocol.CustodyAuthPow {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		if !s.bearerMatches(meta, req.Auth) {
			return nil, protocol.CustodyResp{Code: protocol.CustodyAuthRequired}
		}
		if len(req.To) != len(boxOwner) || !bytes.Equal(req.To, boxOwner[:]) {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		if req.TotalSize > s.cfg.DefaultMaxInboundBlobSize {
			return nil, protocol.CustodyResp{Code: protocol.CustodyTooLarge}
		}
		toStr = boxOwner.String()
	}

	blobHex := hex.EncodeToString(req.BlobID)
	rthHex := hex.EncodeToString(req.ReadTokenHash)
	wKey := blobWriteKey(ownerHex, blobHex)
	if _, active := s.activeBlobWrites[wKey]; active {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}

	nowUnix := s.now().Unix()
	idx, err := s.ensureBlobIndexLocked(ownerHex)
	if err != nil {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	s.sweepBlobsLocked(ownerHex, idx, nowUnix)

	partPath := s.blobPartPath(ownerHex, blobHex)
	blobPath := s.blobFinalPath(ownerHex, blobHex)
	callerStr := caller.String()

	existing, exists := idx.Blobs[blobHex]
	if exists && existing != nil {
		if existing.Committed {
			if existing.From == callerStr &&
				existing.TotalSize == req.TotalSize &&
				existing.ReadTokenHash == rthHex &&
				existing.To == toStr {
				return nil, protocol.CustodyResp{
					Code:      protocol.CustodyDuplicate,
					Offset:    existing.TotalSize,
					TotalSize: existing.TotalSize,
					Committed: true,
					ExpiresAt: existing.ExpiresAt,
				}
			}
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		// Resume existing uncommitted .part: strictly verify uploader, metadata, and exact disk offset.
		if existing.From != callerStr ||
			existing.Inbound != (!isOwner) ||
			existing.TotalSize != req.TotalSize ||
			existing.ReadTokenHash != rthHex ||
			existing.To != toStr {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		var diskSize int64
		if st, err := os.Stat(partPath); err == nil && !st.IsDir() {
			diskSize = st.Size()
		}
		if req.Offset != diskSize {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		existing.WrittenBytes = diskSize
	} else {
		if req.Offset != 0 {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		// Enforce pending .part cap and dual-pool quota with isolated FIFO eviction.
		if isOwner {
			pending := 0
			var reserved int64
			var evictable []*blobEntry
			for _, e := range idx.Blobs {
				if e == nil || e.Inbound {
					continue
				}
				reserved += e.TotalSize
				if !e.Committed {
					pending++
				} else {
					evictable = append(evictable, e)
				}
			}
			if pending >= OwnerMaxPendingBlobParts {
				return nil, protocol.CustodyResp{Code: protocol.CustodyQuotaFull}
			}
			if reserved+req.TotalSize > s.cfg.DefaultMaxBlobBytes {
				slices.SortFunc(evictable, compareBlobOldest)
				for _, ev := range evictable {
					if reserved+req.TotalSize <= s.cfg.DefaultMaxBlobBytes {
						break
					}
					_ = os.Remove(s.blobFinalPath(ownerHex, ev.BlobID))
					delete(idx.Blobs, ev.BlobID)
					reserved -= ev.TotalSize
				}
				if reserved+req.TotalSize > s.cfg.DefaultMaxBlobBytes {
					return nil, protocol.CustodyResp{Code: protocol.CustodyQuotaFull}
				}
			}
		} else {
			senderPending := 0
			var inboundTotal int64
			var senderTotal int64
			var sameSenderEvictable []*blobEntry
			for _, e := range idx.Blobs {
				if e == nil || !e.Inbound {
					continue
				}
				inboundTotal += e.TotalSize
				if e.From == callerStr {
					senderTotal += e.TotalSize
					if !e.Committed {
						senderPending++
					} else {
						sameSenderEvictable = append(sameSenderEvictable, e)
					}
				}
			}
			if senderPending >= InboundMaxPendingBlobParts {
				return nil, protocol.CustodyResp{Code: protocol.CustodyQuotaFull}
			}
			overSender := senderTotal+req.TotalSize > s.cfg.DefaultMaxInboundPerSenderBytes
			overPool := inboundTotal+req.TotalSize > s.cfg.DefaultMaxInboundBlobBytes
			if overSender || overPool {
				// Strictly evict ONLY this same sender's oldest committed inbound blobs.
				slices.SortFunc(sameSenderEvictable, compareBlobOldest)
				for _, ev := range sameSenderEvictable {
					if senderTotal+req.TotalSize <= s.cfg.DefaultMaxInboundPerSenderBytes &&
						inboundTotal+req.TotalSize <= s.cfg.DefaultMaxInboundBlobBytes {
						break
					}
					_ = os.Remove(s.blobFinalPath(ownerHex, ev.BlobID))
					delete(idx.Blobs, ev.BlobID)
					senderTotal -= ev.TotalSize
					inboundTotal -= ev.TotalSize
				}
				if senderTotal+req.TotalSize > s.cfg.DefaultMaxInboundPerSenderBytes ||
					inboundTotal+req.TotalSize > s.cfg.DefaultMaxInboundBlobBytes {
					return nil, protocol.CustodyResp{Code: protocol.CustodyQuotaFull}
				}
			}
		}

		effTTL := req.TTL
		if effTTL == 0 || effTTL > s.cfg.DefaultBlobTTLSec {
			effTTL = s.cfg.DefaultBlobTTLSec
		}
		if err := os.MkdirAll(s.ownerBlobDir(ownerHex), 0o700); err != nil {
			return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		existing = &blobEntry{
			BlobID:        blobHex,
			From:          callerStr,
			To:            toStr,
			Inbound:       !isOwner,
			TotalSize:     req.TotalSize,
			WrittenBytes:  0,
			ReadTokenHash: rthHex,
			Committed:     false,
			CreatedAt:     nowUnix,
			UpdatedAt:     nowUnix,
			ExpiresAt:     nowUnix + int64(effTTL),
		}
		idx.Blobs[blobHex] = existing
	}

	if err := os.MkdirAll(s.ownerBlobDir(ownerHex), 0o700); err != nil {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	if err := f.Truncate(req.Offset); err != nil {
		_ = f.Close()
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	if _, err := f.Seek(req.Offset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	if err := s.saveBlobIndexLocked(ownerHex, idx); err != nil {
		_ = f.Close()
		return nil, protocol.CustodyResp{Code: protocol.CustodyDenied}
	}

	s.activeBlobWrites[wKey] = struct{}{}
	return &BlobPutSession{
			store:     s,
			ownerHex:  ownerHex,
			blobHex:   blobHex,
			writeKey:  wKey,
			inbound:   !isOwner,
			auth:      cloneAuth(req.Auth),
			offset:    req.Offset,
			length:    req.Length,
			totalSize: req.TotalSize,
			partPath:  partPath,
			blobPath:  blobPath,
			file:      f,
		}, protocol.CustodyResp{
			Code:      protocol.CustodyOK,
			Offset:    req.Offset,
			TotalSize: req.TotalSize,
			Committed: false,
			ExpiresAt: existing.ExpiresAt,
		}
}

// Finish closes the .part file after receiving exact Length bytes, re-verifies
// box enabled/policy/quota/DropToken before promoting .part -> .blob, and
// releases the per-blob write lock.
func (p *BlobPutSession) Finish() protocol.CustodyResp {
	if p == nil || p.closed {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	p.closed = true
	syncErr := p.file.Sync()
	closeErr := p.file.Close()

	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	defer delete(s.activeBlobWrites, p.writeKey)

	if syncErr != nil || closeErr != nil {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}

	abortAndDelete := func() protocol.CustodyResp {
		_ = os.Remove(p.partPath)
		if _, hasClient := s.clients[p.ownerHex]; !hasClient {
			// Client was unbound/revoked while this stream held .part open (Windows);
			// clean up the owner blob directory now that p.file is closed.
			_ = os.RemoveAll(s.ownerBlobDir(p.ownerHex))
			return protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		if idx, err := s.peekBlobIndexLocked(p.ownerHex); err == nil && idx != nil {
			delete(idx.Blobs, p.blobHex)
			_ = s.saveBlobIndexLocked(p.ownerHex, idx)
		}
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}

	// Re-verify host enabled, client enabled, policy, quota, and bearer DropToken
	// before committing so mid-stream revocation or token rotation takes effect immediately.
	if !s.cfg.Enabled {
		return abortAndDelete()
	}
	meta, ok := s.clients[p.ownerHex]
	if !ok || !meta.Enabled {
		return abortAndDelete()
	}
	if p.inbound {
		if meta.Policy == PolicyOwnerOnly ||
			s.cfg.DefaultMaxInboundBlobBytes <= 0 ||
			s.cfg.DefaultMaxInboundBlobSize <= 0 ||
			s.cfg.DefaultMaxInboundPerSenderBytes <= 0 ||
			!s.bearerMatches(meta, p.auth) {
			return abortAndDelete()
		}
	} else {
		if s.cfg.DefaultMaxBlobBytes <= 0 || s.cfg.DefaultMaxBlobSize <= 0 {
			return abortAndDelete()
		}
	}

	idx, err := s.peekBlobIndexLocked(p.ownerHex)
	if err != nil || idx == nil {
		return abortAndDelete()
	}
	entry, ok := idx.Blobs[p.blobHex]
	if !ok || entry == nil || entry.Committed {
		return abortAndDelete()
	}

	newOff := p.offset + p.length
	st, err := os.Stat(p.partPath)
	if err != nil || st.IsDir() || st.Size() != newOff {
		return abortAndDelete()
	}
	nowUnix := s.now().Unix()
	entry.WrittenBytes = newOff
	entry.UpdatedAt = nowUnix

	if newOff == p.totalSize {
		if err := os.Rename(p.partPath, p.blobPath); err != nil {
			return protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		entry.Committed = true
	}
	if err := s.saveBlobIndexLocked(p.ownerHex, idx); err != nil {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	return protocol.CustodyResp{
		Code:      protocol.CustodyOK,
		Offset:    newOff,
		TotalSize: p.totalSize,
		Committed: entry.Committed,
		ExpiresAt: entry.ExpiresAt,
	}
}

// Interrupt closes an interrupted streaming upload, persists the partial .part
// size for later BlobStat/resume, and releases the per-blob write lock.
func (p *BlobPutSession) Interrupt() {
	if p == nil || p.closed {
		return
	}
	p.closed = true
	_ = p.file.Sync()
	_ = p.file.Close()

	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	defer delete(s.activeBlobWrites, p.writeKey)

	idx, err := s.peekBlobIndexLocked(p.ownerHex)
	if err != nil || idx == nil {
		_ = os.Remove(p.partPath)
		if _, hasClient := s.clients[p.ownerHex]; !hasClient {
			_ = os.RemoveAll(s.ownerBlobDir(p.ownerHex))
		}
		return
	}
	entry, ok := idx.Blobs[p.blobHex]
	if !ok || entry == nil || entry.Committed {
		_ = os.Remove(p.partPath)
		if _, hasClient := s.clients[p.ownerHex]; !hasClient {
			_ = os.RemoveAll(s.ownerBlobDir(p.ownerHex))
		}
		return
	}
	if st, err := os.Stat(p.partPath); err == nil && !st.IsDir() {
		entry.WrittenBytes = st.Size()
		entry.UpdatedAt = s.now().Unix()
		_ = s.saveBlobIndexLocked(p.ownerHex, idx)
	}
}

// OpenBlobGet validates mTLS caller, read_token, To restriction, committed state,
// expiry, and byte range for CustodyOpBlobGet. Returns identical CustodyDenied on
// every failure to prevent any existence oracle.
func (s *HostStore) OpenBlobGet(
	boxOwner, caller a2al.Address,
	req protocol.CustodyReq,
) (*BlobGetHandle, uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if caller == (a2al.Address{}) || !s.cfg.Enabled {
		return nil, protocol.CustodyDenied
	}
	if len(req.BlobID) != BlobIDSize || len(req.ReadToken) != BlobReadTokenSize || len(req.ReadTokenHash) > 0 {
		return nil, protocol.CustodyDenied
	}
	ownerHex := hex.EncodeToString(boxOwner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return nil, protocol.CustodyDenied
	}
	idx, err := s.peekBlobIndexLocked(ownerHex)
	if err != nil || idx == nil {
		return nil, protocol.CustodyDenied
	}
	nowUnix := s.now().Unix()
	if s.sweepBlobsLocked(ownerHex, idx, nowUnix) {
		_ = s.saveBlobIndexLocked(ownerHex, idx)
	}
	blobHex := hex.EncodeToString(req.BlobID)
	entry, ok := idx.Blobs[blobHex]
	if !ok || entry == nil || !entry.Committed {
		return nil, protocol.CustodyDenied
	}
	if entry.ExpiresAt > 0 && entry.ExpiresAt <= nowUnix {
		return nil, protocol.CustodyDenied
	}
	wantHash, err := hex.DecodeString(entry.ReadTokenHash)
	if err != nil || len(wantHash) != 32 {
		return nil, protocol.CustodyDenied
	}
	gotHash := HashReadToken(req.ReadToken)
	if subtle.ConstantTimeCompare(gotHash[:], wantHash) != 1 {
		return nil, protocol.CustodyDenied
	}
	if entry.To != "" && caller.String() != entry.To && caller != boxOwner {
		return nil, protocol.CustodyDenied
	}
	if req.Offset < 0 || req.Offset >= entry.TotalSize || req.Length < 0 {
		return nil, protocol.CustodyDenied
	}
	wantLen := entry.TotalSize - req.Offset
	if req.Length > 0 && req.Length < wantLen {
		wantLen = req.Length
	}

	f, err := os.Open(s.blobFinalPath(ownerHex, blobHex))
	if err != nil {
		return nil, protocol.CustodyDenied
	}
	if req.Offset > 0 {
		if _, err := f.Seek(req.Offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, protocol.CustodyDenied
		}
	}
	return &BlobGetHandle{
		File:      f,
		Offset:    req.Offset,
		WantLen:   wantLen,
		TotalSize: entry.TotalSize,
		ExpiresAt: entry.ExpiresAt,
	}, protocol.CustodyOK
}

// BlobStat returns the current persisted offset and commit state for an upload.
// Allowed only for boxOwner or (the original inbound uploader with valid bearer token).
func (s *HostStore) BlobStat(
	boxOwner, caller a2al.Address,
	req protocol.CustodyReq,
) protocol.CustodyResp {
	s.mu.Lock()
	defer s.mu.Unlock()

	if caller == (a2al.Address{}) || !s.cfg.Enabled || len(req.BlobID) != BlobIDSize {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	ownerHex := hex.EncodeToString(boxOwner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	idx, err := s.peekBlobIndexLocked(ownerHex)
	if err != nil || idx == nil {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	nowUnix := s.now().Unix()
	if s.sweepBlobsLocked(ownerHex, idx, nowUnix) {
		_ = s.saveBlobIndexLocked(ownerHex, idx)
	}
	blobHex := hex.EncodeToString(req.BlobID)
	entry, ok := idx.Blobs[blobHex]
	if !ok || entry == nil {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	if caller != boxOwner {
		if !entry.Inbound || entry.From != caller.String() ||
			meta.Policy == PolicyOwnerOnly ||
			s.cfg.DefaultMaxInboundBlobBytes <= 0 ||
			!s.bearerMatches(meta, req.Auth) {
			return protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
	}
	offset := entry.TotalSize
	if !entry.Committed {
		offset = 0
		if st, err := os.Stat(s.blobPartPath(ownerHex, blobHex)); err == nil && !st.IsDir() {
			offset = st.Size()
		}
		entry.WrittenBytes = offset
	}
	return protocol.CustodyResp{
		Code:      protocol.CustodyOK,
		Offset:    offset,
		TotalSize: entry.TotalSize,
		Committed: entry.Committed,
		ExpiresAt: entry.ExpiresAt,
	}
}

// BlobDel deletes a blob or uncommitted .part from boxOwner's storage (strictly owner-only).
func (s *HostStore) BlobDel(boxOwner, caller a2al.Address, blobID []byte) uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()

	if caller != boxOwner || !s.cfg.Enabled || len(blobID) != BlobIDSize {
		return protocol.CustodyDenied
	}
	ownerHex := hex.EncodeToString(boxOwner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return protocol.CustodyDenied
	}
	idx, err := s.peekBlobIndexLocked(ownerHex)
	if err != nil || idx == nil {
		return protocol.CustodyOK
	}
	blobHex := hex.EncodeToString(blobID)
	delete(idx.Blobs, blobHex)
	_ = os.Remove(s.blobPartPath(ownerHex, blobHex))
	_ = os.Remove(s.blobFinalPath(ownerHex, blobHex))
	_ = s.saveBlobIndexLocked(ownerHex, idx)
	return protocol.CustodyOK
}

func compareBlobOldest(a, b *blobEntry) int {
	if a.CreatedAt != b.CreatedAt {
		if a.CreatedAt < b.CreatedAt {
			return -1
		}
		return 1
	}
	return strings.Compare(a.BlobID, b.BlobID)
}
