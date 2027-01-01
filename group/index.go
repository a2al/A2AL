// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package group

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"

	"github.com/a2al/a2al"
)

const (
	sidecarFileName      = "entries.idx"
	sidecarMagic         = "A2IX"
	sidecarVersion       = uint16(1)
	sidecarOuterHeader   = 4 + 2 + 4 + 4 // magic(4) + version(2) + bodyLen(4) + bodyCRC32(4)
	sidecarFlushInterval = 256
	sidecarAddrSize      = len(a2al.Address{})
	sidecarRecFixedSize  = 32 + 8 + sidecarAddrSize + 32 + 4 + 8 + 4 + 2
)

func (s *Store) sidecarPath() string {
	return filepath.Join(s.dir, sidecarFileName)
}

// writeSidecarLocked writes a purely derived, non-authoritative binary index
// snapshot to entries.idx via atomic tmp+rename. Failure is non-fatal because
// entries.log remains the sole source of truth.
// Caller must hold s.mu (write lock) with s.loaded == true and s.logFile != nil.
func (s *Store) writeSidecarLocked() error {
	if len(s.entries) == 0 || s.logFile == nil {
		return nil
	}
	var headHdr, tailHdr [logHeaderSize]byte
	if _, err := s.logFile.ReadAt(headHdr[:], 0); err != nil {
		return err
	}
	last := s.entries[len(s.entries)-1]
	if last.offset < logHeaderSize {
		return nil
	}
	if _, err := s.logFile.ReadAt(tailHdr[:], last.offset-logHeaderSize); err != nil {
		return err
	}
	headCRC := binary.BigEndian.Uint32(headHdr[4:8])
	tailCRC := binary.BigEndian.Uint32(tailHdr[4:8])

	// Pre-size buffer (~152B average per entry).
	var body bytes.Buffer
	body.Grow(21 + len(s.entries)*152)

	var fixed [21]byte
	binary.BigEndian.PutUint64(fixed[0:8], uint64(s.logEnd))
	binary.BigEndian.PutUint32(fixed[8:12], headCRC)
	binary.BigEndian.PutUint32(fixed[12:16], tailCRC)
	binary.BigEndian.PutUint32(fixed[16:20], uint32(len(s.entries)))
	if s.genValid {
		fixed[20] = 1
	}
	body.Write(fixed[:])

	var recFixed [sidecarRecFixedSize]byte
	var u16 [2]byte
	for _, em := range s.entries {
		p := 0
		copy(recFixed[p:p+32], em.ID[:])
		p += 32
		binary.BigEndian.PutUint64(recFixed[p:p+8], uint64(em.TS))
		p += 8
		copy(recFixed[p:p+sidecarAddrSize], em.Author[:])
		p += sidecarAddrSize
		copy(recFixed[p:p+32], em.ReplyTo[:])
		p += 32
		binary.BigEndian.PutUint32(recFixed[p:p+4], em.gen)
		p += 4
		binary.BigEndian.PutUint64(recFixed[p:p+8], uint64(em.offset))
		p += 8
		binary.BigEndian.PutUint32(recFixed[p:p+4], uint32(em.size))
		p += 4
		binary.BigEndian.PutUint16(recFixed[p:p+2], uint16(len(em.Kind)))
		body.Write(recFixed[:])
		body.WriteString(em.Kind)

		binary.BigEndian.PutUint16(u16[:], uint16(len(em.To)))
		body.Write(u16[:])
		for _, to := range em.To {
			body.Write(to[:])
		}

		binary.BigEndian.PutUint16(u16[:], uint16(len(em.Parents)))
		body.Write(u16[:])
		for _, p := range em.Parents {
			body.Write(p[:])
		}
	}

	bodyBytes := body.Bytes()
	out := make([]byte, sidecarOuterHeader+len(bodyBytes))
	copy(out[0:4], sidecarMagic)
	binary.BigEndian.PutUint16(out[4:6], sidecarVersion)
	binary.BigEndian.PutUint32(out[6:10], uint32(len(bodyBytes)))
	binary.BigEndian.PutUint32(out[10:14], crc32.ChecksumIEEE(bodyBytes))
	copy(out[sidecarOuterHeader:], bodyBytes)

	idxPath := s.sidecarPath()
	tmpPath := idxPath + ".tmp"
	if err := os.WriteFile(tmpPath, out, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, idxPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	s.idxDirty = 0
	s.sidecarFresh = true
	return nil
}

// tryLoadSidecarLocked attempts to restore the in-memory index from entries.idx,
// validating exact CRC32 and entries.log head/tail boundaries. Returns
// (loadedPrefixBytes, true) on success; caller must still scan entries.log from
// loadedPrefixBytes to fileSize for any incremental tail entries appended after
// the last sidecar flush. Returns (0, false) on any missing, corrupt, or stale
// sidecar so the caller falls back cleanly to scanning entries.log from 0.
// Caller must hold s.mu (write lock) or be inside openStore before publication.
func (s *Store) tryLoadSidecarLocked(fileSize int64) (int64, bool) {
	raw, err := os.ReadFile(s.sidecarPath())
	if err != nil || len(raw) < sidecarOuterHeader+21 {
		return 0, false
	}
	if string(raw[0:4]) != sidecarMagic {
		return 0, false
	}
	if binary.BigEndian.Uint16(raw[4:6]) != sidecarVersion {
		return 0, false
	}
	bodyLen := int(binary.BigEndian.Uint32(raw[6:10]))
	bodyCRC := binary.BigEndian.Uint32(raw[10:14])
	if bodyLen < 21 || sidecarOuterHeader+bodyLen != len(raw) {
		return 0, false
	}
	body := raw[sidecarOuterHeader:]
	if crc32.ChecksumIEEE(body) != bodyCRC {
		return 0, false
	}

	idxLogEnd := int64(binary.BigEndian.Uint64(body[0:8]))
	headCRC := binary.BigEndian.Uint32(body[8:12])
	tailCRC := binary.BigEndian.Uint32(body[12:16])
	count := int(binary.BigEndian.Uint32(body[16:20]))
	genValidByte := body[20]

	if idxLogEnd < 0 || idxLogEnd > fileSize {
		return 0, false
	}
	if count == 0 {
		return 0, idxLogEnd == 0
	}
	if count > 10_000_000 {
		return 0, false
	}

	pos := 21
	entries := make([]entryMeta, count)
	for i := 0; i < count; i++ {
		if pos+sidecarRecFixedSize > len(body) {
			return 0, false
		}
		var em entryMeta
		copy(em.ID[:], body[pos:pos+32])
		pos += 32
		em.TS = int64(binary.BigEndian.Uint64(body[pos : pos+8]))
		pos += 8
		copy(em.Author[:], body[pos:pos+sidecarAddrSize])
		pos += sidecarAddrSize
		copy(em.ReplyTo[:], body[pos:pos+32])
		pos += 32
		em.gen = binary.BigEndian.Uint32(body[pos : pos+4])
		pos += 4
		em.offset = int64(binary.BigEndian.Uint64(body[pos : pos+8]))
		pos += 8
		em.size = int32(binary.BigEndian.Uint32(body[pos : pos+4]))
		pos += 4
		kindLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2

		if em.offset < logHeaderSize || em.size <= 0 || em.offset+int64(em.size) > idxLogEnd {
			return 0, false
		}
		if kindLen > 256 || pos+kindLen+2 > len(body) {
			return 0, false
		}
		em.Kind = string(body[pos : pos+kindLen])
		pos += kindLen

		toCount := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if toCount > 10000 || pos+toCount*sidecarAddrSize+2 > len(body) {
			return 0, false
		}
		if toCount > 0 {
			em.To = make([]a2al.Address, toCount)
			for j := 0; j < toCount; j++ {
				copy(em.To[j][:], body[pos:pos+sidecarAddrSize])
				pos += sidecarAddrSize
			}
		}

		parentCount := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if parentCount > 10000 || pos+parentCount*32 > len(body) {
			return 0, false
		}
		if parentCount > 0 {
			em.Parents = make([][32]byte, parentCount)
			for j := 0; j < parentCount; j++ {
				copy(em.Parents[j][:], body[pos:pos+32])
				pos += 32
			}
		}
		entries[i] = em
	}
	if pos != len(body) {
		return 0, false
	}

	// Verify exact alignment with entries.log at both the first and last indexed records.
	first := entries[0]
	last := entries[count-1]
	if first.offset != logHeaderSize || last.offset+int64(last.size) != idxLogEnd {
		return 0, false
	}
	var hdr [logHeaderSize]byte
	if _, err := s.logFile.ReadAt(hdr[:], 0); err != nil {
		return 0, false
	}
	if int32(binary.BigEndian.Uint32(hdr[:4])) != first.size || binary.BigEndian.Uint32(hdr[4:8]) != headCRC {
		return 0, false
	}
	if _, err := s.logFile.ReadAt(hdr[:], last.offset-logHeaderSize); err != nil {
		return 0, false
	}
	if int32(binary.BigEndian.Uint32(hdr[:4])) != last.size || binary.BigEndian.Uint32(hdr[4:8]) != tailCRC {
		return 0, false
	}

	// Sidecar verified: rebuild maps in one linear pass without reading entries.log.
	s.entries = entries
	s.byID = make(map[[32]byte]int, count)
	s.heads = make(map[[32]byte]struct{}, 8)
	s.wanted = make(map[[32]byte]struct{})
	s.memberIdxs = nil
	s.genValid = genValidByte == 1

	for idx, em := range entries {
		s.byID[em.ID] = idx
		if isMembershipKind(em.Kind) {
			s.memberIdxs = append(s.memberIdxs, idx)
		}
		s.heads[em.ID] = struct{}{}
		for _, p := range em.Parents {
			delete(s.heads, p)
			if _, ok := s.byID[p]; !ok {
				s.wanted[p] = struct{}{}
			}
		}
		delete(s.wanted, em.ID)
	}
	if !s.genValid {
		s.recomputeGenLocked()
	}
	s.logEnd = idxLogEnd
	s.sidecarFresh = idxLogEnd == fileSize
	s.idxDirty = 0
	return idxLogEnd, true
}
