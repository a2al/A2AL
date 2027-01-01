// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/group"
)

const (
	cabinetChat          = "chat"
	cabinetGroup         = "group"
	casOrphanPartTTL     = 48 * time.Hour
	casPublicMaxBytes    = 256 << 10 // 256 KiB ceiling for explicit single-object public scope
	casRelationsMaxBytes = 2 << 20   // 2 MiB ceiling for explicit single-object relations scope
)

const casGrantBytes = 32

var (
	errCASObjectNotFound    = errors.New("cas: object not found")
	errCASObjectSizeChanged = errors.New("cas: object size changed")
	errCASPublicTooLarge    = errors.New("cas: public object exceeds 256 KiB limit")
	errCASRelationsTooLarge = errors.New("cas: relations object exceeds 2 MiB limit")
	errCASMaxBytesExceeded  = errors.New("cas: object exceeds max_bytes")
	errCASForbidden         = errors.New("cas: forbidden")
)

// casResource is which existing chat or group published this object.
// Membership is not stored here; it is read from the roster / replica.
type casResource struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// casRec is one local hash→path mapping for an AID.
// Path empty means the hash is known (grant/hint recorded) but bytes are not local.
type casRec struct {
	Path      string        `json:"path,omitempty"`
	Size      int64         `json:"size,omitempty"`
	Grant     string        `json:"grant,omitempty"`
	Author    string        `json:"author,omitempty"`
	Served    []string      `json:"served,omitempty"`
	Resources []casResource `json:"resources,omitempty"`
	Public    bool          `json:"public,omitempty"`
	Relations bool          `json:"relations,omitempty"`
}

type casIndex struct {
	recs map[string]casRec // hex object id → rec
}

func (d *Daemon) casMapPath(aid a2al.Address) string {
	return filepath.Join(d.dataDir, "agents", hex.EncodeToString(aid[:]), "cas-map.json")
}

func (d *Daemon) loadCasIndex(aid a2al.Address) (*casIndex, error) {
	idx := &casIndex{recs: make(map[string]casRec)}
	b, err := os.ReadFile(d.casMapPath(aid))
	if err != nil {
		if os.IsNotExist(err) {
			return idx, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, &idx.recs); err != nil {
		return nil, err
	}
	if idx.recs == nil {
		idx.recs = make(map[string]casRec)
	}
	return idx, nil
}

func (d *Daemon) saveCasIndex(aid a2al.Address, idx *casIndex) error {
	path := d.casMapPath(aid)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(idx.recs)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func underRoot(root, abs string) bool {
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func (d *Daemon) absUnderFilesRoot(rawPath string) (string, error) {
	abs, err := filepath.Abs(rawPath)
	if err != nil {
		return "", fmt.Errorf("cas: path: %w", err)
	}
	abs = filepath.Clean(abs)
	root := strings.TrimSpace(d.cfg.FilesRoot)
	if root == "" {
		return abs, nil
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("cas: files_root: %w", err)
	}
	if !underRoot(root, abs) {
		return "", fmt.Errorf("cas: path must be under files_root %s", root)
	}
	return abs, nil
}

// mapObject records object_id → abs for aid. The caller has already hashed the
// bytes; this only touches the index, so a freshly ingested multi-gigabyte file
// is never read a second time just to learn what it already knows.
func (d *Daemon) mapObject(aid a2al.Address, id [32]byte, abs string, size int64) error {
	d.casMapMu.Lock()
	defer d.casMapMu.Unlock()
	idx, err := d.loadCasIndex(aid)
	if err != nil {
		return err
	}
	k := hex.EncodeToString(id[:])
	rec := idx.recs[k]
	rec.Path = abs
	rec.Size = size
	idx.recs[k] = rec
	return d.saveCasIndex(aid, idx)
}

func mintCASGrant() (string, error) {
	var b [casGrantBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func grantMatch(stored, presented string) bool {
	if stored == "" || presented == "" || len(stored) != len(presented) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(presented)) == 1
}

func (d *Daemon) casRec(aid a2al.Address, id [32]byte) (casRec, bool) {
	d.casMapMu.Lock()
	defer d.casMapMu.Unlock()
	idx, err := d.loadCasIndex(aid)
	if err != nil {
		return casRec{}, false
	}
	rec, ok := idx.recs[hex.EncodeToString(id[:])]
	return rec, ok
}

func (d *Daemon) patchCasRec(aid a2al.Address, id [32]byte, fn func(*casRec)) error {
	d.casMapMu.Lock()
	defer d.casMapMu.Unlock()
	idx, err := d.loadCasIndex(aid)
	if err != nil {
		return err
	}
	k := hex.EncodeToString(id[:])
	rec := idx.recs[k]
	fn(&rec)
	idx.recs[k] = rec
	return d.saveCasIndex(aid, idx)
}

func (d *Daemon) ensureShareGrant(aid a2al.Address, id [32]byte) (string, error) {
	if rec, ok := d.casRec(aid, id); ok && rec.Grant != "" {
		return rec.Grant, nil
	}
	g, err := mintCASGrant()
	if err != nil {
		return "", err
	}
	var out string
	if err := d.patchCasRec(aid, id, func(rec *casRec) {
		if rec.Grant == "" {
			rec.Grant = g
		}
		out = rec.Grant
	}); err != nil {
		return "", err
	}
	return out, nil
}

func (d *Daemon) rememberObjectRef(aid a2al.Address, id [32]byte, grant string, author a2al.Address, size int64) {
	_ = d.patchCasRec(aid, id, func(rec *casRec) {
		if grant != "" {
			rec.Grant = grant
		}
		if author != (a2al.Address{}) {
			rec.Author = author.String()
		}
		if size > 0 && rec.Path == "" {
			rec.Size = size
		}
	})
}

func (d *Daemon) noteObjectCabinet(aid a2al.Address, id [32]byte, kind, resourceID string) {
	kind = strings.TrimSpace(kind)
	resourceID = strings.TrimSpace(resourceID)
	if kind == "" || resourceID == "" || id == ([32]byte{}) {
		return
	}
	_ = d.patchCasRec(aid, id, func(rec *casRec) {
		for _, r := range rec.Resources {
			if r.Kind == kind && r.ID == resourceID {
				return
			}
		}
		rec.Resources = append(rec.Resources, casResource{Kind: kind, ID: resourceID})
	})
}

func (d *Daemon) objectInCabinetWith(local, remote a2al.Address, id [32]byte) bool {
	rec, ok := d.casRec(local, id)
	if !ok {
		return false
	}
	for _, r := range rec.Resources {
		if d.cabinetAllows(local, remote, r.Kind, r.ID) {
			return true
		}
	}
	return false
}

// casObjectIsPublic reports whether local explicitly opted id into the
// single-object public scope and the mapped object still honors the 256 KiB cap.
func (d *Daemon) casObjectIsPublic(local a2al.Address, id [32]byte) bool {
	rec, ok := d.casRec(local, id)
	if !ok || !rec.Public || rec.Path == "" {
		return false
	}
	return rec.Size >= 0 && rec.Size <= casPublicMaxBytes
}

// casObjectIsRelations reports whether local explicitly opted id into the
// single-object relations scope and the mapped object still honors the 2 MiB cap.
func (d *Daemon) casObjectIsRelations(local a2al.Address, id [32]byte) bool {
	rec, ok := d.casRec(local, id)
	if !ok || !rec.Relations || rec.Path == "" {
		return false
	}
	return rec.Size >= 0 && rec.Size <= casRelationsMaxBytes
}

// hasRelation reports in O(1) whether remote currently has a live mutual chat
// contact or shares at least one active group membership with local.
func (d *Daemon) hasRelation(local, remote a2al.Address) bool {
	if local == remote || local == (a2al.Address{}) || remote == (a2al.Address{}) {
		return false
	}
	if d.chats != nil {
		if st := d.chats.peek(local); st != nil {
			if e, ok := st.Get(remote); ok && e.State == chat.StateMutual {
				return true
			}
		}
	}
	return d.groups != nil && d.groups.SharesGroup(local, remote)
}

// setCASPublic toggles the explicit single-object public scope for a local AID's
// CAS object. Enabling verifies the local file still exists, matches its mapped
// size, and does not exceed casPublicMaxBytes (256 KiB). Disabling is idempotent.
func (d *Daemon) setCASPublic(aid a2al.Address, id [32]byte, public bool) (int64, error) {
	return d.setCASScope(aid, id, public, casPublicMaxBytes, errCASPublicTooLarge,
		func(r *casRec) bool { return r.Public },
		func(r *casRec, v bool) { r.Public = v },
	)
}

// setCASRelations toggles the explicit single-object relations scope for a local
// AID's CAS object. Enabling verifies the local file still exists, matches its
// mapped size, and does not exceed casRelationsMaxBytes (2 MiB). Disabling is idempotent.
func (d *Daemon) setCASRelations(aid a2al.Address, id [32]byte, relations bool) (int64, error) {
	return d.setCASScope(aid, id, relations, casRelationsMaxBytes, errCASRelationsTooLarge,
		func(r *casRec) bool { return r.Relations },
		func(r *casRec, v bool) { r.Relations = v },
	)
}

func (d *Daemon) setCASScope(
	aid a2al.Address,
	id [32]byte,
	enable bool,
	maxBytes int64,
	tooLargeErr error,
	get func(*casRec) bool,
	set func(*casRec, bool),
) (int64, error) {
	d.casMapMu.Lock()
	defer d.casMapMu.Unlock()
	idx, err := d.loadCasIndex(aid)
	if err != nil {
		return 0, err
	}
	k := hex.EncodeToString(id[:])
	rec, ok := idx.recs[k]
	if !enable {
		if ok && get(&rec) {
			set(&rec, false)
			idx.recs[k] = rec
			if err := d.saveCasIndex(aid, idx); err != nil {
				return 0, err
			}
		}
		return rec.Size, nil
	}
	if !ok || rec.Path == "" {
		return 0, errCASObjectNotFound
	}
	st, err := os.Stat(rec.Path)
	if err != nil || st.IsDir() {
		return 0, errCASObjectNotFound
	}
	sz := st.Size()
	if sz != rec.Size {
		return sz, errCASObjectSizeChanged
	}
	if sz > maxBytes {
		return sz, tooLargeErr
	}
	if !get(&rec) {
		set(&rec, true)
		idx.recs[k] = rec
		if err := d.saveCasIndex(aid, idx); err != nil {
			return 0, err
		}
	}
	return sz, nil
}

func (d *Daemon) cabinetAllows(local, remote a2al.Address, kind, id string) bool {
	switch kind {
	case cabinetChat:
		peer, err := a2al.ParseAddress(id)
		if err != nil || peer != remote {
			return false
		}
		st, err := d.chatStore(local)
		if err != nil {
			return false
		}
		e, ok := st.Get(peer)
		return ok && e.State == chat.StateMutual
	case cabinetGroup:
		gid, err := parseGroupID(id)
		if err != nil || d.groups == nil {
			return false
		}
		s, err := d.groups.Open(local, gid)
		if err != nil {
			return false
		}
		ms, err := s.Members()
		if err != nil {
			return false
		}
		return ms.Role(local) >= group.RoleMember && ms.Role(remote) >= group.RoleMember
	default:
		return false
	}
}

func (d *Daemon) noteCASServed(holder, remote a2al.Address, id [32]byte) {
	if holder == (a2al.Address{}) || remote == (a2al.Address{}) || holder == remote {
		return
	}
	rs := remote.String()
	_ = d.patchCasRec(holder, id, func(rec *casRec) {
		for _, a := range rec.Served {
			if a == rs {
				return
			}
		}
		rec.Served = append(rec.Served, rs)
	})
}

func parseObjectMeta(body []byte) (grant string, size int64) {
	if len(body) == 0 {
		return "", 0
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return "", 0
	}
	grant, _ = m["grant"].(string)
	switch v := m["size"].(type) {
	case float64:
		size = int64(v)
	case json.Number:
		size, _ = v.Int64()
	}
	return strings.TrimSpace(grant), size
}

func mergeJSONGrant(body []byte, grant string) []byte {
	if grant == "" {
		return body
	}
	m := map[string]any{}
	if len(body) > 0 {
		if json.Unmarshal(body, &m) != nil {
			return body
		}
	}
	m["grant"] = grant
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

func parseObjectCASRef(body []byte) (custody.EncryptedCASRef, bool) {
	if len(body) == 0 {
		return custody.EncryptedCASRef{}, false
	}
	var wrap struct {
		CASRef *custody.EncryptedCASRef `json:"cas_ref,omitempty"`
	}
	if json.Unmarshal(body, &wrap) != nil || wrap.CASRef == nil {
		return custody.EncryptedCASRef{}, false
	}
	return *wrap.CASRef, true
}

func mergeJSONCASRef(body []byte, ref custody.EncryptedCASRef, maxBytes int) ([]byte, bool) {
	ref.ObjectID = ""
	if len(ref.Sources) > custody.MaxGroupBlobSources {
		ref.Sources = ref.Sources[:custody.MaxGroupBlobSources]
	}
	m := map[string]any{}
	if len(body) > 0 {
		if json.Unmarshal(body, &m) != nil {
			return body, false
		}
	}
	m["cas_ref"] = ref
	out, err := json.Marshal(m)
	if err != nil || (maxBytes > 0 && len(out) > maxBytes) {
		return body, false
	}
	return out, true
}

// registerLocalObject maps object_id → absPath for aid after hashing the file.
func (d *Daemon) registerLocalObject(aid a2al.Address, rawPath string) (id [32]byte, size int64, name string, err error) {
	abs, err := d.absUnderFilesRoot(rawPath)
	if err != nil {
		return [32]byte{}, 0, "", err
	}
	root := strings.TrimSpace(d.cfg.FilesRoot)
	f, err := os.Open(abs)
	if err != nil {
		hint := ""
		if root != "" {
			hint = "; place the file under files_root, or hand the bytes to a2ald via POST /agents/{aid}/cas"
		}
		return [32]byte{}, 0, "", fmt.Errorf("cas: cannot open %s%s: %w", abs, hint, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return [32]byte{}, 0, "", err
	}
	if st.IsDir() {
		return [32]byte{}, 0, "", errors.New("cas: path is a directory")
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return [32]byte{}, 0, "", err
	}
	copy(id[:], h.Sum(nil))
	if err := d.mapObject(aid, id, abs, n); err != nil {
		return [32]byte{}, 0, "", err
	}
	return id, n, filepath.Base(abs), nil
}

// casIngestDir is where POST /agents/{aid}/cas writes bytes.
// files_root when set; otherwise {dataDir}/files. Empty files_root still
// leaves registerLocalObject unconstrained (CLI --file of an arbitrary path).
func (d *Daemon) casIngestDir() (string, error) {
	root := strings.TrimSpace(d.cfg.FilesRoot)
	if root == "" {
		if strings.TrimSpace(d.dataDir) == "" {
			return "", errors.New("cas: handing bytes to a2ald requires files_root to be configured; " +
				"without a sandbox a2ald has nowhere to put them — register a path a2ald can read instead")
		}
		root = filepath.Join(d.dataDir, "files")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("cas: files_root: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return "", fmt.Errorf("cas: mkdir files_root: %w", err)
	}
	return absRoot, nil
}

// ingestCASObject streams r into the object sandbox, names the result after
// its own content hash, and maps it for aid.
//
// Nothing is buffered and the digest is computed during the write, so the only
// ceiling on object size is free disk space. This is the sandbox's entrance for
// agents that a2ald cannot read from directly (container, VM, or a system
// service that cannot see the user's workspace): they hand the bytes in rather
// than a2ald reaching out, which is the direction files_root exists to enforce.
func (d *Daemon) ingestCASObject(aid a2al.Address, r io.Reader, name string) (id [32]byte, size int64, outName string, err error) {
	absRoot, err := d.casIngestDir()
	if err != nil {
		return [32]byte{}, 0, "", err
	}

	tmp, err := os.CreateTemp(absRoot, ".ingest-*.part")
	if err != nil {
		return [32]byte{}, 0, "", fmt.Errorf("cas: create temp in files_root: %w", err)
	}
	tmpName := tmp.Name()
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), r)
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil {
		os.Remove(tmpName)
		if copyErr != nil {
			return [32]byte{}, 0, "", fmt.Errorf("cas: receive body: %w", copyErr)
		}
		return [32]byte{}, 0, "", fmt.Errorf("cas: close temp: %w", closeErr)
	}
	copy(id[:], h.Sum(nil))

	dest := filepath.Join(absRoot, hex.EncodeToString(id[:])+".bin")
	if err := placeCASTemp(tmpName, dest, n); err != nil {
		return [32]byte{}, 0, "", err
	}

	if err := d.mapObject(aid, id, dest, n); err != nil {
		return [32]byte{}, 0, "", err
	}
	outName = filepath.Base(strings.TrimSpace(name))
	if outName == "." || outName == string(os.PathSeparator) || strings.TrimSpace(name) == "" {
		outName = filepath.Base(dest)
	}
	return id, n, outName, nil
}

// placeCASTemp moves a fully written temp file to its content-addressed name.
// Losing the race to another ingest of the same bytes is success, not failure:
// the destination is named after the hash, so whoever got there first wrote
// exactly the same file.
func placeCASTemp(tmpName, dest string, size int64) error {
	if st, err := os.Stat(dest); err == nil && st.Size() == size {
		os.Remove(tmpName)
		return nil
	}
	if err := os.Rename(tmpName, dest); err != nil {
		if st, serr := os.Stat(dest); serr == nil && st.Size() == size {
			os.Remove(tmpName)
			return nil
		}
		os.Remove(tmpName)
		return fmt.Errorf("cas: place object: %w", err)
	}
	return nil
}

func (d *Daemon) lookupLocalObject(aid a2al.Address, id [32]byte) (path string, size int64, ok bool) {
	idx, err := d.loadCasIndex(aid)
	if err != nil {
		return "", 0, false
	}
	rec, ok := idx.recs[hex.EncodeToString(id[:])]
	if !ok || rec.Path == "" {
		return "", 0, false
	}
	st, err := os.Stat(rec.Path)
	if err != nil || st.IsDir() {
		return "", 0, false
	}
	return rec.Path, st.Size(), true
}

// locateObject: local mapping first; otherwise a URL for hint (author).
// status: available | expired | pending (URL only, not probed).
func (d *Daemon) locateObject(localAID a2al.Address, id [32]byte, hint a2al.Address) map[string]any {
	if path, size, ok := d.lookupLocalObject(localAID, id); ok {
		return map[string]any{
			"status":    "available",
			"path":      path,
			"size":      size,
			"object_id": hex.EncodeToString(id[:]),
			"url":       group.CASURL(localAID, id),
		}
	}
	holder := hint
	if holder == (a2al.Address{}) {
		holder = localAID
	}
	if holder == localAID {
		return map[string]any{
			"status":    "expired",
			"object_id": hex.EncodeToString(id[:]),
		}
	}
	if d.casLocalHolder(holder) {
		if path, size, ok := d.lookupLocalObject(holder, id); ok {
			return map[string]any{
				"status":    "available",
				"path":      path,
				"size":      size,
				"object_id": hex.EncodeToString(id[:]),
				"url":       group.CASURL(holder, id),
			}
		}
	}
	return map[string]any{
		"status":    "pending",
		"url":       group.CASURL(holder, id),
		"object_id": hex.EncodeToString(id[:]),
	}
}

// parseSingleByteRange parses a single RFC 9110 byte range header
// ("bytes=start-end", "bytes=start-", or "bytes=-suffix"). Multipart ranges or
// unsupported units return hasRange=false so the server falls back to 200 OK.
func parseSingleByteRange(raw string, total int64) (start, end int64, hasRange, satisfiable bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, 0, false, true
	}
	if len(raw) < 6 || !strings.EqualFold(raw[:6], "bytes=") {
		return 0, 0, false, true
	}
	spec := strings.TrimSpace(raw[6:])
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, false, true
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 || strings.IndexByte(spec[dash+1:], '-') >= 0 {
		return 0, 0, false, true
	}
	sStr := strings.TrimSpace(spec[:dash])
	eStr := strings.TrimSpace(spec[dash+1:])
	if sStr == "" && eStr == "" {
		return 0, 0, false, true
	}
	if sStr == "" {
		suffix, err := strconv.ParseInt(eStr, 10, 64)
		if err != nil || suffix < 0 {
			return 0, 0, false, true
		}
		if total <= 0 || suffix == 0 {
			return 0, 0, true, false
		}
		if suffix >= total {
			return 0, total - 1, true, true
		}
		return total - suffix, total - 1, true, true
	}
	s, err := strconv.ParseInt(sStr, 10, 64)
	if err != nil || s < 0 {
		return 0, 0, false, true
	}
	if eStr == "" {
		if total <= 0 || s >= total {
			return 0, 0, true, false
		}
		return s, total - 1, true, true
	}
	e, err := strconv.ParseInt(eStr, 10, 64)
	if err != nil || e < 0 || s > e {
		return 0, 0, false, true
	}
	if total <= 0 || s >= total {
		return 0, 0, true, false
	}
	if e >= total {
		e = total - 1
	}
	return s, e, true, true
}

// parseContentRange parses "bytes <start>-<end>/<total>" with a known total > 0.
func parseContentRange(raw string) (start, end, total int64, ok bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 6 || !strings.EqualFold(raw[:6], "bytes ") {
		return 0, 0, 0, false
	}
	rest := strings.TrimSpace(raw[6:])
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return 0, 0, 0, false
	}
	span, totalStr := strings.TrimSpace(rest[:slash]), strings.TrimSpace(rest[slash+1:])
	if totalStr == "*" || totalStr == "" {
		return 0, 0, 0, false
	}
	total, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil || total <= 0 {
		return 0, 0, 0, false
	}
	dash := strings.IndexByte(span, '-')
	if dash <= 0 || dash == len(span)-1 {
		return 0, 0, 0, false
	}
	start, err1 := strconv.ParseInt(span[:dash], 10, 64)
	end, err2 := strconv.ParseInt(span[dash+1:], 10, 64)
	if err1 != nil || err2 != nil || start < 0 || end < start || end >= total {
		return 0, 0, 0, false
	}
	return start, end, total, true
}

// parseUnsatisfiedContentRange parses "bytes */<total>" from a 416 response.
func parseUnsatisfiedContentRange(raw string) (total int64, ok bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 6 || !strings.EqualFold(raw[:6], "bytes ") {
		return 0, false
	}
	rest := strings.TrimSpace(raw[6:])
	if !strings.HasPrefix(rest, "*/") {
		return 0, false
	}
	total, err := strconv.ParseInt(strings.TrimSpace(rest[2:]), 10, 64)
	if err != nil || total < 0 {
		return 0, false
	}
	return total, true
}

// serveCASFile writes a local CAS object as HTTP/1.1, supporting single byte
// Range requests (206 / 416). It returns true only when a complete object
// transfer reached the final byte without write error (full 200 GET, or 206
// GET covering end == total-1; HEAD returns true on 200 so callers still gate
// noteCASServed on method == GET).
func (d *Daemon) serveCASFile(w http.ResponseWriter, r *http.Request, aid a2al.Address, id [32]byte) bool {
	idx, err := d.loadCasIndex(aid)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return false
	}
	rec, ok := idx.recs[hex.EncodeToString(id[:])]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return false
	}
	f, err := os.Open(rec.Path)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.Error(w, "not found", http.StatusNotFound)
		return false
	}
	total := st.Size()
	if total != rec.Size {
		http.Error(w, "gone", http.StatusGone)
		return false
	}
	method := http.MethodGet
	rangeHdr := ""
	if r != nil {
		if r.Method != "" {
			method = r.Method
		}
		rangeHdr = r.Header.Get("Range")
	}

	start, end, hasRange, satisfiable := parseSingleByteRange(rangeHdr, total)
	if hasRange && !satisfiable {
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", total))
		http.Error(w, "range not satisfiable", http.StatusRequestedRangeNotSatisfiable)
		return false
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+hex.EncodeToString(id[:])+`"`)
	w.Header().Set("Accept-Ranges", "bytes")

	if hasRange {
		span := end - start + 1
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			http.Error(w, "seek failed", http.StatusInternalServerError)
			return false
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, total))
		w.Header().Set("Content-Length", fmt.Sprintf("%d", span))
		w.WriteHeader(http.StatusPartialContent)
		if method == http.MethodHead {
			return false
		}
		n, err := io.CopyN(w, f, span)
		return err == nil && n == span && end == total-1
	}

	w.Header().Set("Content-Length", fmt.Sprintf("%d", total))
	w.WriteHeader(http.StatusOK)
	if method == http.MethodHead {
		return true
	}
	n, err := io.Copy(w, f)
	return err == nil && n == total
}

func copyFile(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	inSt, err := in.Stat()
	if err != nil {
		return err
	}
	if destSt, err := os.Stat(dest); err == nil && os.SameFile(inSt, destSt) {
		return nil
	}
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// writeBodyToFilesRoot places an in-memory body in the sandbox. It exists for
// the MCP body_base64 argument, which has already paid to hold the whole object
// in memory; anything large should reach ingestCASObject as a stream instead.
func (d *Daemon) writeBodyToFilesRoot(aid a2al.Address, data []byte, name string) ([32]byte, int64, string, error) {
	return d.ingestCASObject(aid, bytes.NewReader(data), name)
}

// verifyCASFile hashes path and verifies its SHA-256 equals id.
func verifyCASFile(path string, id [32]byte) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, err
	}
	var got [32]byte
	copy(got[:], h.Sum(nil))
	if got != id {
		return n, fmt.Errorf("cas: hash mismatch")
	}
	return n, nil
}

// cleanOrphanCASPart lazily removes an abandoned .part older than maxAge.
func cleanOrphanCASPart(part string, maxAge time.Duration) {
	if maxAge <= 0 {
		return
	}
	st, err := os.Stat(part)
	if err != nil || st.IsDir() {
		return
	}
	if time.Since(st.ModTime()) > maxAge {
		_ = os.Remove(part)
	}
}

// writeCASFile streams r into dest after hashing. Existing dest is left
// untouched until the digest matches id (writes dest+".part" then places via
// placeCASTemp without removing an existing dest). On read/network error,
// .part is preserved on disk; only a verified hash mismatch removes .part.
func writeCASFile(r io.Reader, dest string, id [32]byte) error {
	return writeCASFull(r, -1, dest, id)
}

// writeCASFull writes a full 200 OK body from offset 0 into dest+".part".
// If expectedLen >= 0 and fewer bytes arrive (short read / interrupted stream),
// .part is kept for resume instead of being misclassified as a hash mismatch.
func writeCASFull(r io.Reader, expectedLen int64, dest string, id [32]byte) error {
	return writeCASFullLimited(r, expectedLen, dest, id, 0)
}

// writeCASFullLimited behaves like writeCASFull, and when maxBytes > 0 aborts
// with errCASMaxBytesExceeded if expectedLen or the streamed body exceeds
// maxBytes (removing any partial temp file created by this call).
func writeCASFullLimited(r io.Reader, expectedLen int64, dest string, id [32]byte, maxBytes int64) error {
	if maxBytes > 0 && expectedLen > maxBytes {
		return errCASMaxBytesExceeded
	}
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	src := r
	if maxBytes > 0 {
		src = io.LimitReader(r, maxBytes+1)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), src)
	cerr := f.Close()
	if maxBytes > 0 && n > maxBytes {
		_ = os.Remove(tmp)
		return errCASMaxBytesExceeded
	}
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if expectedLen >= 0 && n < expectedLen {
		return fmt.Errorf("cas: interrupted transfer %d/%d: %w", n, expectedLen, io.ErrUnexpectedEOF)
	}
	var got [32]byte
	copy(got[:], h.Sum(nil))
	if got != id {
		_ = os.Remove(tmp)
		return fmt.Errorf("cas: hash mismatch")
	}
	return placeCASTemp(tmp, dest, n)
}

// appendCASPart seeks part to offset and appends up to wantSpan bytes from r.
// Short reads or stream errors leave the written prefix intact on disk.
func appendCASPart(r io.Reader, part string, offset, wantSpan int64) (int64, error) {
	f, err := os.OpenFile(part, os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		_ = f.Close()
		return 0, err
	}
	n, err := io.CopyN(f, r, wantSpan)
	cerr := f.Close()
	if err != nil {
		return n, err
	}
	if cerr != nil {
		return n, cerr
	}
	return n, nil
}

// finalizeCASPart verifies the full SHA-256 of part against id, then places it
// atomically at dest. A verified hash mismatch removes part so corrupted bytes
// cannot poison subsequent retries.
func finalizeCASPart(part, dest string, id [32]byte) error {
	n, err := verifyCASFile(part, id)
	if err != nil {
		_ = os.Remove(part)
		return err
	}
	return placeCASTemp(part, dest, n)
}
