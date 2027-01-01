// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/protocol"
)

const casPrefetchMax = 32 << 20

var errCASNoLive = errors.New("cas: no live path")

type casGetOpts struct {
	force         bool
	liveOnly      bool  // background prefetch: reuse direct live conn ONLY, never dial
	directOnly    bool  // foreground direct_only=1: direct live conn or DisableRelay direct dial, never TURN
	maxBytes      int64 // >0: reject with errCASMaxBytesExceeded (413) if object size exceeds maxBytes
	tokenOverride string
}

func parseOptionalBoolQuery(raw string) (val bool, ok bool) {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "", raw == "0", strings.EqualFold(raw, "false"):
		return false, true
	case raw == "1", strings.EqualFold(raw, "true"):
		return true, true
	default:
		return false, false
	}
}

func (d *Daemon) handleAgentCASGet(w http.ResponseWriter, r *http.Request) {
	aid, err := a2al.ParseAddress(r.PathValue("aid"))
	if err != nil {
		http.Error(w, `{"error":"bad aid"}`, http.StatusBadRequest)
		return
	}
	if !d.casLocalHolder(aid) {
		http.Error(w, `{"error":"not a local aid"}`, http.StatusNotFound)
		return
	}
	id, err := parseHex32(r.PathValue("object_id"))
	if err != nil {
		http.Error(w, `{"error":"bad object_id"}`, http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	var hint a2al.Address
	if h := strings.TrimSpace(q.Get("hint")); h != "" {
		hint, err = a2al.ParseAddress(h)
		if err != nil {
			http.Error(w, `{"error":"bad hint"}`, http.StatusBadRequest)
			return
		}
	}
	force := q.Get("force") == "1" || strings.EqualFold(q.Get("force"), "true")
	directOnly, ok := parseOptionalBoolQuery(q.Get("direct_only"))
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad direct_only"})
		return
	}
	var maxBytes int64
	if rawMax := strings.TrimSpace(q.Get("max_bytes")); rawMax != "" {
		v, perr := strconv.ParseInt(rawMax, 10, 64)
		if perr != nil || v <= 0 {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad max_bytes"})
			return
		}
		maxBytes = v
	}

	opts := casGetOpts{
		force:      force,
		directOnly: directOnly,
		maxBytes:   maxBytes,
	}
	if _, _, err := d.ensureObjectLocalOpts(r.Context(), aid, id, hint, opts); err != nil {
		switch {
		case errors.Is(err, errCASMaxBytesExceeded):
			writeJSONStatus(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "max_bytes_exceeded"})
		case errors.Is(err, host.ErrRelayRequired):
			writeJSONStatus(w, http.StatusPreconditionFailed, map[string]string{"error": "relay_required"})
		case errors.Is(err, host.ErrRelayQuotaExceeded):
			writeJSONStatus(w, http.StatusPaymentRequired, map[string]string{"error": "relay_quota_exceeded"})
		case errors.Is(err, errCASForbidden) || isAccessDeniedErr(err):
			writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		case errors.Is(err, errCASObjectNotFound):
			writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "object not found"})
		default:
			writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		}
		return
	}
	d.serveCASFile(w, r, aid, id)
}

type casFlight struct {
	done     chan struct{}
	waiters  int
	canceled bool
	cancel   context.CancelFunc

	ownerAID   a2al.Address
	liveOnly   bool
	directOnly bool
	maxBytes   int64

	dest string
	size int64
	err  error
}

func (d *Daemon) ensureObjectLocal(ctx context.Context, aid a2al.Address, id [32]byte, hint a2al.Address, force, liveOnly bool, tokenOverride string) (string, int64, error) {
	return d.ensureObjectLocalOpts(ctx, aid, id, hint, casGetOpts{
		force:         force,
		liveOnly:      liveOnly,
		tokenOverride: tokenOverride,
	})
}

func (d *Daemon) ensureObjectLocalOpts(ctx context.Context, aid a2al.Address, id [32]byte, hint a2al.Address, opts casGetOpts) (string, int64, error) {
	if !opts.force {
		if p, sz, ok := d.lookupLocalObject(aid, id); ok {
			if opts.maxBytes > 0 && sz > opts.maxBytes {
				return "", sz, errCASMaxBytesExceeded
			}
			d.noteLocalCASRedeem(aid, id, hint)
			return p, sz, nil
		}
	}
	rec, _ := d.casRec(aid, id)
	if opts.maxBytes > 0 && rec.Size > opts.maxBytes {
		return "", rec.Size, errCASMaxBytesExceeded
	}
	token := strings.TrimSpace(opts.tokenOverride)
	if token == "" {
		token = rec.Grant
	}
	holders := d.casHintHolders(aid, id, hint)
	hasBlobRef := !opts.liveOnly && d.aidHasBlobRef(aid, id)
	if len(holders) == 0 && !hasBlobRef {
		return "", 0, errors.New("cas: no holder known")
	}
	// Local-sibling fast path when !force, gated by the holder's object authorization.
	if !opts.force {
		for _, h := range holders {
			if !d.casLocalHolder(h) {
				continue
			}
			if p, sz, ok := d.lookupLocalObject(h, id); ok {
				if !d.casObjectAllowed(h, aid, token, nil, id) {
					continue
				}
				if opts.maxBytes > 0 && sz > opts.maxBytes {
					return "", sz, errCASMaxBytesExceeded
				}
				if err := d.mapObject(aid, id, p, sz); err != nil {
					return "", 0, err
				}
				d.rememberObjectRef(aid, id, rec.Grant, h, sz)
				d.noteCASServed(h, aid, id)
				return p, sz, nil
			}
		}
	}
	dest, err := d.casFetchDest(id)
	if err != nil {
		return "", 0, err
	}

	dest, size, err := d.runCASFlight(ctx, aid, id, dest, holders, token, rec.Grant, opts)
	if err != nil {
		return "", 0, err
	}
	if err := d.mapObject(aid, id, dest, size); err != nil {
		return "", 0, err
	}
	return dest, size, nil
}

// runCASFlight serializes active downloads per object ID across local AIDs and
// reference-counts waiters so the flight cancels only when all waiters depart,
// leaving .part intact on disk.
func (d *Daemon) runCASFlight(ctx context.Context, aid a2al.Address, id [32]byte, dest string, holders []a2al.Address, token, grant string, opts casGetOpts) (string, int64, error) {
	retried := false
	for {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}

		d.casFlightMu.Lock()
		if d.casFlights == nil {
			d.casFlights = make(map[[32]byte]*casFlight)
		}
		existing, ok := d.casFlights[id]
		if ok {
			// Serialize cross-AID, canceled, or force=true callers so each AID
			// validates its own authorization against the holder.
			if existing.canceled || opts.force || existing.ownerAID != aid {
				done := existing.done
				d.casFlightMu.Unlock()
				select {
				case <-done:
					continue
				case <-ctx.Done():
					return "", 0, ctx.Err()
				}
			}
			existing.waiters++
			d.casFlightMu.Unlock()

			fDest, fSize, fErr, ctxErr := d.waitCASFlight(ctx, existing)
			if ctxErr != nil {
				return "", 0, ctxErr
			}
			if fErr == nil {
				if opts.maxBytes > 0 && fSize > opts.maxBytes {
					return "", fSize, errCASMaxBytesExceeded
				}
				return fDest, fSize, nil
			}
			// Retry once as sole writer if a shared flight failed under stricter
			// constraints or cancellation.
			morePermissive := (existing.liveOnly && !opts.liveOnly) ||
				(existing.directOnly && !opts.directOnly) ||
				(errors.Is(fErr, errCASMaxBytesExceeded) && (opts.maxBytes == 0 || (existing.maxBytes > 0 && opts.maxBytes > existing.maxBytes)))
			if !retried && (morePermissive || existing.canceled) {
				retried = true
				continue
			}
			return "", 0, fErr
		}

		fctx, cancel := context.WithCancel(context.Background())
		f := &casFlight{
			done:       make(chan struct{}),
			waiters:    1,
			cancel:     cancel,
			ownerAID:   aid,
			liveOnly:   opts.liveOnly,
			directOnly: opts.directOnly,
			maxBytes:   opts.maxBytes,
		}
		d.casFlights[id] = f
		d.casFlightMu.Unlock()

		go func() {
			p, sz, err := d.executeCASPull(fctx, aid, id, dest, holders, token, grant, opts)
			f.dest, f.size, f.err = p, sz, err
			d.casFlightMu.Lock()
			if d.casFlights[id] == f {
				delete(d.casFlights, id)
			}
			c := f.cancel
			d.casFlightMu.Unlock()
			c()
			close(f.done)
		}()

		fDest, fSize, fErr, ctxErr := d.waitCASFlight(ctx, f)
		if ctxErr != nil {
			return "", 0, ctxErr
		}
		return fDest, fSize, fErr
	}
}

func (d *Daemon) waitCASFlight(ctx context.Context, f *casFlight) (string, int64, error, error) {
	select {
	case <-f.done:
		d.casFlightMu.Lock()
		f.waiters--
		d.casFlightMu.Unlock()
		return f.dest, f.size, f.err, nil
	case <-ctx.Done():
		d.casFlightMu.Lock()
		f.waiters--
		shouldCancel := f.waiters == 0 && !f.canceled
		if shouldCancel {
			f.canceled = true
		}
		cancel := f.cancel
		d.casFlightMu.Unlock()
		if shouldCancel && cancel != nil {
			cancel()
		}
		return "", 0, nil, ctx.Err()
	}
}

func (d *Daemon) verifyRemoteHolderAuth(ctx context.Context, aid, h a2al.Address, id [32]byte, token string, opts casGetOpts) error {
	if opts.liveOnly {
		return d.verifyCASHeadLive(ctx, aid, h, id, token, true)
	}
	if opts.directOnly {
		if d.hasLiveCASConn(aid, h, true) {
			err := d.verifyCASHeadLive(ctx, aid, h, id, token, true)
			if err == nil || ctx.Err() != nil || errors.Is(err, errCASForbidden) || isAccessDeniedErr(err) || errors.Is(err, errCASObjectNotFound) || errors.Is(err, errCASHeadUnsupported) {
				return err
			}
		}
		return d.verifyCASHeadWithOpts(ctx, aid, h, id, token, true)
	}
	nr := d.disableRelayDefault()
	if d.hasLiveCASConn(aid, h, nr) {
		err := d.verifyCASHeadLive(ctx, aid, h, id, token, nr)
		if err == nil || ctx.Err() != nil || errors.Is(err, errCASForbidden) || isAccessDeniedErr(err) || errors.Is(err, errCASObjectNotFound) || errors.Is(err, errCASHeadUnsupported) {
			return err
		}
	}
	return d.verifyCASHeadWithOpts(ctx, aid, h, id, token, nr)
}

func (d *Daemon) executeCASPull(ctx context.Context, aid a2al.Address, id [32]byte, dest string, holders []a2al.Address, token, grant string, opts casGetOpts) (string, int64, error) {
	part := dest + ".part"
	// Check whether dest already exists and hashes to id; callers still verify
	// authorization before mapping dest into their own cas-map.json.
	var verifiedDiskSize int64 = -1
	if st, err := os.Stat(dest); err == nil && !st.IsDir() {
		if sz, verr := verifyCASFile(dest, id); verr == nil {
			verifiedDiskSize = sz
		} else if opts.force {
			// Corrupted local dest under force=true: remove bad dest and .part before pulling.
			_ = os.Remove(dest)
			_ = os.Remove(part)
		}
	}

	cleanOrphanCASPart(part, casOrphanPartTTL)

	var last error
	for _, h := range holders {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		if d.casLocalHolder(h) {
			p, sz, ok := d.lookupLocalObject(h, id)
			if !ok {
				last = errCASObjectNotFound
				continue
			}
			if !d.casObjectAllowed(h, aid, token, nil, id) {
				last = errCASForbidden
				continue
			}
			if opts.maxBytes > 0 && sz > opts.maxBytes {
				return "", sz, errCASMaxBytesExceeded
			}
			if !opts.force {
				d.rememberObjectRef(aid, id, grant, h, sz)
				d.noteCASServed(h, aid, id)
				return p, sz, nil
			}
			if vsz, verr := verifyCASFile(p, id); verr == nil {
				if opts.maxBytes > 0 && vsz > opts.maxBytes {
					return "", vsz, errCASMaxBytesExceeded
				}
				d.rememberObjectRef(aid, id, grant, h, vsz)
				d.noteCASServed(h, aid, id)
				return p, vsz, nil
			}
			last = errors.New("cas: local object corrupted")
			continue
		}

		// For a verified dest on disk when !force (and no fetch hook), verify
		// authorization via HEAD before reusing dest.
		if verifiedDiskSize >= 0 && !opts.force && d.casFetchHook == nil {
			if opts.maxBytes > 0 && verifiedDiskSize > opts.maxBytes {
				return "", verifiedDiskSize, errCASMaxBytesExceeded
			}
			headErr := d.verifyRemoteHolderAuth(ctx, aid, h, id, token, opts)
			if headErr == nil {
				_ = os.Remove(part)
				return dest, verifiedDiskSize, nil
			}
			if !errors.Is(headErr, errCASHeadUnsupported) {
				last = headErr
				continue
			}
		}
		fetchOnce := func() error {
			if d.casFetchHook != nil {
				return d.casFetchHook(ctx, aid, h, id, dest, token, opts.liveOnly)
			}
			if opts.liveOnly {
				// Reuse an existing direct live connection without dialing.
				return d.fetchCASToFileLiveWithLimit(ctx, aid, h, id, dest, token, true, opts.maxBytes)
			}
			if opts.directOnly {
				// Reuse a direct live connection if present, else dial with DisableRelay.
				if d.hasLiveCASConn(aid, h, true) {
					err := d.fetchCASToFileLiveWithLimit(ctx, aid, h, id, dest, token, true, opts.maxBytes)
					if err == nil || ctx.Err() != nil || errors.Is(err, errCASMaxBytesExceeded) || errors.Is(err, errCASForbidden) || isAccessDeniedErr(err) || errors.Is(err, errCASObjectNotFound) {
						return err
					}
				}
				return d.fetchCASToFileWithOpts(ctx, aid, h, id, dest, token, true, opts.maxBytes)
			}
			nr := d.disableRelayDefault()
			if d.hasLiveCASConn(aid, h, nr) {
				err := d.fetchCASToFileLiveWithLimit(ctx, aid, h, id, dest, token, nr, opts.maxBytes)
				if err != nil && ctx.Err() == nil && !errors.Is(err, errCASMaxBytesExceeded) && !errors.Is(err, errCASForbidden) && !isAccessDeniedErr(err) && !errors.Is(err, errCASObjectNotFound) {
					err = d.fetchCASToFileWithOpts(ctx, aid, h, id, dest, token, nr, opts.maxBytes)
				}
				return err
			}
			return d.fetchCASToFileWithOpts(ctx, aid, h, id, dest, token, nr, opts.maxBytes)
		}
		last = fetchOnce()
		if errors.Is(last, errCASPartReset) && ctx.Err() == nil {
			// Retry once from byte 0 after a stale .part file is removed.
			last = fetchOnce()
		}
		if last != nil {
			if errors.Is(last, errCASMaxBytesExceeded) {
				return "", 0, last
			}
			continue
		}
		st, err := os.Stat(dest)
		if err != nil {
			last = err
			continue
		}
		if opts.maxBytes > 0 && st.Size() > opts.maxBytes {
			return "", st.Size(), errCASMaxBytesExceeded
		}
		return dest, st.Size(), nil
	}
	if last == nil {
		last = errors.New("cas: no holder known")
	}
	// Fallback to encrypted custodian blobs when direct transfer fails.
	// Skipped on context cancellation, max_bytes_exceeded, or liveOnly prefetch,
	// and requires an EncryptedCASRef owned by this local AID.
	if ctx.Err() == nil && !opts.liveOnly && !errors.Is(last, errCASMaxBytesExceeded) {
		if refs := d.aidBlobRefs(aid, id); len(refs) > 0 {
			p2Dest, p2Size, p2Err := d.fetchCASFromCustodians(ctx, aid, id, dest, part, verifiedDiskSize, refs, opts)
			if p2Err == nil {
				return p2Dest, p2Size, nil
			}
			return "", 0, p2Err
		}
	}
	return "", 0, last
}

func (d *Daemon) aidHasBlobRef(aid a2al.Address, id [32]byte) bool {
	if d.custody == nil {
		return false
	}
	cs := d.custody.peekClientStore(aid)
	if cs == nil {
		return false
	}
	return cs.HasBlobRef(hex.EncodeToString(id[:]))
}

func (d *Daemon) aidBlobRefs(aid a2al.Address, id [32]byte) []custody.EncryptedCASRef {
	if d.custody == nil {
		return nil
	}
	cs := d.custody.peekClientStore(aid)
	if cs == nil {
		return nil
	}
	return cs.AllBlobRefsForObject(hex.EncodeToString(id[:]))
}

// fetchCASFromCustodians fetches an encrypted blob across this AID's known
// EncryptedCASRefs. Unavailable sources return errCustodyBlobUnavailable (502)
// rather than 403, preserving deterministic size, relay, and context errors.
func (d *Daemon) fetchCASFromCustodians(
	ctx context.Context,
	aid a2al.Address,
	id [32]byte,
	dest, part string,
	verifiedDiskSize int64,
	refs []custody.EncryptedCASRef,
	opts casGetOpts,
) (string, int64, error) {
	objHex := hex.EncodeToString(id[:])

	var validated []custody.ValidatedBlobRef
	tooLarge := false
	for _, r := range refs {
		vr, err := custody.ValidateEncryptedCASRef(r, objHex)
		if err != nil {
			continue
		}
		if opts.maxBytes > 0 && vr.Ref.Enc.PlainSize > opts.maxBytes {
			tooLarge = true
			continue
		}
		validated = append(validated, vr)
	}
	if len(validated) == 0 {
		if tooLarge {
			return "", 0, errCASMaxBytesExceeded
		}
		return "", 0, errCustodyBlobUnavailable
	}

	// Reuse verified dest on disk when this AID owns a matching EncryptedCASRef.
	if !opts.force && verifiedDiskSize >= 0 {
		for _, vr := range validated {
			if vr.Ref.Enc.PlainSize == verifiedDiskSize {
				if opts.maxBytes > 0 && verifiedDiskSize > opts.maxBytes {
					return "", verifiedDiskSize, errCASMaxBytesExceeded
				}
				_ = os.Remove(part)
				return dest, verifiedDiskSize, nil
			}
		}
	}

	noRelay := opts.directOnly || d.disableRelayDefault()
	var relayErr error

	for _, vr := range validated {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		chunkSize := vr.Ref.Enc.ChunkSize
		plainSize := vr.Ref.Enc.PlainSize

		for _, src := range vr.Sources {
			if !src.IsA2AL {
				continue // skip unsupported carrier schemes
			}
			codec, err := custody.NewBlobAEAD(vr.Key[:], vr.BaseNonce[:], src.BlobID, plainSize, chunkSize)
			if err != nil {
				continue
			}

			pullSource := func(forceZero bool) (bool, error) {
				var startChunk uint32
				if forceZero || opts.force {
					_ = os.Remove(part)
					startChunk = 0
				} else if st, serr := os.Stat(part); serr == nil && !st.IsDir() {
					cur := st.Size()
					if cur > 0 && cur == plainSize {
						if ferr := finalizeCASPart(part, dest, id); ferr == nil {
							return true, nil
						}
						// finalizeCASPart deleted the bad .part; fall through to chunk 0.
						startChunk = 0
					} else if cur > 0 && cur < plainSize {
						startChunk = uint32(cur / int64(chunkSize))
						aligned := int64(startChunk) * int64(chunkSize)
						if aligned < cur {
							_ = os.Truncate(part, aligned)
						}
					} else {
						_ = os.Remove(part)
						startChunk = 0
					}
				}

				encOff := custody.BlobChunkEncOffset(startChunk, chunkSize)
				encLen := vr.Ref.Enc.EncSize - encOff
				if encLen <= 0 {
					return false, errCustodyBlobUnavailable
				}

				getErr := d.custodyBlobGetStream(
					ctx, aid, src.CustodianAID, src.BoxOwner,
					src.BlobID, src.ReadToken, encOff, encLen, noRelay,
					func(r io.Reader, resp protocol.CustodyResp) error {
						if resp.TotalSize != vr.Ref.Enc.EncSize || resp.Offset != encOff {
							return errCustodyBlobUnavailable
						}
						if err := os.MkdirAll(filepath.Dir(part), 0o700); err != nil {
							return err
						}
						flags := os.O_CREATE | os.O_WRONLY
						if startChunk == 0 {
							flags |= os.O_TRUNC
						}
						pf, err := os.OpenFile(part, flags, 0o600)
						if err != nil {
							return err
						}
						writeOff := int64(startChunk) * int64(chunkSize)
						if _, err := pf.Seek(writeOff, io.SeekStart); err != nil {
							_ = pf.Close()
							return err
						}
						decErr := custody.StreamDecryptBlobFromChunk(r, codec, startChunk, pf, nil)
						syncErr := pf.Sync()
						closeErr := pf.Close()
						if decErr != nil {
							return decErr
						}
						if syncErr != nil {
							return syncErr
						}
						return closeErr
					},
				)
				if getErr != nil {
					if errors.Is(getErr, custody.ErrBlobDecrypt) {
						_ = os.Remove(part)
					}
					return false, getErr
				}
				if ferr := finalizeCASPart(part, dest, id); ferr != nil {
					// Retry once from chunk 0 if resuming over a corrupted .part prefix.
					if startChunk > 0 && !forceZero && ctx.Err() == nil {
						return false, errCASPartReset
					}
					return false, ferr
				}
				return true, nil
			}

			ok, perr := pullSource(false)
			if errors.Is(perr, errCASPartReset) && ctx.Err() == nil {
				ok, perr = pullSource(true)
			}
			if ok && perr == nil {
				return dest, plainSize, nil
			}
			if ctx.Err() != nil {
				return "", 0, ctx.Err()
			}
			if errors.Is(perr, host.ErrRelayRequired) || errors.Is(perr, host.ErrRelayQuotaExceeded) {
				relayErr = perr
			}
		}
	}

	if ctx.Err() != nil {
		return "", 0, ctx.Err()
	}
	if relayErr != nil {
		return "", 0, relayErr
	}
	if tooLarge {
		return "", 0, errCASMaxBytesExceeded
	}
	return "", 0, errCustodyBlobUnavailable
}

func (d *Daemon) casFetchDest(id [32]byte) (string, error) {
	dir, err := d.casIngestDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, hex.EncodeToString(id[:])+".bin"), nil
}

// noteLocalCASRedeem records a local cache hit against another local holder (hint or author).
func (d *Daemon) noteLocalCASRedeem(aid a2al.Address, id [32]byte, hint a2al.Address) {
	holder := hint
	if holder == (a2al.Address{}) {
		if rec, ok := d.casRec(aid, id); ok {
			if a, err := a2al.ParseAddress(rec.Author); err == nil {
				holder = a
			}
		}
	}
	if holder == aid || !d.casLocalHolder(holder) {
		return
	}
	d.noteCASServed(holder, aid, id)
}

func (d *Daemon) casHintHolders(local a2al.Address, id [32]byte, extra ...a2al.Address) []a2al.Address {
	seen := map[a2al.Address]struct{}{local: {}, {}: {}}
	var out []a2al.Address
	add := func(a a2al.Address) {
		if _, ok := seen[a]; ok {
			return
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	for _, a := range extra {
		add(a)
	}
	rec, hasRec := d.casRec(local, id)
	if hasRec {
		if a, err := a2al.ParseAddress(rec.Author); err == nil {
			add(a)
		}
	}
	hasExplicitHint := false
	for _, a := range extra {
		if a != (a2al.Address{}) {
			hasExplicitHint = true
			break
		}
	}
	hasGroupResource := false
	for _, res := range rec.Resources {
		if res.Kind == cabinetGroup {
			hasGroupResource = true
			break
		}
	}
	// Expand to group replica peers only for granted/group objects or when no
	// explicit hint was supplied.
	if hasExplicitHint && rec.Grant == "" && !hasGroupResource {
		return out
	}
	if d.groups == nil || d.alignPeers == nil {
		return out
	}
	metas, err := d.groups.List(local)
	if err != nil {
		return out
	}
	n := 0
	for i, m := range metas {
		if i >= 8 || n >= 4 {
			break
		}
		s, err := d.groups.Open(local, m.GroupID)
		if err != nil {
			continue
		}
		ms, err := s.Members()
		if err != nil {
			continue
		}
		for mem, role := range ms.All() {
			if n >= 4 {
				break
			}
			if role < group.RoleMember {
				continue
			}
			if _, _, ok := d.replicaHead(local, mem, m.GroupID); !ok {
				continue
			}
			add(mem)
			n++
		}
	}
	return out
}

func (d *Daemon) prefetchObject(local a2al.Address, id [32]byte, hints ...a2al.Address) {
	if d.syncOnly {
		return
	}
	rec, _ := d.casRec(local, id)
	if rec.Size > casPrefetchMax {
		return
	}
	var hint a2al.Address
	if len(hints) > 0 {
		hint = hints[0]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _, _ = d.ensureObjectLocal(ctx, local, id, hint, false, true, "")
}

func (d *Daemon) settleCASWanted(ctx context.Context, local, remote a2al.Address) {
	idx, err := d.loadCasIndex(local)
	if err != nil {
		return
	}
	for k, rec := range idx.recs {
		if ctx.Err() != nil {
			return
		}
		if rec.Grant == "" || rec.Size > casPrefetchMax {
			continue
		}
		if rec.Path != "" {
			if st, err := os.Stat(rec.Path); err == nil && !st.IsDir() {
				continue
			}
		}
		author, err := a2al.ParseAddress(rec.Author)
		if err != nil || author != remote {
			continue
		}
		id, err := parseHex32(k)
		if err != nil {
			continue
		}
		_, _, _ = d.ensureObjectLocal(ctx, local, id, remote, false, true, "")
	}
}
