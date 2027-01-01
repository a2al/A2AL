// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/group"
)

func TestCASSingleflight_DedupsConcurrentPullsAndMapsAllAIDs(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	remote := newTestAddr(t)

	payload := bytes.Repeat([]byte("singleflight-payload-"), 1024)
	id := sha256.Sum256(payload)
	d.rememberObjectRef(a, id, "grant-a", remote, int64(len(payload)))
	d.rememberObjectRef(b, id, "grant-b", remote, int64(len(payload)))

	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	var active atomic.Int32
	var maxActive atomic.Int32

	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dest, token string, liveOnly bool) error {
		if calls.Add(1) == 1 {
			close(started)
		}
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		return writeCASFile(bytes.NewReader(payload), dest, objID)
	}

	var wg sync.WaitGroup
	errs := make([]error, 3)
	wg.Add(3)
	go func() {
		defer wg.Done()
		_, _, errs[0] = d.ensureObjectLocal(context.Background(), a, id, remote, false, false, "")
	}()
	<-started
	// Same-AID concurrent waiter shares the singleflight result directly.
	go func() {
		defer wg.Done()
		_, _, errs[1] = d.ensureObjectLocal(context.Background(), a, id, remote, false, false, "")
	}()
	// Distinct-AID waiter serializes behind the active writer (maxActive==1)
	// and proves its own fetch/auth instead of inheriting a's authorization.
	go func() {
		defer wg.Done()
		_, _, errs[2] = d.ensureObjectLocal(context.Background(), b, id, remote, false, false, "")
	}()
	// Give waiters time to attach to the in-flight pull.
	time.Sleep(40 * time.Millisecond)
	close(release)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d err=%v", i, err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("remote fetch calls=%d want 2 (1 shared for a, 1 separate auth for b)", calls.Load())
	}
	if maxActive.Load() != 1 {
		t.Fatalf("max concurrent writers=%d want 1", maxActive.Load())
	}
	for _, aid := range []a2al.Address{a, b} {
		p, sz, ok := d.lookupLocalObject(aid, id)
		if !ok || sz != int64(len(payload)) {
			t.Fatalf("aid %s not mapped: p=%q sz=%d ok=%v", aid, p, sz, ok)
		}
	}
}

func TestCASSingleflight_CancelIsolation(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	a := newTestAgent(t, d)
	remote := newTestAddr(t)

	payload := []byte("cancel-isolation-bytes")
	id := sha256.Sum256(payload)
	d.rememberObjectRef(a, id, "tok", remote, int64(len(payload)))

	started := make(chan struct{})
	release := make(chan struct{})
	var flightCanceled atomic.Bool
	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dest, token string, liveOnly bool) error {
		close(started)
		select {
		case <-release:
			if ctx.Err() != nil {
				flightCanceled.Store(true)
				return ctx.Err()
			}
			return writeCASFile(bytes.NewReader(payload), dest, objID)
		case <-ctx.Done():
			flightCanceled.Store(true)
			return ctx.Err()
		}
	}

	// Caller 1 (e.g. 30s prefetch) starts flight; Caller 2 (foreground GET) joins.
	ctx1, cancel1 := context.WithCancel(context.Background())
	errCh1 := make(chan error, 1)
	go func() {
		_, _, err := d.ensureObjectLocal(ctx1, a, id, remote, false, false, "")
		errCh1 <- err
	}()
	<-started

	errCh2 := make(chan error, 1)
	go func() {
		_, _, err := d.ensureObjectLocal(context.Background(), a, id, remote, false, false, "")
		errCh2 <- err
	}()
	time.Sleep(40 * time.Millisecond)

	// Canceling Caller 1 must NOT cancel the shared flight for Caller 2.
	cancel1()
	if err := <-errCh1; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller1 err=%v want context.Canceled", err)
	}
	time.Sleep(30 * time.Millisecond)
	if flightCanceled.Load() {
		t.Fatal("canceling one waiter must not cancel flight while another waiter remains")
	}
	close(release)
	if err := <-errCh2; err != nil {
		t.Fatalf("caller2 err=%v", err)
	}

	// Now verify that when the ONLY waiter cancels, flightCtx IS canceled and .part is kept.
	payload2 := []byte("all-waiters-cancel-bytes")
	id2 := sha256.Sum256(payload2)
	d.rememberObjectRef(a, id2, "tok", remote, int64(len(payload2)))

	started2 := make(chan struct{})
	canceled2 := make(chan struct{})
	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dest, token string, liveOnly bool) error {
		_ = os.WriteFile(dest+".part", payload2[:6], 0o600)
		close(started2)
		<-ctx.Done()
		close(canceled2)
		return ctx.Err()
	}
	ctxSole, cancelSole := context.WithCancel(context.Background())
	errSole := make(chan error, 1)
	go func() {
		_, _, err := d.ensureObjectLocal(ctxSole, a, id2, remote, false, false, "")
		errSole <- err
	}()
	<-started2
	cancelSole()
	select {
	case <-canceled2:
	case <-time.After(time.Second):
		t.Fatal("flightCtx not canceled when last waiter left")
	}
	if err := <-errSole; !errors.Is(err, context.Canceled) {
		t.Fatalf("sole waiter err=%v want context.Canceled", err)
	}
	dest2, _ := d.casFetchDest(id2)
	if st, err := os.Stat(dest2 + ".part"); err != nil || st.Size() != 6 {
		t.Fatalf(".part must be preserved on cancel: st=%v err=%v", st, err)
	}
}

func TestCASSingleflight_LiveOnlyHandoffAndForceSerialization(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	a := newTestAgent(t, d)
	remote := newTestAddr(t)

	payload := []byte("handoff-and-force-payload")
	id := sha256.Sum256(payload)
	d.rememberObjectRef(a, id, "tok", remote, int64(len(payload)))

	bgStarted := make(chan struct{})
	bgRelease := make(chan struct{})
	var active atomic.Int32
	var maxActive atomic.Int32

	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dest, token string, liveOnly bool) error {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)
		if liveOnly {
			_ = os.WriteFile(dest+".part", payload[:8], 0o600)
			close(bgStarted)
			<-bgRelease
			return errCASNoLive
		}
		// Foreground takes over after liveOnly fails; .part prefix is still there.
		if st, err := os.Stat(dest + ".part"); err != nil || st.Size() != 8 {
			return fmt.Errorf("expected preserved 8B .part, got st=%v err=%v", st, err)
		}
		return writeCASFile(bytes.NewReader(payload), dest, objID)
	}

	bgDone := make(chan error, 1)
	go func() {
		_, _, err := d.ensureObjectLocal(context.Background(), a, id, remote, false, true, "")
		bgDone <- err
	}()
	<-bgStarted

	fgDone := make(chan error, 1)
	go func() {
		_, _, err := d.ensureObjectLocal(context.Background(), a, id, remote, false, false, "")
		fgDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	close(bgRelease)

	if err := <-bgDone; !errors.Is(err, errCASNoLive) {
		t.Fatalf("bg err=%v want errCASNoLive", err)
	}
	if err := <-fgDone; err != nil {
		t.Fatalf("fg handoff err=%v", err)
	}
	if maxActive.Load() != 1 {
		t.Fatalf("max concurrent writers=%d want 1", maxActive.Load())
	}

	// Corrupt dest on disk, then verify force=true repairs it cleanly without a second concurrent writer.
	dest, _ := d.casFetchDest(id)
	if err := os.WriteFile(dest, []byte("corrupted-bytes-of-same-l"), 0o600); err != nil {
		t.Fatal(err)
	}
	var forceCalls atomic.Int32
	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dst, token string, liveOnly bool) error {
		forceCalls.Add(1)
		return writeCASFile(bytes.NewReader(payload), dst, objID)
	}
	if _, _, err := d.ensureObjectLocal(context.Background(), a, id, remote, true, false, ""); err != nil {
		t.Fatalf("force repair err=%v", err)
	}
	if forceCalls.Load() != 1 {
		t.Fatalf("force repair calls=%d want 1", forceCalls.Load())
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("repaired bytes mismatch: %q err=%v", got, err)
	}
}

func TestCASRange_Server200_206_416_AndServedHonesty(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, d)
	peer := newTestAgent(t, d)

	payload := []byte("abcdefghijklmnopqrstuvwxyz") // 26 bytes
	id, _, _, err := d.ingestCASObject(holder, bytes.NewReader(payload), "alpha.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRequest(context.Background(), holder.String(), peer.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), peer.String(), holder.String()); err != nil {
		t.Fatal(err)
	}
	d.noteObjectCabinet(holder, id, cabinetChat, peer.String())

	doReq := func(method, rangeHdr string) (*http.Response, []byte) {
		c, s := net.Pipe()
		defer c.Close()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			defer s.Close()
			d.serveCASHTTPAuth(s, holder, peer, "", nil)
		}()
		req, _ := http.NewRequest(method, "http://cas"+group.CASPath(id), nil)
		if rangeHdr != "" {
			req.Header.Set("Range", rangeHdr)
		}
		if err := req.Write(c); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		<-srvDone
		if err != nil {
			t.Fatal(err)
		}
		return resp, body
	}

	// 1. Middle Range (0-9) -> 206, Accept-Ranges, exact slice, must NOT mark Served.
	resp, body := doReq(http.MethodGet, "bytes=0-9")
	if resp.StatusCode != http.StatusPartialContent || string(body) != "abcdefghij" {
		t.Fatalf("middle range status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("Accept-Ranges") != "bytes" || resp.Header.Get("Content-Range") != "bytes 0-9/26" {
		t.Fatalf("middle headers=%v", resp.Header)
	}
	if rec, _ := d.casRec(holder, id); fetchedHas(rec.Served, peer.String()) {
		t.Fatal("middle range must NOT mark noteCASServed")
	}

	// 2. Unsatisfiable Range (26-) -> 416 with Content-Range: bytes */26, NOT Served.
	resp, _ = doReq(http.MethodGet, "bytes=26-")
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable || resp.Header.Get("Content-Range") != "bytes */26" {
		t.Fatalf("416 status=%d headers=%v", resp.StatusCode, resp.Header)
	}
	if rec, _ := d.casRec(holder, id); fetchedHas(rec.Served, peer.String()) {
		t.Fatal("416 must NOT mark noteCASServed")
	}

	// 3. Multipart range falls back cleanly to 200 OK full payload.
	//    Test with a broken writer first to confirm interrupted 200 does NOT mark Served.
	brokenW := &failAfterWriter{limit: 5, hdr: make(http.Header)}
	rFull := httptest.NewRequest(http.MethodGet, group.CASPath(id), nil)
	if served := d.serveCASFile(brokenW, rFull, holder, id); served {
		t.Fatal("interrupted serveCASFile must return served=false")
	}

	// 4. Tail Range (10-) covering last byte (end == 25 == total-1) -> 206 AND marks Served.
	resp, body = doReq(http.MethodGet, "bytes=10-")
	if resp.StatusCode != http.StatusPartialContent || string(body) != "klmnopqrstuvwxyz" {
		t.Fatalf("tail range status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Range") != "bytes 10-25/26" {
		t.Fatalf("tail Content-Range=%q", resp.Header.Get("Content-Range"))
	}
	if rec, _ := d.casRec(holder, id); !fetchedHas(rec.Served, peer.String()) {
		t.Fatal("completed tail 206 reaching final byte must mark noteCASServed")
	}

	// 5. Multipart range returns 200 OK full file.
	resp, body = doReq(http.MethodGet, "bytes=0-1, 4-5")
	if resp.StatusCode != http.StatusOK || string(body) != string(payload) {
		t.Fatalf("multipart fallback status=%d body=%q", resp.StatusCode, body)
	}
}

type failAfterWriter struct {
	hdr     http.Header
	limit   int
	written int
}

func (f *failAfterWriter) Header() http.Header { return f.hdr }
func (f *failAfterWriter) WriteHeader(int)     {}
func (f *failAfterWriter) Write(p []byte) (int, error) {
	if f.written >= f.limit {
		return 0, errors.New("broken pipe")
	}
	rem := f.limit - f.written
	if len(p) > rem {
		f.written += rem
		return rem, errors.New("broken pipe")
	}
	f.written += len(p)
	return len(p), nil
}

func TestCASResume_Interrupted200ThenCrossHolder206(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holderB := newTestAgent(t, d)

	payload := bytes.Repeat([]byte("0123456789ABCDEF"), 4096) // 65,536 bytes
	id, _, _, err := d.ingestCASObject(holderB, bytes.NewReader(payload), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), hex.EncodeToString(id[:])+".bin")

	// Attempt 1 (Holder A): sends 200 OK with Content-Length=65536, drops stream at 20,000 bytes.
	c1, s1 := net.Pipe()
	go func() {
		defer s1.Close()
		req, err := http.ReadRequest(bufio.NewReader(s1))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		fmt.Fprintf(s1, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n", len(payload))
		_, _ = s1.Write(payload[:20000])
	}()
	err = copyCASHTTP(c1, id, dest)
	_ = c1.Close()
	if err == nil {
		t.Fatal("expected interrupted transfer error on attempt 1")
	}
	st, err := os.Stat(dest + ".part")
	if err != nil || st.Size() != 20000 {
		t.Fatalf("attempt 1 must keep 20000B .part: st=%v err=%v", st, err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("dest must not exist before completion: %v", err)
	}

	// Attempt 2 (Holder B via real serveCASFile): resumes with Range: bytes=20000- and finishes.
	c2, s2 := net.Pipe()
	var sawRange string
	go func() {
		defer s2.Close()
		req, err := http.ReadRequest(bufio.NewReader(s2))
		if err != nil {
			return
		}
		sawRange = req.Header.Get("Range")
		defer req.Body.Close()
		d.serveCASFile(&streamResponseWriter{w: s2}, req, holderB, id)
	}()
	if err := copyCASHTTP(c2, id, dest); err != nil {
		_ = c2.Close()
		t.Fatalf("attempt 2 resume failed: %v", err)
	}
	_ = c2.Close()
	if sawRange != "bytes=20000-" {
		t.Fatalf("expected Range: bytes=20000-, got %q", sawRange)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("final dest mismatch len=%d err=%v", len(got), err)
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Fatalf(".part must be renamed away after completion: %v", err)
	}
}

func TestCASResume_Legacy200Fallback_416Exact_AndCorruptPartSelfHeal(t *testing.T) {
	payload := []byte("resume-edge-cases-payload-1234567890")
	id := sha256.Sum256(payload)

	// 1. Legacy server ignores Range and returns 200 OK full file -> client truncates & succeeds.
	t.Run("legacy_200_fallback", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "legacy.bin")
		if err := os.WriteFile(dest+".part", []byte("stale-prefix"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			req, _ := http.ReadRequest(bufio.NewReader(s))
			if req != nil {
				_ = req.Body.Close()
			}
			fmt.Fprintf(s, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(payload))
			_, _ = s.Write(payload)
		}()
		if err := copyCASHTTP(c, id, dest); err != nil {
			t.Fatalf("legacy 200 fallback failed: %v", err)
		}
		_ = c.Close()
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	// 2. 416 when .part already has all valid bytes -> verifies SHA-256 and finishes with 0 retransmit.
	t.Run("416_exact_complete_part", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "exact416.bin")
		if err := os.WriteFile(dest+".part", payload, 0o600); err != nil {
			t.Fatal(err)
		}
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			req, _ := http.ReadRequest(bufio.NewReader(s))
			if req != nil {
				_ = req.Body.Close()
			}
			fmt.Fprintf(s, "HTTP/1.1 416 Requested Range Not Satisfiable\r\nContent-Range: bytes */%d\r\nConnection: close\r\n\r\n", len(payload))
		}()
		if err := copyCASHTTP(c, id, dest); err != nil {
			t.Fatalf("416 exact valid part failed: %v", err)
		}
		_ = c.Close()
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	// 3. Corrupted .part prefix -> 206 completes size==total -> SHA-256 fails -> deletes .part ->
	//    returns errCASPartReset -> executeCASPull automatically retries once cleanly from 0.
	t.Run("corrupt_part_self_heals", func(t *testing.T) {
		d := newTestDaemon(t)
		d.cfg.FilesRoot = t.TempDir()
		a := newTestAgent(t, d)
		remote := newTestAddr(t)
		d.rememberObjectRef(a, id, "tok", remote, int64(len(payload)))
		dest, err := d.casFetchDest(id)
		if err != nil {
			t.Fatal(err)
		}
		badPrefix := append([]byte(nil), payload[:10]...)
		badPrefix[0] ^= 0xFF
		if err := os.WriteFile(dest+".part", badPrefix, 0o600); err != nil {
			t.Fatal(err)
		}

		var attempts atomic.Int32
		d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dst, token string, liveOnly bool) error {
			attempts.Add(1)
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				req, err := http.ReadRequest(bufio.NewReader(s))
				if err != nil {
					return
				}
				_ = req.Body.Close()
				if req.Header.Get("Range") == "bytes=10-" {
					fmt.Fprintf(s, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-%d/%d\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
						len(payload)-1, len(payload), len(payload)-10)
					_, _ = s.Write(payload[10:])
					return
				}
				fmt.Fprintf(s, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(payload))
				_, _ = s.Write(payload)
			}()
			err := copyCASHTTP(c, objID, dst)
			_ = c.Close()
			return err
		}
		if _, _, err := d.ensureObjectLocal(context.Background(), a, id, remote, false, false, ""); err != nil {
			t.Fatalf("self-heal failed: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts=%d want 2 (1 bad resume + 1 clean retry)", attempts.Load())
		}
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("healed dest mismatch: %q err=%v", got, err)
		}
	})

	// 4. Mismatched 206 Content-Range start or unknown total "*" must be rejected without touching .part.
	for _, tc := range []struct {
		name string
		cr   string
	}{
		{"wrong_start", fmt.Sprintf("bytes 0-%d/%d", len(payload)-1, len(payload))},
		{"unknown_total", fmt.Sprintf("bytes 5-%d/*", len(payload)-1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), tc.name+".bin")
			if err := os.WriteFile(dest+".part", payload[:5], 0o600); err != nil {
				t.Fatal(err)
			}
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				req, _ := http.ReadRequest(bufio.NewReader(s))
				if req != nil {
					_ = req.Body.Close()
				}
				fmt.Fprintf(s, "HTTP/1.1 206 Partial Content\r\nContent-Range: %s\r\nContent-Length: 5\r\nConnection: close\r\n\r\n12345", tc.cr)
			}()
			if err := copyCASHTTP(c, id, dest); err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
			_ = c.Close()
			gotPart, err := os.ReadFile(dest + ".part")
			if err != nil || !bytes.Equal(gotPart, payload[:5]) {
				t.Fatalf("%s: .part corrupted: %q err=%v", tc.name, gotPart, err)
			}
		})
	}
}

func TestCASOrphanPartGCAndLocalHTTPRange(t *testing.T) {
	dir := t.TempDir()
	oldPart := filepath.Join(dir, "old.bin.part")
	freshPart := filepath.Join(dir, "fresh.bin.part")
	if err := os.WriteFile(oldPart, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(freshPart, []byte("fresh"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(oldPart, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	cleanOrphanCASPart(oldPart, casOrphanPartTTL)
	cleanOrphanCASPart(freshPart, casOrphanPartTTL)
	if _, err := os.Stat(oldPart); !os.IsNotExist(err) {
		t.Fatalf("old orphan .part must be removed: %v", err)
	}
	if _, err := os.Stat(freshPart); err != nil {
		t.Fatalf("fresh .part must be kept: %v", err)
	}

	// Verify GET /agents/{aid}/cas/{hash} supports Range directly via serveCASFile.
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	a := newTestAgent(t, d)
	payload := []byte("0123456789")
	id, _, _, err := d.ingestCASObject(a, bytes.NewReader(payload), "ten.bin")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(d.routes())
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/agents/"+a.String()+"/cas/"+hex.EncodeToString(id[:]), nil)
	req.Header.Set("Range", "bytes=3-6")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusPartialContent || string(body) != "3456" || resp.Header.Get("Content-Range") != "bytes 3-6/10" {
		t.Fatalf("HTTP Range status=%d body=%q cr=%q", resp.StatusCode, body, resp.Header.Get("Content-Range"))
	}
}
