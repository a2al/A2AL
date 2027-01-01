// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func doPublicScopeReq(t *testing.T, srvURL, method string, aid a2al.Address, idHex string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, srvURL+"/agents/"+aid.String()+"/cas/"+idHex+"/public", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func TestCASPublic_PutDeleteCapAndPersistence(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, d)
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	// Exact 256 KiB boundary succeeds and is idempotent.
	exactBytes := bytes.Repeat([]byte("A"), casPublicMaxBytes)
	exactID, _, _, err := d.ingestCASObject(holder, bytes.NewReader(exactBytes), "card.bin")
	if err != nil {
		t.Fatal(err)
	}
	exactHex := hex.EncodeToString(exactID[:])

	code, res := doPublicScopeReq(t, srv.URL, http.MethodPut, holder, exactHex)
	if code != http.StatusOK || res["public"] != true || int(res["size"].(float64)) != casPublicMaxBytes {
		t.Fatalf("PUT exact boundary code=%d res=%v", code, res)
	}
	code, res = doPublicScopeReq(t, srv.URL, http.MethodPut, holder, exactHex)
	if code != http.StatusOK || res["public"] != true {
		t.Fatalf("idempotent PUT code=%d res=%v", code, res)
	}

	// Reload from disk to verify persistence across restarts.
	idx, err := d.loadCasIndex(holder)
	if err != nil {
		t.Fatal(err)
	}
	if !idx.recs[exactHex].Public {
		t.Fatalf("public flag was not persisted in cas-map.json")
	}

	// 256 KiB + 1 byte is rejected with 413 Request Entity Too Large.
	overBytes := bytes.Repeat([]byte("B"), casPublicMaxBytes+1)
	overID, _, _, err := d.ingestCASObject(holder, bytes.NewReader(overBytes), "too-big.bin")
	if err != nil {
		t.Fatal(err)
	}
	overHex := hex.EncodeToString(overID[:])
	code, res = doPublicScopeReq(t, srv.URL, http.MethodPut, holder, overHex)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT 256KiB+1 code=%d want 413 res=%v", code, res)
	}
	if d.casObjectIsPublic(holder, overID) {
		t.Fatal("oversized object must not be marked public")
	}

	// Unknown object_id returns 404 on PUT, idempotent 200 on DELETE.
	var missing [32]byte
	missing[0] = 0x42
	missingHex := hex.EncodeToString(missing[:])
	if code, _ = doPublicScopeReq(t, srv.URL, http.MethodPut, holder, missingHex); code != http.StatusNotFound {
		t.Fatalf("PUT missing code=%d want 404", code)
	}
	if code, res = doPublicScopeReq(t, srv.URL, http.MethodDelete, holder, missingHex); code != http.StatusOK || res["public"] != false {
		t.Fatalf("DELETE missing code=%d res=%v", code, res)
	}

	// Foreign AID rejected with 404; bad object_id rejected with 400.
	foreign := newTestAddr(t)
	if code, _ = doPublicScopeReq(t, srv.URL, http.MethodPut, foreign, exactHex); code != http.StatusNotFound {
		t.Fatalf("PUT foreign code=%d want 404", code)
	}
	if code, _ = doPublicScopeReq(t, srv.URL, http.MethodPut, holder, "not-hex"); code != http.StatusBadRequest {
		t.Fatalf("PUT bad id code=%d want 400", code)
	}

	// Mutated backing file returns 410 Gone on PUT.
	mutPath := filepath.Join(d.cfg.FilesRoot, "mut.bin")
	if err := os.WriteFile(mutPath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	mutID, _, _, err := d.registerLocalObject(holder, mutPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mutPath, []byte("hello-mutated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ = doPublicScopeReq(t, srv.URL, http.MethodPut, holder, hex.EncodeToString(mutID[:])); code != http.StatusGone {
		t.Fatalf("PUT mutated file code=%d want 410", code)
	}

	// DELETE revokes public flag cleanly and persists.
	code, res = doPublicScopeReq(t, srv.URL, http.MethodDelete, holder, exactHex)
	if code != http.StatusOK || res["public"] != false {
		t.Fatalf("DELETE public code=%d res=%v", code, res)
	}
	if d.casObjectIsPublic(holder, exactID) {
		t.Fatal("object still public after DELETE")
	}
	code, res = doPublicScopeReq(t, srv.URL, http.MethodDelete, holder, exactHex)
	if code != http.StatusOK || res["public"] != false {
		t.Fatalf("idempotent DELETE code=%d res=%v", code, res)
	}
}

func TestCASPublic_DenyDefaultAllowsPublicBlocksPrivateAndServiceTCP(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, d)
	stranger := newTestAgent(t, d)
	denied := newTestAgent(t, d)

	e := d.reg.Get(holder)
	e.ACL = &registry.ACLPolicy{
		Default: registry.ACLDefaultDeny,
		Deny:    []registry.ACLEntry{{AID: denied.String()}},
	}
	if err := d.reg.Put(e); err != nil {
		t.Fatal(err)
	}

	pubID, _, _, err := d.ingestCASObject(holder, bytes.NewReader([]byte(`{"name":"Alice"}`)), "agent.json")
	if err != nil {
		t.Fatal(err)
	}
	privID, _, _, err := d.ingestCASObject(holder, bytes.NewReader([]byte("private-secret")), "secret.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.setCASPublic(holder, pubID, true); err != nil {
		t.Fatal(err)
	}

	// service_tcp (a2s1) MUST remain blocked under ACL.Default=deny.
	if d.decideAccess(holder, stranger, "", nil, accessService) {
		t.Fatal("service_tcp must still deny strangers under ACL.Default=deny")
	}

	// Stranger with empty token fetches public object cleanly over a2cs.
	ok, status, body := casGetRoundtrip(t, d, holder, stranger, pubID, "")
	if !ok || status != http.StatusOK || body != `{"name":"Alice"}` {
		t.Fatalf("stranger public fetch ok=%v status=%d body=%q", ok, status, body)
	}

	// Stranger still gets 403 on unmarked private object.
	ok, status, body = casGetRoundtrip(t, d, holder, stranger, privID, "")
	if !ok || status != http.StatusForbidden || body == "private-secret" {
		t.Fatalf("stranger private fetch ok=%v status=%d body=%q, want 403", ok, status, body)
	}

	// Explicitly denied AID is blocked at stream admission even for public objects.
	ok, _, _ = casGetRoundtrip(t, d, holder, denied, pubID, "")
	if ok {
		t.Fatal("ACL.Deny peer must be rejected at stream admission even for public objects")
	}

	// IP-locked source is blocked at stream admission.
	lockedAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 12345}
	for i := 0; i < 20; i++ {
		d.aclIP.noteFail(lockedAddr)
	}
	if d.casAdmitStream(holder, stranger, "", lockedAddr) {
		t.Fatal("locked IP must be rejected by casAdmitStream")
	}

	// Revoking public tag immediately turns stranger fetch into 403.
	if _, err := d.setCASPublic(holder, pubID, false); err != nil {
		t.Fatal(err)
	}
	ok, status, _ = casGetRoundtrip(t, d, holder, stranger, pubID, "")
	if !ok || status != http.StatusForbidden {
		t.Fatalf("revoked public fetch ok=%v status=%d, want 403", ok, status)
	}
}

func TestCASPublic_SameDaemonSiblingRespectsScopeAndDeny(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, d)
	peer := newTestAgent(t, d)
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	privID, _, _, err := d.ingestCASObject(holder, bytes.NewReader([]byte("holder-only")), "priv.bin")
	if err != nil {
		t.Fatal(err)
	}
	pubID, _, _, err := d.ingestCASObject(holder, bytes.NewReader([]byte("public-card")), "card.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.setCASPublic(holder, pubID, true); err != nil {
		t.Fatal(err)
	}

	// Co-located sibling AID cannot read holder's private object out of shared files_root.
	resp, err := http.Get(srv.URL + "/agents/" + peer.String() + "/cas/" + hex.EncodeToString(privID[:]) + "?hint=" + holder.String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sibling private GET status=%d, want 403", resp.StatusCode)
	}
	if _, _, mapped := d.lookupLocalObject(peer, privID); mapped {
		t.Fatal("denied sibling must not have private object mapped")
	}

	// Co-located sibling AID can fetch holder's public object via ?hint=.
	resp, err = http.Get(srv.URL + "/agents/" + peer.String() + "/cas/" + hex.EncodeToString(pubID[:]) + "?hint=" + holder.String())
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(got) != "public-card" {
		t.Fatalf("sibling public GET status=%d body=%q", resp.StatusCode, got)
	}

	// If holder denies peer2, even public object returns 403 for peer2.
	peer2 := newTestAgent(t, d)
	e := d.reg.Get(holder)
	e.ACL = &registry.ACLPolicy{
		Default: registry.ACLDefaultPublic,
		Deny:    []registry.ACLEntry{{AID: peer2.String()}},
	}
	if err := d.reg.Put(e); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Get(srv.URL + "/agents/" + peer2.String() + "/cas/" + hex.EncodeToString(pubID[:]) + "?hint=" + holder.String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied sibling public GET status=%d, want 403", resp.StatusCode)
	}
}

func TestCASGet_MaxBytesEnforcement(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, d)
	peer := newTestAgent(t, d)
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	payload := bytes.Repeat([]byte("0123456789"), 10) // 100 bytes
	id, _, _, err := d.ingestCASObject(holder, bytes.NewReader(payload), "card.json")
	if err != nil {
		t.Fatal(err)
	}
	idHex := hex.EncodeToString(id[:])
	if _, err := d.setCASPublic(holder, id, true); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid max_bytes -> 400.
	for _, bad := range []string{"0", "-10", "abc"} {
		resp, err := http.Get(srv.URL + "/agents/" + holder.String() + "/cas/" + idHex + "?max_bytes=" + bad)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("max_bytes=%q status=%d, want 400", bad, resp.StatusCode)
		}
	}

	// 2. Local cache hit exceeding max_bytes -> 413 without deleting cached object.
	resp, err := http.Get(srv.URL + "/agents/" + holder.String() + "/cas/" + idHex + "?max_bytes=50")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("local hit max_bytes=50 status=%d, want 413", resp.StatusCode)
	}
	resp, err = http.Get(srv.URL + "/agents/" + holder.String() + "/cas/" + idHex + "?max_bytes=100")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("local hit max_bytes=100 status=%d len=%d", resp.StatusCode, len(got))
	}

	// 3. Local-sibling hit exceeding max_bytes -> 413 and does NOT map for peer.
	resp, err = http.Get(srv.URL + "/agents/" + peer.String() + "/cas/" + idHex + "?hint=" + holder.String() + "&max_bytes=99")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("sibling max_bytes=99 status=%d, want 413", resp.StatusCode)
	}
	if _, _, ok := d.lookupLocalObject(peer, id); ok {
		t.Fatal("oversized sibling object must not be mapped for peer")
	}

	// 4. Remote HTTP 200 with Content-Length > max_bytes aborts before creating .part.
	destDir := t.TempDir()
	dest1 := filepath.Join(destDir, "cl.bin")
	c1, s1 := net.Pipe()
	go func() {
		defer s1.Close()
		_, _ = http.ReadRequest(bufio.NewReader(s1))
		fmt.Fprintf(s1, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(payload))
		_, _ = s1.Write(payload)
	}()
	err = copyCASHTTPWithLimit(c1, id, dest1, 50)
	c1.Close()
	if !errors.Is(err, errCASMaxBytesExceeded) {
		t.Fatalf("200 Content-Length>maxBytes err=%v, want errCASMaxBytesExceeded", err)
	}
	if _, statErr := os.Stat(dest1 + ".part"); !os.IsNotExist(statErr) {
		t.Fatalf("Content-Length pre-check should not leave .part (statErr=%v)", statErr)
	}

	// 5. Remote HTTP 200 without Content-Length (chunked / unknown length) aborts at maxBytes+1 and cleans .part.
	dest2 := filepath.Join(destDir, "stream.bin")
	c2, s2 := net.Pipe()
	go func() {
		defer s2.Close()
		_, _ = http.ReadRequest(bufio.NewReader(s2))
		_, _ = io.WriteString(s2, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
		_, _ = s2.Write(payload)
	}()
	err = copyCASHTTPWithLimit(c2, id, dest2, 50)
	c2.Close()
	if !errors.Is(err, errCASMaxBytesExceeded) {
		t.Fatalf("200 streaming overflow err=%v, want errCASMaxBytesExceeded", err)
	}
	if _, statErr := os.Stat(dest2 + ".part"); !os.IsNotExist(statErr) {
		t.Fatalf("streaming overflow should clean up .part (statErr=%v)", statErr)
	}

	// 6. Remote HTTP 206 resume where Content-Range total > max_bytes rejects and preserves .part.
	dest3 := filepath.Join(destDir, "resume.bin")
	if err := os.WriteFile(dest3+".part", payload[:20], 0o600); err != nil {
		t.Fatal(err)
	}
	c3, s3 := net.Pipe()
	go func() {
		defer s3.Close()
		_, _ = http.ReadRequest(bufio.NewReader(s3))
		fmt.Fprintf(s3, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 20-99/100\r\nContent-Length: 80\r\nConnection: close\r\n\r\n")
		_, _ = s3.Write(payload[20:])
	}()
	err = copyCASHTTPWithLimit(c3, id, dest3, 50)
	c3.Close()
	if !errors.Is(err, errCASMaxBytesExceeded) {
		t.Fatalf("206 total>maxBytes err=%v, want errCASMaxBytesExceeded", err)
	}
	if st, statErr := os.Stat(dest3 + ".part"); statErr != nil || st.Size() != 20 {
		t.Fatalf("206 reject should preserve existing .part (err=%v)", statErr)
	}

	// 7. Existing .part offset > max_bytes rejects before sending any HTTP request.
	c4, s4 := net.Pipe()
	err = copyCASHTTPWithLimit(c4, id, dest3, 10)
	c4.Close()
	s4.Close()
	if !errors.Is(err, errCASMaxBytesExceeded) {
		t.Fatalf("existing .part offset>maxBytes err=%v, want errCASMaxBytesExceeded", err)
	}
}

func TestCASGet_SingleflightMaxBytesHandoff(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	remote := newTestAddr(t)

	payload := bytes.Repeat([]byte("Z"), 100)
	id := sha256.Sum256(payload)

	// Case A: Flight 1 runs for a with max_bytes=0 (downloads 100B), concurrent
	// same-AID waiter joins with max_bytes=50 -> waiter gets 413 cleanly.
	started := make(chan struct{})
	release := make(chan struct{})
	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dest, token string, liveOnly bool) error {
		close(started)
		<-release
		return writeCASFile(bytes.NewReader(payload), dest, objID)
	}
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, errA = d.ensureObjectLocalOpts(context.Background(), a, id, remote, casGetOpts{maxBytes: 0})
	}()
	<-started
	go func() {
		defer wg.Done()
		_, _, errB = d.ensureObjectLocalOpts(context.Background(), a, id, remote, casGetOpts{maxBytes: 50})
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	if errA != nil {
		t.Fatalf("unlimited caller err=%v", errA)
	}
	if !errors.Is(errB, errCASMaxBytesExceeded) {
		t.Fatalf("capped waiter err=%v, want errCASMaxBytesExceeded", errB)
	}
	if _, _, ok := d.lookupLocalObject(b, id); ok {
		t.Fatal("unrelated sibling must not map object")
	}

	// Case B: Flight 1 fails with errCASMaxBytesExceeded (max_bytes=50), same-AID
	// waiter joins with max_bytes=0 -> waiter retries cleanly as sole writer and succeeds.
	payload2 := bytes.Repeat([]byte("Y"), 120)
	id2 := sha256.Sum256(payload2)
	var calls atomic.Int32
	started2 := make(chan struct{})
	release2 := make(chan struct{})
	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dest, token string, liveOnly bool) error {
		if calls.Add(1) == 1 {
			close(started2)
			<-release2
			return errCASMaxBytesExceeded
		}
		return writeCASFile(bytes.NewReader(payload2), dest, objID)
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, errA = d.ensureObjectLocalOpts(context.Background(), a, id2, remote, casGetOpts{maxBytes: 50})
	}()
	<-started2
	go func() {
		defer wg.Done()
		_, _, errB = d.ensureObjectLocalOpts(context.Background(), a, id2, remote, casGetOpts{maxBytes: 0})
	}()
	time.Sleep(30 * time.Millisecond)
	close(release2)
	wg.Wait()
	if !errors.Is(errA, errCASMaxBytesExceeded) {
		t.Fatalf("capped caller err=%v, want errCASMaxBytesExceeded", errA)
	}
	if errB != nil {
		t.Fatalf("unlimited waiter retry err=%v", errB)
	}
	if calls.Load() != 2 {
		t.Fatalf("fetch calls=%d, want 2", calls.Load())
	}

	// Case C: force=true also enforces rec.Size against max_bytes before pulling.
	var id3 [32]byte
	id3[0] = 0x55
	d.rememberObjectRef(a, id3, "tok", remote, 500)
	var forceCalls atomic.Int32
	d.casFetchHook = func(ctx context.Context, local, rem a2al.Address, objID [32]byte, dest, token string, liveOnly bool) error {
		forceCalls.Add(1)
		return nil
	}
	_, _, errForce := d.ensureObjectLocalOpts(context.Background(), a, id3, remote, casGetOpts{force: true, maxBytes: 100})
	if !errors.Is(errForce, errCASMaxBytesExceeded) {
		t.Fatalf("force=true rec.Size>maxBytes err=%v, want errCASMaxBytesExceeded", errForce)
	}
	if forceCalls.Load() != 0 {
		t.Fatalf("force=true rec.Size>maxBytes should fail before fetch, got %d calls", forceCalls.Load())
	}
}

func TestCASGet_DirectOnlyNoRelayIsolatedFromPrefetch(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	local := newTestAgent(t, d)

	d2 := newTestDaemon(t)
	if _, err := d2.h.Node().PingIdentity(context.Background(), d.h.DHTLocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.h.Node().PingIdentity(context.Background(), d2.h.DHTLocalAddr()); err != nil {
		t.Fatal(err)
	}
	remote := newTestAgent(t, d2)
	e2 := d2.reg.Get(remote)
	if err := d2.h.RegisterDelegatedAgent(remote, e2.OpPriv, e2.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	if err := d2.h.PublishEndpointForAgent(context.Background(), remote, 1, 300); err != nil {
		t.Fatal(err)
	}

	var id [32]byte
	id[0] = 0x77
	idHex := hex.EncodeToString(id[:])

	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	// Invalid direct_only returns 400.
	resp, err := http.Get(srv.URL + "/agents/" + local.String() + "/cas/" + idHex + "?direct_only=maybe")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad direct_only status=%d, want 400", resp.StatusCode)
	}

	// Relay globally allowed, and pool already has a RELAYED live conn to remote.
	d.cfgMu.Lock()
	d.cfg.DisableRelay = false
	d.cfgMu.Unlock()

	var dialCalls atomic.Int32
	var lastNoRelay atomic.Int32 // 1=true, 2=false
	d.connPool = newModeAConnPool(func(_ context.Context, _, _ a2al.Address, _ *protocol.EndpointRecord, noRelay bool, _ bool) (quic.Connection, bool, error) {
		dialCalls.Add(1)
		if noRelay {
			lastNoRelay.Store(1)
			return nil, false, host.ErrRelayRequired
		}
		lastNoRelay.Store(2)
		return nil, false, errors.New("stub non-relay dial reached")
	}, d.log)

	relayedConn := newStubConn()
	defer relayedConn.cancel()
	d.connPool.pool[connPoolKey{local, remote, false}] = &connPoolEntry{
		conn:      relayedConn,
		isRelayed: true,
	}

	// 1. Background prefetch (liveOnly=true) skips relayed conn AND NEVER dials.
	_, _, err = d.ensureObjectLocal(context.Background(), local, id, remote, false, true, "")
	if !errors.Is(err, errCASNoLive) {
		t.Fatalf("liveOnly prefetch err=%v, want errCASNoLive", err)
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("liveOnly prefetch dialed %d times, want 0", dialCalls.Load())
	}

	// 2. Foreground ?direct_only=1 skips relayed conn, dials with noRelay=true,
	// does NOT fall back to TURN, and returns 412 Precondition Failed.
	resp, err = http.Get(srv.URL + "/agents/" + local.String() + "/cas/" + idHex + "?hint=" + remote.String() + "&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("direct_only=1 status=%d body=%q, want 412", resp.StatusCode, body)
	}
	if dialCalls.Load() != 1 || lastNoRelay.Load() != 1 {
		t.Fatalf("direct_only=1 dialCalls=%d lastNoRelay=%d, want 1 and 1 (noRelay=true)", dialCalls.Load(), lastNoRelay.Load())
	}

	// 3. Foreground default (no direct_only) when no live conn exists passes noRelay=false.
	delete(d.connPool.pool, connPoolKey{local, remote, false})
	dialCalls.Store(0)
	lastNoRelay.Store(0)
	resp, err = http.Get(srv.URL + "/agents/" + local.String() + "/cas/" + idHex + "?hint=" + remote.String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if dialCalls.Load() != 1 || lastNoRelay.Load() != 2 {
		t.Fatalf("default GET dialCalls=%d lastNoRelay=%d, want 1 and 2 (noRelay=false)", dialCalls.Load(), lastNoRelay.Load())
	}

	// 4. Singleflight handoff: direct_only=1 fails with ErrRelayRequired while
	// concurrent normal caller retries cleanly with noRelay=false.
	started := make(chan struct{})
	release := make(chan struct{})
	var noRelaySeq []bool
	var seqMu sync.Mutex
	d.connPool = newModeAConnPool(func(_ context.Context, _, _ a2al.Address, _ *protocol.EndpointRecord, noRelay bool, _ bool) (quic.Connection, bool, error) {
		seqMu.Lock()
		n := len(noRelaySeq)
		noRelaySeq = append(noRelaySeq, noRelay)
		seqMu.Unlock()
		if n == 0 {
			close(started)
			<-release
			return nil, false, host.ErrRelayRequired
		}
		return nil, false, errors.New("normal-retry-reached")
	}, d.log)

	var wg sync.WaitGroup
	var errDirect, errNormal error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, errDirect = d.ensureObjectLocalOpts(context.Background(), local, id, remote, casGetOpts{directOnly: true})
	}()
	<-started
	go func() {
		defer wg.Done()
		_, _, errNormal = d.ensureObjectLocalOpts(context.Background(), local, id, remote, casGetOpts{directOnly: false})
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	if !errors.Is(errDirect, host.ErrRelayRequired) {
		t.Fatalf("direct_only caller err=%v, want ErrRelayRequired", errDirect)
	}
	if errNormal == nil || errors.Is(errNormal, host.ErrRelayRequired) {
		t.Fatalf("normal waiter should have retried with noRelay=false, got err=%v", errNormal)
	}
	seqMu.Lock()
	defer seqMu.Unlock()
	if len(noRelaySeq) != 2 || !noRelaySeq[0] || noRelaySeq[1] {
		t.Fatalf("dial noRelay sequence=%v, want [true false]", noRelaySeq)
	}
}

func TestCASPublic_EndToEndTwoDaemonsQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// Holder daemon (personal mobile AID with ACL.Default=deny, no service_tcp).
	dHolder := newTestDaemon(t)
	dHolder.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, dHolder)
	eh := dHolder.reg.Get(holder)
	eh.ACL = &registry.ACLPolicy{Default: registry.ACLDefaultDeny}
	if err := dHolder.reg.Put(eh); err != nil {
		t.Fatal(err)
	}
	if err := dHolder.h.RegisterDelegatedAgent(holder, eh.OpPriv, eh.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			ac, err := dHolder.h.Accept(ctx)
			if err != nil {
				return
			}
			go dHolder.serveGatewayConn(ctx, ac)
		}
	}()

	// Caller daemon (stranger discovering holder via 0x02 CardHash).
	dCaller := newTestDaemon(t)
	dCaller.cfg.FilesRoot = t.TempDir()
	caller := newTestAgent(t, dCaller)
	ec := dCaller.reg.Get(caller)
	if err := dCaller.h.RegisterDelegatedAgent(caller, ec.OpPriv, ec.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	dCaller.connPool = newModeAConnPool(func(cctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
		opts := host.DialOptions{DisableRelay: noRelay}
		if user {
			return dCaller.h.ConnectUserFor(cctx, local, remote, er, opts)
		}
		return dCaller.h.ConnectFromRecordFor(cctx, local, remote, er, opts)
	}, dCaller.log)
	if _, err := dCaller.h.Node().PingIdentity(ctx, dHolder.h.DHTLocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := dHolder.h.Node().PingIdentity(ctx, dCaller.h.DHTLocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := dHolder.h.PublishEndpointForAgent(ctx, holder, 1, 300); err != nil {
		t.Fatal(err)
	}

	cardJSON := []byte(`{"name":"Bob","brief":"hello a2al"}`)
	pubID, _, _, err := dHolder.ingestCASObject(holder, bytes.NewReader(cardJSON), "agent.json")
	if err != nil {
		t.Fatal(err)
	}
	privID, _, _, err := dHolder.ingestCASObject(holder, bytes.NewReader([]byte("top-secret")), "priv.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dHolder.setCASPublic(holder, pubID, true); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(dCaller.routes())
	defer srv.Close()

	// 1. max_bytes smaller than cardJSON fails with 413 over real QUIC before saving.
	resp, err := http.Get(srv.URL + "/agents/" + caller.String() + "/cas/" + hex.EncodeToString(pubID[:]) +
		"?hint=" + holder.String() + "&max_bytes=10&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("e2e max_bytes=10 status=%d body=%q, want 413", resp.StatusCode, b1)
	}

	// 2. Public cardJSON succeeds over real QUIC with direct_only=1 & max_bytes=4096 despite holder ACL.Default=deny.
	resp, err = http.Get(srv.URL + "/agents/" + caller.String() + "/cas/" + hex.EncodeToString(pubID[:]) +
		"?hint=" + holder.String() + "&max_bytes=4096&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, cardJSON) {
		t.Fatalf("e2e public card status=%d body=%q", resp.StatusCode, got)
	}

	// 3. Unmarked private object on holder still returns 403 over real QUIC.
	resp, err = http.Get(srv.URL + "/agents/" + caller.String() + "/cas/" + hex.EncodeToString(privID[:]) +
		"?hint=" + holder.String() + "&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("e2e private object status=%d, want 403", resp.StatusCode)
	}

	// 4. Cross-AID remote-private isolation on shared files_root (both post-pull
	// dest Stat hit and concurrent singleflight): holder shares privID ONLY with
	// caller (cabinetChat), NOT with co-located sibling thief on dCaller.
	thief := newTestAgent(t, dCaller)
	eth := dCaller.reg.Get(thief)
	if err := dCaller.h.RegisterDelegatedAgent(thief, eth.OpPriv, eth.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	stHolder, err := dHolder.chatStore(holder)
	if err != nil {
		t.Fatal(err)
	}
	if err := stHolder.SetMutual(caller); err != nil {
		t.Fatal(err)
	}
	dHolder.noteObjectCabinet(holder, privID, cabinetChat, caller.String())

	// Authorized caller pulls privID into dCaller's shared files_root.
	resp, err = http.Get(srv.URL + "/agents/" + caller.String() + "/cas/" + hex.EncodeToString(privID[:]) +
		"?hint=" + holder.String() + "&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	privGot, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(privGot) != "top-secret" {
		t.Fatalf("authorized caller privID status=%d body=%q", resp.StatusCode, privGot)
	}

	// Unauthorized co-located sibling thief knows privID and hints remote holder:
	// dest ALREADY exists in shared files_root, yet thief MUST get 403 via remote
	// HEAD auth check, MUST NOT map privID, and MUST NOT be able to PUT /public.
	resp, err = http.Get(srv.URL + "/agents/" + thief.String() + "/cas/" + hex.EncodeToString(privID[:]) +
		"?hint=" + holder.String() + "&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("thief claiming cached remote privID status=%d, want 403", resp.StatusCode)
	}
	if _, _, mapped := dCaller.lookupLocalObject(thief, privID); mapped {
		t.Fatal("thief must not have remote private object mapped")
	}
	if code, _ := doPublicScopeReq(t, srv.URL, http.MethodPut, thief, hex.EncodeToString(privID[:])); code != http.StatusNotFound {
		t.Fatalf("thief PUT /public on unmapped privID code=%d, want 404", code)
	}

	// Meanwhile an authorized co-located sibling (holder also shares pubID publicly)
	// reuses the already-cached dest in shared files_root via 0-byte remote HEAD
	// without failing and gets 200 OK.
	resp, err = http.Get(srv.URL + "/agents/" + thief.String() + "/cas/" + hex.EncodeToString(pubID[:]) +
		"?hint=" + holder.String() + "&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	pubGot2, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(pubGot2, cardJSON) {
		t.Fatalf("authorized sibling HEAD-reuse pubID status=%d body=%q", resp.StatusCode, pubGot2)
	}

	// Concurrent cross-AID singleflight: caller pulls a fresh remote-only chat
	// object while thief concurrently requests the same id from holder; thief
	// serializes behind caller and still gets 403 (never inherits caller's flight).
	priv2ID, _, _, err := dHolder.ingestCASObject(holder, bytes.NewReader([]byte("concurrent-secret")), "priv2.txt")
	if err != nil {
		t.Fatal(err)
	}
	dHolder.noteObjectCabinet(holder, priv2ID, cabinetChat, caller.String())
	var wg sync.WaitGroup
	var codeCaller, codeThief int
	wg.Add(2)
	go func() {
		defer wg.Done()
		r, gerr := http.Get(srv.URL + "/agents/" + caller.String() + "/cas/" + hex.EncodeToString(priv2ID[:]) +
			"?hint=" + holder.String() + "&direct_only=1")
		if gerr == nil {
			codeCaller = r.StatusCode
			r.Body.Close()
		}
	}()
	go func() {
		defer wg.Done()
		r, gerr := http.Get(srv.URL + "/agents/" + thief.String() + "/cas/" + hex.EncodeToString(priv2ID[:]) +
			"?hint=" + holder.String() + "&direct_only=1")
		if gerr == nil {
			codeThief = r.StatusCode
			r.Body.Close()
		}
	}()
	wg.Wait()
	if codeCaller != http.StatusOK || codeThief != http.StatusForbidden {
		t.Fatalf("concurrent cross-AID pull: caller=%d (want 200), thief=%d (want 403)", codeCaller, codeThief)
	}
	if _, _, mapped := dCaller.lookupLocalObject(thief, priv2ID); mapped {
		t.Fatal("thief must not have concurrent remote private object mapped")
	}
}

func TestCASLive_EvictsHalfDeadPooledConnAndKeepsDeniedConn(t *testing.T) {
	d := newTestDaemon(t)
	local := newTestAgent(t, d)
	remote := newTestAddr(t)

	// 1. Transport/open failure on pooled live conn MUST evict the stale slot so
	// subsequent fallback dial opens a fresh connection instead of reusing a corpse.
	deadConn := newStubConn()
	defer deadConn.cancel()
	deadConn.openErr = errors.New("stale connection dead")
	key := connPoolKey{local, remote, true}
	d.connPool.pool[key] = &connPoolEntry{conn: deadConn, isRelayed: false}

	var id [32]byte
	id[0] = 0xAA
	err := d.verifyCASHeadLive(context.Background(), local, remote, id, "", true)
	if err == nil {
		t.Fatal("expected error from dead live conn")
	}
	if got := d.connPool.getLiveFor(local, remote, true); got != nil {
		t.Fatalf("stale dead conn was not evicted from connPool: got %v", got)
	}

	// 2. Service-door denial (ErrAccessDenied) MUST NOT evict a healthy pooled conn.
	deniedConn := newStubConn()
	defer deniedConn.cancel()
	deniedConn.openErr = protocol.ErrAccessDenied
	d.connPool.pool[key] = &connPoolEntry{conn: deniedConn, isRelayed: false}

	err = d.verifyCASHeadLive(context.Background(), local, remote, id, "", true)
	if !errors.Is(err, protocol.ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied, got %v", err)
	}
	if got := d.connPool.getLiveFor(local, remote, true); got != deniedConn {
		t.Fatalf("ErrAccessDenied must not evict healthy pooled conn: got %v", got)
	}
}

func TestCASHintHolders_ExplicitHintWithoutGrantDoesNotProbeUnrelatedGroups(t *testing.T) {
	d := newTestDaemon(t)
	d.groups = newGroupManager(d.dataDir, d.log)
	a := newTestAgent(t, d)
	roomMate := newTestAgent(t, d)
	strangerHolder := newTestAddr(t)

	gid, _ := mustGroupTwo(t, d, a, roomMate)
	d.notePeerRound(a, roomMate, gid, groupSyncStats{PeerHave: 1, LocalHave: 1})
	d.notePeerSync(a, roomMate, gid)

	var id [32]byte
	id[0] = 0xCC
	// Explicit ?hint= without stored grant/group cabinet must ONLY return strangerHolder (not roomMate).
	holders := d.casHintHolders(a, id, strangerHolder)
	if len(holders) != 1 || holders[0] != strangerHolder {
		t.Fatalf("explicit hint without grant holders=%v, want [%s]", holders, strangerHolder)
	}

	// With a stored group cabinet (even without grant), group replica fallback still includes roomMate.
	var idGrp [32]byte
	idGrp[0] = 0xCD
	d.noteObjectCabinet(a, idGrp, cabinetGroup, hex.EncodeToString(gid[:]))
	holders = d.casHintHolders(a, idGrp, strangerHolder)
	if len(holders) != 2 || holders[0] != strangerHolder || holders[1] != roomMate {
		t.Fatalf("with group cabinet holders=%v, want [%s %s]", holders, strangerHolder, roomMate)
	}

	// With a stored grant (chat/group attachment), group replica fallback still includes roomMate.
	d.rememberObjectRef(a, id, "group-grant", strangerHolder, 128)
	holders = d.casHintHolders(a, id, strangerHolder)
	if len(holders) != 2 || holders[0] != strangerHolder || holders[1] != roomMate {
		t.Fatalf("with grant holders=%v, want [%s %s]", holders, strangerHolder, roomMate)
	}
}
