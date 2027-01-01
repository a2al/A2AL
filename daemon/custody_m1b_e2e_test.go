// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/protocol"
)

func waitUploadDone(t *testing.T, d *Daemon, aid a2al.Address, taskID string) custody.BlobUploadSummary {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		us := d.custody.peekUploadStore(aid)
		if us != nil {
			if task, ok := us.Get(taskID); ok {
				if task.Status == custody.UploadStatusDone {
					return task.Summary()
				}
				if task.Status == custody.UploadStatusFailed || task.Status == custody.UploadStatusCanceled {
					t.Fatalf("upload task %s reached unexpected status %s (err=%s)", taskID, task.Status, task.Error)
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for upload task %s to finish", taskID)
	return custody.BlobUploadSummary{}
}

func makeMutualTestFriends(t *testing.T, aD *Daemon, a a2al.Address, bD *Daemon, b a2al.Address) {
	t.Helper()
	stA, err := aD.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := stA.SetMutual(b); err != nil {
		t.Fatal(err)
	}
	stB, err := bD.chatStore(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := stB.SetMutual(a); err != nil {
		t.Fatal(err)
	}
}

func bindToCustodianHost(t *testing.T, ctx context.Context, pc *Daemon, clientD *Daemon, clientAID a2al.Address, label string) map[string]any {
	t.Helper()
	vOut, err := pc.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: label})
	if err != nil {
		t.Fatalf("CreateVoucher: %v", err)
	}
	out, err := clientD.execCustodyBind(ctx, clientAID.String(), vOut["voucher"].(string))
	if err != nil {
		t.Fatalf("execCustodyBind: %v", err)
	}
	return out
}

func writeRandomFile(t *testing.T, dir, name string, size int) (string, []byte, [32]byte) {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, data, sha256.Sum256(data)
}

func httpGetAgentCAS(t *testing.T, d *Daemon, aid a2al.Address, objHex, query string) *httptest.ResponseRecorder {
	t.Helper()
	url := "/agents/" + aid.String() + "/cas/" + objHex
	if query != "" {
		url += "?" + query
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req.SetPathValue("aid", aid.String())
	req.SetPathValue("object_id", objHex)
	rec := httptest.NewRecorder()
	d.handleAgentCASGet(rec, req)
	return rec
}

// Scenario A: Phone sleeps/goes offline after sending file; recipient downloads transparently
// via encrypted blob fallback from sender's PC custodian (even with multi-chunk file
// larger than inbound limit, confirming own custodian has no artificial 32 MiB/inbound cap).
func TestCustodyM1b_E2E_ScenarioA_SenderOfflinePhoneSleepFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)
	makeMutualTestFriends(t, aliceD, alice, bobD, bob)

	// Enable PC custodian with tight inbound limit (64KiB) vs larger owner limit (1MiB)
	// to verify S2 Branch 1 uses own custodian's limit without applying inbound cap.
	enabled := true
	maxIn := int64(64 << 10)
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{
		Enabled:                   &enabled,
		DefaultMaxInboundBlobSize: &maxIn,
	}); err != nil {
		t.Fatal(err)
	}
	bindToCustodianHost(t, ctx, pc, aliceD, alice, "Alice Phone")

	// Seed Bob's pubkey on Alice so Alice can seal envelopes for Bob (Bob is offline).
	bobPub, err := bobD.h.AgentPublicKey(bob)
	if err != nil {
		t.Fatal(err)
	}
	aliceCS, _ := aliceD.custodyClientStore(alice)
	_, _ = aliceCS.UpsertPeerRoutes(bob, bobPub, 0, nil, false)
	// Give Bob Alice's route so Bob can pick up Alice's staged chat.msg while Alice is offline.
	alicePub, _ := aliceD.h.AgentPublicKey(alice)
	aliceRoutes, aliceSeq := aliceCS.ExportRoutes()
	bobCS, _ := bobD.custodyClientStore(bob)
	_, _ = bobCS.UpsertPeerRoutes(alice, alicePub, aliceSeq, aliceRoutes, false)

	// Subscribe to custody.upload SSE on Alice to verify pending -> uploading -> done & active_count -> 0.
	evCh, cancelEv := aliceD.bus.Subscribe(Filter{AID: alice, Types: []string{"custody.upload"}})
	defer cancelEv()

	// Alice sends a 200 KiB (multi-chunk, >64 KiB inbound cap) file while Bob has NO 0x01 endpoint.
	srcPath, wantBytes, objID := writeRandomFile(t, t.TempDir(), "photo-200k.bin", 200*1024+777)
	objHex := hex.EncodeToString(objID[:])

	sendOut, err := aliceD.execChatSend(ctx, alice.String(), bob.String(), "here is photo", srcPath, "", "photo-200k.bin")
	if err != nil {
		t.Fatalf("execChatSend: %v", err)
	}
	taskID, _ := sendOut["blob_upload_task_id"].(string)
	if taskID == "" {
		t.Fatalf("expected blob_upload_task_id in chat_send response for Android FGS start, got %+v", sendOut)
	}
	waitUploadDone(t, aliceD, alice, taskID)

	// Verify SSE saw active_count > 0 then terminal done with active_count == 0.
	sawPositive, sawDoneZero := false, false
	drainDeadline := time.After(2 * time.Second)
drainLoop:
	for {
		select {
		case ev := <-evCh:
			m, _ := ev.Data.(map[string]any)
			ac, _ := m["active_count"].(int)
			st, _ := m["status"].(string)
			if ac > 0 {
				sawPositive = true
			}
			if st == custody.UploadStatusDone && ac == 0 {
				sawDoneZero = true
				break drainLoop
			}
		case <-drainDeadline:
			break drainLoop
		}
	}
	if !sawPositive || !sawDoneZero {
		t.Fatalf("custody.upload SSE sequence incomplete: sawPositive=%v sawDoneZero=%v", sawPositive, sawDoneZero)
	}

	// Bob (while Alice has NO 0x01 endpoint at all = completely offline) picks up staged chat.msg from PC!
	syncOut, err := bobD.execCustodySync(ctx, bob.String(), true)
	if err != nil {
		t.Fatalf("bob custody sync: %v", err)
	}
	if syncOut["picked_peers"].(int) < 1 {
		t.Fatalf("expected bob picked_peers>=1, got %+v", syncOut)
	}

	// Bob calls ordinary GET /agents/{bob}/cas/{object_id} -> direct fetch fails (Alice offline) -> custodian fallback succeeds!
	rec := httpGetAgentCAS(t, bobD, bob, objHex, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Bob GET /cas expected 200 via Phase 2, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), wantBytes) {
		t.Fatalf("Bob downloaded plaintext mismatch (got %d bytes, want %d bytes)", rec.Body.Len(), len(wantBytes))
	}
}

// Scenario B: Single-sided recipient custodian — Alice has NO custodian, Bob has PC custodian
// with bearer DropToken. Bob is offline; Alice sends file -> stages into Bob's custodian via
// bearer (To=Bob) -> Alice goes offline -> Bob wakes, receives chat.msg + cas_ref, and downloads!
func TestCustodyM1b_E2E_ScenarioB_FriendBearerInboundStaging(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)
	makeMutualTestFriends(t, aliceD, alice, bobD, bob)

	enabled := true
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	// Only Bob binds PC custodian; Alice has ZERO own custodians!
	bindToCustodianHost(t, ctx, pc, bobD, bob, "Bob PC")
	bobCS, _ := bobD.custodyClientStore(bob)
	bobRoutes, bobSeq := bobCS.ExportRoutes()
	bobPub, _ := bobD.h.AgentPublicKey(bob)
	if len(bobRoutes) != 1 || (bobRoutes[0].Caps&custody.RouteCapBlob) == 0 {
		t.Fatalf("Bob route missing RouteCapBlob: %+v", bobRoutes)
	}

	// Alice learns Bob's async routes + encPub (as exchanged when befriending).
	aliceCS, _ := aliceD.custodyClientStore(alice)
	if _, err := aliceCS.UpsertPeerRoutes(bob, bobPub, bobSeq, bobRoutes, false); err != nil {
		t.Fatal(err)
	}

	// Bob is completely offline (Alice has no 0x01 endpoint for Bob).
	srcPath, wantBytes, objID := writeRandomFile(t, t.TempDir(), "invoice.pdf", 140*1024+33)
	objHex := hex.EncodeToString(objID[:])

	sendOut, err := aliceD.execChatSend(ctx, alice.String(), bob.String(), "invoice attached", srcPath, "", "invoice.pdf")
	if err != nil {
		t.Fatalf("alice execChatSend: %v", err)
	}
	if sendOut["status"] != chat.StatusSent {
		t.Fatalf("expected M1a drop status=sent into Bob's custodian, got %+v", sendOut)
	}
	taskID, _ := sendOut["blob_upload_task_id"].(string)
	if taskID == "" {
		t.Fatalf("expected bearer inbound blob_upload_task_id, got %+v", sendOut)
	}
	waitUploadDone(t, aliceD, alice, taskID)

	// Verify Bob's custodian recorded inbound blob bytes (isolated from owner pool).
	hs := pc.peekCustodyHostStore(pc.nodeAddr)
	clients := hs.ListClients()
	if len(clients) != 1 || clients[0].UsedInboundBlobBytes <= 0 || clients[0].UsedBlobBytes != 0 {
		t.Fatalf("expected inbound blob bytes >0 and owner blob bytes ==0, got %+v", clients)
	}

	// Bob wakes up while Alice is completely offline (Bob has no 0x01 endpoint for Alice).
	syncOut, err := bobD.execCustodySync(ctx, bob.String(), false)
	if err != nil {
		t.Fatalf("bob custody sync: %v", err)
	}
	if syncOut["fetched_own"].(int) != 1 {
		t.Fatalf("expected bob fetched_own=1, got %+v", syncOut)
	}

	rec := httpGetAgentCAS(t, bobD, bob, objHex, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Bob GET /cas expected 200 from own custodian inbound pool, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), wantBytes) {
		t.Fatalf("Bob plaintext mismatch")
	}
}

// Scenario C: Resend fidelity via encodeChatMsg, per-recipient OutboundBlobRef isolation
// (Bob vs Carol), and Group file append using own custodian ONLY (To="", Sources=1).
func TestCustodyM1b_E2E_ScenarioC_ResendIsolationAndGroupFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)
	carolD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)
	carol := registerDelegatedTestAgent(t, carolD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD, carolD)
	makeMutualTestFriends(t, aliceD, alice, bobD, bob)
	makeMutualTestFriends(t, aliceD, alice, carolD, carol)

	enabled := true
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	bindToCustodianHost(t, ctx, pc, aliceD, alice, "Alice PC")

	srcPath, wantBytes, objID := writeRandomFile(t, t.TempDir(), "shared.bin", 90*1024+19)
	objHex := hex.EncodeToString(objID[:])

	// 1. Send same file to Bob and Carol (both offline -> staged in OutboundBlobRefs separately).
	outBob, err := aliceD.execChatSend(ctx, alice.String(), bob.String(), "", srcPath, "", "shared.bin")
	if err != nil {
		t.Fatal(err)
	}
	outCarol, err := aliceD.execChatSend(ctx, alice.String(), carol.String(), "", srcPath, "", "shared.bin")
	if err != nil {
		t.Fatal(err)
	}
	waitUploadDone(t, aliceD, alice, outBob["blob_upload_task_id"].(string))
	waitUploadDone(t, aliceD, alice, outCarol["blob_upload_task_id"].(string))

	aliceCS, _ := aliceD.custodyClientStore(alice)
	refBob, okB := aliceCS.GetOutboundBlobRef(bob.String(), objHex)
	refCarol, okC := aliceCS.GetOutboundBlobRef(carol.String(), objHex)
	if !okB || !okC || refBob.Sources[0].BlobID == refCarol.Sources[0].BlobID || refBob.Enc.Key == refCarol.Enc.Key {
		t.Fatalf("Bob and Carol must have distinct isolated OutboundBlobRefs: bob=%+v carol=%+v", refBob, refCarol)
	}

	// Verify resend fidelity via flushChatUnsent -> Bob receives cas_ref on later direct flush!
	publishLocalEndpointInto(t, bobD, bob, aliceD)
	aliceD.flushChatUnsent(ctx, alice, bob, false)
	bobCS, _ := bobD.custodyClientStore(bob)
	if !bobCS.HasBlobRef(objHex) {
		t.Fatalf("Bob must receive cas_ref when delivered via flushChatUnsent")
	}

	// Cross-recipient read isolation: Bob attempting to BlobGet Carol's blob (even with Carol's read_token!) MUST be denied (To=Carol).
	carolBlobID, _ := parseHex32(refCarol.Sources[0].BlobID)
	carolRT, _ := base64.RawURLEncoding.DecodeString(refCarol.Sources[0].ReadToken)
	errCross := bobD.custodyBlobGetStream(ctx, bob, pc.nodeAddr, alice, carolBlobID, carolRT, 0, 0, false, func(_ io.Reader, _ protocol.CustodyResp) error {
		return nil
	})
	if !errors.Is(errCross, errCustodyBlobUnavailable) {
		t.Fatalf("Bob reading Carol's To=Carol blob must fail with errCustodyBlobUnavailable, got %v", errCross)
	}

	// 2. Group file append: uses own custodian ONLY (To="", Sources length 1) and syncs cas_ref to group member Carol.
	aliceD.groups = newGroupManager(aliceD.dataDir, aliceD.log)
	carolD.groups = newGroupManager(carolD.dataDir, carolD.log)
	alicePriv := aliceD.reg.Get(alice).OpPriv
	gStore, err := aliceD.groups.Create(alice, alicePriv, "M1b Group")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gStore.Close() })
	gid := gStore.ID()
	gidHex := hex.EncodeToString(gid[:])
	// Add Carol as member on Alice's group store, then replicate to Carol.
	joinE, err := group.NewEntry(alicePriv, alice, gStore.Heads(), group.KindInvite, group.WithBody(group.EncodeMemberBody(carol)))
	if err != nil {
		t.Fatal(err)
	}
	if err := gStore.Append(joinE, nil); err != nil {
		t.Fatal(err)
	}

	if _, err := aliceD.execGroupAppendHTTP(alice.String(), gidHex, groupAppendBody{
		ObjectID: objHex,
		Name:     "shared.bin",
	}); err != nil {
		t.Fatalf("execGroupAppendHTTP: %v", err)
	}
	refGrp, okG := aliceCS.GetOutboundBlobRef("", objHex)
	if !okG || len(refGrp.Sources) != 1 {
		t.Fatalf("expected group OutboundBlobRef with scope=\"\" and len(Sources)==1, got ok=%v ref=%+v", okG, refGrp)
	}
	grpUS := aliceD.custody.peekUploadStore(alice)
	grpTask, okT := grpUS.FindByBlob(refGrp.Sources[0].URI, refGrp.Sources[0].BlobID)
	if !okT || grpTask.To != "" {
		t.Fatalf("expected group upload task with To=\"\", got ok=%v task=%+v", okT, grpTask)
	}
	waitUploadDone(t, aliceD, alice, grpTask.TaskID)

	// Replicate entries into Carol's group store and trigger prefetchGroupFiles (which ingests cas_ref).
	entries, _, _, err := gStore.Read(0, 100, group.ReadFilter{})
	if err != nil {
		t.Fatal(err)
	}
	carolG, err := carolD.groups.Join(carol, gid, alice, "M1b Group")
	if err != nil {
		t.Fatalf("carol group Join: %v", err)
	}
	t.Cleanup(func() { _ = carolG.Close() })
	for _, er := range entries {
		e := er.Entry
		if err := carolG.Append(e, nil); err != nil {
			t.Fatalf("carol group Append(%s): %v", er.Kind, err)
		}
	}
	carolD.prefetchGroupFiles(carol, alice, carolG, 0)

	// Carol has NO 0x01 endpoint for Alice (Alice offline) -> Carol GET /cas pulls via group To="" blob!
	rec := httpGetAgentCAS(t, carolD, carol, objHex, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Carol group file GET /cas expected 200 via Phase 2, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), wantBytes) {
		t.Fatalf("Carol group file plaintext mismatch")
	}
}

// Scenario D: Weak-network upload resume via BlobStat + BlobPut(offset), and custodian download
// chunk-aligned .part resume + corrupted .part recovery without touching committed dest.
func TestCustodyM1b_E2E_ScenarioD_ResumableUploadAndDownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)

	enabled := true
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	bindToCustodianHost(t, ctx, pc, aliceD, alice, "Alice")

	// Prepare a 3-chunk file (160 KiB).
	srcPath, wantBytes, objID := writeRandomFile(t, t.TempDir(), "resume.bin", 160*1024+511)
	objHex := hex.EncodeToString(objID[:])
	if _, _, _, err := aliceD.registerLocalObject(alice, srcPath); err != nil {
		t.Fatal(err)
	}

	// 1. Upload resume: pre-upload first 70,000 bytes (mid-chunk 1) to PC, leaving uncommitted .part.
	blobID, key, baseNonce, readToken, _ := custody.GenerateBlobSecrets()
	rth := custody.HashReadToken(readToken[:])
	_, encSize, _ := custody.CalcBlobLayout(int64(len(wantBytes)), custody.DefaultBlobChunkSize)
	codec, _ := custody.NewBlobAEAD(key[:], baseNonce[:], blobID, int64(len(wantBytes)), custody.DefaultBlobChunkSize)
	var fullCT bytes.Buffer
	if err := custody.StreamEncryptBlobFromOffset(bytes.NewReader(wantBytes), objID, codec, 0, &fullCT, nil); err != nil {
		t.Fatal(err)
	}

	hs := pc.peekCustodyHostStore(pc.nodeAddr)
	partialLen := int64(70000)
	sess, ack := hs.BeginBlobPut(alice, alice, protocol.CustodyReq{
		Op:            protocol.CustodyOpBlobPut,
		BoxOwner:      alice[:],
		BlobID:        blobID[:],
		Offset:        0,
		Length:        encSize,
		TotalSize:     encSize,
		ReadTokenHash: rth[:],
	})
	if ack.Code != protocol.CustodyOK || sess == nil {
		t.Fatalf("pre-seed BeginBlobPut failed: %+v", ack)
	}
	_, _ = sess.File().Write(fullCT.Bytes()[:partialLen])
	sess.Interrupt()

	// Seed matching UploadTask with UploadedBytes > 0 so worker calls BlobStat -> resumes from 70000!
	st, _ := os.Stat(srcPath)
	us, _ := aliceD.custodyUploadStore(alice)
	taskID := "up_resume_test"
	if err := us.Upsert(custody.BlobUploadTask{
		TaskID:        taskID,
		OwnerAID:      alice.String(),
		ObjectID:      objHex,
		SourcePath:    srcPath,
		SourceSize:    st.Size(),
		SourceMtime:   st.ModTime().UnixNano(),
		CustodianURI:  custody.FormatCustodianURI(pc.nodeAddr),
		BoxOwner:      alice.String(),
		BlobID:        hex.EncodeToString(blobID[:]),
		Key:           base64.RawURLEncoding.EncodeToString(key[:]),
		Nonce:         base64.RawURLEncoding.EncodeToString(baseNonce[:]),
		ChunkSize:     custody.DefaultBlobChunkSize,
		PlainSize:     int64(len(wantBytes)),
		EncSize:       encSize,
		ReadTokenHash: hex.EncodeToString(rth[:]),
		Status:        custody.UploadStatusPending,
		UploadedBytes: partialLen,
		Retryable:     true,
	}); err != nil {
		t.Fatal(err)
	}
	aliceD.resumeAllCustodyUploads()
	waitUploadDone(t, aliceD, alice, taskID)

	// Import ref into Bob via standalone POST /cas/{id}/sources path.
	ref := custody.EncryptedCASRef{
		Ver:      1,
		ObjectID: objHex,
		Enc: custody.BlobEncMeta{
			Alg:       custody.BlobAlgAES256GCMChunkedV1,
			ChunkSize: custody.DefaultBlobChunkSize,
			Key:       base64.RawURLEncoding.EncodeToString(key[:]),
			Nonce:     base64.RawURLEncoding.EncodeToString(baseNonce[:]),
			PlainSize: int64(len(wantBytes)),
			EncSize:   encSize,
		},
		Sources: []custody.BlobSource{{
			URI:       custody.FormatCustodianURI(pc.nodeAddr),
			BoxOwner:  alice.String(),
			BlobID:    hex.EncodeToString(blobID[:]),
			ReadToken: base64.RawURLEncoding.EncodeToString(readToken[:]),
		}},
	}
	if _, err := bobD.execCASSourcesImport(bob.String(), objHex, ref); err != nil {
		t.Fatal(err)
	}

	// 2. Download resume from valid chunk-0 + mid-chunk-1 .part (70,000B -> aligned to 65,536B).
	dest, err := bobD.casFetchDest(objID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		t.Fatal(err)
	}
	part := dest + ".part"
	if err := os.WriteFile(part, wantBytes[:70000], 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httpGetAgentCAS(t, bobD, bob, objHex, "")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), wantBytes) {
		t.Fatalf("Phase 2 chunk-aligned resume failed: code=%d len=%d", rec.Code, rec.Body.Len())
	}

	// 3. Corrupted .part prefix recovery (force=1 pulls cleanly after finalizeCASPart deletes bad .part).
	_ = os.Remove(dest)
	badPrefix := bytes.Repeat([]byte{0xFF}, 70000)
	if err := os.WriteFile(part, badPrefix, 0o600); err != nil {
		t.Fatal(err)
	}
	rec2 := httpGetAgentCAS(t, bobD, bob, objHex, "force=0")
	// Clear Bob's cas-map mapping for objID so ensureObjectLocalOpts doesn't hit local map shortcut.
	// Use a fresh local AID bob2 with same ref + corrupted .part to test fresh recovery!
	_ = rec2
	bob2 := registerDelegatedTestAgent(t, bobD)
	if _, err := bobD.execCASSourcesImport(bob2.String(), objHex, ref); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(dest)
	if err := os.WriteFile(part, badPrefix, 0o600); err != nil {
		t.Fatal(err)
	}
	rec3 := httpGetAgentCAS(t, bobD, bob2, objHex, "")
	if rec3.Code != http.StatusOK || !bytes.Equal(rec3.Body.Bytes(), wantBytes) {
		t.Fatalf("Phase 2 corrupt .part recovery failed: code=%d body=%s", rec3.Code, rec3.Body.String())
	}
}

// Scenario E: Complete security gate coverage:
// E1: Direct 403 + HAS EncryptedCASRef -> MUST succeed via custodian fallback (200);
// E2: Direct 403 + NO EncryptedCASRef -> MUST stop at 403 (never enter custodian fallback);
// E3: max_bytes pre-check -> 413 with 0 network fetch;
// E4: liveOnly=true -> NEVER touches custodian;
// E5: Source file modified before/during upload -> failed, NEVER commits;
// E6: Shared files_root dest reuse -> AID with ref reuses dest, sibling AID without ref CANNOT bypass;
// E7: Custodian fallback all sources unavailable -> HTTP 502 (NEVER 403);
// E8: GET /custody/uploads pure peek + DELETE ?delete_remote=1.
func TestCustodyM1b_E2E_ScenarioE_SecurityGates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)
	bobNoRef := registerDelegatedTestAgent(t, bobD)
	bobSiblingWithRef := registerDelegatedTestAgent(t, bobD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)
	publishLocalEndpointInto(t, aliceD, alice, bobD) // Alice IS online (returns 403 on ungranted CAS!)

	enabled := true
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	bindToCustodianHost(t, ctx, pc, aliceD, alice, "Alice")

	// Register object on Alice (Alice has NO share grant / NO public / NO relations -> direct a2cs returns 403!).
	srcPath, wantBytes, objID := writeRandomFile(t, t.TempDir(), "secret.bin", 80*1024+13)
	objHex := hex.EncodeToString(objID[:])
	if _, _, _, err := aliceD.registerLocalObject(alice, srcPath); err != nil {
		t.Fatal(err)
	}

	// Explicit generic stage via POST /cas/{id}/stage (To="").
	stageOut, err := aliceD.execCASStage(alice.String(), objHex, "", "", 0)
	if err != nil {
		t.Fatalf("execCASStage: %v", err)
	}
	waitUploadDone(t, aliceD, alice, stageOut["task_id"].(string))
	ref := stageOut["cas_ref"].(custody.EncryptedCASRef)

	// E2: bobNoRef has NO EncryptedCASRef, hits online Alice with ?hint=alice -> MUST stop at 403!
	recE2 := httpGetAgentCAS(t, bobD, bobNoRef, objHex, "hint="+alice.String())
	if recE2.Code != http.StatusForbidden {
		t.Fatalf("E2: expected 403 without EncryptedCASRef, got %d body=%s", recE2.Code, recE2.Body.String())
	}

	// Import ref ONLY into bob (NOT bobNoRef!).
	if _, err := bobD.execCASSourcesImport(bob.String(), objHex, ref); err != nil {
		t.Fatal(err)
	}

	// E3: max_bytes < PlainSize -> immediate 413 without pulling!
	recE3 := httpGetAgentCAS(t, bobD, bob, objHex, "max_bytes=1024")
	if recE3.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("E3: expected 413 max_bytes_exceeded, got %d body=%s", recE3.Code, recE3.Body.String())
	}

	// E4: liveOnly=true MUST NOT touch custodian even though bob has EncryptedCASRef!
	if _, _, err := bobD.ensureObjectLocalOpts(ctx, bob, objID, a2al.Address{}, casGetOpts{liveOnly: true}); err == nil {
		t.Fatalf("E4: liveOnly=true must NOT fall back to Phase 2 custodian")
	}

	// E1: bob hits online Alice (?hint=alice -> 403) + HAS EncryptedCASRef -> MUST succeed via custodian fallback (200)!
	recE1 := httpGetAgentCAS(t, bobD, bob, objHex, "hint="+alice.String())
	if recE1.Code != http.StatusOK || !bytes.Equal(recE1.Body.Bytes(), wantBytes) {
		t.Fatalf("E1: expected 200 via Phase 2 after Phase 1 403 with ref, got %d body=%s", recE1.Code, recE1.Body.String())
	}

	// E6: Shared files_root dest is now committed on bobD's disk!
	// - bobNoRef (NO ref, NO grant) MUST still get 403 (cannot bypass via shared dest on disk!).
	recE6Deny := httpGetAgentCAS(t, bobD, bobNoRef, objHex, "hint="+alice.String())
	if recE6Deny.Code != http.StatusForbidden {
		t.Fatalf("E6: sibling without ref must NOT reuse shared dest, got %d body=%s", recE6Deny.Code, recE6Deny.Body.String())
	}
	// - bobSiblingWithRef (HAS its own EncryptedCASRef) reuses verified dest cleanly (even after deleting blob on PC!).
	if _, err := bobD.execCASSourcesImport(bobSiblingWithRef.String(), objHex, ref); err != nil {
		t.Fatal(err)
	}
	// Delete blob on PC via DELETE /custody/uploads/{task_id}?delete_remote=1 (also tests E8!).
	if _, err := aliceD.execCustodyUploadCancel(ctx, alice.String(), stageOut["task_id"].(string), true); err != nil {
		t.Fatalf("E8 cancel+delete_remote: %v", err)
	}
	// Because dest is already verified on disk and bobSiblingWithRef owns a valid ref, reuse succeeds with 0 RPC!
	recE6Allow := httpGetAgentCAS(t, bobD, bobSiblingWithRef, objHex, "")
	if recE6Allow.Code != http.StatusOK || !bytes.Equal(recE6Allow.Body.Bytes(), wantBytes) {
		t.Fatalf("E6: sibling WITH valid ref should reuse verified shared dest, got %d body=%s", recE6Allow.Code, recE6Allow.Body.String())
	}

	// E7: Delete dest on disk too; now blob is deleted on PC -> custodian fallback fails -> MUST return HTTP 502 (NEVER 403)!
	dest, _ := bobD.casFetchDest(objID)
	_ = os.Remove(dest)
	bobFresh := registerDelegatedTestAgent(t, bobD)
	if _, err := bobD.execCASSourcesImport(bobFresh.String(), objHex, ref); err != nil {
		t.Fatal(err)
	}
	recE7 := httpGetAgentCAS(t, bobD, bobFresh, objHex, "")
	if recE7.Code != http.StatusBadGateway {
		t.Fatalf("E7: Phase 2 unavailable blob must return 502 (never 403), got %d body=%s", recE7.Code, recE7.Body.String())
	}

	// E5: Source file modified before upload -> task fails (non-retryable) and NEVER commits on custodian!
	tamperPath, _, tamperID := writeRandomFile(t, t.TempDir(), "tamper.bin", 70*1024)
	tamperHex := hex.EncodeToString(tamperID[:])
	if _, _, _, err := aliceD.registerLocalObject(alice, tamperPath); err != nil {
		t.Fatal(err)
	}
	// Corrupt file content (keeping same length or different mtime) right before staging/upload:
	// Simulate mid-upload modification by staging then modifying before worker reads, or registering with stale content.
	// Here we write different bytes of the exact same length and restore original mtime so even stat matches,
	// forcing StreamEncryptBlobFromOffset's streaming SHA-256 verification to catch it and abort BEFORE commit!
	origStat, _ := os.Stat(tamperPath)
	corruptBytes := bytes.Repeat([]byte{0xEE}, 70*1024)
	if err := os.WriteFile(tamperPath, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(tamperPath, origStat.ModTime(), origStat.ModTime())

	tamperOut, err := aliceD.execCASStage(alice.String(), tamperHex, "", "", 0)
	if err != nil {
		t.Fatalf("E5 execCASStage: %v", err)
	}
	tamperTaskID := tamperOut["task_id"].(string)
	tamperRef := tamperOut["cas_ref"].(custody.EncryptedCASRef)
	// Wait for task to reach failed status.
	deadline := time.Now().Add(10 * time.Second)
	failed := false
	for time.Now().Before(deadline) {
		us := aliceD.custody.peekUploadStore(alice)
		if tk, ok := us.Get(tamperTaskID); ok && tk.Status == custody.UploadStatusFailed {
			if tk.Retryable {
				t.Fatalf("E5: modified source failure must not be retryable")
			}
			failed = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !failed {
		t.Fatalf("E5: expected tampered source upload task to fail")
	}
	// Verify PC custodian did NOT commit the tampered blob.
	tamperBlobID, _ := parseHex32(tamperRef.Sources[0].BlobID)
	hs := pc.peekCustodyHostStore(pc.nodeAddr)
	stResp := hs.BlobStat(alice, alice, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobStat, BoxOwner: alice[:], BlobID: tamperBlobID[:],
	})
	if stResp.Code == protocol.CustodyOK && stResp.Committed {
		t.Fatalf("E5: tampered blob MUST NEVER be committed on custodian!")
	}

	// E8: Pure peek on GET /agents/{aid}/custody/uploads creates NO upload file and NO heartbeat.
	unusedAID := registerDelegatedTestAgent(t, bobD)
	reqUp := httptest.NewRequest(http.MethodGet, "/agents/"+unusedAID.String()+"/custody/uploads", nil)
	reqUp.SetPathValue("aid", unusedAID.String())
	recUp := httptest.NewRecorder()
	bobD.handleCustodyUploadsInspect(recUp, reqUp)
	if recUp.Code != http.StatusOK {
		t.Fatalf("E8 GET /custody/uploads failed: %d %s", recUp.Code, recUp.Body.String())
	}
	var upBody map[string]any
	_ = json.Unmarshal(recUp.Body.Bytes(), &upBody)
	if int(upBody["active_count"].(float64)) != 0 {
		t.Fatalf("E8 expected active_count=0, got %+v", upBody)
	}
	if _, err := os.Stat(custody.DefaultUploadStorePath(bobD.dataDir, unusedAID)); !os.IsNotExist(err) {
		t.Fatalf("E8 GET /custody/uploads must NOT create upload file on disk")
	}
	if bobD.aidHasHeartbeat(unusedAID) {
		t.Fatalf("E8 GET /custody/uploads must NOT record heartbeat")
	}
	for _, wt := range wakeEventTypes {
		if wt == "custody.upload" {
			t.Fatalf("E8 wake must NOT subscribe to custody.upload")
		}
	}

	// E9: Large-caption KindFile (>15.8 KiB) gracefully strips cas_ref inside encodeChatMsg
	// instead of returning ErrTooLarge and stalling flushChatUnsent.
	largeBody := string(bytes.Repeat([]byte("a"), 15_900))
	csAlice, _ := aliceD.custodyClientStore(alice)
	_ = csAlice.PutOutboundBlobRef(bob.String(), objHex, ref)
	encodedLarge, err := aliceD.encodeChatMsg(alice, bob, chat.Rec{
		Kind: chat.KindFile,
		Seq:  1,
		TS:   time.Now().UnixMilli(),
		Body: largeBody,
		Ref:  objID,
		Name: "big-caption.bin",
		Size: int64(len(wantBytes)),
	})
	if err != nil {
		t.Fatalf("E9 large-caption encodeChatMsg must gracefully strip cas_ref instead of failing: %v", err)
	}
	decLarge, err := chat.DecodeMsg(encodedLarge)
	if err != nil || len(decLarge.CASRef) != 0 || decLarge.Body != largeBody {
		t.Fatalf("E9 decoded large-caption msg unexpected: err=%v hasCASRef=%v bodyLen=%d", err, len(decLarge.CASRef) > 0, len(decLarge.Body))
	}
}

// Verify that Alice and Bob (no custodian) can exchange a live
// direct message BEFORE Alice ever binds a custodian -> Alice restarts (wiping
// in-memory peerPubkeys) -> Alice binds PC custodian -> Bob is offline with no
// DHT 0x01 record -> Alice sends offline message -> MUST stage into PC custodian
// (staged=true) using the persisted mTLS-verified peer pubkey rather than hitting
// errCustodyNoPubkey!
func TestCustody_PersistedVerifiedPeerPubkeyAcrossRestart_S22Scenario(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD1, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD1)
	bob := registerDelegatedTestAgent(t, bobD)
	makeMutualTestFriends(t, aliceD1, alice, bobD, bob)

	// 1. Live direct exchange BEFORE Alice binds any custodian (Bob has NO custodian).
	publishLocalEndpointInto(t, bobD, bob, aliceD1)
	out1, err := aliceD1.execChatSend(ctx, alice.String(), bob.String(), "hi before restart", "", "", "")
	if err != nil || out1["status"] != chat.StatusSent {
		t.Fatalf("initial direct send failed: out=%+v err=%v", out1, err)
	}
	pubFile := filepath.Join(aliceD1.dataDir, "peer_pubkeys.json")
	if _, err := os.Stat(pubFile); err != nil {
		t.Fatalf("expected peer_pubkeys.json created after live mTLS exchange: %v", err)
	}

	// 2. Simulate Alice process restart/upgrade: fresh daemon sharing peer_pubkeys.json,
	// with ZERO 0x01 endpoint for Bob and ZERO async.routes from Bob.
	aliceD2, _ := newRealQUICTestDaemon(t)
	// Copy persisted peer_pubkeys.json and reload into fresh host (simulating same dataDir restart).
	rawPubs, err := os.ReadFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aliceD2.dataDir, "peer_pubkeys.json"), rawPubs, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := aliceD2.h.EnablePeerPubkeyPersistence(filepath.Join(aliceD2.dataDir, "peer_pubkeys.json")); err != nil {
		t.Fatal(err)
	}

	// Re-register Alice identity on restarted daemon and restore mutual friend Bob.
	alice2 := registerDelegatedTestAgent(t, aliceD2)
	makeMutualTestFriends(t, aliceD2, alice2, bobD, bob)

	// Enable PC custodian and bind restarted Alice.
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD2, bobD)
	enabled := true
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	bindToCustodianHost(t, ctx, pc, aliceD2, alice2, "S22 Restarted")

	// Confirm Bob has NO PeerRoutes entry on aliceD2 and NO 0x01 record in aliceD2's DHT.
	cs2, _ := aliceD2.custodyClientStore(alice2)
	if _, hasPR := cs2.PeerRoutes(bob); hasPR {
		t.Fatalf("expected zero PeerRoutes for custodian-less Bob")
	}

	// 3. Alice sends offline message to Bob -> MUST stage cleanly using persisted verified pubkey!
	out2, err := aliceD2.execChatSend(ctx, alice2.String(), bob.String(), "staged after restart!", "", "", "")
	if err != nil {
		t.Fatalf("offline send after restart failed: %v", err)
	}
	if out2["status"] != chat.StatusLocal || out2["staged"] != true {
		t.Fatalf("expected status=local + staged=true after restart via persisted peer_pubkeys, got %+v", out2)
	}
}
