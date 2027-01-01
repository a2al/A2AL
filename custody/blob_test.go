// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

func testAddrByte(b byte) a2al.Address {
	var a a2al.Address
	a[0] = 0xa0
	a[19] = b
	return a
}

func TestBlobCrypto_RoundTrip_Bounds_Tamper_AndResume(t *testing.T) {
	sizes := []int64{
		0,
		1,
		1024,
		int64(DefaultBlobChunkSize),
		int64(DefaultBlobChunkSize)*2 + 12345,
	}
	for _, sz := range sizes {
		plain := make([]byte, sz)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}
		objID := sha256.Sum256(plain)
		blobID, key, nonce, _, err := GenerateBlobSecrets()
		if err != nil {
			t.Fatal(err)
		}
		codec, err := NewBlobAEAD(key[:], nonce[:], blobID, sz, DefaultBlobChunkSize)
		if err != nil {
			t.Fatalf("size=%d NewBlobAEAD: %v", sz, err)
		}
		numChunks, encSize, err := CalcBlobLayout(sz, DefaultBlobChunkSize)
		if err != nil {
			t.Fatalf("size=%d CalcBlobLayout: %v", sz, err)
		}
		if sz == 0 && (numChunks != 1 || encSize != BlobTagSize) {
			t.Fatalf("0B layout = (%d, %d), want (1, 16)", numChunks, encSize)
		}

		// Full streaming encrypt.
		var ctBuf bytes.Buffer
		if err := StreamEncryptBlobFromOffset(bytes.NewReader(plain), objID, codec, 0, &ctBuf, nil); err != nil {
			t.Fatalf("size=%d StreamEncrypt(0): %v", sz, err)
		}
		if int64(ctBuf.Len()) != encSize {
			t.Fatalf("size=%d ct len = %d, want %d", sz, ctBuf.Len(), encSize)
		}

		// Mid-chunk arbitrary byte-offset resume must yield byte-identical ciphertext suffix.
		if encSize > 10 {
			for _, off := range []int64{1, encSize / 2, encSize - 5} {
				var tail bytes.Buffer
				if err := StreamEncryptBlobFromOffset(bytes.NewReader(plain), objID, codec, off, &tail, nil); err != nil {
					t.Fatalf("size=%d StreamEncrypt(%d): %v", sz, off, err)
				}
				if !bytes.Equal(tail.Bytes(), ctBuf.Bytes()[off:]) {
					t.Fatalf("size=%d off=%d resumed ciphertext diverged", sz, off)
				}
			}
		}

		// Streaming decrypt from chunk 0.
		var decBuf bytes.Buffer
		if err := StreamDecryptBlobFromChunk(bytes.NewReader(ctBuf.Bytes()), codec, 0, &decBuf, nil); err != nil {
			t.Fatalf("size=%d StreamDecrypt(0): %v", sz, err)
		}
		if !bytes.Equal(decBuf.Bytes(), plain) {
			t.Fatalf("size=%d decrypted plaintext mismatch", sz)
		}

		// Chunk-aligned resume decrypt from chunk 1 for multi-chunk blobs.
		if numChunks >= 2 {
			encOff1 := BlobChunkEncOffset(1, DefaultBlobChunkSize)
			var tailDec bytes.Buffer
			if err := StreamDecryptBlobFromChunk(bytes.NewReader(ctBuf.Bytes()[encOff1:]), codec, 1, &tailDec, nil); err != nil {
				t.Fatalf("size=%d StreamDecrypt(chunk=1): %v", sz, err)
			}
			if !bytes.Equal(tailDec.Bytes(), plain[DefaultBlobChunkSize:]) {
				t.Fatalf("size=%d resumed chunk 1 plaintext mismatch", sz)
			}
		}
	}

	// Tamper / reorder / cross-blob_id swap / truncate MUST fail authentication.
	plain := make([]byte, int(DefaultBlobChunkSize)*2+100)
	_, _ = rand.Read(plain)
	objID := sha256.Sum256(plain)
	blobID, key, nonce, _, _ := GenerateBlobSecrets()
	codec, _ := NewBlobAEAD(key[:], nonce[:], blobID, int64(len(plain)), DefaultBlobChunkSize)
	var ct bytes.Buffer
	if err := StreamEncryptBlobFromOffset(bytes.NewReader(plain), objID, codec, 0, &ct, nil); err != nil {
		t.Fatal(err)
	}
	raw := ct.Bytes()

	// 1. Bit flip in ciphertext.
	flipped := append([]byte(nil), raw...)
	flipped[50] ^= 0x01
	if err := StreamDecryptBlobFromChunk(bytes.NewReader(flipped), codec, 0, &bytes.Buffer{}, nil); !errors.Is(err, ErrBlobDecrypt) {
		t.Fatalf("expected ErrBlobDecrypt on bitflip, got %v", err)
	}

	// 2. Reorder chunk 0 and chunk 1.
	chunkSpan := int(DefaultBlobChunkSize) + BlobTagSize
	swapped := make([]byte, len(raw))
	copy(swapped[0:chunkSpan], raw[chunkSpan:2*chunkSpan])
	copy(swapped[chunkSpan:2*chunkSpan], raw[0:chunkSpan])
	copy(swapped[2*chunkSpan:], raw[2*chunkSpan:])
	if err := StreamDecryptBlobFromChunk(bytes.NewReader(swapped), codec, 0, &bytes.Buffer{}, nil); !errors.Is(err, ErrBlobDecrypt) {
		t.Fatalf("expected ErrBlobDecrypt on chunk reorder, got %v", err)
	}

	// 3. Cross-blob_id swap (same key/nonce, different blob_id).
	otherBlobID := blobID
	otherBlobID[0] ^= 0xFF
	otherCodec, _ := NewBlobAEAD(key[:], nonce[:], otherBlobID, int64(len(plain)), DefaultBlobChunkSize)
	if err := StreamDecryptBlobFromChunk(bytes.NewReader(raw), otherCodec, 0, &bytes.Buffer{}, nil); !errors.Is(err, ErrBlobDecrypt) {
		t.Fatalf("expected ErrBlobDecrypt on blob_id mismatch, got %v", err)
	}

	// 4. Truncation (drop final chunk and lie about plainSize == 2*chunkSize so is_final bit differs).
	truncCodec, _ := NewBlobAEAD(key[:], nonce[:], blobID, int64(DefaultBlobChunkSize)*2, DefaultBlobChunkSize)
	if err := StreamDecryptBlobFromChunk(bytes.NewReader(raw[:2*chunkSpan]), truncCodec, 0, &bytes.Buffer{}, nil); !errors.Is(err, ErrBlobDecrypt) {
		t.Fatalf("expected ErrBlobDecrypt on truncated blob (is_final AAD mismatch), got %v", err)
	}

	// 5. Source file modified before final chunk -> ErrSourceModified BEFORE writing final chunk.
	tamperedPlain := append([]byte(nil), plain...)
	tamperedPlain[len(tamperedPlain)-1] ^= 0x55
	var partialOut bytes.Buffer
	err := StreamEncryptBlobFromOffset(bytes.NewReader(tamperedPlain), objID, codec, 0, &partialOut, nil)
	if !errors.Is(err, ErrSourceModified) {
		t.Fatalf("expected ErrSourceModified, got %v", err)
	}
	if int64(partialOut.Len()) >= int64(len(raw)) {
		t.Fatalf("final chunk must NOT be written when source file hash mismatches (wrote %d/%d)", partialOut.Len(), len(raw))
	}

	// 6. CalcBlobLayout bounds & uint32 overflow rejection.
	if _, _, err := CalcBlobLayout(100, MinBlobChunkSize-1); !errors.Is(err, ErrBadBlobRef) {
		t.Fatalf("expected ErrBadBlobRef for chunk_size < 16KiB, got %v", err)
	}
	if _, _, err := CalcBlobLayout(100, MaxBlobChunkSize+1); !errors.Is(err, ErrBadBlobRef) {
		t.Fatalf("expected ErrBadBlobRef for chunk_size > 1MiB, got %v", err)
	}
	hugePlain := int64(math.MaxUint32)*int64(MinBlobChunkSize) + int64(MinBlobChunkSize)
	if _, _, err := CalcBlobLayout(hugePlain, MinBlobChunkSize); !errors.Is(err, ErrBadBlobRef) {
		t.Fatalf("expected ErrBadBlobRef for num_chunks > MaxUint32, got %v", err)
	}

	// 7. Unknown URI scheme (e.g. https://) preserved in ValidateEncryptedCASRef.
	ref := EncryptedCASRef{
		Ver:      1,
		ObjectID: hex.EncodeToString(objID[:]),
		Enc: BlobEncMeta{
			Alg:       BlobAlgAES256GCMChunkedV1,
			ChunkSize: DefaultBlobChunkSize,
			Key:       base64.RawURLEncoding.EncodeToString(key[:]),
			Nonce:     base64.RawURLEncoding.EncodeToString(nonce[:]),
			PlainSize: int64(len(plain)),
			EncSize:   int64(len(raw)),
		},
		Sources: []BlobSource{
			{URI: "https://storage.example.com/blobs/abc", BlobID: hex.EncodeToString(blobID[:])},
		},
	}
	vr, err := ValidateEncryptedCASRef(ref, hex.EncodeToString(objID[:]))
	if err != nil {
		t.Fatalf("ValidateEncryptedCASRef(https://) failed: %v", err)
	}
	if len(vr.Sources) != 1 || vr.Sources[0].IsA2AL {
		t.Fatalf("expected non-a2al source preserved cleanly: %+v", vr.Sources)
	}
}

func TestHostStoreBlobs_Admission_Mutex_Quotas_AndDropTokenRotation(t *testing.T) {
	dir := t.TempDir()
	hs, err := OpenHostStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	hs.SetNow(func() time.Time { return now })

	enabled := true
	maxBlob := int64(1000)
	maxBlobSz := int64(500)
	maxInTotal := int64(600)
	maxInSize := int64(300)
	maxInSender := int64(400)
	if _, err := hs.UpdateConfig(HostConfigPatch{
		Enabled:                         &enabled,
		DefaultMaxBlobBytes:             &maxBlob,
		DefaultMaxBlobSize:              &maxBlobSz,
		DefaultMaxInboundBlobBytes:      &maxInTotal,
		DefaultMaxInboundBlobSize:       &maxInSize,
		DefaultMaxInboundPerSenderBytes: &maxInSender,
	}); err != nil {
		t.Fatal(err)
	}

	hostAID := testAddrByte(0x01)
	owner := testAddrByte(0x02)
	friendA := testAddrByte(0x03)
	friendB := testAddrByte(0x04)
	stranger := testAddrByte(0x05)

	vRec, _, err := hs.CreateVoucher(FormatCustodianURI(hostAID), VoucherCreateReq{Label: "Owner"})
	if err != nil {
		t.Fatal(err)
	}
	stats, code := hs.Bind(owner, vRec.Token)
	if code != protocol.CustodyOK || (stats.Caps&RouteCapBlob) == 0 || len(stats.DropToken) != 16 {
		t.Fatalf("Bind failed or missing RouteCapBlob: code=%d stats=%+v", code, stats)
	}
	bearerAuth := &protocol.CustodyAuth{Kind: protocol.CustodyAuthBearer, Data: stats.DropToken}

	// Pure peek check: no blobs/ directory created yet.
	_ = hs.ListClients()
	_, _ = hs.Status(owner)
	if _, err := os.Stat(filepath.Join(dir, "blobs")); !os.IsNotExist(err) {
		t.Fatalf("blobs/ dir must not exist before any blob write")
	}

	mkPut := func(caller, to a2al.Address, idByte byte, sz int64, auth *protocol.CustodyAuth) (protocol.CustodyReq, []byte) {
		var bid [32]byte
		bid[0] = idByte
		var rt [32]byte
		rt[0] = idByte ^ 0xAA
		rth := HashReadToken(rt[:])
		var toBytes []byte
		if to != (a2al.Address{}) {
			toBytes = to[:]
		}
		return protocol.CustodyReq{
			Op:            protocol.CustodyOpBlobPut,
			BoxOwner:      owner[:],
			To:            toBytes,
			Auth:          auth,
			BlobID:        bid[:],
			Offset:        0,
			Length:        sz,
			TotalSize:     sz,
			ReadTokenHash: rth[:],
		}, rt[:]
	}

	commitBlob := func(caller a2al.Address, req protocol.CustodyReq) uint8 {
		sess, ack := hs.BeginBlobPut(owner, caller, req)
		if ack.Code != protocol.CustodyOK || sess == nil {
			return ack.Code
		}
		if _, err := sess.File().Write(bytes.Repeat([]byte{0x42}, int(req.Length))); err != nil {
			t.Fatal(err)
		}
		fin := sess.Finish()
		return fin.Code
	}

	// 1. Wire rejections: Length==0, ReadToken on Put, PoW on inbound BlobPut, To!=owner on inbound.
	badLenReq, _ := mkPut(owner, friendA, 1, 100, nil)
	badLenReq.Length = 0
	if sess, ack := hs.BeginBlobPut(owner, owner, badLenReq); sess != nil || ack.Code != protocol.CustodyDenied {
		t.Fatalf("Length==0 must be CustodyDenied, got %d", ack.Code)
	}
	badRTReq, rt1 := mkPut(owner, friendA, 1, 100, nil)
	badRTReq.ReadToken = rt1
	if sess, ack := hs.BeginBlobPut(owner, owner, badRTReq); sess != nil || ack.Code != protocol.CustodyDenied {
		t.Fatalf("ReadToken on BlobPut must be CustodyDenied, got %d", ack.Code)
	}
	powReq, _ := mkPut(friendA, owner, 2, 100, &protocol.CustodyAuth{Kind: protocol.CustodyAuthPow, Data: []byte("fake")})
	if sess, ack := hs.BeginBlobPut(owner, friendA, powReq); sess != nil || ack.Code != protocol.CustodyDenied {
		t.Fatalf("PoW on BlobPut must be CustodyDenied (never PowRequired), got %d", ack.Code)
	}
	badToReq, _ := mkPut(friendA, friendB, 2, 100, bearerAuth)
	if sess, ack := hs.BeginBlobPut(owner, friendA, badToReq); sess != nil || ack.Code != protocol.CustodyDenied {
		t.Fatalf("Friend To!=boxOwner must be CustodyDenied, got %d", ack.Code)
	}

	// 2. Per-(box_owner, blob_id) write mutex + uncommitted .part invisible to BlobGet.
	req1, rtBlob1 := mkPut(owner, friendA, 0x10, 400, nil)
	sess1, ack1 := hs.BeginBlobPut(owner, owner, req1)
	if ack1.Code != protocol.CustodyOK || sess1 == nil {
		t.Fatalf("BeginBlobPut(1) failed: %+v", ack1)
	}
	// Concurrent second Put on same blob_id MUST return CustodyDenied.
	if sessDup, ackDup := hs.BeginBlobPut(owner, owner, req1); sessDup != nil || ackDup.Code != protocol.CustodyDenied {
		t.Fatalf("concurrent BlobPut must be CustodyDenied, got %d", ackDup.Code)
	}
	// Uncommitted .part MUST return identical CustodyDenied on BlobGet (zero existence oracle).
	if hdl, gcode := hs.OpenBlobGet(owner, friendA, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobGet, BoxOwner: owner[:], BlobID: req1.BlobID, ReadToken: rtBlob1,
	}); hdl != nil || gcode != protocol.CustodyDenied {
		t.Fatalf("BlobGet on uncommitted .part must return CustodyDenied, got %d", gcode)
	}
	// Partial write (150B) -> Interrupt -> BlobStat reports offset=150 -> resume remaining 250B -> commit!
	_, _ = sess1.File().Write(bytes.Repeat([]byte{0x11}, 150))
	sess1.Interrupt()

	statResp := hs.BlobStat(owner, owner, protocol.CustodyReq{Op: protocol.CustodyOpBlobStat, BoxOwner: owner[:], BlobID: req1.BlobID})
	if statResp.Code != protocol.CustodyOK || statResp.Committed || statResp.Offset != 150 || statResp.TotalSize != 400 {
		t.Fatalf("unexpected BlobStat after Interrupt: %+v", statResp)
	}
	resumeReq := req1
	resumeReq.Offset = 150
	resumeReq.Length = 250
	sess1b, ack1b := hs.BeginBlobPut(owner, owner, resumeReq)
	if ack1b.Code != protocol.CustodyOK || sess1b == nil {
		t.Fatalf("resume BeginBlobPut failed: %+v", ack1b)
	}
	_, _ = sess1b.File().Write(bytes.Repeat([]byte{0x22}, 250))
	fin1 := sess1b.Finish()
	if fin1.Code != protocol.CustodyOK || !fin1.Committed || fin1.Offset != 400 {
		t.Fatalf("resume Finish failed: %+v", fin1)
	}

	// Duplicate Put after commit: same caller -> CustodyDuplicate; different caller -> CustodyDenied.
	if s2, a2 := hs.BeginBlobPut(owner, owner, req1); s2 != nil || a2.Code != protocol.CustodyDuplicate {
		t.Fatalf("duplicate Put by owner must return CustodyDuplicate, got %d", a2.Code)
	}

	// BlobGet checks: To=friendA allows friendA and owner, denies friendB/stranger; wrong ReadToken denies; ReadTokenHash on Get denies.
	if hdl, c := hs.OpenBlobGet(owner, friendA, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobGet, BoxOwner: owner[:], BlobID: req1.BlobID, ReadToken: rtBlob1,
	}); c != protocol.CustodyOK || hdl == nil {
		t.Fatalf("friendA BlobGet failed: %d", c)
	} else {
		_ = hdl.File.Close()
	}
	if hdl, c := hs.OpenBlobGet(owner, friendB, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobGet, BoxOwner: owner[:], BlobID: req1.BlobID, ReadToken: rtBlob1,
	}); c != protocol.CustodyDenied || hdl != nil {
		t.Fatalf("friendB must be denied To=friendA blob, got %d", c)
	}
	if hdl, c := hs.OpenBlobGet(owner, friendA, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobGet, BoxOwner: owner[:], BlobID: req1.BlobID, ReadToken: rtBlob1, ReadTokenHash: req1.ReadTokenHash,
	}); c != protocol.CustodyDenied || hdl != nil {
		t.Fatalf("BlobGet with ReadTokenHash must be denied, got %d", c)
	}

	// 3. Owner FIFO eviction (owner cap=1000; currently 400). Add 400 (blob 0x11) then 400 (blob 0x12) -> evicts 0x10!
	now = now.Add(10 * time.Second)
	req2, _ := mkPut(owner, a2al.Address{}, 0x11, 400, nil)
	if c := commitBlob(owner, req2); c != protocol.CustodyOK {
		t.Fatalf("owner blob 2 failed: %d", c)
	}
	now = now.Add(10 * time.Second)
	req3, _ := mkPut(owner, a2al.Address{}, 0x12, 400, nil)
	if c := commitBlob(owner, req3); c != protocol.CustodyOK {
		t.Fatalf("owner blob 3 failed (should FIFO evict blob 1): %d", c)
	}
	if hdl, c := hs.OpenBlobGet(owner, friendA, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobGet, BoxOwner: owner[:], BlobID: req1.BlobID, ReadToken: rtBlob1,
	}); c != protocol.CustodyDenied || hdl != nil {
		t.Fatalf("evicted blob 1 must no longer be readable, got %d", c)
	}

	// 4. Isolated inbound friend pool (total=600, per-sender=400, single=300):
	// Friend B stores 300B, Friend A stores 250B (total=550).
	now = now.Add(10 * time.Second)
	inB1, rtB1 := mkPut(friendB, owner, 0x20, 300, bearerAuth)
	if c := commitBlob(friendB, inB1); c != protocol.CustodyOK {
		t.Fatalf("friendB inbound 1 failed: %d", c)
	}
	now = now.Add(10 * time.Second)
	inA1, rtA1 := mkPut(friendA, owner, 0x21, 250, bearerAuth)
	if c := commitBlob(friendA, inA1); c != protocol.CustodyOK {
		t.Fatalf("friendA inbound 1 failed: %d", c)
	}
	// Friend A tries to store 280B -> total would be 300+250+280=830 > 600,
	// so Friend A's own oldest blob (inA1=250) is FIFO evicted -> 300+280=580 <= 600! Friend B untouched!
	now = now.Add(10 * time.Second)
	inA2, _ := mkPut(friendA, owner, 0x22, 280, bearerAuth)
	if c := commitBlob(friendA, inA2); c != protocol.CustodyOK {
		t.Fatalf("friendA inbound 2 failed (should evict friendA's own blob 1): %d", c)
	}
	// Verify Friend A's first blob evicted, Friend B's blob still readable by owner, AND owner blobs untouched!
	if hdl, c := hs.OpenBlobGet(owner, owner, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobGet, BoxOwner: owner[:], BlobID: inA1.BlobID, ReadToken: rtA1,
	}); c != protocol.CustodyDenied || hdl != nil {
		t.Fatalf("friendA's evicted blob should be gone")
	}
	if hdl, c := hs.OpenBlobGet(owner, owner, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobGet, BoxOwner: owner[:], BlobID: inB1.BlobID, ReadToken: rtB1,
	}); c != protocol.CustodyOK || hdl == nil {
		t.Fatalf("friendB's blob MUST NOT be evicted by friendA, got %d", c)
	} else {
		_ = hdl.File.Close()
	}
	// Stranger tries 100B: total 300+280+100=680 > 600, stranger has 0 blobs to evict -> CustodyQuotaFull (NEVER evicts A or B!).
	inStr, _ := mkPut(stranger, owner, 0x23, 100, bearerAuth)
	if c := commitBlob(stranger, inStr); c != protocol.CustodyQuotaFull {
		t.Fatalf("stranger must get CustodyQuotaFull without evicting A/B, got %d", c)
	}

	// 5. Mid-stream DropToken rotation -> Finish() MUST re-verify, reject CustodyDenied, and delete .part!
	inRot, _ := mkPut(friendB, owner, 0x30, 100, bearerAuth)
	// First delete inA2 so pool has room.
	if c := hs.BlobDel(owner, owner, inA2.BlobID); c != protocol.CustodyOK {
		t.Fatalf("owner BlobDel failed: %d", c)
	}
	sessRot, ackRot := hs.BeginBlobPut(owner, friendB, inRot)
	if ackRot.Code != protocol.CustodyOK || sessRot == nil {
		t.Fatalf("BeginBlobPut before token rotation failed: %+v", ackRot)
	}
	_, _ = sessRot.File().Write(bytes.Repeat([]byte{0x99}, 100))
	if _, err := hs.RotateDropToken(owner); err != nil {
		t.Fatal(err)
	}
	finRot := sessRot.Finish()
	if finRot.Code != protocol.CustodyDenied {
		t.Fatalf("Finish after DropToken rotation must return CustodyDenied, got %d", finRot.Code)
	}
	ownerHex := hex.EncodeToString(owner[:])
	partPath := filepath.Join(dir, "blobs", ownerHex, hex.EncodeToString(inRot.BlobID)+".part")
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatalf(".part must be deleted on mid-stream DropToken rotation")
	}
	// Subsequent BlobStat with old bearer must immediately return CustodyDenied.
	if st := hs.BlobStat(owner, friendB, protocol.CustodyReq{
		Op: protocol.CustodyOpBlobStat, BoxOwner: owner[:], BlobID: inRot.BlobID, Auth: bearerAuth,
	}); st.Code != protocol.CustodyDenied {
		t.Fatalf("BlobStat with rotated bearer must return CustodyDenied, got %d", st.Code)
	}

	// 6. Mid-stream BlobDel and Unbind during active BlobPutSession leave zero orphan .blob/.part on disk (Windows-safe).
	delReq, _ := mkPut(owner, friendA, 0x31, 120, nil)
	sessDel, ackDel := hs.BeginBlobPut(owner, owner, delReq)
	if ackDel.Code != protocol.CustodyOK || sessDel == nil {
		t.Fatalf("BeginBlobPut before BlobDel failed: %+v", ackDel)
	}
	_, _ = sessDel.File().Write(bytes.Repeat([]byte{0x77}, 120))
	if c := hs.BlobDel(owner, owner, delReq.BlobID); c != protocol.CustodyOK {
		t.Fatalf("BlobDel during active put failed: %d", c)
	}
	if finDel := sessDel.Finish(); finDel.Code != protocol.CustodyDenied {
		t.Fatalf("Finish after mid-stream BlobDel must return CustodyDenied, got %d", finDel.Code)
	}
	delHex := hex.EncodeToString(delReq.BlobID)
	if _, err := os.Stat(filepath.Join(dir, "blobs", ownerHex, delHex+".blob")); !os.IsNotExist(err) {
		t.Fatalf("mid-stream BlobDel must never leave orphan .blob")
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs", ownerHex, delHex+".part")); !os.IsNotExist(err) {
		t.Fatalf("mid-stream BlobDel must never leave orphan .part after Finish closes handle")
	}

	unbindReq, _ := mkPut(owner, friendA, 0x32, 120, nil)
	sessUnb, ackUnb := hs.BeginBlobPut(owner, owner, unbindReq)
	if ackUnb.Code != protocol.CustodyOK || sessUnb == nil {
		t.Fatalf("BeginBlobPut before Unbind failed: %+v", ackUnb)
	}
	_, _ = sessUnb.File().Write(bytes.Repeat([]byte{0x88}, 120))
	if c := hs.Unbind(owner); c != protocol.CustodyOK {
		t.Fatalf("Unbind during active put failed: %d", c)
	}
	if finUnb := sessUnb.Finish(); finUnb.Code != protocol.CustodyDenied {
		t.Fatalf("Finish after mid-stream Unbind must return CustodyDenied, got %d", finUnb.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs", ownerHex)); !os.IsNotExist(err) {
		t.Fatalf("owner blobs dir must be cleaned after Finish closes handle following Unbind")
	}
}

func TestClientStore_InboundAndOutboundBlobRefs(t *testing.T) {
	dir := t.TempDir()
	cs, err := OpenClientStore(filepath.Join(dir, "custody.json"))
	if err != nil {
		t.Fatal(err)
	}
	objHex := hex.EncodeToString(bytes.Repeat([]byte{0xAB}, 32))
	cust1 := testAddrByte(0x11)
	cust2 := testAddrByte(0x12)
	owner := testAddrByte(0x13)
	bob := testAddrByte(0x14)
	carol := testAddrByte(0x15)

	mkRef := func(cust a2al.Address, keyByte, blobByte byte) EncryptedCASRef {
		key := bytes.Repeat([]byte{keyByte}, BlobKeySize)
		nonce := bytes.Repeat([]byte{keyByte}, BlobBaseNonceSize)
		bid := bytes.Repeat([]byte{blobByte}, BlobIDSize)
		rt := bytes.Repeat([]byte{blobByte}, BlobReadTokenSize)
		_, encSz, _ := CalcBlobLayout(100, DefaultBlobChunkSize)
		return EncryptedCASRef{
			Ver:      1,
			ObjectID: objHex,
			Enc: BlobEncMeta{
				Alg:       BlobAlgAES256GCMChunkedV1,
				ChunkSize: DefaultBlobChunkSize,
				Key:       base64.RawURLEncoding.EncodeToString(key),
				Nonce:     base64.RawURLEncoding.EncodeToString(nonce),
				PlainSize: 100,
				EncSize:   encSz,
			},
			Sources: []BlobSource{{
				URI:       FormatCustodianURI(cust),
				BoxOwner:  owner.String(),
				BlobID:    hex.EncodeToString(bid),
				ReadToken: base64.RawURLEncoding.EncodeToString(rt),
			}},
		}
	}

	// Same (Key, Nonce) merges distinct Sources without duplicate.
	if err := cs.UpsertInboundBlobRef(objHex, mkRef(cust1, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if err := cs.UpsertInboundBlobRef(objHex, mkRef(cust2, 1, 2)); err != nil {
		t.Fatal(err)
	}
	refs := cs.AllBlobRefsForObject(objHex)
	if len(refs) != 1 || len(refs[0].Sources) != 2 {
		t.Fatalf("expected merged sources=2 on same key, got %+v", refs)
	}

	// Distinct keys append and cap at MaxInboundRefsPerObject (4).
	for k := byte(2); k <= 6; k++ {
		if err := cs.UpsertInboundBlobRef(objHex, mkRef(cust1, k, k)); err != nil {
			t.Fatal(err)
		}
	}
	refs = cs.AllBlobRefsForObject(objHex)
	if len(refs) != MaxInboundRefsPerObject {
		t.Fatalf("expected cap=%d, got %d", MaxInboundRefsPerObject, len(refs))
	}

	// Outbound isolation per (scopePeer, objectID): Bob vs Carol vs "" (group/share).
	rBob := mkRef(cust1, 0xA1, 0xB1)
	rCarol := mkRef(cust1, 0xA2, 0xB2)
	rGroup := mkRef(cust1, 0xA3, 0xB3)
	if err := cs.PutOutboundBlobRef(bob.String(), objHex, rBob); err != nil {
		t.Fatal(err)
	}
	if err := cs.PutOutboundBlobRef(carol.String(), objHex, rCarol); err != nil {
		t.Fatal(err)
	}
	if err := cs.PutOutboundBlobRef("", objHex, rGroup); err != nil {
		t.Fatal(err)
	}
	gotBob, ok := cs.GetOutboundBlobRef(bob.String(), objHex)
	if !ok || gotBob.Sources[0].BlobID != rBob.Sources[0].BlobID {
		t.Fatalf("bob outbound ref mismatch: %+v", gotBob)
	}
	gotCarol, ok := cs.GetOutboundBlobRef(carol.String(), objHex)
	if !ok || gotCarol.Sources[0].BlobID != rCarol.Sources[0].BlobID {
		t.Fatalf("carol outbound ref mismatch: %+v", gotCarol)
	}
	gotGroup, ok := cs.GetOutboundBlobRef("", objHex)
	if !ok || gotGroup.Sources[0].BlobID != rGroup.Sources[0].BlobID {
		t.Fatalf("group outbound ref mismatch: %+v", gotGroup)
	}
}
