// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package protocol

import (
	"bytes"
	"testing"
)

func TestCustodyFrameRoundTrip(t *testing.T) {
	_, _, owner := genTestEd25519Identity(t)
	_, _, target := genTestEd25519Identity(t)

	req := CustodyReq{
		Op:       CustodyOpPut,
		BoxOwner: owner[:],
		To:       target[:],
		Payload:  []byte("opaque-ciphertext"),
		TTL:      3600,
		Auth:     &CustodyAuth{Kind: CustodyAuthBearer, Data: []byte("secret-token")},
	}
	var buf bytes.Buffer
	if err := WriteCustodyReqFrame(&buf, req); err != nil {
		t.Fatalf("WriteCustodyReqFrame: %v", err)
	}
	magic := buf.Next(4)
	if string(magic) != MagicCustody {
		t.Fatalf("magic = %q, want %q", string(magic), MagicCustody)
	}
	gotReq, err := ReadCustodyReqBody(&buf)
	if err != nil {
		t.Fatalf("ReadCustodyReqBody: %v", err)
	}
	if gotReq.Ver != CustodyProtoVersion || gotReq.Op != CustodyOpPut || !bytes.Equal(gotReq.Payload, req.Payload) {
		t.Fatalf("unexpected decoded req: %+v", gotReq)
	}
	if gotReq.Auth == nil || gotReq.Auth.Kind != CustodyAuthBearer || !bytes.Equal(gotReq.Auth.Data, []byte("secret-token")) {
		t.Fatalf("unexpected auth: %+v", gotReq.Auth)
	}

	var rbuf bytes.Buffer
	resp := CustodyResp{
		Code:   CustodyOK,
		BoxSeq: 7,
		MsgID:  bytes.Repeat([]byte{0xAB}, 32),
		Stats:  &CustodyBoxStats{Policy: "bearer_or_pow", UsedMsgs: 1, MaxMsgs: 500},
	}
	if err := WriteCustodyRespFrame(&rbuf, resp); err != nil {
		t.Fatalf("WriteCustodyRespFrame: %v", err)
	}
	gotResp, err := ReadCustodyRespFrame(&rbuf)
	if err != nil {
		t.Fatalf("ReadCustodyRespFrame: %v", err)
	}
	if gotResp.Code != CustodyOK || gotResp.BoxSeq != 7 || gotResp.Stats == nil || gotResp.Stats.MaxMsgs != 500 {
		t.Fatalf("unexpected decoded resp: %+v", gotResp)
	}

	// Unknown code normalizes to CustodyDenied.
	if NormalizeCustodyCode(99) != CustodyDenied {
		t.Fatalf("expected unknown custody code to normalize to CustodyDenied")
	}
}

func TestCustodyM1bBlobFrameRoundTripAndCompat(t *testing.T) {
	_, _, owner := genTestEd25519Identity(t)
	blobID := bytes.Repeat([]byte{0x11}, 32)
	rth := bytes.Repeat([]byte{0x22}, 32)
	rt := bytes.Repeat([]byte{0x33}, 32)

	putReq := CustodyReq{
		Op:            CustodyOpBlobPut,
		BoxOwner:      owner[:],
		To:            owner[:],
		TTL:           86400,
		BlobID:        blobID,
		Offset:        65552,
		Length:        131104,
		TotalSize:     196656,
		ReadTokenHash: rth,
	}
	var buf bytes.Buffer
	if err := WriteCustodyReqFrame(&buf, putReq); err != nil {
		t.Fatalf("WriteCustodyReqFrame(BlobPut): %v", err)
	}
	if gotMagic := string(buf.Next(4)); gotMagic != MagicCustody {
		t.Fatalf("magic = %q, want %q", gotMagic, MagicCustody)
	}
	gotPut, err := ReadCustodyReqBody(&buf)
	if err != nil {
		t.Fatalf("ReadCustodyReqBody(BlobPut): %v", err)
	}
	if gotPut.Op != CustodyOpBlobPut || !bytes.Equal(gotPut.BlobID, blobID) ||
		gotPut.Offset != 65552 || gotPut.Length != 131104 || gotPut.TotalSize != 196656 ||
		!bytes.Equal(gotPut.ReadTokenHash, rth) || len(gotPut.ReadToken) != 0 {
		t.Fatalf("unexpected decoded BlobPut req: %+v", gotPut)
	}

	getReq := CustodyReq{
		Op:        CustodyOpBlobGet,
		BoxOwner:  owner[:],
		BlobID:    blobID,
		Offset:    0,
		Length:    0,
		ReadToken: rt,
	}
	buf.Reset()
	if err := WriteCustodyReqFrame(&buf, getReq); err != nil {
		t.Fatalf("WriteCustodyReqFrame(BlobGet): %v", err)
	}
	_ = buf.Next(4)
	gotGet, err := ReadCustodyReqBody(&buf)
	if err != nil {
		t.Fatalf("ReadCustodyReqBody(BlobGet): %v", err)
	}
	if gotGet.Op != CustodyOpBlobGet || !bytes.Equal(gotGet.ReadToken, rt) || len(gotGet.ReadTokenHash) != 0 {
		t.Fatalf("unexpected decoded BlobGet req: %+v", gotGet)
	}

	// Blob CustodyResp + CustodyBoxStats round-trip.
	var rbuf bytes.Buffer
	resp := CustodyResp{
		Code:      CustodyOK,
		Offset:    196656,
		TotalSize: 196656,
		Committed: true,
		ExpiresAt: 1800000000,
		Stats: &CustodyBoxStats{
			Policy:              "bearer_or_pow",
			UsedMsgs:            2,
			MaxMsgs:             500,
			Caps:                3,
			UsedBlobBytes:       1024,
			MaxBlobBytes:        512 << 20,
			MaxBlobSize:         100 << 20,
			MaxBlobTTLSec:       604800,
			MaxInboundBlobBytes: 128 << 20,
			MaxInboundBlobSize:  32 << 20,
		},
	}
	if err := WriteCustodyRespFrame(&rbuf, resp); err != nil {
		t.Fatalf("WriteCustodyRespFrame(M1b): %v", err)
	}
	gotResp, err := ReadCustodyRespFrame(&rbuf)
	if err != nil {
		t.Fatalf("ReadCustodyRespFrame(M1b): %v", err)
	}
	if !gotResp.Committed || gotResp.Offset != 196656 || gotResp.TotalSize != 196656 || gotResp.ExpiresAt != 1800000000 {
		t.Fatalf("unexpected M1b resp: %+v", gotResp)
	}
	if gotResp.Stats == nil || gotResp.Stats.Caps != 3 || gotResp.Stats.MaxBlobSize != 100<<20 || gotResp.Stats.MaxInboundBlobSize != 32<<20 {
		t.Fatalf("unexpected M1b stats: %+v", gotResp.Stats)
	}
}
