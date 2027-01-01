// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package protocol

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
)

// MagicCustody identifies a QUIC stream carrying blind custody box RPCs (a2cb).
const MagicCustody = "a2cb"

const (
	// CustodyProtoVersion is the current a2cb request/response frame version.
	CustodyProtoVersion uint8 = 1
	// MaxCustodyFrameBytes caps a single a2cb CBOR request or response frame (512 KiB).
	MaxCustodyFrameBytes = 512 << 10
	// CustodyMaxFetchLimit caps items returned in a single Fetch response.
	CustodyMaxFetchLimit uint16 = 100
	// CustodyPurposePut is the PoW purpose string for unauthenticated inbound custody Put.
	CustodyPurposePut = "custody.put"
)

// Custody operations carried inside CustodyReq.Op.
const (
	CustodyOpBind     uint8 = 1  // Owner redeems a pairing voucher to activate a box
	CustodyOpPut      uint8 = 2  // Store one opaque sealed envelope (drop or stage)
	CustodyOpFetch    uint8 = 3  // Cursor-based fetch of items addressed to mTLS caller
	CustodyOpAck      uint8 = 4  // Explicitly acknowledge items addressed to mTLS caller
	CustodyOpStatus   uint8 = 5  // Owner-only box usage & quota snapshot
	CustodyOpUnbind   uint8 = 6  // Owner-only box deletion / unbinding
	CustodyOpBlobPut  uint8 = 7  // Resumable streaming upload of encrypted CAS blob
	CustodyOpBlobGet  uint8 = 8  // Resumable streaming range fetch of committed blob
	CustodyOpBlobStat uint8 = 9  // Query upload .part offset or committed state
	CustodyOpBlobDel  uint8 = 10 // Owner-only explicit deletion of a stored blob
)

// Closed custody result codes. Unknown codes normalize to CustodyDenied.
const (
	CustodyOK           uint8 = 1
	CustodyDuplicate    uint8 = 2
	CustodyPowRequired  uint8 = 3
	CustodyAuthRequired uint8 = 4
	CustodyQuotaFull    uint8 = 5
	CustodyTooLarge     uint8 = 6
	CustodyDenied       uint8 = 7
)

// Custody authentication kinds carried inside CustodyAuth.Kind.
const (
	CustodyAuthNone       = ""
	CustodyAuthVoucher    = "voucher"
	CustodyAuthBearer     = "bearer"
	CustodyAuthPow        = "pow"
	CustodyAuthDropTicket = "drop_ticket" // Reserved for stateless public multi-tenant tickets
)

// NormalizeCustodyCode maps unknown wire codes to CustodyDenied.
func NormalizeCustodyCode(code uint8) uint8 {
	switch code {
	case CustodyOK, CustodyDuplicate, CustodyPowRequired, CustodyAuthRequired, CustodyQuotaFull, CustodyTooLarge, CustodyDenied:
		return code
	default:
		return CustodyDenied
	}
}

// CustodyAuth carries an extensible admission credential for CustodyOpBind / CustodyOpPut.
type CustodyAuth struct {
	Kind string `cbor:"1,keyasint"`
	Data []byte `cbor:"2,keyasint,omitempty"`
}

// CustodyReq is one a2cb RPC request frame.
type CustodyReq struct {
	Ver           uint8        `cbor:"1,keyasint"`
	Op            uint8        `cbor:"2,keyasint"`
	BoxOwner      []byte       `cbor:"3,keyasint"`
	To            []byte       `cbor:"4,keyasint,omitempty"`
	Payload       []byte       `cbor:"5,keyasint,omitempty"`
	TTL           uint32       `cbor:"6,keyasint,omitempty"`
	Auth          *CustodyAuth `cbor:"7,keyasint,omitempty"`
	AfterSeq      uint64       `cbor:"8,keyasint,omitempty"`
	Limit         uint16       `cbor:"9,keyasint,omitempty"`
	UpToSeq       uint64       `cbor:"10,keyasint,omitempty"`
	AckIDs        [][]byte     `cbor:"11,keyasint,omitempty"`
	BlobID        []byte       `cbor:"12,keyasint,omitempty"`
	Offset        int64        `cbor:"13,keyasint,omitempty"`
	Length        int64        `cbor:"14,keyasint,omitempty"`
	TotalSize     int64        `cbor:"15,keyasint,omitempty"`
	ReadTokenHash []byte       `cbor:"16,keyasint,omitempty"`
	ReadToken     []byte       `cbor:"17,keyasint,omitempty"`
}

// CustodyItem is one stored opaque item returned by CustodyOpFetch.
type CustodyItem struct {
	BoxSeq    uint64 `cbor:"1,keyasint"`
	MsgID     []byte `cbor:"2,keyasint"`
	From      []byte `cbor:"3,keyasint"`
	CreatedAt int64  `cbor:"4,keyasint"`
	ExpiresAt int64  `cbor:"5,keyasint"`
	Payload   []byte `cbor:"6,keyasint"`
}

// CustodyBoxStats reports quota, usage, and optional newly-issued bearer drop token.
type CustodyBoxStats struct {
	Policy              string `cbor:"1,keyasint,omitempty"`
	UsedMsgs            int    `cbor:"2,keyasint"`
	MaxMsgs             int    `cbor:"3,keyasint"`
	UsedBytes           int64  `cbor:"4,keyasint"`
	MaxBytes            int64  `cbor:"5,keyasint"`
	MaxTTLSec           uint32 `cbor:"6,keyasint"`
	DropToken           []byte `cbor:"7,keyasint,omitempty"`
	Label               string `cbor:"8,keyasint,omitempty"`
	Caps                uint32 `cbor:"9,keyasint,omitempty"`
	UsedBlobBytes       int64  `cbor:"10,keyasint,omitempty"`
	MaxBlobBytes        int64  `cbor:"11,keyasint,omitempty"`
	MaxBlobSize         int64  `cbor:"12,keyasint,omitempty"`
	MaxBlobTTLSec       uint32 `cbor:"13,keyasint,omitempty"`
	MaxInboundBlobBytes int64  `cbor:"14,keyasint,omitempty"`
	MaxInboundBlobSize  int64  `cbor:"15,keyasint,omitempty"`
}

// CustodyResp is one a2cb RPC response frame.
type CustodyResp struct {
	Ver            uint8            `cbor:"1,keyasint"`
	Code           uint8            `cbor:"2,keyasint"`
	Extra          []byte           `cbor:"3,keyasint,omitempty"`
	BoxSeq         uint64           `cbor:"4,keyasint,omitempty"`
	MsgID          []byte           `cbor:"5,keyasint,omitempty"`
	Items          []CustodyItem    `cbor:"6,keyasint,omitempty"`
	HasMore        bool             `cbor:"7,keyasint,omitempty"`
	Stats          *CustodyBoxStats `cbor:"8,keyasint,omitempty"`
	AckedOutboxIDs [][]byte         `cbor:"9,keyasint,omitempty"`
	Offset         int64            `cbor:"10,keyasint,omitempty"`
	TotalSize      int64            `cbor:"11,keyasint,omitempty"`
	Committed      bool             `cbor:"12,keyasint,omitempty"`
	ExpiresAt      int64            `cbor:"13,keyasint,omitempty"`
}

// WriteCustodyReqFrame writes the 4-byte "a2cb" magic followed by a length-prefixed CBOR CustodyReq.
func WriteCustodyReqFrame(w io.Writer, req CustodyReq) error {
	if req.Ver == 0 {
		req.Ver = CustodyProtoVersion
	}
	b, err := cbor.Marshal(req)
	if err != nil {
		return err
	}
	if len(b) > MaxCustodyFrameBytes {
		return fmt.Errorf("custody: request too large (%d bytes)", len(b))
	}
	if _, err := io.WriteString(w, MagicCustody); err != nil {
		return err
	}
	return writeLengthPrefixedFrame(w, b)
}

// ReadCustodyReqBody reads a length-prefixed CBOR CustodyReq after the 4-byte magic has been consumed.
func ReadCustodyReqBody(r io.Reader) (CustodyReq, error) {
	b, err := readLengthPrefixedFrame(r, MaxCustodyFrameBytes)
	if err != nil {
		return CustodyReq{}, fmt.Errorf("custody: read req: %w", err)
	}
	var req CustodyReq
	if err := cbor.Unmarshal(b, &req); err != nil {
		return CustodyReq{}, fmt.Errorf("custody: decode req: %w", err)
	}
	return req, nil
}

// WriteCustodyRespFrame writes a length-prefixed CBOR CustodyResp.
func WriteCustodyRespFrame(w io.Writer, resp CustodyResp) error {
	if resp.Ver == 0 {
		resp.Ver = CustodyProtoVersion
	}
	resp.Code = NormalizeCustodyCode(resp.Code)
	b, err := cbor.Marshal(resp)
	if err != nil {
		return err
	}
	if len(b) > MaxCustodyFrameBytes {
		return fmt.Errorf("custody: response too large (%d bytes)", len(b))
	}
	return writeLengthPrefixedFrame(w, b)
}

// ReadCustodyRespFrame reads a length-prefixed CBOR CustodyResp.
func ReadCustodyRespFrame(r io.Reader) (CustodyResp, error) {
	b, err := readLengthPrefixedFrame(r, MaxCustodyFrameBytes)
	if err != nil {
		return CustodyResp{}, fmt.Errorf("custody: read resp: %w", err)
	}
	var resp CustodyResp
	if err := cbor.Unmarshal(b, &resp); err != nil {
		return CustodyResp{}, fmt.Errorf("custody: decode resp: %w", err)
	}
	resp.Code = NormalizeCustodyCode(resp.Code)
	return resp, nil
}

func writeLengthPrefixedFrame(w io.Writer, b []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func readLengthPrefixedFrame(r io.Reader, capBytes int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || int(n) > capBytes {
		return nil, fmt.Errorf("frame length %d out of bounds (max %d)", n, capBytes)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
