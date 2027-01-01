// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/internal/pow"
	"github.com/a2al/a2al/protocol"
	"github.com/fxamacker/cbor/v2"
)

const powMaxAgeSec = 24 * 3600

var (
	ErrNotFound = errors.New("custody: not found")
	ErrBadParam = errors.New("custody: invalid parameter")
)

// HostConfig holds persisted custody hosting settings for one AID (default: disabled).
// Any blob limit set to 0 explicitly disables that tier.
type HostConfig struct {
	Enabled                         bool   `json:"enabled"`
	DefaultMaxMsgs                  int    `json:"default_max_msgs"`
	DefaultMaxBytes                 int64  `json:"default_max_bytes"`
	DefaultMaxTTLSec                uint32 `json:"default_max_ttl_sec"`
	DefaultPolicy                   string `json:"default_policy"`
	PowBits                         int    `json:"pow_bits"`
	DefaultMaxBlobBytes             int64  `json:"default_max_blob_bytes"`
	DefaultMaxBlobSize              int64  `json:"default_max_blob_size"`
	DefaultBlobTTLSec               uint32 `json:"default_blob_ttl_sec"`
	DefaultMaxInboundBlobBytes      int64  `json:"default_max_inbound_blob_bytes"`
	DefaultMaxInboundBlobSize       int64  `json:"default_max_inbound_blob_size"`
	DefaultMaxInboundPerSenderBytes int64  `json:"default_max_inbound_per_sender_bytes"`
}

// HostConfigPatch selectively updates HostConfig fields.
type HostConfigPatch struct {
	Enabled                         *bool   `json:"enabled,omitempty"`
	DefaultMaxMsgs                  *int    `json:"default_max_msgs,omitempty"`
	DefaultMaxBytes                 *int64  `json:"default_max_bytes,omitempty"`
	DefaultMaxTTLSec                *uint32 `json:"default_max_ttl_sec,omitempty"`
	DefaultPolicy                   *string `json:"default_policy,omitempty"`
	PowBits                         *int    `json:"pow_bits,omitempty"`
	DefaultMaxBlobBytes             *int64  `json:"default_max_blob_bytes,omitempty"`
	DefaultMaxBlobSize              *int64  `json:"default_max_blob_size,omitempty"`
	DefaultBlobTTLSec               *uint32 `json:"default_blob_ttl_sec,omitempty"`
	DefaultMaxInboundBlobBytes      *int64  `json:"default_max_inbound_blob_bytes,omitempty"`
	DefaultMaxInboundBlobSize       *int64  `json:"default_max_inbound_blob_size,omitempty"`
	DefaultMaxInboundPerSenderBytes *int64  `json:"default_max_inbound_per_sender_bytes,omitempty"`
}

// VoucherCreateReq specifies optional overrides when minting a pairing voucher.
type VoucherCreateReq struct {
	Label      string `json:"label,omitempty"`
	MaxMsgs    int    `json:"max_msgs,omitempty"`
	MaxBytes   int64  `json:"max_bytes,omitempty"`
	MaxTTLSec  uint32 `json:"max_ttl_sec,omitempty"`
	Policy     string `json:"policy,omitempty"`
	ExpiresSec uint32 `json:"expires_sec,omitempty"`
}

// VoucherRecord is a persisted one-time pairing voucher.
type VoucherRecord struct {
	Token      string `json:"token"`
	Voucher    string `json:"voucher,omitempty"`
	Label      string `json:"label,omitempty"`
	MaxMsgs    int    `json:"max_msgs"`
	MaxBytes   int64  `json:"max_bytes"`
	MaxTTLSec  uint32 `json:"max_ttl_sec"`
	Policy     string `json:"policy"`
	CreatedAt  int64  `json:"created_at"`
	ExpiresAt  int64  `json:"expires_at"`
	RedeemedBy string `json:"redeemed_by,omitempty"`
	RedeemedAt int64  `json:"redeemed_at,omitempty"`
}

// ClientBoxMeta is the persisted metadata for one registered BoxOwner.
type ClientBoxMeta struct {
	OwnerAID  string `json:"owner_aid"`
	Enabled   bool   `json:"enabled"`
	Label     string `json:"label,omitempty"`
	MaxMsgs   int    `json:"max_msgs"`
	MaxBytes  int64  `json:"max_bytes"`
	MaxTTLSec uint32 `json:"max_ttl_sec"`
	Policy    string `json:"policy"`
	DropToken string `json:"drop_token"` // base64url 16B bearer secret
	CreatedAt int64  `json:"created_at"`
}

// ClientBoxSummary is a safe status summary (omits DropToken).
type ClientBoxSummary struct {
	OwnerAID             string `json:"owner_aid"`
	Enabled              bool   `json:"enabled"`
	Label                string `json:"label,omitempty"`
	Policy               string `json:"policy"`
	UsedMsgs             int    `json:"used_msgs"`
	MaxMsgs              int    `json:"max_msgs"`
	UsedBytes            int64  `json:"used_bytes"`
	MaxBytes             int64  `json:"max_bytes"`
	MaxTTLSec            uint32 `json:"max_ttl_sec"`
	UsedBlobBytes        int64  `json:"used_blob_bytes"`
	MaxBlobBytes         int64  `json:"max_blob_bytes"`
	UsedInboundBlobBytes int64  `json:"used_inbound_blob_bytes"`
	MaxInboundBlobBytes  int64  `json:"max_inbound_blob_bytes"`
	CreatedAt            int64  `json:"created_at"`
}

type storedItem struct {
	BoxSeq    uint64 `cbor:"1,keyasint"`
	MsgID     []byte `cbor:"2,keyasint"`
	From      []byte `cbor:"3,keyasint"`
	To        []byte `cbor:"4,keyasint"`
	CreatedAt int64  `cbor:"5,keyasint"`
	ExpiresAt int64  `cbor:"6,keyasint"`
	Payload   []byte `cbor:"7,keyasint"`
	Unauth    bool   `cbor:"8,keyasint,omitempty"`
}

type outboxTombstone struct {
	MsgID   []byte `cbor:"1,keyasint"`
	To      []byte `cbor:"2,keyasint"`
	AckedAt int64  `cbor:"3,keyasint"`
}

type boxFile struct {
	NextSeq     uint64            `cbor:"1,keyasint"`
	Items       []storedItem      `cbor:"2,keyasint,omitempty"`
	AckedOutbox []outboxTombstone `cbor:"3,keyasint,omitempty"`
}

// HostStore manages Custodian-side vouchers, signed-up client boxes, opaque items, and encrypted blobs.
type HostStore struct {
	dir string
	mu  sync.Mutex
	now func() time.Time

	cfg              HostConfig
	vouchers         map[string]*VoucherRecord
	clients          map[string]*ClientBoxMeta // key: hex(ownerAID[:])
	boxes            map[string]*boxFile       // lazy-loaded per owner hex
	blobIndexes      map[string]*blobIndexFile // lazy-loaded per owner hex (pure peek)
	activeBlobWrites map[string]struct{}       // key: ownerHex + "|" + blobHex
}

// DefaultHostConfig returns the default disabled host configuration.
func DefaultHostConfig() HostConfig {
	return HostConfig{
		Enabled:                         false,
		DefaultMaxMsgs:                  DefaultMaxMsgs,
		DefaultMaxBytes:                 DefaultMaxBytes,
		DefaultMaxTTLSec:                DefaultMaxTTLSec,
		DefaultPolicy:                   PolicyBearerOrPow,
		PowBits:                         DefaultPowBits,
		DefaultMaxBlobBytes:             DefaultMaxBlobBytes,
		DefaultMaxBlobSize:              DefaultMaxBlobSize,
		DefaultBlobTTLSec:               DefaultBlobTTLSec,
		DefaultMaxInboundBlobBytes:      DefaultMaxInboundBlobBytes,
		DefaultMaxInboundBlobSize:       DefaultMaxInboundBlobSize,
		DefaultMaxInboundPerSenderBytes: DefaultMaxInboundPerSenderBytes,
	}
}

// OpenHostStore loads or initializes a Custodian HostStore rooted at dir.
func OpenHostStore(dir string) (*HostStore, error) {
	if err := os.MkdirAll(filepath.Join(dir, "boxes"), 0o700); err != nil {
		return nil, err
	}
	s := &HostStore{
		dir:              dir,
		now:              time.Now,
		cfg:              DefaultHostConfig(),
		vouchers:         make(map[string]*VoucherRecord),
		clients:          make(map[string]*ClientBoxMeta),
		boxes:            make(map[string]*boxFile),
		blobIndexes:      make(map[string]*blobIndexFile),
		activeBlobWrites: make(map[string]struct{}),
	}
	if err := s.loadAll(); err != nil {
		return nil, err
	}
	return s, nil
}

// SetNow overrides the clock for deterministic unit tests.
func (s *HostStore) SetNow(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

func (s *HostStore) loadAll() error {
	if b, err := os.ReadFile(filepath.Join(s.dir, "host.json")); err == nil {
		// Pre-populate defaults so older host.json files without blob limit keys
		// inherit default blob limits while explicit 0 values remain 0 (disabled).
		c := DefaultHostConfig()
		if err := json.Unmarshal(b, &c); err != nil {
			return err
		}
		if c.DefaultMaxMsgs <= 0 {
			c.DefaultMaxMsgs = DefaultMaxMsgs
		}
		if c.DefaultMaxBytes <= 0 {
			c.DefaultMaxBytes = DefaultMaxBytes
		}
		if c.DefaultMaxTTLSec == 0 {
			c.DefaultMaxTTLSec = DefaultMaxTTLSec
		}
		if p, ok := NormalizePolicy(c.DefaultPolicy); ok {
			c.DefaultPolicy = p
		} else {
			c.DefaultPolicy = PolicyBearerOrPow
		}
		if c.PowBits <= 0 {
			c.PowBits = DefaultPowBits
		}
		if c.DefaultMaxBlobBytes < 0 {
			c.DefaultMaxBlobBytes = DefaultMaxBlobBytes
		}
		if c.DefaultMaxBlobSize < 0 {
			c.DefaultMaxBlobSize = DefaultMaxBlobSize
		}
		if c.DefaultBlobTTLSec == 0 {
			c.DefaultBlobTTLSec = DefaultBlobTTLSec
		}
		if c.DefaultMaxInboundBlobBytes < 0 {
			c.DefaultMaxInboundBlobBytes = DefaultMaxInboundBlobBytes
		}
		if c.DefaultMaxInboundBlobSize < 0 {
			c.DefaultMaxInboundBlobSize = DefaultMaxInboundBlobSize
		}
		if c.DefaultMaxInboundPerSenderBytes < 0 {
			c.DefaultMaxInboundPerSenderBytes = DefaultMaxInboundPerSenderBytes
		}
		s.cfg = c
	} else if !os.IsNotExist(err) {
		return err
	}
	if b, err := os.ReadFile(filepath.Join(s.dir, "vouchers.json")); err == nil {
		if err := json.Unmarshal(b, &s.vouchers); err != nil {
			return err
		}
		if s.vouchers == nil {
			s.vouchers = make(map[string]*VoucherRecord)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if b, err := os.ReadFile(filepath.Join(s.dir, "clients.json")); err == nil {
		if err := json.Unmarshal(b, &s.clients); err != nil {
			return err
		}
		if s.clients == nil {
			s.clients = make(map[string]*ClientBoxMeta)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (s *HostStore) saveConfigLocked() error {
	b, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "host.json"), b)
}

func (s *HostStore) saveVouchersLocked() error {
	b, err := json.MarshalIndent(s.vouchers, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "vouchers.json"), b)
}

func (s *HostStore) saveClientsLocked() error {
	b, err := json.MarshalIndent(s.clients, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "clients.json"), b)
}

func (s *HostStore) boxPath(ownerHex string) string {
	return filepath.Join(s.dir, "boxes", ownerHex+".cbor")
}

func (s *HostStore) loadBoxLocked(ownerHex string) (*boxFile, error) {
	if bf, ok := s.boxes[ownerHex]; ok {
		return bf, nil
	}
	b, err := os.ReadFile(s.boxPath(ownerHex))
	if err != nil {
		if os.IsNotExist(err) {
			bf := &boxFile{}
			s.boxes[ownerHex] = bf
			return bf, nil
		}
		return nil, err
	}
	var bf boxFile
	if err := cbor.Unmarshal(b, &bf); err != nil {
		return nil, err
	}
	s.boxes[ownerHex] = &bf
	return &bf, nil
}

func (s *HostStore) saveBoxLocked(ownerHex string, bf *boxFile) error {
	b, err := cbor.Marshal(bf)
	if err != nil {
		return err
	}
	return writeAtomic(s.boxPath(ownerHex), b)
}

func sweepBoxLocked(bf *boxFile, nowUnix int64) bool {
	changed := false
	if len(bf.Items) > 0 {
		out := bf.Items[:0]
		for _, it := range bf.Items {
			if it.ExpiresAt > 0 && it.ExpiresAt <= nowUnix {
				changed = true
				continue
			}
			out = append(out, it)
		}
		bf.Items = out
	}
	if len(bf.AckedOutbox) > 0 {
		cutoff := nowUnix - AckedOutboxTTLSec
		out := bf.AckedOutbox[:0]
		for _, t := range bf.AckedOutbox {
			if t.AckedAt < cutoff {
				changed = true
				continue
			}
			out = append(out, t)
		}
		if len(out) > MaxAckedOutboxTombstones {
			out = out[len(out)-MaxAckedOutboxTombstones:]
			changed = true
		}
		bf.AckedOutbox = out
	}
	return changed
}

func boxUsage(bf *boxFile) (int, int64) {
	var total int64
	for _, it := range bf.Items {
		total += int64(len(it.Payload))
	}
	return len(bf.Items), total
}

// Config returns a copy of the current host configuration.
func (s *HostStore) Config() HostConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// UpdateConfig applies patch and persists host.json.
func (s *HostStore) UpdateConfig(patch HostConfigPatch) (HostConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg
	if patch.Enabled != nil {
		next.Enabled = *patch.Enabled
	}
	if patch.DefaultMaxMsgs != nil {
		if *patch.DefaultMaxMsgs <= 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxMsgs = *patch.DefaultMaxMsgs
	}
	if patch.DefaultMaxBytes != nil {
		if *patch.DefaultMaxBytes <= 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxBytes = *patch.DefaultMaxBytes
	}
	if patch.DefaultMaxTTLSec != nil {
		if *patch.DefaultMaxTTLSec == 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxTTLSec = *patch.DefaultMaxTTLSec
	}
	if patch.DefaultPolicy != nil {
		p, ok := NormalizePolicy(*patch.DefaultPolicy)
		if !ok {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultPolicy = p
	}
	if patch.PowBits != nil {
		if *patch.PowBits < 0 || *patch.PowBits > 28 {
			return HostConfig{}, ErrBadParam
		}
		next.PowBits = *patch.PowBits
	}
	if patch.DefaultMaxBlobBytes != nil {
		if *patch.DefaultMaxBlobBytes < 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxBlobBytes = *patch.DefaultMaxBlobBytes
	}
	if patch.DefaultMaxBlobSize != nil {
		if *patch.DefaultMaxBlobSize < 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxBlobSize = *patch.DefaultMaxBlobSize
	}
	if patch.DefaultBlobTTLSec != nil {
		if *patch.DefaultBlobTTLSec == 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultBlobTTLSec = *patch.DefaultBlobTTLSec
	}
	if patch.DefaultMaxInboundBlobBytes != nil {
		if *patch.DefaultMaxInboundBlobBytes < 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxInboundBlobBytes = *patch.DefaultMaxInboundBlobBytes
	}
	if patch.DefaultMaxInboundBlobSize != nil {
		if *patch.DefaultMaxInboundBlobSize < 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxInboundBlobSize = *patch.DefaultMaxInboundBlobSize
	}
	if patch.DefaultMaxInboundPerSenderBytes != nil {
		if *patch.DefaultMaxInboundPerSenderBytes < 0 {
			return HostConfig{}, ErrBadParam
		}
		next.DefaultMaxInboundPerSenderBytes = *patch.DefaultMaxInboundPerSenderBytes
	}
	s.cfg = next
	if err := s.saveConfigLocked(); err != nil {
		return HostConfig{}, err
	}
	return s.cfg, nil
}

// CreateVoucher mints a one-time voucher and returns both its record and encoded string.
func (s *HostStore) CreateVoucher(custodianURI string, req VoucherCreateReq) (VoucherRecord, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	maxMsgs := req.MaxMsgs
	if maxMsgs <= 0 {
		maxMsgs = s.cfg.DefaultMaxMsgs
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = s.cfg.DefaultMaxBytes
	}
	maxTTL := req.MaxTTLSec
	if maxTTL == 0 {
		maxTTL = s.cfg.DefaultMaxTTLSec
	}
	policy, ok := NormalizePolicy(req.Policy)
	if !ok {
		return VoucherRecord{}, "", ErrBadParam
	}
	if req.Policy == "" {
		policy = s.cfg.DefaultPolicy
	}
	expSec := req.ExpiresSec
	if expSec == 0 {
		expSec = DefaultVoucherTTLSec
	}
	var tokBytes [24]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return VoucherRecord{}, "", err
	}
	token := base64.RawURLEncoding.EncodeToString(tokBytes[:])
	nowUnix := s.now().Unix()
	s.pruneExpiredVouchersLocked(nowUnix)
	rec := &VoucherRecord{
		Token:     token,
		Label:     strings.TrimSpace(req.Label),
		MaxMsgs:   maxMsgs,
		MaxBytes:  maxBytes,
		MaxTTLSec: maxTTL,
		Policy:    policy,
		CreatedAt: nowUnix,
		ExpiresAt: nowUnix + int64(expSec),
	}
	encoded, err := EncodeVoucher(VoucherPayload{
		Ver:       1,
		URI:       custodianURI,
		Token:     token,
		Label:     rec.Label,
		MaxMsgs:   rec.MaxMsgs,
		MaxBytes:  rec.MaxBytes,
		MaxTTLSec: rec.MaxTTLSec,
		Policy:    rec.Policy,
		ExpiresAt: rec.ExpiresAt,
	})
	if err != nil {
		return VoucherRecord{}, "", err
	}
	rec.Voucher = encoded
	s.vouchers[token] = rec
	if err := s.saveVouchersLocked(); err != nil {
		delete(s.vouchers, token)
		return VoucherRecord{}, "", err
	}
	return *rec, encoded, nil
}

func (s *HostStore) pruneExpiredVouchersLocked(nowUnix int64) bool {
	changed := false
	for tok, v := range s.vouchers {
		if v == nil || (v.RedeemedBy == "" && v.ExpiresAt > 0 && v.ExpiresAt <= nowUnix) {
			delete(s.vouchers, tok)
			changed = true
		}
	}
	return changed
}

// RevokeVoucher deletes a voucher by token.
func (s *HostStore) RevokeVoucher(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vouchers[token]; !ok {
		return ErrNotFound
	}
	delete(s.vouchers, token)
	return s.saveVouchersLocked()
}

// ListVouchers returns persisted vouchers sorted newest first after pruning
// expired unredeemed vouchers.
func (s *HostStore) ListVouchers() []VoucherRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pruneExpiredVouchersLocked(s.now().Unix()) {
		_ = s.saveVouchersLocked()
	}
	out := make([]VoucherRecord, 0, len(s.vouchers))
	for _, v := range s.vouchers {
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b VoucherRecord) int {
		if a.CreatedAt != b.CreatedAt {
			if a.CreatedAt > b.CreatedAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Token, b.Token)
	})
	return out
}

// ListClients returns summaries of all hosted boxes.
func (s *HostStore) ListClients() []ClientBoxSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUnix := s.now().Unix()
	out := make([]ClientBoxSummary, 0, len(s.clients))
	for ownerHex, c := range s.clients {
		usedMsgs, usedBytes := 0, int64(0)
		if bf, err := s.loadBoxLocked(ownerHex); err == nil {
			if sweepBoxLocked(bf, nowUnix) {
				_ = s.saveBoxLocked(ownerHex, bf)
			}
			usedMsgs, usedBytes = boxUsage(bf)
		}
		usedOwnerBlob, usedInboundBlob := s.peekBlobUsageLocked(ownerHex, nowUnix)
		out = append(out, ClientBoxSummary{
			OwnerAID:             c.OwnerAID,
			Enabled:              c.Enabled,
			Label:                c.Label,
			Policy:               c.Policy,
			UsedMsgs:             usedMsgs,
			MaxMsgs:              c.MaxMsgs,
			UsedBytes:            usedBytes,
			MaxBytes:             c.MaxBytes,
			MaxTTLSec:            c.MaxTTLSec,
			UsedBlobBytes:        usedOwnerBlob,
			MaxBlobBytes:         s.cfg.DefaultMaxBlobBytes,
			UsedInboundBlobBytes: usedInboundBlob,
			MaxInboundBlobBytes:  s.cfg.DefaultMaxInboundBlobBytes,
			CreatedAt:            c.CreatedAt,
		})
	}
	slices.SortFunc(out, func(a, b ClientBoxSummary) int {
		return strings.Compare(a.OwnerAID, b.OwnerAID)
	})
	return out
}

// RevokeClient immediately disables and removes a hosted client box and its stored items.
func (s *HostStore) RevokeClient(owner a2al.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ownerHex := hex.EncodeToString(owner[:])
	if _, ok := s.clients[ownerHex]; !ok {
		return ErrNotFound
	}
	delete(s.clients, ownerHex)
	delete(s.boxes, ownerHex)
	_ = os.Remove(s.boxPath(ownerHex))
	s.wipeOwnerBlobsLocked(ownerHex)
	return s.saveClientsLocked()
}

// RotateDropToken replaces the bearer DropToken for an existing client box.
func (s *HostStore) RotateDropToken(owner a2al.Address) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ownerHex := hex.EncodeToString(owner[:])
	meta, ok := s.clients[ownerHex]
	if !ok {
		return "", ErrNotFound
	}
	var dropRaw [16]byte
	if _, err := rand.Read(dropRaw[:]); err != nil {
		return "", err
	}
	meta.DropToken = base64.RawURLEncoding.EncodeToString(dropRaw[:])
	if err := s.saveClientsLocked(); err != nil {
		return "", err
	}
	return meta.DropToken, nil
}

// SetClientPolicy updates a hosted client box's inbound admission policy.
func (s *HostStore) SetClientPolicy(owner a2al.Address, policy string) error {
	p, ok := NormalizePolicy(policy)
	if !ok {
		return ErrBadParam
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ownerHex := hex.EncodeToString(owner[:])
	meta, exists := s.clients[ownerHex]
	if !exists {
		return ErrNotFound
	}
	meta.Policy = p
	return s.saveClientsLocked()
}

// SetClientEnabled enables or disables a hosted client box without deleting its metadata.
func (s *HostStore) SetClientEnabled(owner a2al.Address, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ownerHex := hex.EncodeToString(owner[:])
	meta, exists := s.clients[ownerHex]
	if !exists {
		return ErrNotFound
	}
	meta.Enabled = enabled
	return s.saveClientsLocked()
}

// Bind redeems a one-time voucher for owner, creating or updating their hosted box
// and returning a fresh bearer DropToken for friends.
func (s *HostStore) Bind(owner a2al.Address, voucherToken string) (protocol.CustodyBoxStats, uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}
	v, ok := s.vouchers[voucherToken]
	if !ok {
		return protocol.CustodyBoxStats{}, protocol.CustodyAuthRequired
	}
	nowUnix := s.now().Unix()
	if v.ExpiresAt > 0 && v.ExpiresAt <= nowUnix {
		if v.RedeemedBy == "" {
			delete(s.vouchers, voucherToken)
			_ = s.saveVouchersLocked()
		}
		return protocol.CustodyBoxStats{}, protocol.CustodyAuthRequired
	}
	if v.RedeemedBy != "" && v.RedeemedBy != owner.String() {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}

	var dropRaw [16]byte
	if _, err := rand.Read(dropRaw[:]); err != nil {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}
	ownerHex := hex.EncodeToString(owner[:])
	dropB64 := base64.RawURLEncoding.EncodeToString(dropRaw[:])
	if existing, exists := s.clients[ownerHex]; exists && existing.DropToken != "" {
		if raw, err := base64.RawURLEncoding.DecodeString(existing.DropToken); err == nil && len(raw) == 16 {
			copy(dropRaw[:], raw)
			dropB64 = existing.DropToken
		}
	}
	meta := &ClientBoxMeta{
		OwnerAID:  owner.String(),
		Enabled:   true,
		Label:     v.Label,
		MaxMsgs:   v.MaxMsgs,
		MaxBytes:  v.MaxBytes,
		MaxTTLSec: v.MaxTTLSec,
		Policy:    v.Policy,
		DropToken: dropB64,
		CreatedAt: nowUnix,
	}
	v.RedeemedBy = owner.String()
	v.RedeemedAt = nowUnix
	s.clients[ownerHex] = meta
	if err := s.saveVouchersLocked(); err != nil {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}
	if err := s.saveClientsLocked(); err != nil {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}
	bf, _ := s.loadBoxLocked(ownerHex)
	usedMsgs, usedBytes := 0, int64(0)
	if bf != nil {
		sweepBoxLocked(bf, nowUnix)
		usedMsgs, usedBytes = boxUsage(bf)
	}
	usedOwnerBlob, _ := s.peekBlobUsageLocked(ownerHex, nowUnix)
	return s.buildBoxStatsLocked(meta, usedMsgs, usedBytes, usedOwnerBlob, dropRaw[:]), protocol.CustodyOK
}

func (s *HostStore) advertisedCapsLocked() uint32 {
	caps := RouteCapEnvelope
	if s.cfg.DefaultMaxBlobBytes > 0 && s.cfg.DefaultMaxBlobSize > 0 {
		caps |= RouteCapBlob
	}
	return caps
}

func (s *HostStore) buildBoxStatsLocked(meta *ClientBoxMeta, usedMsgs int, usedBytes, usedOwnerBlob int64, dropToken []byte) protocol.CustodyBoxStats {
	stats := protocol.CustodyBoxStats{
		Policy:              meta.Policy,
		UsedMsgs:            usedMsgs,
		MaxMsgs:             meta.MaxMsgs,
		UsedBytes:           usedBytes,
		MaxBytes:            meta.MaxBytes,
		MaxTTLSec:           meta.MaxTTLSec,
		DropToken:           dropToken,
		Label:               meta.Label,
		Caps:                s.advertisedCapsLocked(),
		UsedBlobBytes:       usedOwnerBlob,
		MaxBlobBytes:        s.cfg.DefaultMaxBlobBytes,
		MaxBlobSize:         s.cfg.DefaultMaxBlobSize,
		MaxBlobTTLSec:       s.cfg.DefaultBlobTTLSec,
		MaxInboundBlobBytes: s.cfg.DefaultMaxInboundBlobBytes,
		MaxInboundBlobSize:  s.cfg.DefaultMaxInboundBlobSize,
	}
	return stats
}

// Unbind removes owner's box when called by owner.
func (s *HostStore) Unbind(owner a2al.Address) uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled {
		return protocol.CustodyDenied
	}
	ownerHex := hex.EncodeToString(owner[:])
	delete(s.clients, ownerHex)
	delete(s.boxes, ownerHex)
	_ = os.Remove(s.boxPath(ownerHex))
	s.wipeOwnerBlobsLocked(ownerHex)
	_ = s.saveClientsLocked()
	return protocol.CustodyOK
}

// Status returns quota and usage for owner's own box.
func (s *HostStore) Status(owner a2al.Address) (protocol.CustodyBoxStats, uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}
	ownerHex := hex.EncodeToString(owner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}
	bf, err := s.loadBoxLocked(ownerHex)
	if err != nil {
		return protocol.CustodyBoxStats{}, protocol.CustodyDenied
	}
	nowUnix := s.now().Unix()
	if sweepBoxLocked(bf, nowUnix) {
		_ = s.saveBoxLocked(ownerHex, bf)
	}
	usedMsgs, usedBytes := boxUsage(bf)
	usedOwnerBlob, _ := s.peekBlobUsageLocked(ownerHex, nowUnix)
	return s.buildBoxStatsLocked(meta, usedMsgs, usedBytes, usedOwnerBlob, nil), protocol.CustodyOK
}

// Put stores one opaque SealedEnvelope into boxOwner's box (either inbound drop
// with to==boxOwner or owner outbox stage with caller==boxOwner).
func (s *HostStore) Put(
	boxOwner, caller, to a2al.Address,
	payload []byte,
	ttlSec uint32,
	auth *protocol.CustodyAuth,
) (uint64, [32]byte, uint8, []byte) {
	var zeroID [32]byte
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled {
		return 0, zeroID, protocol.CustodyDenied, nil
	}
	ownerHex := hex.EncodeToString(boxOwner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return 0, zeroID, protocol.CustodyDenied, nil
	}
	if len(payload) == 0 || len(payload) > protocol.MaxSealedEnvelopeBytes {
		return 0, zeroID, protocol.CustodyTooLarge, nil
	}
	// Structural sanity check on unencrypted outer header: prevents forged outer From/To.
	hdr, err := protocol.PeekSealedHeader(payload)
	if err != nil || hdr.From != caller || hdr.To != to {
		return 0, zeroID, protocol.CustodyDenied, nil
	}

	isOwnerStage := caller == boxOwner && to != boxOwner
	isInboundDrop := to == boxOwner && caller != boxOwner
	if !isOwnerStage && !isInboundDrop {
		return 0, zeroID, protocol.CustodyDenied, nil
	}

	nowUnix := s.now().Unix()
	unauthDrop := false
	if isInboundDrop {
		code, extra, unauth := s.checkInboundAuthLocked(meta, caller, boxOwner, payload, auth, nowUnix)
		if code != protocol.CustodyOK {
			return 0, zeroID, code, extra
		}
		unauthDrop = unauth
	}

	bf, err := s.loadBoxLocked(ownerHex)
	if err != nil {
		return 0, zeroID, protocol.CustodyDenied, nil
	}
	sweepBoxLocked(bf, nowUnix)

	msgID := protocol.SealedMsgID(payload)
	for _, it := range bf.Items {
		if len(it.MsgID) == 32 && subtle.ConstantTimeCompare(it.MsgID, msgID[:]) == 1 {
			return it.BoxSeq, msgID, protocol.CustodyDuplicate, nil
		}
	}

	usedMsgs, usedBytes := boxUsage(bf)
	if usedMsgs >= meta.MaxMsgs || usedBytes+int64(len(payload)) > meta.MaxBytes {
		return 0, zeroID, protocol.CustodyQuotaFull, nil
	}
	if isInboundDrop {
		perSender := 0
		unauthPerSender := 0
		for _, it := range bf.Items {
			if len(it.From) == len(caller) && subtle.ConstantTimeCompare(it.From, caller[:]) == 1 {
				perSender++
				if it.Unauth {
					unauthPerSender++
				}
			}
		}
		if perSender >= DefaultMaxPerSenderMsgs {
			return 0, zeroID, protocol.CustodyQuotaFull, nil
		}
		if unauthDrop && unauthPerSender >= DefaultUnauthPerSender {
			return 0, zeroID, protocol.CustodyQuotaFull, nil
		}
	}

	effTTL := ttlSec
	if effTTL == 0 || effTTL > meta.MaxTTLSec {
		effTTL = meta.MaxTTLSec
	}
	bf.NextSeq++
	seq := bf.NextSeq
	bf.Items = append(bf.Items, storedItem{
		BoxSeq:    seq,
		MsgID:     append([]byte(nil), msgID[:]...),
		From:      append([]byte(nil), caller[:]...),
		To:        append([]byte(nil), to[:]...),
		CreatedAt: nowUnix,
		ExpiresAt: nowUnix + int64(effTTL),
		Payload:   append([]byte(nil), payload...),
		Unauth:    unauthDrop,
	})
	if err := s.saveBoxLocked(ownerHex, bf); err != nil {
		bf.Items = bf.Items[:len(bf.Items)-1]
		return 0, zeroID, protocol.CustodyDenied, nil
	}
	return seq, msgID, protocol.CustodyOK, nil
}

func (s *HostStore) checkInboundAuthLocked(
	meta *ClientBoxMeta,
	caller, boxOwner a2al.Address,
	payload []byte,
	auth *protocol.CustodyAuth,
	nowUnix int64,
) (code uint8, extra []byte, unauth bool) {
	switch meta.Policy {
	case PolicyOwnerOnly:
		return protocol.CustodyDenied, nil, false
	case PolicyBearerOnly:
		if s.bearerMatches(meta, auth) {
			return protocol.CustodyOK, nil, false
		}
		return protocol.CustodyAuthRequired, nil, false
	default: // PolicyBearerOrPow
		if s.bearerMatches(meta, auth) {
			return protocol.CustodyOK, nil, false
		}
		bits := s.cfg.PowBits
		if bits <= 0 {
			bits = DefaultPowBits
		}
		if auth != nil && auth.Kind == protocol.CustodyAuthPow {
			if len(payload) > DefaultUnauthMaxPayload {
				return protocol.CustodyTooLarge, nil, false
			}
			if verifyCustodyPow(caller, boxOwner, auth.Data, bits, nowUnix) {
				return protocol.CustodyOK, nil, true
			}
		}
		return protocol.CustodyPowRequired, []byte{byte(bits)}, false
	}
}

func (s *HostStore) bearerMatches(meta *ClientBoxMeta, auth *protocol.CustodyAuth) bool {
	if auth == nil || auth.Kind != protocol.CustodyAuthBearer || meta.DropToken == "" {
		return false
	}
	want, err := base64.RawURLEncoding.DecodeString(meta.DropToken)
	if err != nil || len(want) == 0 || len(auth.Data) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare(auth.Data, want) == 1
}

// EncodeCustodyPow packs (ts, nonce) for CustodyAuth{Kind: CustodyAuthPow}.
func EncodeCustodyPow(ts int64, nonce []byte) []byte {
	out := make([]byte, 8+len(nonce))
	binary.BigEndian.PutUint64(out[:8], uint64(ts))
	copy(out[8:], nonce)
	return out
}

func verifyCustodyPow(from, to a2al.Address, data []byte, bits int, nowUnix int64) bool {
	if len(data) <= 8 {
		return false
	}
	ts := int64(binary.BigEndian.Uint64(data[:8]))
	age := nowUnix - ts
	if age < 0 {
		age = -age
	}
	if age > powMaxAgeSec {
		return false
	}
	nonce := data[8:]
	return pow.Verify(protocol.CustodyPurposePut, from, to, ts, nonce, bits)
}

// Fetch returns up to limit items addressed to caller in boxOwner's box with
// BoxSeq > afterSeq. Returns empty OK (no existence oracle) when disabled or absent.
func (s *HostStore) Fetch(
	boxOwner, caller a2al.Address,
	afterSeq uint64,
	limit uint16,
) (items []protocol.CustodyItem, hasMore bool, ackedOutbox [][]byte, code uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled {
		return nil, false, nil, protocol.CustodyOK
	}
	ownerHex := hex.EncodeToString(boxOwner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return nil, false, nil, protocol.CustodyOK
	}
	bf, err := s.loadBoxLocked(ownerHex)
	if err != nil {
		return nil, false, nil, protocol.CustodyOK
	}
	nowUnix := s.now().Unix()
	if sweepBoxLocked(bf, nowUnix) {
		_ = s.saveBoxLocked(ownerHex, bf)
	}
	if limit == 0 || limit > protocol.CustodyMaxFetchLimit {
		limit = 50
	}
	for _, it := range bf.Items {
		if it.BoxSeq <= afterSeq {
			continue
		}
		if len(it.To) != len(caller) || subtle.ConstantTimeCompare(it.To, caller[:]) != 1 {
			continue
		}
		if len(items) >= int(limit) {
			hasMore = true
			break
		}
		items = append(items, protocol.CustodyItem{
			BoxSeq:    it.BoxSeq,
			MsgID:     append([]byte(nil), it.MsgID...),
			From:      append([]byte(nil), it.From...),
			CreatedAt: it.CreatedAt,
			ExpiresAt: it.ExpiresAt,
			Payload:   append([]byte(nil), it.Payload...),
		})
	}
	if caller == boxOwner && len(bf.AckedOutbox) > 0 {
		ackedOutbox = make([][]byte, 0, len(bf.AckedOutbox))
		for _, t := range bf.AckedOutbox {
			ackedOutbox = append(ackedOutbox, append([]byte(nil), t.MsgID...))
		}
	}
	return items, hasMore, ackedOutbox, protocol.CustodyOK
}

// Ack deletes items addressed to caller matching upToSeq or ackIDs.
// When a friend acks an owner-staged outbox item, a compact tombstone is recorded
// so the owner learns it was picked up on their next Fetch.
func (s *HostStore) Ack(boxOwner, caller a2al.Address, upToSeq uint64, ackIDs [][]byte) uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled {
		return protocol.CustodyOK
	}
	ownerHex := hex.EncodeToString(boxOwner[:])
	meta, ok := s.clients[ownerHex]
	if !ok || !meta.Enabled {
		return protocol.CustodyOK
	}
	bf, err := s.loadBoxLocked(ownerHex)
	if err != nil {
		return protocol.CustodyOK
	}
	nowUnix := s.now().Unix()
	changed := sweepBoxLocked(bf, nowUnix)

	idSet := make(map[string]struct{}, len(ackIDs))
	for _, id := range ackIDs {
		if len(id) == 32 {
			idSet[string(id)] = struct{}{}
		}
	}

	if len(bf.Items) > 0 {
		kept := bf.Items[:0]
		for _, it := range bf.Items {
			isMine := len(it.To) == len(caller) && subtle.ConstantTimeCompare(it.To, caller[:]) == 1
			if !isMine {
				kept = append(kept, it)
				continue
			}
			matched := (upToSeq > 0 && it.BoxSeq <= upToSeq)
			if !matched && len(it.MsgID) == 32 {
				_, matched = idSet[string(it.MsgID)]
			}
			if !matched {
				kept = append(kept, it)
				continue
			}
			changed = true
			// Record pickup tombstone when a peer picks up an owner-staged item.
			isOwnerStaged := len(it.From) == len(boxOwner) && subtle.ConstantTimeCompare(it.From, boxOwner[:]) == 1 && caller != boxOwner
			if isOwnerStaged && len(it.MsgID) == 32 {
				bf.AckedOutbox = append(bf.AckedOutbox, outboxTombstone{
					MsgID:   append([]byte(nil), it.MsgID...),
					To:      append([]byte(nil), caller[:]...),
					AckedAt: nowUnix,
				})
				if len(bf.AckedOutbox) > MaxAckedOutboxTombstones {
					bf.AckedOutbox = bf.AckedOutbox[len(bf.AckedOutbox)-MaxAckedOutboxTombstones:]
				}
			}
		}
		bf.Items = kept
	}

	// Owner acking AckedOutbox IDs clears those tombstones.
	if caller == boxOwner && len(idSet) > 0 && len(bf.AckedOutbox) > 0 {
		keptT := bf.AckedOutbox[:0]
		for _, t := range bf.AckedOutbox {
			if _, ok := idSet[string(t.MsgID)]; ok {
				changed = true
				continue
			}
			keptT = append(keptT, t)
		}
		bf.AckedOutbox = keptT
	}

	if changed {
		_ = s.saveBoxLocked(ownerHex, bf)
	}
	return protocol.CustodyOK
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
