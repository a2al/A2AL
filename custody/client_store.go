// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a2al/a2al"
)

// OwnRouteRecord is one custodian box bound by this local AID.
type OwnRouteRecord struct {
	Route               Route  `json:"route"`
	Label               string `json:"label,omitempty"`
	BoundAt             int64  `json:"bound_at"`
	LastFetchSeq        uint64 `json:"last_fetch_seq,omitempty"`
	MaxMsgs             int    `json:"max_msgs,omitempty"`
	MaxBytes            int64  `json:"max_bytes,omitempty"`
	MaxTTLSec           uint32 `json:"max_ttl_sec,omitempty"`
	Policy              string `json:"policy,omitempty"`
	MaxBlobBytes        int64  `json:"max_blob_bytes,omitempty"`
	MaxBlobSize         int64  `json:"max_blob_size,omitempty"`
	MaxBlobTTLSec       uint32 `json:"max_blob_ttl_sec,omitempty"`
	MaxInboundBlobBytes int64  `json:"max_inbound_blob_bytes,omitempty"`
	MaxInboundBlobSize  int64  `json:"max_inbound_blob_size,omitempty"`
}

// PeerRouteRecord is the locally persisted async route + encryption public key
// learned for a peer via private exchange ("async.routes") or out-of-band card.
type PeerRouteRecord struct {
	Peer           string  `json:"peer"`
	EncPub         string  `json:"ek,omitempty"`
	RouteSeq       uint64  `json:"route_seq,omitempty"`
	Routes         []Route `json:"routes,omitempty"`
	PushedRouteSeq uint64  `json:"pushed_route_seq,omitempty"`
	LastPickupAt   int64   `json:"last_pickup_at,omitempty"`
	UpdatedAt      int64   `json:"updated_at"`
}

// DecodeEncPub decodes the stored Ed25519 public key for the peer.
func (r PeerRouteRecord) DecodeEncPub() (ed25519.PublicKey, bool) {
	if r.EncPub == "" {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(r.EncPub)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// StagedRecord tracks one single-sided outbox message staged at our own custodian.
// Kept outside chat/store.go so core chat logs stay untouched and M3 sync stays clean.
type StagedRecord struct {
	MsgID        string `json:"msg_id"`
	Peer         string `json:"peer"`
	Epoch        uint64 `json:"epoch"`
	Seq          uint64 `json:"seq"`
	CustodianURI string `json:"custodian_uri"`
	StagedAt     int64  `json:"staged_at"`
}

// OutboundBlobRecord persists the EncryptedCASRef generated for an outbound
// object scoped to (scopePeer, objectID), keeping 1v1 per-peer blobs isolated
// from each other and from group/generic shares (scopePeer == "").
type OutboundBlobRecord struct {
	ScopePeer string          `json:"scope_peer,omitempty"`
	ObjectID  string          `json:"object_id"`
	Ref       EncryptedCASRef `json:"ref"`
	CreatedAt int64           `json:"created_at"`
}

type clientDisk struct {
	RouteSeq         uint64                         `json:"route_seq"`
	OwnRoutes        []OwnRouteRecord               `json:"own_routes,omitempty"`
	PeerRoutes       map[string]*PeerRouteRecord    `json:"peer_routes,omitempty"`
	Staged           map[string]*StagedRecord       `json:"staged,omitempty"`
	InboundBlobRefs  map[string][]EncryptedCASRef   `json:"inbound_blob_refs,omitempty"`
	OutboundBlobRefs map[string]*OutboundBlobRecord `json:"outbound_blob_refs,omitempty"`
}

// ClientStore persists per-AID custodian bindings, peer async routes, and staged markers.
type ClientStore struct {
	path string
	mu   sync.Mutex
	now  func() time.Time
	data clientDisk
}

// OpenClientStore loads or initializes a per-AID ClientStore at path.
func OpenClientStore(path string) (*ClientStore, error) {
	s := &ClientStore{
		path: path,
		now:  time.Now,
		data: clientDisk{
			PeerRoutes:       make(map[string]*PeerRouteRecord),
			Staged:           make(map[string]*StagedRecord),
			InboundBlobRefs:  make(map[string][]EncryptedCASRef),
			OutboundBlobRefs: make(map[string]*OutboundBlobRecord),
		},
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &s.data); err != nil {
			return nil, err
		}
		if s.data.PeerRoutes == nil {
			s.data.PeerRoutes = make(map[string]*PeerRouteRecord)
		}
		if s.data.Staged == nil {
			s.data.Staged = make(map[string]*StagedRecord)
		}
		if s.data.InboundBlobRefs == nil {
			s.data.InboundBlobRefs = make(map[string][]EncryptedCASRef)
		}
		if s.data.OutboundBlobRefs == nil {
			s.data.OutboundBlobRefs = make(map[string]*OutboundBlobRecord)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *ClientStore) saveLocked() error {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.path, b)
}

// SetNow overrides the clock for deterministic unit tests.
func (s *ClientStore) SetNow(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

// bumpRouteSeqLocked advances RouteSeq using a Unix-second monotonic floor so
// reinstalling or restoring an AID on a new device supersedes older cached seqs.
func (s *ClientStore) bumpRouteSeqLocked() {
	next := uint64(s.now().Unix())
	if next <= s.data.RouteSeq {
		next = s.data.RouteSeq + 1
	}
	s.data.RouteSeq = next
}

// AddOwnRoute upserts a bound custodian route and bumps RouteSeq.
func (s *ClientStore) AddOwnRoute(rec OwnRouteRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec.Route.URI = strings.TrimSpace(rec.Route.URI)
	if rec.Route.Caps == 0 {
		rec.Route.Caps = RouteCapEnvelope
	}
	if rec.BoundAt == 0 {
		rec.BoundAt = s.now().Unix()
	}
	replaced := false
	for i := range s.data.OwnRoutes {
		if s.data.OwnRoutes[i].Route.URI == rec.Route.URI {
			if rec.LastFetchSeq == 0 {
				rec.LastFetchSeq = s.data.OwnRoutes[i].LastFetchSeq
			}
			if rec.Route.Priority == 0 {
				rec.Route.Priority = s.data.OwnRoutes[i].Route.Priority
			}
			s.data.OwnRoutes[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		if rec.Route.Priority == 0 {
			rec.Route.Priority = uint16(len(s.data.OwnRoutes) + 1)
		}
		s.data.OwnRoutes = append(s.data.OwnRoutes, rec)
	}
	slices.SortFunc(s.data.OwnRoutes, func(a, b OwnRouteRecord) int {
		if a.Route.Priority != b.Route.Priority {
			if a.Route.Priority < b.Route.Priority {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Route.URI, b.Route.URI)
	})
	s.bumpRouteSeqLocked()
	return s.saveLocked()
}

// RemoveOwnRoute removes a bound custodian by URI and bumps RouteSeq if present.
func (s *ClientStore) RemoveOwnRoute(uri string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uri = strings.TrimSpace(uri)
	idx := -1
	for i := range s.data.OwnRoutes {
		if s.data.OwnRoutes[i].Route.URI == uri {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, nil
	}
	s.data.OwnRoutes = slices.Delete(s.data.OwnRoutes, idx, idx+1)
	s.bumpRouteSeqLocked()
	return true, s.saveLocked()
}

// OwnRoutes returns a snapshot of bound custodians and the current monotonic RouteSeq.
func (s *ClientStore) OwnRoutes() ([]OwnRouteRecord, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]OwnRouteRecord, len(s.data.OwnRoutes))
	copy(out, s.data.OwnRoutes)
	return out, s.data.RouteSeq
}

// ExportRoutes returns the portable Route slice for friend sync or contact cards.
func (s *ClientStore) ExportRoutes() ([]Route, uint64) {
	recs, seq := s.OwnRoutes()
	routes := make([]Route, 0, len(recs))
	for _, r := range recs {
		routes = append(routes, r.Route)
	}
	return routes, seq
}

// AdvanceFetchSeq advances the persisted LastFetchSeq cursor for uri.
func (s *ClientStore) AdvanceFetchSeq(uri string, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.OwnRoutes {
		if s.data.OwnRoutes[i].Route.URI == uri {
			if seq <= s.data.OwnRoutes[i].LastFetchSeq {
				return nil
			}
			s.data.OwnRoutes[i].LastFetchSeq = seq
			return s.saveLocked()
		}
	}
	return nil
}

// UpsertPeerRoutes stores or updates a peer's encryption key and async routes.
// When fromCard is false (private async.routes exchange), routeSeq must be strictly
// newer unless only filling a missing EncPub.
func (s *ClientStore) UpsertPeerRoutes(
	peer a2al.Address,
	encPub ed25519.PublicKey,
	routeSeq uint64,
	routes []Route,
	fromCard bool,
) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := peer.String()
	cur := s.data.PeerRoutes[k]
	changed := false

	if cur == nil {
		cur = &PeerRouteRecord{Peer: k}
		s.data.PeerRoutes[k] = cur
		changed = true
	}
	if len(encPub) == ed25519.PublicKeySize {
		ek := base64.RawURLEncoding.EncodeToString(encPub)
		if cur.EncPub != ek {
			cur.EncPub = ek
			changed = true
		}
	}
	shouldReplaceRoutes := false
	if fromCard {
		// Card imports only apply when we have no newer signed route_seq yet.
		if len(routes) > 0 && cur.RouteSeq == 0 {
			shouldReplaceRoutes = true
		}
	} else if routeSeq > cur.RouteSeq {
		shouldReplaceRoutes = true
		cur.RouteSeq = routeSeq
	}
	if shouldReplaceRoutes {
		cloned := make([]Route, 0, len(routes))
		for _, r := range routes {
			if strings.TrimSpace(r.URI) == "" {
				continue
			}
			if r.Caps == 0 {
				r.Caps = RouteCapEnvelope
			}
			cloned = append(cloned, r)
		}
		slices.SortFunc(cloned, func(a, b Route) int {
			if a.Priority != b.Priority {
				if a.Priority < b.Priority {
					return -1
				}
				return 1
			}
			return strings.Compare(a.URI, b.URI)
		})
		cur.Routes = cloned
		changed = true
	}
	if !changed {
		return false, nil
	}
	cur.UpdatedAt = s.now().Unix()
	return true, s.saveLocked()
}

// PeerRoutes returns the cached route record for peer, if any.
func (s *ClientStore) PeerRoutes(peer a2al.Address) (PeerRouteRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.data.PeerRoutes[peer.String()]
	if !ok || r == nil {
		return PeerRouteRecord{}, false
	}
	cp := *r
	cp.Routes = append([]Route(nil), r.Routes...)
	return cp, true
}

// AllPeersWithRoutes returns all peers for which at least one async route is cached.
func (s *ClientStore) AllPeersWithRoutes() []PeerRouteRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PeerRouteRecord, 0, len(s.data.PeerRoutes))
	for _, r := range s.data.PeerRoutes {
		if r == nil || len(r.Routes) == 0 {
			continue
		}
		cp := *r
		cp.Routes = append([]Route(nil), r.Routes...)
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b PeerRouteRecord) int {
		return strings.Compare(a.Peer, b.Peer)
	})
	return out
}

// NeedsRoutePush reports whether our local AID has a configured RouteSeq newer
// than what was last confirmed pushed to peer (returns current RouteSeq, true).
func (s *ClientStore) NeedsRoutePush(peer a2al.Address) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.RouteSeq == 0 {
		return 0, false
	}
	if r := s.data.PeerRoutes[peer.String()]; r != nil && r.PushedRouteSeq >= s.data.RouteSeq {
		return 0, false
	}
	return s.data.RouteSeq, true
}

// MarkRoutePushed records that ownRouteSeq was successfully delivered to peer.
func (s *ClientStore) MarkRoutePushed(peer a2al.Address, seq uint64) error {
	if seq == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := peer.String()
	cur := s.data.PeerRoutes[k]
	if cur == nil {
		cur = &PeerRouteRecord{Peer: k}
		s.data.PeerRoutes[k] = cur
	}
	if seq <= cur.PushedRouteSeq {
		return nil
	}
	cur.PushedRouteSeq = seq
	cur.UpdatedAt = s.now().Unix()
	return s.saveLocked()
}

// DeletePeer clears cached routes and staged markers for peer (e.g. on remove/block).
func (s *ClientStore) DeletePeer(peer a2al.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := peer.String()
	changed := false
	if _, ok := s.data.PeerRoutes[k]; ok {
		delete(s.data.PeerRoutes, k)
		changed = true
	}
	for id, st := range s.data.Staged {
		if st != nil && st.Peer == k {
			delete(s.data.Staged, id)
			changed = true
		}
	}
	prefix := k + "|"
	for okKey := range s.data.OutboundBlobRefs {
		if strings.HasPrefix(okKey, prefix) {
			delete(s.data.OutboundBlobRefs, okKey)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// MarkStaged records that (peer, epoch, seq) was staged at custodianURI under msgID.
func (s *ClientStore) MarkStaged(msgID [32]byte, peer a2al.Address, epoch, seq uint64, custodianURI string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idHex := hex.EncodeToString(msgID[:])
	s.data.Staged[idHex] = &StagedRecord{
		MsgID:        idHex,
		Peer:         peer.String(),
		Epoch:        epoch,
		Seq:          seq,
		CustodianURI: custodianURI,
		StagedAt:     s.now().Unix(),
	}
	return s.saveLocked()
}

// IsStaged reports whether (peer, epoch, seq) has an active staged record.
func (s *ClientStore) IsStaged(peer a2al.Address, epoch, seq uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps := peer.String()
	for _, st := range s.data.Staged {
		if st != nil && st.Peer == ps && st.Epoch == epoch && st.Seq == seq {
			return true
		}
	}
	return false
}

// ClearStagedForMsg removes any staged markers matching (peer, epoch, seq).
func (s *ClientStore) ClearStagedForMsg(peer a2al.Address, epoch, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps := peer.String()
	changed := false
	for id, st := range s.data.Staged {
		if st != nil && st.Peer == ps && st.Epoch == epoch && st.Seq == seq {
			delete(s.data.Staged, id)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// ConsumeAckedOutbox removes staged entries whose msg_id appears in ackedIDs
// and returns the matched records so the caller can mark them sent in chat.Store.
func (s *ClientStore) ConsumeAckedOutbox(ackedIDs [][]byte) []StagedRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var matched []StagedRecord
	for _, raw := range ackedIDs {
		if len(raw) != 32 {
			continue
		}
		k := hex.EncodeToString(raw)
		if st, ok := s.data.Staged[k]; ok && st != nil {
			matched = append(matched, *st)
			delete(s.data.Staged, k)
		}
	}
	if len(matched) > 0 {
		_ = s.saveLocked()
	}
	return matched
}

// UpsertInboundBlobRef validates and merges an EncryptedCASRef into this AID's
// bounded per-object inbound ref list (max MaxInboundRefsPerObject=4).
// Same (Key, Nonce, PlainSize, ChunkSize) merges Sources without duplicates;
// distinct keys append and evict oldest past the cap.
func (s *ClientStore) UpsertInboundBlobRef(objectID string, ref EncryptedCASRef) error {
	objKey := strings.ToLower(strings.TrimSpace(objectID))
	if len(objKey) != 64 {
		return ErrBadBlobRef
	}
	if _, err := hex.DecodeString(objKey); err != nil {
		return ErrBadBlobRef
	}
	if _, err := ValidateEncryptedCASRef(ref, objKey); err != nil {
		return err
	}
	ref.ObjectID = objKey
	ref.Sources = cloneBlobSources(ref.Sources)

	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.data.InboundBlobRefs[objKey]
	for i := range list {
		if list[i].Enc.Alg == ref.Enc.Alg &&
			list[i].Enc.Key == ref.Enc.Key &&
			list[i].Enc.Nonce == ref.Enc.Nonce &&
			list[i].Enc.PlainSize == ref.Enc.PlainSize &&
			list[i].Enc.ChunkSize == ref.Enc.ChunkSize {
			merged := cloneBlobSources(list[i].Sources)
			changed := false
			for _, src := range ref.Sources {
				if hasBlobSource(merged, src) {
					continue
				}
				if len(merged) >= MaxBlobSources {
					break
				}
				merged = append(merged, src)
				changed = true
			}
			if !changed {
				return nil
			}
			list[i].Sources = merged
			s.data.InboundBlobRefs[objKey] = list
			return s.saveLocked()
		}
	}
	list = append(list, ref)
	if len(list) > MaxInboundRefsPerObject {
		list = list[len(list)-MaxInboundRefsPerObject:]
	}
	s.data.InboundBlobRefs[objKey] = list
	return s.saveLocked()
}

// PutOutboundBlobRef persists the outbound EncryptedCASRef scoped to (scopePeer, objectID).
// scopePeer is peer.String() for 1v1 messages and "" for group or generic shares.
func (s *ClientStore) PutOutboundBlobRef(scopePeer, objectID string, ref EncryptedCASRef) error {
	objKey := strings.ToLower(strings.TrimSpace(objectID))
	if len(objKey) != 64 {
		return ErrBadBlobRef
	}
	if _, err := hex.DecodeString(objKey); err != nil {
		return ErrBadBlobRef
	}
	if _, err := ValidateEncryptedCASRef(ref, objKey); err != nil {
		return err
	}
	ref.ObjectID = objKey
	ref.Sources = cloneBlobSources(ref.Sources)
	scope := strings.TrimSpace(scopePeer)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.OutboundBlobRefs[outboundBlobKey(scope, objKey)] = &OutboundBlobRecord{
		ScopePeer: scope,
		ObjectID:  objKey,
		Ref:       ref,
		CreatedAt: s.now().Unix(),
	}
	return s.saveLocked()
}

// GetOutboundBlobRef looks up a persisted outbound ref for (scopePeer, objectID).
func (s *ClientStore) GetOutboundBlobRef(scopePeer, objectID string) (EncryptedCASRef, bool) {
	objKey := strings.ToLower(strings.TrimSpace(objectID))
	scope := strings.TrimSpace(scopePeer)
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.data.OutboundBlobRefs[outboundBlobKey(scope, objKey)]
	if !ok || rec == nil {
		return EncryptedCASRef{}, false
	}
	return cloneEncryptedCASRef(rec.Ref), true
}

// HasBlobRef reports whether this AID owns at least one EncryptedCASRef for objectID
// across either InboundBlobRefs or OutboundBlobRefs.
func (s *ClientStore) HasBlobRef(objectID string) bool {
	objKey := strings.ToLower(strings.TrimSpace(objectID))
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.data.InboundBlobRefs[objKey]) > 0 {
		return true
	}
	for _, rec := range s.data.OutboundBlobRefs {
		if rec != nil && rec.ObjectID == objKey && len(rec.Ref.Sources) > 0 {
			return true
		}
	}
	return false
}

// AllBlobRefsForObject returns all EncryptedCASRefs known to this AID for objectID
// (inbound refs first, followed by any outbound refs across all scopes).
func (s *ClientStore) AllBlobRefsForObject(objectID string) []EncryptedCASRef {
	objKey := strings.ToLower(strings.TrimSpace(objectID))
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []EncryptedCASRef
	for _, r := range s.data.InboundBlobRefs[objKey] {
		out = append(out, cloneEncryptedCASRef(r))
	}
	var outRecs []*OutboundBlobRecord
	for _, rec := range s.data.OutboundBlobRefs {
		if rec != nil && rec.ObjectID == objKey {
			outRecs = append(outRecs, rec)
		}
	}
	slices.SortFunc(outRecs, func(a, b *OutboundBlobRecord) int {
		if a.CreatedAt != b.CreatedAt {
			if a.CreatedAt > b.CreatedAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ScopePeer, b.ScopePeer)
	})
	for _, rec := range outRecs {
		out = append(out, cloneEncryptedCASRef(rec.Ref))
	}
	return out
}

func outboundBlobKey(scopePeer, objectID string) string {
	return scopePeer + "|" + objectID
}

func cloneBlobSources(srcs []BlobSource) []BlobSource {
	if len(srcs) == 0 {
		return nil
	}
	out := make([]BlobSource, len(srcs))
	copy(out, srcs)
	return out
}

func cloneEncryptedCASRef(r EncryptedCASRef) EncryptedCASRef {
	cp := r
	cp.Sources = cloneBlobSources(r.Sources)
	return cp
}

func hasBlobSource(list []BlobSource, cand BlobSource) bool {
	for _, s := range list {
		if s.URI == cand.URI && s.BoxOwner == cand.BoxOwner && strings.EqualFold(s.BlobID, cand.BlobID) {
			return true
		}
	}
	return false
}

// DefaultClientStorePath returns "{dataDir}/agents/{aid_hex}/custody.json".
func DefaultClientStorePath(dataDir string, aid a2al.Address) string {
	return filepath.Join(dataDir, "agents", hex.EncodeToString(aid[:]), "custody.json")
}
