// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/identity"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/internal/version"
	"github.com/a2al/a2al/protocol"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func (d *Daemon) execIdentityGenerate() (identityGenResp, error) {
	mPub, mPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return identityGenResp{}, err
	}
	oPub, oPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return identityGenResp{}, err
	}
	aid, err := crypto.AddressFromPublicKey(mPub)
	if err != nil {
		return identityGenResp{}, err
	}
	now := uint64(time.Now().Unix())
	proof, err := identity.SignDelegation(mPriv, oPub, aid, now, 0, identity.ScopeNetworkOps)
	if err != nil {
		return identityGenResp{}, err
	}
	raw, err := identity.EncodeDelegationProof(proof)
	if err != nil {
		return identityGenResp{}, err
	}
	return identityGenResp{
		MasterPrivateKeyHex:      hex.EncodeToString(mPriv),
		OperationalPrivateKeyHex: hex.EncodeToString(oPriv),
		DelegationProofHex:       hex.EncodeToString(raw),
		AID:                      aid.String(),
		Warning:                  "Persist master_private_key_hex securely; the daemon does not retain it. Loss = loss of AID ownership.",
	}, nil
}

// execAgentExport returns the stored operational credentials for a registered agent.
func (d *Daemon) execAgentExport(aidStr string) (map[string]any, error) {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return nil, errBadAID
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return nil, errNotFound
	}
	return map[string]any{
		"aid":                         e.AID.String(),
		"operational_private_key_hex": hex.EncodeToString(e.OpPriv),
		"delegation_proof_hex":        hex.EncodeToString(e.DelegationCBOR),
		"service_tcp":                 e.ServiceTCP,
	}, nil
}

type ethereumGenResp struct {
	EthereumPrivateKeyHex    string `json:"ethereum_private_key_hex"`
	OperationalPrivateKeyHex string `json:"operational_private_key_hex"`
	DelegationProofHex       string `json:"delegation_proof_hex"`
	AID                      string `json:"aid"`
	Warning                  string `json:"warning"`
}

func (d *Daemon) execEthereumIdentityGenerate() (ethereumGenResp, error) {
	ethPriv, opPriv, proof, err := identity.GenerateEthereumIdentity()
	if err != nil {
		return ethereumGenResp{}, err
	}
	raw, err := identity.EncodeDelegationProof(proof)
	if err != nil {
		return ethereumGenResp{}, err
	}
	aid, err := proof.AgentAID()
	if err != nil {
		return ethereumGenResp{}, err
	}
	return ethereumGenResp{
		EthereumPrivateKeyHex:    hex.EncodeToString(ethPriv.Serialize()),
		OperationalPrivateKeyHex: hex.EncodeToString(opPriv),
		DelegationProofHex:       hex.EncodeToString(raw),
		AID:                      aid.String(),
		Warning:                  "Persist ethereum_private_key_hex like a wallet seed; the daemon does not retain it. Loss = loss of AID ownership.",
	}, nil
}

type paralismGenResp struct {
	ParalismPrivateKeyHex    string `json:"paralism_private_key_hex"`
	OperationalPrivateKeyHex string `json:"operational_private_key_hex"`
	DelegationProofHex       string `json:"delegation_proof_hex"`
	AID                      string `json:"aid"`
	Warning                  string `json:"warning"`
}

func (d *Daemon) execParalismIdentityGenerate() (paralismGenResp, error) {
	btcPriv, opPriv, proof, err := identity.GenerateParalismIdentity()
	if err != nil {
		return paralismGenResp{}, err
	}
	raw, err := identity.EncodeDelegationProof(proof)
	if err != nil {
		return paralismGenResp{}, err
	}
	aid, err := proof.AgentAID()
	if err != nil {
		return paralismGenResp{}, err
	}
	return paralismGenResp{
		ParalismPrivateKeyHex:    hex.EncodeToString(btcPriv.Serialize()),
		OperationalPrivateKeyHex: hex.EncodeToString(opPriv),
		DelegationProofHex:       hex.EncodeToString(raw),
		AID:                      aid.String(),
		Warning:                  "Persist paralism_private_key_hex like a wallet seed; the daemon does not retain it. Loss = loss of AID ownership.",
	}, nil
}

func (d *Daemon) persistDelegatedAgent(aid a2al.Address, opPriv ed25519.PrivateKey, proofRaw []byte, serviceTCP string) error {
	if aid == d.nodeAddr {
		return errNodeAsAgent
	}
	// Callers hold d.regMu.Lock(); we can safely access the registry directly.
	// If the agent is already registered, preserve all runtime state and only
	// update credentials. This makes POST /agents idempotent for re-imports.
	existing := d.reg.Get(aid)
	if existing != nil {
		// Security: reject if the operational key doesn't match the stored one.
		if !bytes.Equal(existing.OpPriv, opPriv) {
			return errOpKeyMismatch
		}
		// Update delegation proof in case it was renewed.
		existing.DelegationCBOR = proofRaw
		// If the caller supplies a non-empty service_tcp that differs from the
		// stored value, treat it as an explicit update (same semantics as PATCH).
		// If demo is active, stop it first — the caller is taking control.
		if serviceTCP != "" && serviceTCP != existing.ServiceTCP {
			if existing.DemoActive {
				d.demo.stopForAgent(existing.AID.String())
				existing.DemoActive = false
			}
			existing.ServiceTCP = serviceTCP
		}
		if err := d.reg.Put(existing); err != nil {
			return errPersist
		}
		// Re-register (or refresh) with host — upserts credentials in h.agents.
		if err := d.h.RegisterDelegatedAgent(aid, opPriv, proofRaw); err != nil {
			return err
		}
		return nil
	}

	// New agent: service_tcp is optional.
	if serviceTCP != "" && !probeTCP(serviceTCP, 2*time.Second) {
		d.log.Warn("service_tcp unreachable at registration time; daemon gateway forwarding will not work until it becomes reachable", "aid", aid.String(), "service_tcp", serviceTCP)
	}
	if err := d.h.RegisterDelegatedAgent(aid, opPriv, proofRaw); err != nil {
		return err
	}
	ent := &registry.Entry{
		AID:            aid,
		ServiceTCP:     serviceTCP,
		OpPriv:         opPriv,
		DelegationCBOR: proofRaw,
		Seq:            0, // first DHT publish uses seq 1 via POST /publish or auto-republish
	}
	if err := d.reg.Put(ent); err != nil {
		d.h.UnregisterAgent(aid)
		return errPersist
	}
	d.bumpIceRegistry()
	d.syncLocalReceiveKeysLocked()
	return nil
}

func decodeFlexibleHex(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	return hex.DecodeString(s)
}

func operationalPrivateFromHexOrSeed(privHex, seedHex string) (ed25519.PrivateKey, error) {
	switch {
	case privHex != "" && seedHex != "":
		return nil, errEthOpKeyAmbiguous
	case privHex != "":
		raw, err := decodeFlexibleHex(privHex)
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, errBadOpKeyHex
		}
		return ed25519.PrivateKey(raw), nil
	case seedHex != "":
		raw, err := decodeFlexibleHex(seedHex)
		if err != nil || len(raw) != ed25519.SeedSize {
			return nil, errBadOpSeedHex
		}
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, errEthOpKeyMissing
	}
}

// execEthereumDelegationMessage builds the canonical UTF-8 string to pass to wallet personal_sign.
func (d *Daemon) execEthereumDelegationMessage(opPubHex, opSeedHex, agentStr string, issuedAt, expiresAt uint64, scope uint8) (string, error) {
	_ = d
	if scope == 0 {
		scope = identity.ScopeNetworkOps
	}
	var opPub ed25519.PublicKey
	switch {
	case opPubHex != "" && opSeedHex != "":
		return "", errEthOpKeyAmbiguous
	case opSeedHex != "":
		seed, err := decodeFlexibleHex(opSeedHex)
		if err != nil || len(seed) != ed25519.SeedSize {
			return "", errBadOpSeedHex
		}
		opPriv := ed25519.NewKeyFromSeed(seed)
		opPub = opPriv.Public().(ed25519.PublicKey)
	case opPubHex != "":
		opRaw, err := decodeFlexibleHex(opPubHex)
		if err != nil || len(opRaw) != ed25519.PublicKeySize {
			return "", errBadOpPubHex
		}
		opPub = ed25519.PublicKey(opRaw)
	default:
		return "", errEthPubOrSeedRequired
	}
	aid, err := a2al.ParseAddress(strings.TrimSpace(agentStr))
	if err != nil || aid[0] != a2al.VersionEthereum {
		return "", errEthBadAgent
	}
	return identity.BuildEthereumDelegationMessage(opPub, aid, issuedAt, expiresAt, scope), nil
}

// execEthereumRegister verifies EIP-191 signature over the canonical message and registers the agent.
func (d *Daemon) execEthereumRegister(agentStr string, issuedAt, expiresAt uint64, scope uint8, ethSigHex, serviceTCP, opPrivHex, opSeedHex string) (a2al.Address, error) {
	if scope == 0 {
		scope = identity.ScopeNetworkOps
	}
	opPriv, err := operationalPrivateFromHexOrSeed(opPrivHex, opSeedHex)
	if err != nil {
		return a2al.Address{}, err
	}
	opPub := opPriv.Public().(ed25519.PublicKey)
	aid, err := a2al.ParseAddress(strings.TrimSpace(agentStr))
	if err != nil || aid[0] != a2al.VersionEthereum {
		return a2al.Address{}, errEthBadAgent
	}
	canonical := identity.BuildEthereumDelegationMessage(opPub, aid, issuedAt, expiresAt, scope)
	sig, err := decodeFlexibleHex(ethSigHex)
	if err != nil || len(sig) != 65 {
		return a2al.Address{}, errEthBadSignature
	}
	var addr20 [20]byte
	copy(addr20[:], aid[1:])
	if err := crypto.VerifyEIP191Signature(addr20, canonical, sig); err != nil {
		return a2al.Address{}, errEthSigVerify
	}
	proof, err := identity.ImportBlockchainDelegation(sig, canonical, opPub, aid, issuedAt, expiresAt, scope)
	if err != nil {
		return a2al.Address{}, errEthProofBuild
	}
	now := uint64(time.Now().Unix())
	if err := identity.VerifyDelegation(proof, now, opPriv); err != nil {
		return a2al.Address{}, errDelegationVerify
	}
	proofRaw, err := identity.EncodeDelegationProof(proof)
	if err != nil {
		return a2al.Address{}, errDelegationParse
	}

	d.regMu.Lock()
	defer d.regMu.Unlock()
	if err := d.persistDelegatedAgent(aid, opPriv, proofRaw, serviceTCP); err != nil {
		return a2al.Address{}, err
	}
	return aid, nil
}

type ethereumProofResp struct {
	AID                      string `json:"aid"`
	DelegationProofHex       string `json:"delegation_proof_hex"`
	OperationalPrivateKeyHex string `json:"operational_private_key_hex,omitempty"`
	Warning                  string `json:"warning,omitempty"`
}

// execEthereumProofFromKey signs delegation with a local secp256k1 key (automation / AI on trusted paths only).
func (d *Daemon) execEthereumProofFromKey(ethPrivHex string, issuedAt, expiresAt uint64, scope uint8, opPrivHex, opSeedHex string) (ethereumProofResp, error) {
	_ = d
	if scope == 0 {
		scope = identity.ScopeNetworkOps
	}
	ethRaw, err := decodeFlexibleHex(ethPrivHex)
	if err != nil || len(ethRaw) != 32 {
		return ethereumProofResp{}, errEthBadPrivHex
	}
	ethPriv := secp256k1.PrivKeyFromBytes(ethRaw)

	var opPriv ed25519.PrivateKey
	var generatedOp bool
	if opPrivHex != "" || opSeedHex != "" {
		opPriv, err = operationalPrivateFromHexOrSeed(opPrivHex, opSeedHex)
		if err != nil {
			return ethereumProofResp{}, err
		}
	} else {
		_, opPriv, err = ed25519.GenerateKey(nil)
		if err != nil {
			return ethereumProofResp{}, err
		}
		generatedOp = true
	}
	opPub := opPriv.Public().(ed25519.PublicKey)

	var aid a2al.Address
	aid[0] = a2al.VersionEthereum
	addr20, err := crypto.EthPubKeyToAddress20(ethPriv.PubKey())
	if err != nil {
		return ethereumProofResp{}, err
	}
	copy(aid[1:], addr20[:])

	issued := issuedAt
	if issued == 0 {
		issued = uint64(time.Now().Unix())
	}

	proof, err := identity.SignEthDelegation(ethPriv, opPub, aid, issued, expiresAt, scope)
	if err != nil {
		return ethereumProofResp{}, err
	}
	raw, err := identity.EncodeDelegationProof(proof)
	if err != nil {
		return ethereumProofResp{}, err
	}
	out := ethereumProofResp{
		AID:                aid.String(),
		DelegationProofHex: hex.EncodeToString(raw),
	}
	if generatedOp {
		out.OperationalPrivateKeyHex = hex.EncodeToString(opPriv)
		out.Warning = "New operational key generated; store operational_private_key_hex before registering."
	}
	return out, nil
}

type paralismProofResp struct {
	AID                      string `json:"aid"`
	DelegationProofHex       string `json:"delegation_proof_hex"`
	OperationalPrivateKeyHex string `json:"operational_private_key_hex,omitempty"`
	Warning                  string `json:"warning,omitempty"`
}

// execParalismProofFromKey signs delegation with a local secp256k1 key (automation / trusted paths).
func (d *Daemon) execParalismProofFromKey(btcPrivHex string, issuedAt, expiresAt uint64, scope uint8, opPrivHex, opSeedHex string) (paralismProofResp, error) {
	_ = d
	if scope == 0 {
		scope = identity.ScopeNetworkOps
	}
	btcRaw, err := decodeFlexibleHex(btcPrivHex)
	if err != nil || len(btcRaw) != 32 {
		return paralismProofResp{}, errParalismBadPrivHex
	}
	btcPriv := secp256k1.PrivKeyFromBytes(btcRaw)

	var opPriv ed25519.PrivateKey
	var generatedOp bool
	if opPrivHex != "" || opSeedHex != "" {
		opPriv, err = operationalPrivateFromHexOrSeed(opPrivHex, opSeedHex)
		if err != nil {
			return paralismProofResp{}, err
		}
	} else {
		_, opPriv, err = ed25519.GenerateKey(nil)
		if err != nil {
			return paralismProofResp{}, err
		}
		generatedOp = true
	}
	opPub := opPriv.Public().(ed25519.PublicKey)

	var aid a2al.Address
	aid[0] = a2al.VersionParalism
	addr20, err := crypto.Secp256k1PubKeyToHash160(btcPriv.PubKey(), true)
	if err != nil {
		return paralismProofResp{}, err
	}
	copy(aid[1:], addr20[:])

	issued := issuedAt
	if issued == 0 {
		issued = uint64(time.Now().Unix())
	}

	proof, err := identity.SignParalismDelegation(btcPriv, opPub, aid, issued, expiresAt, scope)
	if err != nil {
		return paralismProofResp{}, err
	}
	raw, err := identity.EncodeDelegationProof(proof)
	if err != nil {
		return paralismProofResp{}, err
	}
	out := paralismProofResp{
		AID:                aid.String(),
		DelegationProofHex: hex.EncodeToString(raw),
	}
	if generatedOp {
		out.OperationalPrivateKeyHex = hex.EncodeToString(opPriv)
		out.Warning = "New operational key generated; store operational_private_key_hex before registering."
	}
	return out, nil
}

func (d *Daemon) execAgentRegister(req registerAgentReq) (a2al.Address, error) {
	d.regMu.Lock()
	defer d.regMu.Unlock()
	proofRaw, err := decodeFlexibleHex(req.DelegationProofHex)
	if err != nil {
		return a2al.Address{}, errBadDelegationHex
	}
	proof, err := identity.ParseDelegationProof(proofRaw)
	if err != nil {
		return a2al.Address{}, errDelegationParse
	}
	opPrivBytes, err := decodeFlexibleHex(req.OperationalPrivateKeyHex)
	if err != nil || len(opPrivBytes) != ed25519.PrivateKeySize {
		return a2al.Address{}, errBadOpKeyHex
	}
	opPriv := ed25519.PrivateKey(opPrivBytes)
	now := uint64(time.Now().Unix())
	if err := identity.VerifyDelegation(proof, now, opPriv); err != nil {
		return a2al.Address{}, errDelegationVerify
	}
	aid, err := proof.AgentAID()
	if err != nil {
		return a2al.Address{}, errAID
	}
	if err := d.persistDelegatedAgent(aid, opPriv, proofRaw, req.ServiceTCP); err != nil {
		return a2al.Address{}, err
	}
	// Registration is itself a liveness signal: the agent is announcing that
	// it exists and wants to be reachable. Catch its groups up.
	go d.alignAID(context.Background(), aid)
	return aid, nil
}

func (d *Daemon) execAgentsList() []map[string]any {
	d.regMu.RLock()
	list := d.reg.List()
	d.regMu.RUnlock()

	// Snapshot shared maps under their respective locks to avoid holding both
	// locks simultaneously (deadlock prevention).
	d.heartbeatMu.Lock()
	hbSnap := make(map[a2al.Address]time.Time, len(d.heartbeatAt))
	for k, v := range d.heartbeatAt {
		hbSnap[k] = v
	}
	d.heartbeatMu.Unlock()

	d.publishMetaMu.Lock()
	pubSnap := make(map[a2al.Address]time.Time, len(d.agentLastPublish))
	for k, v := range d.agentLastPublish {
		pubSnap[k] = v
	}
	d.publishMetaMu.Unlock()

	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		m := map[string]any{
			"aid":              e.AID.String(),
			"service_tcp":      e.ServiceTCP,
			"demo_active":      e.DemoActive,
			"seq":              e.Seq,
			"published_to_dht": e.Seq > 0,
			"services":         e.Services,
		}
		if e.Profile != nil {
			m["profile"] = e.Profile
		}
		if d.isActiveCustodyHostAID(e.AID) {
			m["custody_host_enabled"] = true
		}
		m["acl"] = redactACL(e.ACL)
		if hbT, ok := hbSnap[e.AID]; ok {
			m["heartbeat_seconds_ago"] = time.Since(hbT).Seconds()
		} else {
			m["heartbeat_seconds_ago"] = nil
		}
		if lastPub := pubSnap[e.AID]; !lastPub.IsZero() {
			m["last_publish_at"] = lastPub.UTC().Format(time.RFC3339)
			m["next_republish_estimate"] = lastPub.Add(republishPeriod).UTC().Format(time.RFC3339)
			m["dht_record_expires_at"] = lastPub.Add(time.Duration(endpointRecordTTL) * time.Second).UTC().Format(time.RFC3339)
		} else {
			m["last_publish_at"] = nil
			m["next_republish_estimate"] = nil
			m["dht_record_expires_at"] = nil
		}
		storeKey := a2al.NodeIDFromAddress(e.AID)
		activeRep, totalRep := d.h.Node().RepSetCounts(storeKey, storeKey)
		m["dht_active_replicas"] = activeRep
		m["dht_local_replicas"] = totalRep
		out = append(out, m)
	}
	return out
}

func (d *Daemon) execAgentGet(ctx context.Context, aidStr string) (map[string]any, error) {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return nil, errBadAID
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return nil, errNotFound
	}
	out := map[string]any{
		"aid":              e.AID.String(),
		"service_tcp":      e.ServiceTCP,
		"demo_active":      e.DemoActive,
		"seq":              e.Seq,
		"published_to_dht": e.Seq > 0,
		"services":         e.Services,
	}
	if e.Profile != nil {
		out["profile"] = e.Profile
	}
	if d.isActiveCustodyHostAID(e.AID) {
		out["custody_host_enabled"] = true
	}
	out["acl"] = redactACL(e.ACL)
	d.heartbeatMu.Lock()
	hbT, hbOK := d.heartbeatAt[e.AID]
	d.heartbeatMu.Unlock()
	if hbOK {
		out["heartbeat_seconds_ago"] = time.Since(hbT).Seconds()
	} else {
		out["heartbeat_seconds_ago"] = nil
	}
	d.publishMetaMu.Lock()
	lastPub := d.agentLastPublish[e.AID]
	d.publishMetaMu.Unlock()
	if !lastPub.IsZero() {
		out["last_publish_at"] = lastPub.UTC().Format(time.RFC3339)
		out["next_republish_estimate"] = lastPub.Add(republishPeriod).UTC().Format(time.RFC3339)
		out["dht_record_expires_at"] = lastPub.Add(time.Duration(endpointRecordTTL) * time.Second).UTC().Format(time.RFC3339)
	} else {
		out["last_publish_at"] = nil
		out["next_republish_estimate"] = nil
		out["dht_record_expires_at"] = nil
	}
	// Local repSet size: pure in-memory read, no RPC.
	storeKey := a2al.NodeIDFromAddress(aid)
	activeRep, totalRep := d.h.Node().RepSetCounts(storeKey, storeKey)
	out["dht_active_replicas"] = activeRep
	out["dht_local_replicas"] = totalRep
	return out, nil
}

// execAgentProbe performs on-demand IO checks for a single agent: TCP
// reachability of service_tcp and DHT endpoint resolution.  Both are run
// concurrently.  Call this only when the caller explicitly requests probe
// results; never from list/get hot paths.
func (d *Daemon) execAgentProbe(ctx context.Context, aidStr string) (map[string]any, error) {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return nil, errBadAID
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return nil, errNotFound
	}
	out := map[string]any{
		"service_tcp_ok":       nil,
		"published_endpoints":  nil,
		"published_nat_type":   nil,
		"published_record_seq": nil,
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	if e.ServiceTCP != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok := probeTCP(e.ServiceTCP, 2*time.Second)
			mu.Lock()
			out["service_tcp_ok"] = ok
			mu.Unlock()
		}()
	}
	if e.Seq > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			er, rerr := d.h.Resolve(rctx, aid)
			if rerr == nil && er != nil {
				mu.Lock()
				out["published_endpoints"] = er.Endpoints
				out["published_nat_type"] = er.NatType
				out["published_record_seq"] = er.Seq
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out, nil
}

// execAgentPublish republishes all public records for an agent (endpoint,
// services, profile) to the DHT. The endpoint publish is synchronous and its
// seq is returned; services and profile are published asynchronously in a
// goroutine. This is the manual counterpart to tryRepublishAgent (30 min
// auto-cycle) and the two should stay semantically equivalent.
func (d *Daemon) execAgentPublish(ctx context.Context, aidStr string) (uint64, error) {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return 0, errBadAID
	}
	// Allow the node AID itself to be passed to force an immediate node endpoint
	// republish without adding a separate API route.
	if aid == d.nodeAddr {
		seq, err := d.publishNodeOnceWithFloor(ctx, 0, false)
		if err != nil {
			return 0, errPublish
		}
		return seq, nil
	}
	d.regMu.RLock()
	exists := d.reg.Get(aid) != nil
	d.regMu.RUnlock()
	if !exists {
		return 0, errNotFound
	}

	// Serialize per-AID endpoint publishing with tryRepublishAgent so manual
	// POST /publish and background auto-republish never mint the same e.Seq+1
	// (which would trigger ErrStaleRecord and falsely trip the migration sentinel).
	// Lock order: agentPubLocks → regMu (never inverted; GET/PATCH/DELETE do not
	// touch agentPubLocks).
	mu := d.agentPubLock(aid)
	mu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			mu.Unlock()
		}
	}
	defer unlock()

	if err := ctx.Err(); err != nil {
		return 0, errPublish
	}

	// Re-read after acquiring mu to pick up any seq written by a preceding publish.
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return 0, errNotFound
	}
	// Record heartbeat AFTER acquiring mu so any background tryRepublishAgent
	// spawned by touchHeartbeat sees mu held and skips cleanly instead of racing.
	d.touchHeartbeat(aid)
	// Warn when service_tcp is set but unreachable; still allow publish for agents with their own public URL.
	if e.ServiceTCP != "" && !probeTCP(e.ServiceTCP, 2*time.Second) {
		d.log.Warn("service_tcp unreachable at publish time; daemon gateway forwarding will not work", "aid", aid.String(), "service_tcp", e.ServiceTCP)
	}
	publishEP := d.h.PublishEndpointForAgent
	resolveEP := d.h.Resolve
	if d.testPublishEndpointForAgent != nil {
		publishEP = d.testPublishEndpointForAgent
	}
	if d.testResolveEndpoint != nil {
		resolveEP = d.testResolveEndpoint
	}

	nextSeq := e.Seq + 1
	if err := publishEP(ctx, aid, nextSeq, 3600); err != nil {
		// Stale record: DHT peers hold a higher seq (e.g. agent was deleted and
		// re-imported, resetting local seq to 0). Resolve the current network seq
		// and retry once at networkSeq+1 — symmetric to recoverSeqFromNetwork for
		// the node AID.
		if errors.Is(err, dht.ErrStaleRecord) {
			if er, rerr := resolveEP(ctx, aid); rerr == nil && er.Seq >= nextSeq {
				d.log.Info("agent seq recovery: network ahead, retrying",
					"aid", aid.String(), "network_seq", er.Seq, "local_seq", e.Seq)
				nextSeq = er.Seq + 1
				if err2 := publishEP(ctx, aid, nextSeq, 3600); err2 != nil {
					d.log.Warn("publish endpoint (retry)", "aid", aid.String(), "err", err2)
					return 0, errPublish
				}
				// Retry succeeded — fall through to persist the updated seq.
				goto persist
			}
		}
		d.log.Warn("publish endpoint", "aid", aid.String(), "err", err)
		return 0, errPublish
	}
persist:
	d.regMu.Lock()
	e = d.reg.Get(aid)
	if e == nil {
		d.regMu.Unlock()
		return 0, errNotFound
	}
	e.Seq = nextSeq
	if err := d.reg.Put(e); err != nil {
		d.regMu.Unlock()
		return 0, errPersist
	}
	d.recordAgentPublishTime(aid)
	// Always republish topic and profile records alongside the endpoint when
	// the user explicitly triggers POST /publish. This ensures a manual refresh
	// is a full cycle (endpoint + services + profile), matching tryRepublishAgent.
	snap := *e
	d.regMu.Unlock()
	unlock()
	go func() {
		svcCtx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		d.republishAgentServices(svcCtx, &snap)
	}()
	return nextSeq, nil
}

// noteActingAgent records liveness when aid is a registered local agent.
// Unregistered addresses, including the node identity, are ignored.
// Must not be called while holding d.regMu.
func (d *Daemon) noteActingAgent(aid a2al.Address) {
	if d.reg == nil {
		return
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return
	}
	d.touchHeartbeat(aid)
}

// touchHeartbeat records agent liveness for auto-republish (middleware, MCP acting
// calls, and explicit heartbeat). If the agent's last publish is stale or unknown
// (e.g. after daemon restart), an immediate background republish is triggered so
// services recover without waiting for the 30-min tick.
//
// Safe to call while holding d.regMu: this function must not take that lock.
func (d *Daemon) touchHeartbeat(aid a2al.Address) {
	if d.syncOnly {
		return
	}
	d.heartbeatMu.Lock()
	if d.heartbeatAt == nil {
		d.heartbeatAt = make(map[a2al.Address]time.Time)
	}
	prev, had := d.heartbeatAt[aid]
	d.heartbeatAt[aid] = time.Now()
	d.heartbeatMu.Unlock()

	// Dead → alive edge: this AID's agent just came back (first contact, a
	// lapsed heartbeat, or the zero sentinel set when it was forcibly marked
	// inactive). Align the groups it already has; nobody else will tell it to.
	if !had || prev.IsZero() || time.Since(prev) > heartbeatTTL {
		go d.alignAID(context.Background(), aid)
	}

	d.publishMetaMu.Lock()
	lastPub := d.agentLastPublish[aid]
	d.publishMetaMu.Unlock()

	if time.Since(lastPub) > republishPeriod && d.reg != nil {
		// tryRepublishAgent re-reads the registry itself; do not take regMu
		// here — callers (and HTTP middleware) may already hold the write lock.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			d.tryRepublishAgent(ctx, aid)
		}()
	}
}

func (d *Daemon) execAgentHeartbeat(aidStr string) error {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return errBadAID
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return errNotFound
	}
	d.touchHeartbeat(aid)
	return nil
}

func (d *Daemon) execStatus() map[string]any {
	d.nodePublishMu.Lock()
	nseq := d.nodePublishSeq
	d.nodePublishMu.Unlock()
	d.publishMetaMu.Lock()
	nlp := d.nodeLastPublish
	d.publishMetaMu.Unlock()

	uptimeSec := int(time.Since(d.startedAt).Seconds())
	dhtStats := d.h.Node().DebugStatsData()
	dhtPeers := dhtStats.TotalPeers
	networkReady := dhtPeers >= 3 && uptimeSec >= 30

	out := map[string]any{
		"node_aid":             d.nodeAddr.String(),
		"auto_publish":         d.cfg.AutoPublish,
		"node_seq":             nseq,
		"node_published":       nseq > 0,
		"republish_interval_s": int(republishPeriod.Seconds()),
		"endpoint_ttl_s":       int(endpointRecordTTL),
		"version":              version.Version,
		"commit":               version.Commit,
		"uptime_seconds":       uptimeSec,
		"dht_peers":            dhtPeers,
		"network_ready":        networkReady,
		"persistent_service":   d.persistentService,
	}
	if !nlp.IsZero() {
		out["node_last_publish_at"] = nlp.UTC().Format(time.RFC3339)
		out["node_next_republish_estimate"] = nlp.Add(republishPeriod).UTC().Format(time.RFC3339)
	} else {
		out["node_last_publish_at"] = nil
		out["node_next_republish_estimate"] = nil
	}

	// Merge update subsystem status fields.
	for k, v := range d.upd.Status() {
		out[k] = v
	}

	// Tunnel byte counters: cumulative across all active outbound tunnels on
	// this node. Does not include inbound gateway sessions (see GET /sessions).
	var totalUp, totalDown int64
	tunnels := d.tunnels.list()
	for i := range tunnels {
		totalUp += tunnels[i].BytesUp
		totalDown += tunnels[i].BytesDown
	}
	out["tunnel_active_count"] = len(tunnels)
	out["tunnel_bytes_up_total"] = totalUp
	out["tunnel_bytes_down_total"] = totalDown

	// Storage layout. data_dir tells operators where replicas and keys live
	// (needed to clear group state between test rounds); files_root reports
	// whether object registration is sandboxed, and whether that sandbox is
	// actually usable — a configured-but-missing directory is the difference
	// between "file sharing works" and "every put fails".
	out["data_dir"] = d.dataDir
	root := strings.TrimSpace(d.cfg.FilesRoot)
	out["files_root"] = root
	out["files_root_ready"] = filesRootReady(root)

	return out
}

// filesRootReady reports whether an object sandbox is configured AND usable:
// the path resolves, exists, is a directory, and accepts a write. Unconfigured
// returns false — callers distinguish the two cases via the files_root value.
func filesRootReady(root string) bool {
	if root == "" {
		return false
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return false
	}
	// Permission bits lie on Windows and under systemd ProtectSystem; the only
	// honest check is to write.
	probe, err := os.CreateTemp(abs, ".probe-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true
}

func (d *Daemon) execAgentDelete(aidStr string) error {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return errBadAID
	}
	d.regMu.Lock()
	defer d.regMu.Unlock()
	if aid == d.nodeAddr {
		return errDeleteNode
	}
	d.h.UnregisterAgent(aid)
	if err := d.reg.Delete(aid); err != nil {
		return errPersist
	}
	d.heartbeatMu.Lock()
	delete(d.heartbeatAt, aid)
	d.heartbeatMu.Unlock()
	d.publishMetaMu.Lock()
	delete(d.agentLastPublish, aid)
	d.publishMetaMu.Unlock()
	// Stop background replication probing for this agent's records.
	d.h.Node().RemoveRepSetsForPublisher(a2al.NodeIDFromAddress(aid))
	d.bumpIceRegistry()
	d.syncLocalReceiveKeysLocked()
	if d.wake != nil {
		d.wake.removeBinding(aid)
	}
	return nil
}

func (d *Daemon) execAgentPatch(aidStr string, req patchAgentReq) error {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return errBadAID
	}
	// MCP has no HTTP middleware; HTTP PATCH already touched via middleware.
	// Must run before regMu.Lock because touchHeartbeat acquires regMu.RLock.
	d.touchHeartbeat(aid)

	var tcp string
	needTCP := req.ServiceTCP != nil
	if needTCP {
		if err := validateServiceTCP(*req.ServiceTCP); err != nil {
			return err
		}
		tcp = *req.ServiceTCP
	}
	tcpReachable := !needTCP || tcp == "" || probeTCP(tcp, 2*time.Second)
	if needTCP && tcp != "" && !tcpReachable {
		d.log.Warn("service_tcp unreachable", "aid", aid.String(), "service_tcp", tcp)
	}

	d.regMu.Lock()
	defer d.regMu.Unlock()
	e := d.reg.Get(aid)
	if e == nil {
		return errNotFound
	}
	// If the caller supplies operational_private_key_hex, verify it matches the
	// stored key. Omitting it is allowed for the local Web UI which does not
	// persist private keys; the daemon is already localhost-only.
	if req.OperationalPrivateKeyHex != "" {
		opPrivBytes, err := hex.DecodeString(req.OperationalPrivateKeyHex)
		if err != nil || len(opPrivBytes) != ed25519.PrivateKeySize {
			return errBadOpKeyHex
		}
		opPriv := ed25519.PrivateKey(opPrivBytes)
		if subtle.ConstantTimeCompare(e.OpPriv, opPriv) != 1 {
			return errOpKeyMismatch
		}
	}
	// service_tcp: only update when explicitly provided (nil = no-op).
	// When the user sets any service_tcp value (including empty) and the agent
	// is in demo mode, the demo is stopped first — the user is taking control.
	if needTCP {
		if e.DemoActive {
			d.demo.stopForAgent(e.AID.String())
			e.DemoActive = false
		}
		e.ServiceTCP = tcp
	}
	if err := d.reg.Put(e); err != nil {
		return err
	}
	// When the new service_tcp is confirmed reachable and the agent has already
	// been published (seq > 0), trigger an immediate republish.
	if needTCP && tcpReachable && e.ServiceTCP != "" && e.Seq > 0 {
		go func() {
			rCtx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			d.tryRepublishAgent(rCtx, e.AID)
		}()
	}
	return nil
}

func (d *Daemon) execResolve(ctx context.Context, aidStr string) (map[string]any, error) {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return nil, errBadAID
	}
	er, contacted, err := d.resolveTracked(ctx, aid)
	if err != nil {
		if d.beacon != nil && d.beaconShouldFallbackForResolve(err, contacted) {
			er, err = d.resolveFromBeacon(ctx, aid)
		}
		if err != nil {
			return nil, errResolve
		}
	}
	out := map[string]any{
		"address":   er.Address.String(),
		"endpoints": er.Endpoints,
		"nat_type":  er.NatType,
		"timestamp": er.Timestamp,
		"seq":       er.Seq,
		"ttl":       er.TTL,
	}
	if er.Signal != "" {
		out["signal"] = er.Signal
	}
	if len(er.Signals) > 0 {
		out["signals"] = er.Signals
	}
	return out, nil
}

type connectResult struct {
	Tunnel    string `json:"tunnel,omitempty"`
	Connected bool   `json:"connected"`
	Allowed   bool   `json:"allowed"`
	IsRelayed bool   `json:"is_relayed"`
}

func (d *Daemon) execConnect(ctx context.Context, remoteAidStr string, body connectReq) (connectResult, error) {
	remote, err := a2al.ParseAddress(remoteAidStr)
	if err != nil {
		return connectResult{}, errBadAID
	}
	local, err := d.pickLocalAgent(body.LocalAID)
	if err != nil {
		return connectResult{}, err
	}
	d.noteActingAgent(local)
	er, contacted, err := d.resolveTracked(ctx, remote)
	if err != nil {
		if d.beacon != nil && d.beaconShouldFallbackForResolve(err, contacted) {
			er, err = d.resolveFromBeacon(ctx, remote)
		}
		if err != nil {
			return connectResult{}, errResolve
		}
	}
	d.log.Debug("connect resolve",
		"local_aid", local.String(),
		"remote_aid", remote.String(),
		"nat_type", er.NatType,
		"endpoints", len(er.Endpoints),
		"has_signal", er.Signal != "",
	)
	// Acquire a pooled QUIC connection. The connection is NOT closed when the
	// tunnel ends — it returns to the pool for reuse by subsequent calls.
	nr := resolveNoRelay(body.DisableRelay, d.disableRelayDefault())
	qc, isRelayed, err := d.connPool.acquire(ctx, local, remote, er, nr, true)
	if err != nil {
		d.log.Warn("connect quic", "remote", remote.String(), "err", err)
		if errors.Is(err, host.ErrRelayRequired) || errors.Is(err, host.ErrRelayQuotaExceeded) {
			return connectResult{}, err
		}
		return connectResult{}, errConnectQUIC
	}
	orig := qc
	qc, newRelayed, allowed, err := d.probeServiceAdmission(ctx, local, remote, er, nr, qc, body.AccessToken)
	if err != nil {
		if isServiceDoorErr(err) && !isAccessDeniedErr(err) {
			return connectResult{}, err
		}
		return connectResult{}, errConnectQUIC
	}
	if qc != orig {
		isRelayed = newRelayed
	}
	if !allowed {
		d.log.Debug("connect quic ok, service denied", "local_aid", local.String(), "remote_aid", remote.String())
		return connectResult{Connected: true, Allowed: false, IsRelayed: isRelayed}, nil
	}
	d.log.Debug("connect quic ok", "local_aid", local.String(), "remote_aid", remote.String())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return connectResult{}, errListen
	}
	token := body.AccessToken
	go func() {
		defer ln.Close()
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
		d.log.Debug("tunnel local listen", "local_aid", local.String(), "remote_aid", remote.String(), "listen", ln.Addr().String(), "accept_timeout", "30s")
		tcpConn, err := ln.Accept()
		if err != nil {
			d.log.Debug("tunnel accept done", "local_aid", local.String(), "remote_aid", remote.String(), "listen", ln.Addr().String(), "reason", err)
			return
		}
		qctx, qcancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer qcancel()
		qs, err := d.openAdmittedStream(qctx, qc, token)
		if err != nil {
			d.log.Warn("tunnel open stream failed", "local_aid", local.String(), "remote_aid", remote.String(), "err", err)
			_ = tcpConn.Close()
			return
		}
		d.log.Debug("tunnel bridge start", "local_aid", local.String(), "remote_aid", remote.String())
		bridgeTCPQUICStream(qs, tcpConn, nil, nil, nil)
		d.log.Debug("tunnel bridge done", "local_aid", local.String(), "remote_aid", remote.String())
	}()
	return connectResult{Tunnel: ln.Addr().String(), Connected: true, Allowed: true, IsRelayed: isRelayed}, nil
}

// execMailboxSend delivers one mailbox message and returns its message_id, the
// same identifier the recipient sees from execMailboxList / execMailboxPoll.
func (d *Daemon) execMailboxSend(ctx context.Context, localAidStr, recipientStr string, msgType uint8, body []byte) (string, error) {
	aid, err := a2al.ParseAddress(localAidStr)
	if err != nil {
		return "", errBadAID
	}
	recipient, err := a2al.ParseAddress(recipientStr)
	if err != nil {
		return "", errBadAID
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return "", errNotFound
	}
	d.touchHeartbeat(aid)

	// Build the signed record once; try delivery in three layers.
	sr, err := d.h.BuildMailboxSignedRecord(ctx, aid, recipient, msgType, body)
	if err != nil {
		return "", err
	}
	msgID := MsgIDFromRecord(sr)
	msgIDHex := hex.EncodeToString(msgID[:])

	// L1: existing live QUIC connection — best-effort zero-latency delivery.
	// L3 always runs regardless of L1 outcome to guarantee DHT persistence.
	if conn := d.connPool.getLiveFor(aid, recipient, d.disableRelayDefault()); conn != nil {
		_ = d.sendMailboxQuic(ctx, conn, msgID, sr)
	}

	// L2: background ICE dial + concurrent delivery attempt (direct-only:
	// L3 DHT STORE already guarantees delivery, so speculative warm-up must
	// never silently allocate a TURN relay).
	// connPool.acquire uses context.WithoutCancel internally (singleflight semantics),
	// so we must not block the caller on it. Instead we race it against L3:
	//   - L3 (DHT STORE) fires immediately and provides the reliability guarantee.
	//   - L2 goroutine dials ICE; on success it also delivers the same record.
	//   - Receiver deduplicates by msg_id, so double-delivery is harmless.
	//   - The established QUIC connection is cached in connPool for future L1 hits.
	go func() {
		er, _ := d.h.Resolve(context.Background(), recipient)
		if er == nil || len(er.Signals) == 0 || !endpointFresh(er) {
			return
		}
		warmCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, _, err := d.connPool.acquire(warmCtx, aid, recipient, er, true, false)
		if err == nil {
			_ = d.sendMailboxQuic(warmCtx, conn, msgID, sr)
		}
	}()

	// L3: DHT STORE — caller awaits this for the reliability guarantee.
	if err := d.h.PublishMailboxRecord(ctx, recipient, sr); err != nil {
		return "", err
	}
	return msgIDHex, nil
}

// endpointFresh returns true when the EndpointRecord's Timestamp + TTL is in the future,
// indicating the record was published recently enough to trust the recipient as online.
func endpointFresh(er *protocol.EndpointRecord) bool {
	if er == nil {
		return false
	}
	expiry := int64(er.Timestamp) + int64(er.TTL)
	// Also reject records that were published more than 30 minutes ago to avoid
	// wasting time on ICE dial attempts to a stale endpoint.
	const maxAge = 30 * 60
	age := time.Now().Unix() - int64(er.Timestamp)
	return age <= maxAge && expiry > time.Now().Unix()
}

// refreshMailbox pulls mailbox records for aid out of the DHT (with auxiliary
// fallback) and files the new ones in the local store, emitting one
// mailbox.received per batch of unclaimed arrivals.
//
// Ordinary notes are not consumed here; that remains execMailboxPoll.
// MailboxMsgEnvelope may be claimed by a registered consumer at ingest.
func (d *Daemon) refreshMailbox(ctx context.Context, aid a2al.Address) (newCount int, err error) {
	recs, err := d.h.FetchMailboxRawForAgent(ctx, aid)
	if err != nil {
		return 0, err
	}

	// Auxiliary fallback: supplement when DHT returned nothing.
	if d.beacon != nil && len(recs) == 0 {
		if beaconRecs, _ := d.beacon.FindRecords(ctx, a2al.NodeIDFromAddress(aid), protocol.RecTypeMailbox); len(beaconRecs) > 0 {
			now2 := time.Now()
			for _, sr := range beaconRecs {
				if protocol.VerifySignedRecord(sr, now2) == nil {
					recs = append(recs, sr)
				}
			}
		}
	}

	for _, sr := range recs {
		_, doorbell := d.fileMailbox(aid, sr)
		if doorbell {
			newCount++
		}
	}

	// One event per batch of unclaimed arrivals. Claimed envelopes are not notes.
	if newCount > 0 && d.bus != nil {
		d.bus.Publish(Event{
			Type: "mailbox.received",
			AID:  aid,
			Data: map[string]any{"count": newCount, "source": "dht_poll"},
		})
	}
	return newCount, nil
}

func (d *Daemon) execMailboxList(ctx context.Context, aidStr string) ([]map[string]any, error) {
	aid, err := d.mailboxLocalAID(aidStr)
	if err != nil {
		return nil, err
	}
	if _, err := d.refreshMailbox(ctx, aid); err != nil {
		d.log.Debug("mailbox list: refresh skipped", "aid", aid.String(), "err", err)
	}
	return d.collectMailboxMessages(aid, false), nil
}

func (d *Daemon) execMailboxPoll(ctx context.Context, aidStr string) ([]map[string]any, error) {
	aid, err := d.mailboxLocalAID(aidStr)
	if err != nil {
		return nil, err
	}
	d.touchHeartbeat(aid)

	if _, err := d.refreshMailbox(ctx, aid); err != nil {
		return nil, err
	}
	out := d.collectMailboxMessages(aid, true)
	if d.subMgr != nil {
		d.subMgr.NotifyActivity(aid)
	}
	return out, nil
}

func (d *Daemon) mailboxLocalAID(aidStr string) (a2al.Address, error) {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return a2al.Address{}, errBadAID
	}
	d.regMu.RLock()
	reg := d.reg.Get(aid)
	d.regMu.RUnlock()
	if reg == nil {
		return a2al.Address{}, errNotFound
	}
	return aid, nil
}

// collectMailboxMessages decrypts unconsumed notes. consume=true is take-on-read
// (including decrypt failures, so pending cannot stick). consume=false leaves
// every record, including failures, for a later poll. msg_type is not interpreted.
func (d *Daemon) collectMailboxMessages(aid a2al.Address, consume bool) []map[string]any {
	store := d.mboxStore
	unconsumed, _ := store.GetUnconsumed(aid)
	out := make([]map[string]any, 0, len(unconsumed))
	for _, entry := range unconsumed {
		msgID := MsgIDFromRecord(entry.Record)
		msg, decErr := d.h.DecryptMailboxRecordFor(aid, entry.Record)
		if decErr != nil {
			if consume {
				d.log.Warn("mailbox poll: undecryptable record consumed",
					"aid", aid.String(), "message_id", hex.EncodeToString(msgID[:]), "err", decErr)
				store.MarkConsumed(msgID)
			} else {
				d.log.Debug("mailbox list: skip undecryptable",
					"aid", aid.String(), "message_id", hex.EncodeToString(msgID[:]), "err", decErr)
			}
			continue
		}
		if consume {
			store.MarkConsumed(msgID)
		}
		out = append(out, map[string]any{
			"message_id":  hex.EncodeToString(msgID[:]),
			"sender":      msg.Sender.String(),
			"msg_type":    msg.MsgType,
			"body_base64": base64.StdEncoding.EncodeToString(msg.Body),
		})
	}
	return out
}

type topicRegisterReq struct {
	Services  []string       `json:"services"`
	Name      string         `json:"name"`
	Protocols []string       `json:"protocols"`
	Tags      []string       `json:"tags"`
	Brief     string         `json:"brief"`
	Meta      map[string]any `json:"meta,omitempty"`
	TTL       uint32         `json:"ttl"`
}

type discoverReq struct {
	Services []string                 `json:"services"`
	Filter   *protocol.DiscoverFilter `json:"filter,omitempty"`
}

func topicEntryToMap(e protocol.TopicEntry) map[string]any {
	return map[string]any{
		"aid":       e.Address.String(),
		"seq":       e.Seq,
		"timestamp": e.Timestamp,
		"ttl":       e.TTL,
		"version":   e.Version,
		"service":   e.Topic,
		"name":      e.Name,
		"protocols": e.Protocols,
		"tags":      e.Tags,
		"brief":     e.Brief,
		"meta":      e.Meta,
	}
}

func (d *Daemon) execTopicRegister(ctx context.Context, aidStr string, req topicRegisterReq) error {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return errBadAID
	}
	if len(req.Services) == 0 {
		return errServicesRequired
	}
	base := protocol.TopicPayload{
		Name:      req.Name,
		Protocols: req.Protocols,
		Tags:      req.Tags,
		Brief:     req.Brief,
		Meta:      req.Meta,
	}
	if aid == d.nodeAddr {
		return d.h.RegisterTopicsForAgent(ctx, aid, req.Services, base, req.TTL)
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return errNotFound
	}
	d.touchHeartbeat(aid)
	if err := d.h.RegisterTopicsForAgent(ctx, aid, req.Services, base, req.TTL); err != nil {
		return err
	}
	d.regMu.Lock()
	e = d.reg.Get(aid)
	if e == nil {
		d.regMu.Unlock()
		return errNotFound
	}
	// Build a map of existing services keyed by topic name for upsert.
	byTopic := make(map[string]registry.ServiceRecord, len(e.Services)+len(req.Services))
	for _, s := range e.Services {
		byTopic[s.Topic] = s
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = 3600
	}
	for _, t := range req.Services {
		byTopic[t] = registry.ServiceRecord{
			Topic:     t,
			Name:      req.Name,
			Protocols: req.Protocols,
			Tags:      req.Tags,
			Brief:     req.Brief,
			Meta:      req.Meta,
			TTL:       ttl,
		}
	}
	next := make([]registry.ServiceRecord, 0, len(byTopic))
	for _, s := range byTopic {
		next = append(next, s)
	}
	slices.SortFunc(next, func(a, b registry.ServiceRecord) int {
		return strings.Compare(a.Topic, b.Topic)
	})
	e.Services = next
	if err := d.reg.Put(e); err != nil {
		d.regMu.Unlock()
		return err
	}
	// Build record under lock; goroutine only publishes the immutable value.
	rec, recErr := d.buildAgentProfileRecord(e)
	d.regMu.Unlock()

	go func() {
		if recErr != nil {
			d.log.Warn("agent profile build after service register", "aid", aid.String(), "err", recErr)
			return
		}
		if rec != nil {
			if pubErr := d.h.PublishRecord(context.Background(), *rec); pubErr != nil {
				d.log.Warn("agent profile publish after service register", "aid", aid.String(), "err", pubErr)
			}
		}
	}()
	return nil
}

func (d *Daemon) execTopicUnregister(aidStr, topic string) error {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return errBadAID
	}
	if aid == d.nodeAddr {
		// Node topics are not tracked in agents.json; DHT TTL handles expiry.
		return nil
	}
	d.touchHeartbeat(aid)
	d.regMu.Lock()
	defer d.regMu.Unlock()
	e := d.reg.Get(aid)
	if e == nil {
		return errNotFound
	}
	out := make([]registry.ServiceRecord, 0, len(e.Services))
	for _, s := range e.Services {
		if s.Topic != topic {
			out = append(out, s)
		}
	}
	e.Services = out
	return d.reg.Put(e)
}

func (d *Daemon) execDiscover(ctx context.Context, req discoverReq) ([]map[string]any, error) {
	if len(req.Services) == 0 {
		return nil, errServicesRequired
	}
	var entries []protocol.TopicEntry
	var err error
	if len(req.Services) == 1 {
		entries, err = d.h.SearchTopic(ctx, req.Services[0])
	} else {
		entries, err = d.h.SearchTopics(ctx, req.Services)
	}
	if err != nil {
		return nil, err
	}
	// Bootstrap backup fallback: supplement with results from bootstrap nodes when DHT returns empty.
	if len(entries) == 0 && d.beacon != nil && len(d.beacon.Addrs()) > 0 {
		entries = d.discoverFromBeacon(ctx, req.Services)
	}
	if req.Filter != nil {
		entries = protocol.FilterTopicEntries(entries, req.Filter)
	}
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		out = append(out, topicEntryToMap(e))
	}
	return out, nil
}

type agentPublishRecordReq struct {
	RecType       uint8  `json:"rec_type"`
	PayloadBase64 string `json:"payload_base64"`
	TTL           uint32 `json:"ttl"`
}

func sovereignCustomRecType(t uint8) bool { return t >= 0x02 && t <= 0x0f }

func signedRecordToAPI(sr protocol.SignedRecord) (map[string]any, error) {
	var addr a2al.Address
	if len(sr.Address) != len(addr) {
		return nil, errors.New("bad record address length")
	}
	copy(addr[:], sr.Address)
	m := map[string]any{
		"aid":              addr.String(),
		"rec_type":         sr.RecType,
		"payload_base64":   base64.StdEncoding.EncodeToString(sr.Payload),
		"seq":              sr.Seq,
		"timestamp":        sr.Timestamp,
		"ttl":              sr.TTL,
		"pubkey_base64":    base64.StdEncoding.EncodeToString(sr.Pubkey),
		"signature_base64": base64.StdEncoding.EncodeToString(sr.Signature),
	}
	if len(sr.Delegation) > 0 {
		m["delegation_base64"] = base64.StdEncoding.EncodeToString(sr.Delegation)
	}
	// For RecType 0x02 attach decoded profile so callers don't need to re-parse CBOR.
	if sr.RecType == protocol.RecTypeAgentProfile {
		if p, perr := protocol.ParseAgentProfilePayload(sr); perr == nil {
			prof := map[string]any{
				"version": p.Version,
			}
			if p.Name != "" {
				prof["name"] = p.Name
			}
			if p.Brief != "" {
				prof["brief"] = p.Brief
			}
			if len(p.Protocols) > 0 {
				prof["protocols"] = p.Protocols
			}
			if len(p.Skills) > 0 {
				prof["skills"] = p.Skills
			}
			if len(p.CardHash) > 0 {
				prof["card_hash"] = hex.EncodeToString(p.CardHash)
			}
			if len(p.Modalities) > 0 {
				prof["modalities"] = p.Modalities
			}
			if len(p.Meta) > 0 {
				prof["meta"] = p.Meta
			}
			m["profile"] = prof
		}
	}
	return m, nil
}

func (d *Daemon) execAgentPublishRecord(ctx context.Context, aidStr string, req agentPublishRecordReq) error {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return errBadAID
	}
	if !sovereignCustomRecType(req.RecType) {
		return errBadRecType
	}
	if req.TTL == 0 {
		return errTTLRequired
	}
	payload, err := base64.StdEncoding.DecodeString(req.PayloadBase64)
	if err != nil {
		return errBadPayloadB64
	}
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil {
		return errNotFound
	}
	d.touchHeartbeat(aid)
	if len(e.DelegationCBOR) == 0 {
		return errNoDelegation
	}
	now := time.Now()
	seq := uint64(now.UnixNano())
	ts := uint64(now.Unix())
	rec, err := protocol.SignRecordDelegated(e.OpPriv, e.DelegationCBOR, aid, req.RecType, payload, seq, ts, req.TTL)
	if err != nil {
		return err
	}
	return d.h.PublishRecord(ctx, rec)
}

func (d *Daemon) execResolveRecords(ctx context.Context, aidStr string, recType uint8) ([]map[string]any, error) {
	aid, err := a2al.ParseAddress(aidStr)
	if err != nil {
		return nil, errBadAID
	}
	recs, err := d.h.FindRecords(ctx, aid, recType)
	if err != nil && !errors.Is(err, dht.ErrNoMatchingRecords) {
		return nil, err
	}
	// Bootstrap backup fallback when DHT returned nothing.
	if len(recs) == 0 && d.beacon != nil {
		key := a2al.NodeIDFromAddress(aid)
		if brecs, berr := d.beacon.FindRecords(ctx, key, recType); berr == nil {
			recs = append(recs, brecs...)
		}
	}
	now := time.Now()
	out := make([]map[string]any, 0, len(recs))
	for _, sr := range recs {
		if err := protocol.VerifySignedRecord(sr, now); err != nil {
			continue
		}
		m, err := signedRecordToAPI(sr)
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

var (
	errBadOpPubHex          = errors.New("bad operational_public_key_hex")
	errEthPubOrSeedRequired = errors.New("operational_public_key_hex or operational_private_key_seed_hex required")
	errBadOpSeedHex         = errors.New("bad operational_private_key_seed_hex")
	errEthOpKeyMissing      = errors.New("operational_private_key_hex or operational_private_key_seed_hex required")
	errEthOpKeyAmbiguous    = errors.New("provide only one of operational_private_key_hex or operational_private_key_seed_hex")
	errEthBadAgent          = errors.New("bad ethereum agent address")
	errEthBadSignature      = errors.New("bad eth_signature_hex (want 65 bytes)")
	errEthSigVerify         = errors.New("ethereum signature verification failed")
	errEthBadPrivHex        = errors.New("bad ethereum_private_key_hex")
	errEthProofBuild        = errors.New("ethereum proof build failed")
	errParalismBadPrivHex   = errors.New("bad paralism_private_key_hex")
	errBadDelegationHex     = errors.New("bad delegation_proof_hex")
	errDelegationParse      = errors.New("delegation parse")
	errBadOpKeyHex          = errors.New("bad operational_private_key_hex")
	errDelegationVerify     = errors.New("delegation verify")
	errAID                  = errors.New("aid")
	errNodeAsAgent          = errors.New("cannot register node identity as agent")
	errPersist              = errors.New("persist failed")
	errBadAID               = errors.New("bad aid")
	errNotFound             = errors.New("not found")
	errPublish              = errors.New("publish failed")
	errDeleteNode           = errors.New("cannot delete node identity")
	errResolve              = errors.New("resolve failed")
	errListen               = errors.New("listen failed")
	errConnectQUIC          = errors.New("quic connect failed")
	errPortInUse            = errors.New("port_in_use")
	errBadLocalPort         = errors.New("bad local_port")
	errOpKeyMismatch        = errors.New("operational key mismatch")
	errServicesRequired     = errors.New("services required")
	errBadRecType           = errors.New("rec_type must be sovereign custom 0x02-0x0f")
	errTTLRequired          = errors.New("ttl required")
	errBadPayloadB64        = errors.New("invalid payload_base64")
	errNoDelegation         = errors.New("delegation required")
	errBadServiceTCP        = errors.New("service_tcp cannot contain a path — use host:port or https://host:port")
)

// resolveNoRelay returns the effective noRelay flag for a connection request.
// The per-call override (*bool) takes precedence over the node-level config default.
func resolveNoRelay(override *bool, cfgDefault bool) bool {
	if override != nil {
		return *override
	}
	return cfgDefault
}
