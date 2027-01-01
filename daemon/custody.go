// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/pow"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
	"golang.org/x/sync/singleflight"
)

const (
	custodyRPCTimeout      = 15 * time.Second
	custodyDialTimeout     = 20 * time.Second
	custodyBlobIdleTimeout = 30 * time.Second
	custodyFetchPageSize   = uint16(50)
	custodyUploadMaxConc   = 2
)

var (
	errCustodyUnavailable = errors.New("custody: no reachable custodian")
	errCustodyNoPubkey    = errors.New("custody: recipient encryption public key unavailable")
)

type custodyDeliveryKind int

const (
	custodyNotDelivered custodyDeliveryKind = iota
	custodyDropped                          // put into peer's declared custodian box
	custodyStaged                           // staged into local AID's own custodian box (single-sided)
)

type custodyDeliverResult struct {
	Kind         custodyDeliveryKind
	MsgID        [32]byte
	CustodianURI string
}

type custodyManager struct {
	dataDir string
	log     *slog.Logger

	hostOnce sync.Once
	host     *custody.HostStore
	hostErr  error

	mu         sync.Mutex
	agentHosts map[a2al.Address]*custody.HostStore
	clients    map[a2al.Address]*custody.ClientStore
	uploads    map[a2al.Address]*custody.BlobUploadStore

	uploadMu       sync.Mutex
	uploadSem      chan struct{}
	uploadInFlight map[string]context.CancelFunc // key: aidHex + "|" + taskID

	flight singleflight.Group
}

func newCustodyManager(dataDir string, log *slog.Logger) *custodyManager {
	return &custodyManager{
		dataDir:        dataDir,
		log:            log,
		agentHosts:     make(map[a2al.Address]*custody.HostStore),
		clients:        make(map[a2al.Address]*custody.ClientStore),
		uploads:        make(map[a2al.Address]*custody.BlobUploadStore),
		uploadSem:      make(chan struct{}, custodyUploadMaxConc),
		uploadInFlight: make(map[string]context.CancelFunc),
	}
}

func (m *custodyManager) nodeHostStore() (*custody.HostStore, error) {
	if m == nil || m.dataDir == "" {
		return nil, errNotFound
	}
	m.hostOnce.Do(func() {
		m.host, m.hostErr = custody.OpenHostStore(filepath.Join(m.dataDir, "custody"))
	})
	return m.host, m.hostErr
}

func (m *custodyManager) agentHostDir(aid a2al.Address) string {
	return filepath.Join(m.dataDir, "custody", "hosts", hex.EncodeToString(aid[:]))
}

func (m *custodyManager) hostStoreFor(aid, nodeAddr a2al.Address) (*custody.HostStore, error) {
	if m == nil || m.dataDir == "" {
		return nil, errNotFound
	}
	if aid == nodeAddr {
		return m.nodeHostStore()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.agentHosts[aid]; ok {
		return s, nil
	}
	s, err := custody.OpenHostStore(m.agentHostDir(aid))
	if err != nil {
		return nil, err
	}
	m.agentHosts[aid] = s
	return s, nil
}

// peekHostStore returns an existing HostStore for aid without creating files on disk.
func (m *custodyManager) peekHostStore(aid, nodeAddr a2al.Address) *custody.HostStore {
	if m == nil || m.dataDir == "" {
		return nil
	}
	if aid == nodeAddr {
		if _, err := os.Stat(filepath.Join(m.dataDir, "custody", "host.json")); err != nil && m.host == nil {
			return nil
		}
		hs, err := m.nodeHostStore()
		if err != nil {
			return nil
		}
		return hs
	}
	m.mu.Lock()
	s := m.agentHosts[aid]
	m.mu.Unlock()
	if s != nil {
		return s
	}
	if _, err := os.Stat(filepath.Join(m.agentHostDir(aid), "host.json")); err != nil {
		return nil
	}
	hs, err := m.hostStoreFor(aid, nodeAddr)
	if err != nil {
		return nil
	}
	return hs
}

func (m *custodyManager) clientStore(aid a2al.Address) (*custody.ClientStore, error) {
	if m == nil || m.dataDir == "" {
		return nil, errNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.clients[aid]; ok {
		return s, nil
	}
	s, err := custody.OpenClientStore(custody.DefaultClientStorePath(m.dataDir, aid))
	if err != nil {
		return nil, err
	}
	m.clients[aid] = s
	return s, nil
}

func (m *custodyManager) peekClientStore(aid a2al.Address) *custody.ClientStore {
	if m == nil || m.dataDir == "" {
		return nil
	}
	m.mu.Lock()
	s := m.clients[aid]
	m.mu.Unlock()
	if s != nil {
		return s
	}
	p := custody.DefaultClientStorePath(m.dataDir, aid)
	if _, err := os.Stat(p); err != nil {
		return nil
	}
	s, err := m.clientStore(aid)
	if err != nil {
		return nil
	}
	return s
}

func (m *custodyManager) uploadStore(aid a2al.Address) (*custody.BlobUploadStore, error) {
	if m == nil || m.dataDir == "" {
		return nil, errNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.uploads[aid]; ok {
		return s, nil
	}
	s, err := custody.OpenBlobUploadStore(custody.DefaultUploadStorePath(m.dataDir, aid))
	if err != nil {
		return nil, err
	}
	m.uploads[aid] = s
	return s, nil
}

// peekUploadStore loads an existing upload store without creating files or directories.
func (m *custodyManager) peekUploadStore(aid a2al.Address) *custody.BlobUploadStore {
	if m == nil || m.dataDir == "" {
		return nil
	}
	m.mu.Lock()
	s := m.uploads[aid]
	m.mu.Unlock()
	if s != nil {
		return s
	}
	p := custody.DefaultUploadStorePath(m.dataDir, aid)
	if _, err := os.Stat(p); err != nil {
		return nil
	}
	s, err := m.uploadStore(aid)
	if err != nil {
		return nil
	}
	return s
}

func (d *Daemon) initCustody() {
	if d.custody != nil || d.dataDir == "" {
		return
	}
	d.custody = newCustodyManager(d.dataDir, d.log)
	d.RegisterEnvelopeConsumer(custody.KindAsyncRoutes, d.onAsyncRoutes)
}

func (d *Daemon) custodyHostStore() (*custody.HostStore, error) {
	return d.custodyHostStoreFor(d.nodeAddr)
}

func (d *Daemon) custodyHostStoreFor(hostAID a2al.Address) (*custody.HostStore, error) {
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return nil, errNotFound
	}
	if hostAID == (a2al.Address{}) || (hostAID != d.nodeAddr && !d.isLocalAID(hostAID)) {
		return nil, errNotFound
	}
	return d.custody.hostStoreFor(hostAID, d.nodeAddr)
}

func (d *Daemon) peekCustodyHostStore(hostAID a2al.Address) *custody.HostStore {
	if hostAID == (a2al.Address{}) || (hostAID != d.nodeAddr && !d.isLocalAID(hostAID)) {
		return nil
	}
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return nil
	}
	return d.custody.peekHostStore(hostAID, d.nodeAddr)
}

func (d *Daemon) peekActiveCustodyHostStore(hostAID a2al.Address) *custody.HostStore {
	hs := d.peekCustodyHostStore(hostAID)
	if hs == nil || !hs.Config().Enabled {
		return nil
	}
	return hs
}

func (d *Daemon) custodyClientStore(aid a2al.Address) (*custody.ClientStore, error) {
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return nil, errNotFound
	}
	return d.custody.clientStore(aid)
}

func (d *Daemon) isActiveCustodyHostAID(aid a2al.Address) bool {
	return d.peekActiveCustodyHostStore(aid) != nil
}

// acceptCustody handles an inbound "a2cb" QUIC stream after the 4-byte magic has been consumed.
// Access control is owned exclusively by the target AID's HostStore (opt-in enabled, strict
// per-AID ac.Local isolation, voucher/client/bearer/pow/mTLS); service_tcp ACLs never gate a2cb.
func (d *Daemon) acceptCustody(ac *host.AgentConn, str quic.Stream) {
	defer str.Close()
	_ = str.SetDeadline(time.Now().Add(custodyRPCTimeout))

	if ac == nil || ac.Remote == (a2al.Address{}) {
		_ = protocol.WriteCustodyRespFrame(str, protocol.CustodyResp{Code: protocol.CustodyDenied})
		return
	}
	req, err := protocol.ReadCustodyReqBody(str)
	if err != nil {
		d.log.Debug("custody: read req", "remote_aid", ac.Remote.String(), "err", err)
		_ = protocol.WriteCustodyRespFrame(str, protocol.CustodyResp{Code: protocol.CustodyDenied})
		return
	}
	// Streaming blob operations switch from the 15s handshake deadline to an
	// idle-progress deadline inside their dedicated handlers (one op per stream).
	switch req.Op {
	case protocol.CustodyOpBlobPut:
		d.acceptCustodyBlobPut(ac.Local, ac.Remote, req, str)
		return
	case protocol.CustodyOpBlobGet:
		d.acceptCustodyBlobGet(ac.Local, ac.Remote, req, str)
		return
	}
	resp := d.handleCustodyReq(ac.Local, ac.Remote, req)
	if err := protocol.WriteCustodyRespFrame(str, resp); err != nil {
		d.log.Debug("custody: write resp", "remote_aid", ac.Remote.String(), "err", err)
	}
}

func (d *Daemon) handleCustodyReq(targetLocal, caller a2al.Address, req protocol.CustodyReq) protocol.CustodyResp {
	hs := d.peekActiveCustodyHostStore(targetLocal)
	if hs == nil {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	if req.Ver != protocol.CustodyProtoVersion {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	if len(req.BoxOwner) != len(a2al.Address{}) {
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
	var boxOwner a2al.Address
	copy(boxOwner[:], req.BoxOwner)

	switch req.Op {
	case protocol.CustodyOpBind:
		if caller != boxOwner || req.Auth == nil || req.Auth.Kind != protocol.CustodyAuthVoucher {
			return protocol.CustodyResp{Code: protocol.CustodyAuthRequired}
		}
		stats, code := hs.Bind(caller, string(req.Auth.Data))
		if code != protocol.CustodyOK {
			return protocol.CustodyResp{Code: code}
		}
		return protocol.CustodyResp{Code: protocol.CustodyOK, Stats: &stats}

	case protocol.CustodyOpUnbind:
		if caller != boxOwner {
			return protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		return protocol.CustodyResp{Code: hs.Unbind(caller)}

	case protocol.CustodyOpStatus:
		if caller != boxOwner {
			return protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		stats, code := hs.Status(caller)
		if code != protocol.CustodyOK {
			return protocol.CustodyResp{Code: code}
		}
		return protocol.CustodyResp{Code: protocol.CustodyOK, Stats: &stats}

	case protocol.CustodyOpPut:
		if len(req.To) != len(a2al.Address{}) {
			return protocol.CustodyResp{Code: protocol.CustodyDenied}
		}
		var to a2al.Address
		copy(to[:], req.To)
		seq, msgID, code, extra := hs.Put(boxOwner, caller, to, req.Payload, req.TTL, req.Auth)
		resp := protocol.CustodyResp{Code: code, Extra: extra}
		if code == protocol.CustodyOK || code == protocol.CustodyDuplicate {
			resp.BoxSeq = seq
			resp.MsgID = msgID[:]
		}
		return resp

	case protocol.CustodyOpFetch:
		items, hasMore, ackedOutbox, code := hs.Fetch(boxOwner, caller, req.AfterSeq, req.Limit)
		return protocol.CustodyResp{
			Code:           code,
			Items:          items,
			HasMore:        hasMore,
			AckedOutboxIDs: ackedOutbox,
		}

	case protocol.CustodyOpAck:
		code := hs.Ack(boxOwner, caller, req.UpToSeq, req.AckIDs)
		return protocol.CustodyResp{Code: code}

	case protocol.CustodyOpBlobStat:
		return hs.BlobStat(boxOwner, caller, req)

	case protocol.CustodyOpBlobDel:
		return protocol.CustodyResp{Code: hs.BlobDel(boxOwner, caller, req.BlobID)}

	default:
		return protocol.CustodyResp{Code: protocol.CustodyDenied}
	}
}

// custodyRPC sends one a2cb request from local AID to custodianAID (reusing Mode A connPool).
func (d *Daemon) custodyRPC(ctx context.Context, local, custodianAID a2al.Address, req protocol.CustodyReq) (protocol.CustodyResp, error) {
	if req.Ver == 0 {
		req.Ver = protocol.CustodyProtoVersion
	}
	if d.isLocalCustodianTarget(custodianAID) {
		return d.handleCustodyReq(custodianAID, local, req), nil
	}
	conn, err := d.custodyDial(ctx, local, custodianAID)
	if err != nil {
		return protocol.CustodyResp{}, err
	}
	resp, connDead, err := sendCustodyOn(ctx, conn, req)
	if err == nil {
		return resp, nil
	}
	if connDead && d.connPool != nil && d.connPool.evictUnheld(conn) && ctx.Err() == nil {
		conn2, err2 := d.custodyDialRepair(ctx, local, custodianAID)
		if conn2 != nil {
			resp2, connDead2, err3 := sendCustodyOn(ctx, conn2, req)
			if err3 == nil {
				return resp2, nil
			}
			if connDead2 {
				d.connPool.evictUnheld(conn2)
			}
			return protocol.CustodyResp{}, err3
		}
		if err2 != nil {
			return protocol.CustodyResp{}, err2
		}
	}
	return protocol.CustodyResp{}, err
}

func (d *Daemon) isLocalCustodianTarget(aid a2al.Address) bool {
	return aid == d.nodeAddr || d.isLocalAID(aid)
}

func (d *Daemon) custodyDial(ctx context.Context, local, custodianAID a2al.Address) (quic.Connection, error) {
	return d.custodyDialWithOpts(ctx, local, custodianAID, d.disableRelayDefault())
}

func (d *Daemon) custodyDialWithOpts(ctx context.Context, local, custodianAID a2al.Address, noRelay bool) (quic.Connection, error) {
	if d.connPool == nil {
		return nil, errCustodyUnavailable
	}
	if conn := d.connPool.getLiveFor(local, custodianAID, noRelay); conn != nil {
		return conn, nil
	}
	var er *protocol.EndpointRecord
	if d.h != nil && d.h.Node() != nil {
		rec, _, err := d.resolveTracked(ctx, custodianAID)
		if err != nil {
			return nil, err
		}
		er = rec
	}
	if er == nil {
		return nil, errCustodyUnavailable
	}
	return d.acquireCustodyConnWithOpts(ctx, local, custodianAID, er, false, noRelay)
}

func (d *Daemon) custodyDialRepair(ctx context.Context, local, custodianAID a2al.Address) (quic.Connection, error) {
	return d.custodyDialRepairWithOpts(ctx, local, custodianAID, d.disableRelayDefault())
}

func (d *Daemon) custodyDialRepairWithOpts(ctx context.Context, local, custodianAID a2al.Address, noRelay bool) (quic.Connection, error) {
	if d.connPool == nil {
		return nil, errCustodyUnavailable
	}
	var er *protocol.EndpointRecord
	if d.h != nil && d.h.Node() != nil {
		rec, _, err := d.resolveTracked(ctx, custodianAID)
		if err != nil {
			return nil, err
		}
		er = rec
	}
	if er == nil {
		return nil, errCustodyUnavailable
	}
	return d.acquireCustodyConnWithOpts(ctx, local, custodianAID, er, true, noRelay)
}

func (d *Daemon) acquireCustodyConnWithOpts(ctx context.Context, local, custodianAID a2al.Address, er *protocol.EndpointRecord, repair, noRelay bool) (quic.Connection, error) {
	dCtx, cancel := context.WithTimeout(ctx, custodyDialTimeout)
	defer cancel()
	var (
		conn quic.Connection
		err  error
	)
	if repair {
		conn, _, err = d.connPool.acquireRepair(dCtx, local, custodianAID, er, noRelay, true)
	} else {
		conn, _, err = d.connPool.acquire(dCtx, local, custodianAID, er, noRelay, true)
	}
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func sendCustodyOn(ctx context.Context, conn quic.Connection, req protocol.CustodyReq) (protocol.CustodyResp, bool, error) {
	sendCtx, cancel := context.WithTimeout(ctx, custodyRPCTimeout)
	defer cancel()

	str, err := openLimited(sendCtx, conn, func(ctx context.Context, c quic.Connection) (quic.Stream, error) {
		return c.OpenStreamSync(ctx)
	})
	if err != nil {
		openErr := &errOpenStream{err}
		return protocol.CustodyResp{}, isStreamDeadConnErr(ctx, conn, openErr), openErr
	}
	defer str.Close()
	if dl, ok := sendCtx.Deadline(); ok {
		_ = str.SetDeadline(dl)
	}
	if err := protocol.WriteCustodyReqFrame(str, req); err != nil {
		return protocol.CustodyResp{}, isStreamDeadConnErr(ctx, conn, err), err
	}
	resp, err := protocol.ReadCustodyRespFrame(str)
	if err != nil {
		return protocol.CustodyResp{}, isStreamDeadConnErr(ctx, conn, err), err
	}
	return resp, false, nil
}

// onAsyncRoutes consumes private "async.routes" envelopes exchanged between contacts.
// Only accepted from existing non-blocked contacts (mutual, out_pending, or in_pending)
// so strangers cannot inject arbitrary custodian routes into this AID's PeerRoutes.
func (d *Daemon) onAsyncRoutes(local, remote a2al.Address, _ string, body []byte) (bool, EnvelopeResult) {
	st, err := d.chatStore(local)
	if err != nil {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	e, ok := st.Get(remote)
	if !ok || (e.State != chat.StateMutual && e.State != chat.StateOutPending && e.State != chat.StateInPending) {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	var payload custody.AsyncRoutesPayload
	if err := json.Unmarshal(body, &payload); err != nil || payload.Ver != 1 {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	var encPub ed25519.PublicKey
	if payload.EncPub != "" {
		b, err := base64.RawURLEncoding.DecodeString(payload.EncPub)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
		}
		encPub = ed25519.PublicKey(b)
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	if _, err := cs.UpsertPeerRoutes(remote, encPub, payload.RouteSeq, payload.Routes, false); err != nil {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	return true, EnvelopeResult{Code: protocol.EnvelopeOK}
}

// resolveRecipientEncPub selects an Ed25519 public key for peer, strictly
// preferring cryptographically verified keys over per-AID offline TOFU hints:
//  1. Host runtime cache (verified via QUIC mTLS, SealedEnvelope, mailbox, or DHT 0x01);
//  2. Per-AID ClientStore cache (persisted verified SenderPub or local card hint, O(1) offline);
//  3. Live DHT 0x01 lookup verified via VerifySignedRecord (caches verified key in Host).
func (d *Daemon) resolveRecipientEncPub(ctx context.Context, local, peer a2al.Address) (ed25519.PublicKey, error) {
	if d.h != nil {
		if pub, ok := d.h.CachedPeerPubkey(peer); ok {
			return pub, nil
		}
	}
	if cs, err := d.custodyClientStore(local); err == nil {
		if pr, ok := cs.PeerRoutes(peer); ok {
			if pub, ok := pr.DecodeEncPub(); ok {
				return pub, nil
			}
		}
	}
	if d.h != nil {
		if pub, ok := d.h.ResolveVerifiedPeerPubkey(ctx, peer); ok {
			return pub, nil
		}
	}
	return nil, errCustodyNoPubkey
}

func (d *Daemon) buildAsyncRoutesBody(local a2al.Address) ([]byte, uint64, error) {
	if d.h == nil {
		return nil, 0, errCustodyUnavailable
	}
	pub, err := d.h.AgentPublicKey(local)
	if err != nil {
		return nil, 0, err
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return nil, 0, err
	}
	routes, seq := cs.ExportRoutes()
	if seq == 0 {
		seq = 1
	}
	p := custody.AsyncRoutesPayload{
		Ver:      1,
		EncPub:   base64.RawURLEncoding.EncodeToString(pub),
		RouteSeq: seq,
		Routes:   routes,
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, 0, err
	}
	return b, seq, nil
}

func (d *Daemon) putWithPowRetry(
	ctx context.Context,
	local, custodianAID, boxOwner, to a2al.Address,
	sealed []byte,
	routeAuth *custody.RouteAuth,
) (protocol.CustodyResp, error) {
	var auth *protocol.CustodyAuth
	if routeAuth != nil && routeAuth.Kind != "" {
		data, err := routeAuth.DecodeData()
		if err == nil {
			auth = &protocol.CustodyAuth{Kind: routeAuth.Kind, Data: data}
		}
	}
	req := protocol.CustodyReq{
		Op:       protocol.CustodyOpPut,
		BoxOwner: boxOwner[:],
		To:       to[:],
		Payload:  sealed,
		Auth:     auth,
	}
	resp, err := d.custodyRPC(ctx, local, custodianAID, req)
	if err != nil {
		return protocol.CustodyResp{}, err
	}
	if resp.Code == protocol.CustodyPowRequired && len(resp.Extra) > 0 {
		bits := int(resp.Extra[0])
		if bits > 0 && bits <= 24 {
			ts := time.Now().Unix()
			nonce, perr := pow.Solve(ctx, protocol.CustodyPurposePut, local, boxOwner, ts, bits)
			if perr != nil {
				return resp, perr
			}
			req.Auth = &protocol.CustodyAuth{
				Kind: protocol.CustodyAuthPow,
				Data: custody.EncodeCustodyPow(ts, nonce),
			}
			return d.custodyRPC(ctx, local, custodianAID, req)
		}
	}
	return resp, nil
}

func (d *Daemon) buildLocalCardURI(local a2al.Address) (string, error) {
	if d.h == nil {
		return "", fmt.Errorf("host unavailable")
	}
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return local.String(), nil
	}
	cs := d.custody.peekClientStore(local)
	if cs == nil {
		return local.String(), nil
	}
	routes, _ := cs.ExportRoutes()
	if len(routes) == 0 {
		return local.String(), nil
	}
	pub, err := d.h.AgentPublicKey(local)
	if err != nil {
		return "", err
	}
	return custody.FormatContactCard(local, pub, routes), nil
}
