// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// registerCustodyMCPTools exposes only safe per-AID collaboration tools to MCP
// agents. Node-level hosting settings, voucher minting, client revocation, and
// AID custodian bind/unbind stay strictly on authenticated REST/CLI/UI
// (/node/custody* and /agents/{aid}/custody/bind|unbind), matching the wake and
// remote-admin privilege boundary.
func (d *Daemon) registerCustodyMCPTools(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "custody_list",
		Description: "List custody routes bound by a local AID and return its shareable contact card URI (a2al://<aid>?ek=...&via=...).",
	}, d.mcpCustodyList)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "custody_sync",
		Description: "Pull pending sealed envelopes and single-sided pickup confirmations from bound custodians. Set check_offline_peers=true to also pick up from known custodians of peers confirmed offline.",
	}, d.mcpCustodySync)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "custody_card_import",
		Description: "Import a peer's contact card URI (a2al://<aid>?ek=...&via=...) so offline messages/invites can reach them via their custodian without waiting for overlapping online time.",
	}, d.mcpCustodyCardImport)
}

type mcpCustodyAIDArgs struct {
	AID string `json:"aid"`
}

type mcpCustodySyncArgs struct {
	AID               string `json:"aid"`
	CheckOfflinePeers bool   `json:"check_offline_peers,omitempty"`
}

type mcpCustodyCardImportArgs struct {
	AID  string `json:"aid"`
	Card string `json:"card"`
}

func (d *Daemon) mcpCustodyList(_ context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpCustodyAIDArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execCustodyList(p.Arguments.AID)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpCustodySync(ctx context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpCustodySyncArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execCustodySync(ctx, p.Arguments.AID, p.Arguments.CheckOfflinePeers)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpCustodyCardImport(_ context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpCustodyCardImportArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execCustodyCardImport(p.Arguments.AID, p.Arguments.Card)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) execCustodyHostStatus() (map[string]any, error) {
	return d.execCustodyHostStatusFor(d.nodeAddr)
}

func (d *Daemon) execCustodyHostStatusFor(hostAID a2al.Address) (map[string]any, error) {
	if hostAID == (a2al.Address{}) || (hostAID != d.nodeAddr && !d.isLocalAID(hostAID)) {
		return nil, errNotFound
	}
	uri := custody.FormatCustodianURI(hostAID)
	hs := d.peekCustodyHostStore(hostAID)
	if hs == nil {
		return map[string]any{
			"host_aid":      hostAID.String(),
			"custodian_uri": uri,
			"config":        custody.DefaultHostConfig(),
			"clients":       []custody.ClientBoxSummary{},
			"vouchers":      []custody.VoucherRecord{},
		}, nil
	}
	vouchers := hs.ListVouchers()
	for i := range vouchers {
		if vouchers[i].Voucher == "" && vouchers[i].RedeemedBy == "" {
			if enc, eerr := custody.EncodeVoucher(custody.VoucherPayload{
				Ver:       1,
				URI:       uri,
				Token:     vouchers[i].Token,
				Label:     vouchers[i].Label,
				MaxMsgs:   vouchers[i].MaxMsgs,
				MaxBytes:  vouchers[i].MaxBytes,
				MaxTTLSec: vouchers[i].MaxTTLSec,
				Policy:    vouchers[i].Policy,
				ExpiresAt: vouchers[i].ExpiresAt,
			}); eerr == nil {
				vouchers[i].Voucher = enc
			}
		}
	}
	return map[string]any{
		"host_aid":      hostAID.String(),
		"custodian_uri": uri,
		"config":        hs.Config(),
		"clients":       hs.ListClients(),
		"vouchers":      vouchers,
	}, nil
}

func (d *Daemon) execCustodyHostConfig(patch custody.HostConfigPatch) (map[string]any, error) {
	return d.execCustodyHostConfigFor(d.nodeAddr, patch)
}

func (d *Daemon) execCustodyHostConfigFor(hostAID a2al.Address, patch custody.HostConfigPatch) (map[string]any, error) {
	hs, err := d.custodyHostStoreFor(hostAID)
	if err != nil {
		return nil, err
	}
	cfg, err := hs.UpdateConfig(patch)
	if err != nil {
		return nil, err
	}
	uri := custody.FormatCustodianURI(hostAID)
	// If hosting is now active on a registered delegated Agent AID, publish it
	// immediately so remote peers can resolve it right away. Node auto_publish
	// only controls the node AID itself and must not suppress delegated Agent
	// Offline Post publication (node AID hosting still strictly honors auto_publish).
	if cfg.Enabled && hostAID != d.nodeAddr && d.h != nil && d.h.Node() != nil {
		aidStr := hostAID.String()
		go func() {
			pubCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, _ = d.execAgentPublish(pubCtx, aidStr)
		}()
	}
	return map[string]any{
		"host_aid":      hostAID.String(),
		"custodian_uri": uri,
		"config":        cfg,
	}, nil
}

func (d *Daemon) execCustodyVoucherCreate(req custody.VoucherCreateReq) (map[string]any, error) {
	return d.execCustodyVoucherCreateFor(d.nodeAddr, req)
}

func (d *Daemon) execCustodyVoucherCreateFor(hostAID a2al.Address, req custody.VoucherCreateReq) (map[string]any, error) {
	hs, err := d.custodyHostStoreFor(hostAID)
	if err != nil {
		return nil, err
	}
	if !hs.Config().Enabled {
		if hostAID == d.nodeAddr {
			return nil, errors.New("custody hosting is disabled; enable it first with 'a2al custody host on' or PATCH /node/custody {\"enabled\":true}")
		}
		return nil, fmt.Errorf("custody hosting is disabled for %s; enable it first with 'a2al custody host on --aid %s' or PATCH /agents/%s/custody/host {\"enabled\":true}", hostAID, hostAID, hostAID)
	}
	uri := custody.FormatCustodianURI(hostAID)
	rec, encoded, err := hs.CreateVoucher(uri, req)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"voucher":       encoded,
		"host_aid":      hostAID.String(),
		"custodian_uri": uri,
		"record":        rec,
	}, nil
}

func (d *Daemon) execCustodyVoucherRevoke(token string) (map[string]any, error) {
	return d.execCustodyVoucherRevokeFor(d.nodeAddr, token)
}

func (d *Daemon) execCustodyVoucherRevokeFor(hostAID a2al.Address, token string) (map[string]any, error) {
	hs, err := d.custodyHostStoreFor(hostAID)
	if err != nil {
		return nil, err
	}
	if err := hs.RevokeVoucher(strings.TrimSpace(token)); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (d *Daemon) execCustodyClientRevoke(ownerStr string) (map[string]any, error) {
	return d.execCustodyClientRevokeFor(d.nodeAddr, ownerStr)
}

func (d *Daemon) execCustodyClientRevokeFor(hostAID a2al.Address, ownerStr string) (map[string]any, error) {
	owner, err := parseAID(ownerStr)
	if err != nil {
		return nil, err
	}
	hs, err := d.custodyHostStoreFor(hostAID)
	if err != nil {
		return nil, err
	}
	if err := hs.RevokeClient(owner); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "owner_aid": owner.String()}, nil
}

func (d *Daemon) execCustodyBind(ctx context.Context, aidStr, rawVoucher string) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	v, err := custody.DecodeVoucher(rawVoucher)
	if err != nil {
		return nil, err
	}
	custAID, ok := custody.ParseCustodianAID(v.URI)
	if !ok {
		return nil, fmt.Errorf("custody: unsupported custodian URI %q (expected a2al://<aid>)", v.URI)
	}
	resp, err := d.custodyRPC(ctx, local, custAID, protocol.CustodyReq{
		Op:       protocol.CustodyOpBind,
		BoxOwner: local[:],
		Auth: &protocol.CustodyAuth{
			Kind: protocol.CustodyAuthVoucher,
			Data: []byte(v.Token),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("custody bind rpc: %w", err)
	}
	if resp.Code != protocol.CustodyOK {
		return nil, custodyBindRejectErr(resp.Code)
	}

	route := custody.Route{
		URI:  v.URI,
		Caps: custody.RouteCapEnvelope,
	}
	rec := custody.OwnRouteRecord{
		Route:     route,
		Label:     v.Label,
		MaxMsgs:   v.MaxMsgs,
		MaxBytes:  v.MaxBytes,
		MaxTTLSec: v.MaxTTLSec,
		Policy:    v.Policy,
	}
	if resp.Stats != nil {
		if resp.Stats.Caps != 0 {
			rec.Route.Caps = resp.Stats.Caps
		}
		rec.MaxMsgs = resp.Stats.MaxMsgs
		rec.MaxBytes = resp.Stats.MaxBytes
		rec.MaxTTLSec = resp.Stats.MaxTTLSec
		rec.Policy = resp.Stats.Policy
		rec.MaxBlobBytes = resp.Stats.MaxBlobBytes
		rec.MaxBlobSize = resp.Stats.MaxBlobSize
		rec.MaxBlobTTLSec = resp.Stats.MaxBlobTTLSec
		rec.MaxInboundBlobBytes = resp.Stats.MaxInboundBlobBytes
		rec.MaxInboundBlobSize = resp.Stats.MaxInboundBlobSize
		if resp.Stats.Label != "" {
			rec.Label = resp.Stats.Label
		}
		if len(resp.Stats.DropToken) > 0 && resp.Stats.Policy != custody.PolicyOwnerOnly {
			rec.Route.Auth = &custody.RouteAuth{
				Kind: protocol.CustodyAuthBearer,
				Data: base64.RawURLEncoding.EncodeToString(resp.Stats.DropToken),
			}
		}
	}

	cs, err := d.custodyClientStore(local)
	if err != nil {
		return nil, err
	}
	if err := cs.AddOwnRoute(rec); err != nil {
		return nil, err
	}
	d.broadcastAsyncRoutesToContacts(local)
	cardURI, _ := d.buildLocalCardURI(local)
	_, seq := cs.OwnRoutes()
	return map[string]any{
		"ok":        true,
		"aid":       local.String(),
		"route":     rec,
		"route_seq": seq,
		"card_uri":  cardURI,
	}, nil
}

func (d *Daemon) execCustodyList(aidStr string) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	return d.custodyListFor(local)
}

// custodyListFor returns read-only custody state for local without recording a
// heartbeat or allocating store state on disk/memory when unused.
func (d *Daemon) custodyListFor(local a2al.Address) (map[string]any, error) {
	if local == (a2al.Address{}) || (local != d.nodeAddr && !d.isLocalAID(local)) {
		return nil, errNotFound
	}
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return nil, errNotFound
	}
	cs := d.custody.peekClientStore(local)
	if cs == nil {
		return map[string]any{
			"aid":         local.String(),
			"route_seq":   uint64(0),
			"routes":      []custody.OwnRouteRecord{},
			"card_uri":    local.String(),
			"peer_routes": []custody.PeerRouteRecord{},
		}, nil
	}
	own, seq := cs.OwnRoutes()
	cardURI, _ := d.buildLocalCardURI(local)
	return map[string]any{
		"aid":         local.String(),
		"route_seq":   seq,
		"routes":      own,
		"card_uri":    cardURI,
		"peer_routes": cs.AllPeersWithRoutes(),
	}, nil
}

func (d *Daemon) execCustodyUnbind(ctx context.Context, aidStr, uri string) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return nil, errors.New("custody: uri is required — pass a bound custodian URI from custody_list")
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return nil, err
	}
	removed, err := cs.RemoveOwnRoute(uri)
	if err != nil {
		return nil, err
	}
	if custAID, ok := custody.ParseCustodianAID(uri); ok {
		// Best-effort notify custodian to wipe the box.
		_, _ = d.custodyRPC(ctx, local, custAID, protocol.CustodyReq{
			Op:       protocol.CustodyOpUnbind,
			BoxOwner: local[:],
		})
	}
	if removed {
		d.broadcastAsyncRoutesToContacts(local)
	}
	_, seq := cs.OwnRoutes()
	return map[string]any{"ok": true, "removed": removed, "route_seq": seq}, nil
}

func (d *Daemon) execCustodySync(ctx context.Context, aidStr string, checkOfflinePeers bool) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	fetchedOwn, ackedStaged, err := d.syncOwnCustodians(ctx, local)
	pickedPeers := 0
	var peerErr error
	if checkOfflinePeers {
		pickedPeers, peerErr = d.syncOfflinePeersFromCustodians(ctx, local)
	}
	out := map[string]any{
		"aid":          local.String(),
		"fetched":      fetchedOwn + pickedPeers,
		"fetched_own":  fetchedOwn,
		"picked_peers": pickedPeers,
		"acked_staged": ackedStaged,
	}
	if err != nil {
		out["own_error"] = err.Error()
	}
	if peerErr != nil {
		out["peer_error"] = peerErr.Error()
	}
	return out, nil
}

func (d *Daemon) execCustodyCardImport(aidStr, rawCard string) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	card, err := d.importContactCard(local, rawCard)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":           true,
		"peer":         card.AID.String(),
		"has_enc_pub":  len(card.EncPub) == 32,
		"routes_count": len(card.Routes),
	}, nil
}

func (d *Daemon) importContactCard(local a2al.Address, rawCard string) (custody.ContactCard, error) {
	card, err := custody.ParsePeerOrCard(rawCard)
	if err != nil {
		return custody.ContactCard{}, err
	}
	// Card ek/routes are unverified TOFU hints scoped strictly to this local AID's
	// ClientStore; never write them into host-global peerPubkeys.
	if len(card.EncPub) > 0 || len(card.Routes) > 0 {
		if cs, err := d.custodyClientStore(local); err == nil {
			_, _ = cs.UpsertPeerRoutes(card.AID, card.EncPub, 0, card.Routes, true)
		}
	}
	return card, nil
}

func (d *Daemon) execCASStage(aidStr, objIDStr, custodianURI, toStr string, ttlSec uint32) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	objID, err := parseHex32(objIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: object_id must be 64 hex characters", custody.ErrBadParam)
	}
	var targetPeer a2al.Address
	if strings.TrimSpace(toStr) != "" {
		targetPeer, err = parseAID(toStr)
		if err != nil {
			return nil, fmt.Errorf("%w: to must be a valid peer AID", custody.ErrBadParam)
		}
	}
	res, err := d.stageObjectToCustodian(local, objID, custodianURI, targetPeer, ttlSec, targetPeer != (a2al.Address{}))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"task_id":      res.TaskID,
		"status":       res.Status,
		"active_count": res.ActiveCount,
		"cas_ref":      res.Ref,
	}, nil
}

func (d *Daemon) execCASSourcesImport(aidStr, objIDStr string, ref custody.EncryptedCASRef) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	objID, err := parseHex32(objIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: object_id must be 64 hex characters", custody.ErrBadParam)
	}
	objHex := strings.ToLower(strings.TrimSpace(objIDStr))
	_ = objID
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return nil, err
	}
	if err := cs.UpsertInboundBlobRef(objHex, ref); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":            true,
		"object_id":     objHex,
		"sources_count": len(ref.Sources),
	}, nil
}

// custodyUploadsFor returns read-only upload summaries without recording a
// heartbeat or creating any directory/file when no uploads exist.
func (d *Daemon) custodyUploadsFor(local a2al.Address) (map[string]any, error) {
	if local == (a2al.Address{}) || (local != d.nodeAddr && !d.isLocalAID(local)) {
		return nil, errNotFound
	}
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return nil, errNotFound
	}
	us := d.custody.peekUploadStore(local)
	if us == nil {
		return map[string]any{
			"aid":          local.String(),
			"active_count": 0,
			"uploads":      []custody.BlobUploadSummary{},
		}, nil
	}
	tasks := us.List()
	summaries := make([]custody.BlobUploadSummary, 0, len(tasks))
	for _, t := range tasks {
		summaries = append(summaries, t.Summary())
	}
	return map[string]any{
		"aid":          local.String(),
		"active_count": us.ActiveCount(),
		"uploads":      summaries,
	}, nil
}

func (d *Daemon) execCustodyUploadCancel(ctx context.Context, aidStr, taskID string, deleteRemote bool) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	summary, err := d.cancelBlobUpload(ctx, local, strings.TrimSpace(taskID), deleteRemote)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":     true,
		"upload": summary,
	}, nil
}

func custodyBindRejectErr(code uint8) error {
	switch protocol.NormalizeCustodyCode(code) {
	case protocol.CustodyAuthRequired:
		return errors.New("custody bind rejected (invalid or expired voucher): generate a fresh pairing voucher on the custodian host (vouchers expire after 5 minutes)")
	case protocol.CustodyQuotaFull:
		return errors.New("custody bind rejected (custodian client quota full): free a slot or raise max_clients on the custodian host")
	case protocol.CustodyPowRequired:
		return errors.New("custody bind rejected (proof-of-work required): retry or check custodian policy")
	case protocol.CustodyTooLarge:
		return errors.New("custody bind rejected (request exceeds custodian limit)")
	case protocol.CustodyDenied:
		return errors.New("custody bind rejected (denied by custodian policy or hosting disabled): verify hosting is enabled on the custodian host and retry with a new voucher")
	default:
		return fmt.Errorf("custody bind rejected (code=%d): check custodian status and retry with a fresh voucher", code)
	}
}
