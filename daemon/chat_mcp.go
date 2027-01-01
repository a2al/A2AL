// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/internal/pow"
	"github.com/a2al/a2al/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (d *Daemon) registerChatMCPTools(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_request",
		Description: `Invite a peer AID to chat. peer accepts either a bare AID or a contact card URI (a2al://<aid>?ek=…&via=…), which imports their offline delegation route automatically. First call lists them as waiting-to-accept. Calling again (including when already friends) resends the invite so a stale peer roster can catch up. If they already invited you, this accepts. Do not use a2al_mailbox_send for this.`,
	}, d.mcpChatRequest)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_accept",
		Description: `Accept a pending chat invite from peer. If already friends, resends accept so a peer still stuck in out_pending can catch up.`,
	}, d.mcpChatAccept)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_refuse",
		Description: `Refuse a pending inbound invite, or withdraw an outbound invite still waiting. The peer drops this identity and local history with them. Does not apply to friends — use chat_remove or chat_block.`,
	}, d.mcpChatRefuse)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_remove",
		Description: `Remove a friend. Deletes local roster and history, and tells them so they drop this identity too. Either side may chat_request again. Not a block.`,
	}, d.mcpChatRemove)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_block",
		Description: `Block a peer AID. Further chat envelopes are dropped. Does not tell them they were blocked.`,
	}, d.mcpChatBlock)
	mcp.AddTool(s, &mcp.Tool{
		Name: "chat_send",
		Description: `Send text or a file reference to a peer on this identity's chat list. Returns not_friends if they are not listed — call chat_request first. Pass text and/or path or object_id (not both path and object_id). Optional name is the display filename for an attachment; without it, object_id uses the sandbox basename (often {hash}.bin). path must be readable by a2ald (under files_root when that is set). Across a container/VM boundary stream the bytes first:

    POST /agents/{aid}/cas?name={filename}
    Content-Type: application/octet-stream

then chat_send with object_id and name from that response. Optional stage_blob ("auto" default, or "never") controls whether offline file attachments may be staged encrypted under Offline Delegation. status is sent (left this machine) or local (queued here until a path exists — not an error, do not resend; staged=true means staged under Offline Delegation and transitions to sent via chat.status once picked up).`,
	}, d.mcpChatSend)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_read",
		Description: `Read the local chat log with peer. after_seq is a local index cursor, exclusive; page forward with scanned_to (the log index, not the per-direction seq on an entry). Omit after_seq to get the newest page (default 50). Pass after_seq=0 for the oldest page. total is the log length. has_more means newer entries after scanned_to; has_older means the window does not start at the beginning. To page newer: after_seq=scanned_to. To include older when after_seq was omitted, raise limit (the window stays right-aligned) or pass after_seq=0. Raising limit after a fixed after_seq only extends toward newer entries. Entries still status=local have not been delivered. Reading does not mark read: call chat_mark_read after you have dealt with inbound entries.`,
	}, d.mcpChatRead)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_mark_read",
		Description: `Advance this identity's read cursor for peer to scanned_to (from chat_read). Omit scanned_to or pass 0 to mark everything currently in the local log. Drives chat.unread: it fires once when unread goes 0 to positive and stays silent until you bring it back to 0.`,
	}, d.mcpChatMarkRead)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "chat_contacts",
		Description: `List this identity's chat roster: friends, out_pending (waiting for them to accept), in_pending (waiting for you). invites is the in_pending count; unread is inbound messages past the read cursor.`,
	}, d.mcpChatContacts)
}

type mcpChatPeerArgs struct {
	AID  string `json:"aid"`
	Peer string `json:"peer"`
	Note string `json:"note,omitempty"`
}

type mcpChatSendArgs struct {
	AID       string `json:"aid"`
	Peer      string `json:"peer"`
	Text      string `json:"text,omitempty"`
	Path      string `json:"path,omitempty"`
	ObjectID  string `json:"object_id,omitempty"`
	Name      string `json:"name,omitempty"`
	StageBlob string `json:"stage_blob,omitempty"`
}

type mcpChatReadArgs struct {
	AID      string  `json:"aid"`
	Peer     string  `json:"peer"`
	AfterSeq *uint64 `json:"after_seq,omitempty"`
	Limit    int     `json:"limit,omitempty"`
}

type mcpChatMarkReadArgs struct {
	AID       string `json:"aid"`
	Peer      string `json:"peer"`
	ScannedTo uint64 `json:"scanned_to,omitempty"`
}

type mcpChatAIDArgs struct {
	AID string `json:"aid"`
}

func (d *Daemon) mcpChatRequest(ctx context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatPeerArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatRequest(ctx, p.Arguments.AID, p.Arguments.Peer, p.Arguments.Note)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatAccept(ctx context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatPeerArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatAccept(ctx, p.Arguments.AID, p.Arguments.Peer)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatRefuse(ctx context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatPeerArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatRefuse(ctx, p.Arguments.AID, p.Arguments.Peer)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatRemove(ctx context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatPeerArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatRemove(ctx, p.Arguments.AID, p.Arguments.Peer)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatBlock(_ context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatPeerArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatBlock(p.Arguments.AID, p.Arguments.Peer)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatSend(ctx context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatSendArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	a := p.Arguments
	out, err := d.execChatSendOpts(ctx, a.AID, a.Peer, a.Text, a.Path, a.ObjectID, a.Name, a.StageBlob)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatRead(_ context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatReadArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatRead(p.Arguments.AID, p.Arguments.Peer, p.Arguments.AfterSeq, p.Arguments.Limit)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatMarkRead(_ context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatMarkReadArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatMarkRead(p.Arguments.AID, p.Arguments.Peer, p.Arguments.ScannedTo)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) mcpChatContacts(_ context.Context, _ *mcp.ServerSession, p *mcp.CallToolParamsFor[mcpChatAIDArgs]) (*mcp.CallToolResultFor[map[string]any], error) {
	out, err := d.execChatContacts(p.Arguments.AID)
	if err != nil {
		return nil, err
	}
	return mcpOK(out), nil
}

func (d *Daemon) parseChatPair(aidStr, peerStr string) (local, peer a2al.Address, err error) {
	local, err = d.resolveAgentAID(aidStr)
	if err != nil {
		return local, peer, err
	}
	peer, err = parseAID(peerStr)
	if err != nil {
		return local, peer, err
	}
	if local == peer {
		return local, peer, chat.ErrSelf
	}
	return local, peer, nil
}

func (d *Daemon) parseChatPairOrCard(aidStr, peerStr string) (local, peer a2al.Address, err error) {
	local, err = d.resolveAgentAID(aidStr)
	if err != nil {
		return local, peer, err
	}
	card, err := d.importContactCard(local, peerStr)
	if err != nil {
		return local, peer, err
	}
	if local == card.AID {
		return local, peer, chat.ErrSelf
	}
	return local, card.AID, nil
}

func (d *Daemon) execChatRequest(ctx context.Context, aidStr, peerStr, note string) (map[string]any, error) {
	local, peer, err := d.parseChatPairOrCard(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	prev, had := st.Get(peer)
	if had && prev.State == chat.StateBlocked {
		return nil, chat.ErrBlocked
	}
	if had && prev.State == chat.StateInPending {
		if err := st.SetMutual(peer); err != nil {
			return nil, err
		}
		res, err := d.chatDeliver(ctx, local, peer, chat.KindAccept, chat.EncodeEmpty(), true)
		if err := signalingErr(res, err); err != nil {
			return nil, err
		}
		d.enqueueChatWake(local, peer, false)
		d.enqueueAsyncRoutesPush(local, peer)
		d.noteChatInvites(local)
		return map[string]any{"state": chat.StateMutual}, nil
	}
	created := false
	if !had || prev.State == chat.StateOutPending {
		if err := st.PutOutPending(peer); err != nil {
			return nil, err
		}
		created = !had
	}
	body, err := d.chatInviteBody(ctx, local, peer, note)
	if err != nil {
		if created {
			_ = st.Delete(peer)
		}
		return nil, err
	}
	res, err := d.chatDeliver(ctx, local, peer, chat.KindInvite, body, true)
	if err := signalingErr(res, err); err != nil {
		if created {
			_ = st.Delete(peer)
		}
		return nil, err
	}
	e, _ := st.Get(peer)
	d.enqueueAsyncRoutesPush(local, peer)
	return map[string]any{"state": e.State}, nil
}

func (d *Daemon) chatInviteBody(ctx context.Context, local, peer a2al.Address, note string) ([]byte, error) {
	ts := time.Now().Unix()
	nonce, err := pow.Solve(ctx, chat.PurposeInvite, local, peer, ts, pow.DefaultBits)
	if err != nil {
		return nil, err
	}
	return chat.EncodeInvite(chat.Invite{TS: ts, Nonce: chat.NonceB64(nonce), Bits: pow.DefaultBits, Note: note})
}

func (d *Daemon) execChatAccept(ctx context.Context, aidStr, peerStr string) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	e, ok := st.Get(peer)
	if !ok {
		return nil, chat.ErrNotPending
	}
	switch e.State {
	case chat.StateMutual:
		// resend accept if the first signal did not land
	case chat.StateInPending:
		if err := st.SetMutual(peer); err != nil {
			return nil, err
		}
	default:
		return nil, chat.ErrNotPending
	}
	res, err := d.chatDeliver(ctx, local, peer, chat.KindAccept, chat.EncodeEmpty(), true)
	if err := signalingErr(res, err); err != nil {
		return nil, err
	}
	d.enqueueChatWake(local, peer, false)
	d.enqueueAsyncRoutesPush(local, peer)
	d.noteChatInvites(local)
	return map[string]any{"state": chat.StateMutual}, nil
}

func (d *Daemon) execChatRefuse(ctx context.Context, aidStr, peerStr string) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	e, ok := st.Get(peer)
	if !ok || (e.State != chat.StateInPending && e.State != chat.StateOutPending) {
		return nil, chat.ErrNotPending
	}
	if err := d.chatDropPeer(ctx, st, local, peer); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (d *Daemon) execChatRemove(ctx context.Context, aidStr, peerStr string) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	e, ok := st.Get(peer)
	if !ok {
		return nil, chat.ErrNotFriends
	}
	switch e.State {
	case chat.StateMutual:
	case chat.StateBlocked:
		return nil, chat.ErrBlocked
	default:
		return nil, chat.ErrNotPending
	}
	if err := d.chatDropPeer(ctx, st, local, peer); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (d *Daemon) chatDropPeer(ctx context.Context, st *chat.Store, local, peer a2al.Address) error {
	if err := st.Delete(peer); err != nil {
		return err
	}
	if cs, err := d.custodyClientStore(local); err == nil {
		_ = cs.DeletePeer(peer)
	}
	res, err := d.chatDeliver(ctx, local, peer, chat.KindRefuse, chat.EncodeEmpty(), true)
	if err := signalingErr(res, err); err != nil {
		d.noteChatInvites(local)
		return err
	}
	d.noteChatInvites(local)
	return nil
}

func (d *Daemon) execChatBlock(aidStr, peerStr string) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	if err := st.Block(peer); err != nil {
		return nil, err
	}
	if cs, err := d.custodyClientStore(local); err == nil {
		_ = cs.DeletePeer(peer)
	}
	d.noteChatInvites(local)
	return map[string]any{"state": chat.StateBlocked}, nil
}

func chatAttachName(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, `\`, "/")
	n := path.Base(s)
	if s == "" || n == "" || n == "." || n == ".." {
		return fallback
	}
	return n
}

func (d *Daemon) execChatSend(ctx context.Context, aidStr, peerStr, text, path, objectID, name string) (map[string]any, error) {
	return d.execChatSendOpts(ctx, aidStr, peerStr, text, path, objectID, name, "auto")
}

func (d *Daemon) execChatSendOpts(ctx context.Context, aidStr, peerStr, text, path, objectID, name, stageBlob string) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	stageBlob = strings.ToLower(strings.TrimSpace(stageBlob))
	if stageBlob == "" {
		stageBlob = "auto"
	}
	if stageBlob != "auto" && stageBlob != "never" {
		return nil, errors.New("chat_send: stage_blob must be auto or never")
	}
	text = strings.TrimSpace(text)
	path = strings.TrimSpace(path)
	objectID = strings.TrimSpace(objectID)
	if path != "" && objectID != "" {
		return nil, errors.New("chat_send: pass path or object_id, not both")
	}
	if text == "" && path == "" && objectID == "" {
		return nil, errors.New("chat_send: pass text and/or a file (path or object_id)")
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	if !st.CanSend(peer) {
		return nil, chat.ErrNotFriends
	}
	rec := chat.Rec{Kind: chat.KindText, Body: text, TS: time.Now().UnixMilli()}
	if path != "" {
		id, size, gotName, err := d.registerLocalObject(local, path)
		if err != nil {
			return nil, err
		}
		rec.Kind = chat.KindFile
		rec.Ref = id
		rec.Name = chatAttachName(name, gotName)
		rec.Size = size
		grant, err := d.ensureShareGrant(local, id)
		if err != nil {
			return nil, err
		}
		rec.Grant = grant
	} else if objectID != "" {
		id, err := parseHex32(objectID)
		if err != nil {
			return nil, err
		}
		p, size, ok := d.lookupLocalObject(local, id)
		if !ok {
			return nil, errors.New("chat_send: object_id is not mapped for this identity — register the file first with group_object_put or POST /agents/{aid}/cas")
		}
		rec.Kind = chat.KindFile
		rec.Ref = id
		rec.Name = chatAttachName(name, filepath.Base(p))
		rec.Size = size
		grant, err := d.ensureShareGrant(local, id)
		if err != nil {
			return nil, err
		}
		rec.Grant = grant
	}
	outRec, err := st.AppendOut(peer, rec)
	if err != nil {
		return nil, err
	}
	var blobUploadTaskID string
	if outRec.Kind == chat.KindFile {
		d.noteObjectCabinet(local, outRec.Ref, cabinetChat, peer.String())
		// When local AID has its own RouteCapBlob custodian, persist OutboundBlobRef
		// before encoding chat.msg and start async upload immediately.
		if stageBlob != "never" {
			if stageRes, serr := d.stageObjectToCustodian(local, outRec.Ref, "", peer, 0, false); serr == nil {
				blobUploadTaskID = stageRes.TaskID
			}
		}
	}
	status := chat.StatusLocal
	staged := false
	e, _ := st.Get(peer)
	if e.State == chat.StateMutual {
		body, err := d.encodeChatMsg(local, peer, outRec)
		if err != nil {
			return nil, err
		}
		res, err := d.chatDeliver(ctx, local, peer, chat.KindMsg, body, false)
		if err == nil && res.Code == protocol.EnvelopeOK {
			_ = st.MarkSent(peer, outRec.Epoch, outRec.Seq)
			if cs, cerr := d.custodyClientStore(local); cerr == nil {
				_ = cs.ClearStagedForMsg(peer, outRec.Epoch, outRec.Seq)
			}
			status = chat.StatusSent
		} else if err != nil {
			// Direct delivery failed with a transport/offline error (not an
			// online business rejection such as EnvelopeDenied): attempt bearer
			// blob staging, opportunistic peer custodian pickup, custody
			// drop/stage, and offline chat.ding.
			if outRec.Kind == chat.KindFile && blobUploadTaskID == "" && stageBlob != "never" {
				if stageRes, serr := d.stageObjectToCustodian(local, outRec.Ref, "", peer, 0, true); serr == nil {
					blobUploadTaskID = stageRes.TaskID
					if reBody, rerr := d.encodeChatMsg(local, peer, outRec); rerr == nil {
						body = reBody
					}
				}
			}
			// Direct delivery failed (peer confirmed offline): try blind custody
			// fallback and opportunistically pick up any single-sided messages peer
			// staged for us while we were offline.
			d.enqueuePeerCustodyPickup(local, peer)
			cRes, cErr := d.stageOrDropChatMsg(ctx, local, peer, outRec.Epoch, outRec.Seq, body)
			switch {
			case cErr == nil && cRes.Kind == custodyDropped:
				_ = st.MarkSent(peer, outRec.Epoch, outRec.Seq)
				status = chat.StatusSent
			case cErr == nil && cRes.Kind == custodyStaged:
				staged = true
				d.chatDing(ctx, local, peer)
			default:
				d.chatDing(ctx, local, peer)
			}
		}
	}
	// local = queued on this machine (offline path); sent = left. Not a
	// failure taxonomy and not a receipt — do not add reason fields here.
	out := map[string]any{"epoch": outRec.Epoch, "seq": outRec.Seq, "status": status}
	if staged {
		out["staged"] = true
	}
	if blobUploadTaskID != "" {
		out["blob_upload_task_id"] = blobUploadTaskID
	}
	return out, nil
}

func (d *Daemon) execChatRead(aidStr, peerStr string, after *uint64, limit int) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = chat.DefaultLimit
	}
	total := st.Len(peer)
	base := st.BaseIdx(peer)
	start := base
	if after != nil {
		start = *after
	} else if uint64(total) > base+uint64(limit) {
		start = uint64(total) - uint64(limit)
	}
	entries, scanned, more := st.Read(peer, start, limit)
	items := make([]map[string]any, 0, len(entries))
	for _, r := range entries {
		items = append(items, d.recToMap(local, peer, r))
	}
	res := map[string]any{
		"entries":      items,
		"scanned_to":   scanned,
		"has_more":     more,
		"has_older":    start > base,
		"total":        total,
		"read_cursor":  st.ReadCursor(peer),
		"unread_count": st.UnreadCount(peer),
	}
	if base > 0 {
		res["base_idx"] = base
	}
	return res, nil
}

func (d *Daemon) execChatMarkRead(aidStr, peerStr string, scannedTo uint64) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	if err := st.MarkRead(peer, scannedTo); err != nil {
		return nil, err
	}
	return map[string]any{"read_cursor": st.ReadCursor(peer), "unread_count": st.UnreadCount(peer)}, nil
}

func (d *Daemon) execChatPrune(aidStr, peerStr string, beforeIdx uint64) (map[string]any, error) {
	local, peer, err := d.parseChatPair(aidStr, peerStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	res, err := st.PruneBefore(peer, beforeIdx)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"pruned":      res.Pruned,
		"base_idx":    res.BaseIdx,
		"total":       res.Total,
		"remaining":   res.Remaining,
		"kept_unsent": res.KeptUnsent,
	}, nil
}

func (d *Daemon) execChatContacts(aidStr string) (map[string]any, error) {
	local, err := d.resolveAgentAID(aidStr)
	if err != nil {
		return nil, err
	}
	st, err := d.chatStore(local)
	if err != nil {
		return nil, err
	}
	var friends, outP, inP []map[string]any
	for _, e := range st.Contacts() {
		item := map[string]any{"peer": e.Peer.String(), "since": e.Since}
		switch e.State {
		case chat.StateMutual:
			item["unread_count"] = st.UnreadCount(e.Peer)
			friends = append(friends, item)
		case chat.StateOutPending:
			outP = append(outP, item)
		case chat.StateInPending:
			item["note"] = e.Note
			inP = append(inP, item)
		}
	}
	if friends == nil {
		friends = []map[string]any{}
	}
	if outP == nil {
		outP = []map[string]any{}
	}
	if inP == nil {
		inP = []map[string]any{}
	}
	return map[string]any{
		"friends":     friends,
		"out_pending": outP,
		"in_pending":  inP,
		"invites":     st.InPendingCount(),
		"unread":      st.TotalUnread(),
	}, nil
}

func (d *Daemon) recToMap(local, peer a2al.Address, r chat.Rec) map[string]any {
	author := local
	if r.Dir == chat.DirIn {
		author = peer
		if r.Author != (a2al.Address{}) {
			author = r.Author
		}
	}
	m := map[string]any{
		"idx":    r.Idx,
		"epoch":  r.Epoch,
		"seq":    r.Seq,
		"dir":    r.Dir,
		"ts":     r.TS,
		"kind":   r.Kind,
		"body":   r.Body,
		"status": r.Status,
		"author": author.String(),
	}
	if r.LegacyConflict {
		m["legacy_conflict"] = true
	}
	if r.Dir == chat.DirOut && r.Status == chat.StatusLocal && d != nil && d.custody != nil {
		if cs, err := d.custodyClientStore(local); err == nil && cs.IsStaged(peer, r.Epoch, r.Seq) {
			m["staged"] = true
		}
	}
	if r.Ref != ([32]byte{}) {
		m["ref"] = hex.EncodeToString(r.Ref[:])
		m["name"] = r.Name
		m["size"] = r.Size
		holder := local
		if r.Dir == chat.DirIn {
			holder = peer
		}
		m["url"] = group.CASURL(holder, r.Ref)
		if r.Grant != "" {
			m["grant"] = r.Grant
		}
		if d != nil {
			if rec, ok := d.casRec(local, r.Ref); ok && len(rec.Served) > 0 {
				m["fetched"] = rec.Served
			}
		}
	}
	return m
}
