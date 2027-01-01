// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

// deliverViaCustody attempts Primary-Fallback blind delivery after direct dial failed:
//  1. Peer's declared custodians (inbound drop → CustodyDropped);
//  2. Local AID's own custodians (single-sided outbox stage → CustodyStaged).
//
// Unsupported URI schemes are silently skipped.
func (d *Daemon) deliverViaCustody(ctx context.Context, local, remote a2al.Address, kind string, body []byte) (custodyDeliverResult, error) {
	if d.custody == nil || d.h == nil || local == remote {
		return custodyDeliverResult{}, errCustodyUnavailable
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return custodyDeliverResult{}, errCustodyUnavailable
	}

	peerRec, hasPeer := cs.PeerRoutes(remote)
	ownRecs, _ := cs.OwnRoutes()
	if (!hasPeer || len(peerRec.Routes) == 0) && len(ownRecs) == 0 {
		return custodyDeliverResult{}, errCustodyUnavailable
	}

	recipientPub, err := d.resolveRecipientEncPub(ctx, local, remote)
	if err != nil {
		return custodyDeliverResult{}, err
	}
	sealed, err := d.h.SealEnvelopeFor(local, remote, recipientPub, kind, body)
	if err != nil {
		return custodyDeliverResult{}, err
	}
	msgID := protocol.SealedMsgID(sealed)

	// 1. Primary-Fallback on peer's custodians (drop: box_owner = remote, to = remote).
	if hasPeer {
		for _, r := range peerRec.Routes {
			if r.Caps != 0 && (r.Caps&custody.RouteCapEnvelope) == 0 {
				continue
			}
			custAID, ok := custody.ParseCustodianAID(r.URI)
			if !ok {
				continue // skip unsupported carrier scheme
			}
			resp, rerr := d.putWithPowRetry(ctx, local, custAID, remote, remote, sealed, r.Auth)
			if rerr == nil && (resp.Code == protocol.CustodyOK || resp.Code == protocol.CustodyDuplicate) {
				return custodyDeliverResult{
					Kind:         custodyDropped,
					MsgID:        msgID,
					CustodianURI: r.URI,
				}, nil
			}
		}
	}

	// 2. Primary-Fallback on local's own custodians (single-sided stage: box_owner = local, to = remote).
	for _, own := range ownRecs {
		if own.Route.Caps != 0 && (own.Route.Caps&custody.RouteCapEnvelope) == 0 {
			continue
		}
		custAID, ok := custody.ParseCustodianAID(own.Route.URI)
		if !ok {
			continue
		}
		resp, rerr := d.putWithPowRetry(ctx, local, custAID, local, remote, sealed, nil)
		if rerr == nil && (resp.Code == protocol.CustodyOK || resp.Code == protocol.CustodyDuplicate) {
			return custodyDeliverResult{
				Kind:         custodyStaged,
				MsgID:        msgID,
				CustodianURI: own.Route.URI,
			}, nil
		}
	}

	return custodyDeliverResult{}, errCustodyUnavailable
}

// syncOwnCustodians fetches inbound sealed envelopes and single-sided outbox pickup
// confirmations from every custodian bound by local AID.
func (d *Daemon) syncOwnCustodians(ctx context.Context, local a2al.Address) (fetched int, ackedStaged int, err error) {
	if d.custody == nil || d.h == nil {
		return 0, 0, nil
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return 0, 0, err
	}
	ownRecs, _ := cs.OwnRoutes()
	if len(ownRecs) == 0 {
		return 0, 0, nil
	}

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
	)
	for _, own := range ownRecs {
		own := own
		custAID, ok := custody.ParseCustodianAID(own.Route.URI)
		if !ok {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, stN, ferr := d.fetchFromBox(ctx, local, custAID, local, own.Route.URI, own.LastFetchSeq, true)
			mu.Lock()
			fetched += n
			ackedStaged += stN
			if ferr != nil && firstErr == nil {
				firstErr = ferr
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return fetched, ackedStaged, firstErr
}

// pickupFromPeerCustodian queries peer's declared custodian(s) for single-sided
// outbox items addressed to local. Callers MUST only invoke this after confirming
// peer is offline (no live path and direct dial failed or no active endpoint).
func (d *Daemon) pickupFromPeerCustodian(ctx context.Context, local, peer a2al.Address) (int, error) {
	if d.custody == nil || d.h == nil || local == peer {
		return 0, nil
	}
	// Never bother a peer's custodian while a live direct connection exists.
	if conn, _ := d.liveChatConn(local, peer); conn != nil {
		return 0, nil
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return 0, err
	}
	pr, ok := cs.PeerRoutes(peer)
	if !ok || len(pr.Routes) == 0 {
		return 0, nil
	}
	key := "pickup|" + local.String() + "|" + peer.String()
	val, err, _ := d.custody.flight.Do(key, func() (any, error) {
		total := 0
		var lastErr error
		for _, r := range pr.Routes {
			custAID, ok := custody.ParseCustodianAID(r.URI)
			if !ok {
				continue
			}
			n, _, ferr := d.fetchFromBox(ctx, local, custAID, peer, r.URI, 0, false)
			if ferr != nil {
				lastErr = ferr
				continue
			}
			total += n
			return total, nil
		}
		return total, lastErr
	})
	if err != nil {
		return 0, err
	}
	n, _ := val.(int)
	return n, nil
}

// syncOfflinePeersFromCustodians checks contacts with known custodians ONLY after
// confirming each peer is offline via a real direct chat.pull (no fake probe
// timeouts, respecting the connPool three-clock contract). Runs with bounded
// concurrency so multiple offline peers do not stall sequentially.
func (d *Daemon) syncOfflinePeersFromCustodians(ctx context.Context, local a2al.Address) (int, error) {
	if d.custody == nil || d.h == nil {
		return 0, nil
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return 0, err
	}
	peers := cs.AllPeersWithRoutes()
	if len(peers) == 0 {
		return 0, nil
	}
	pullBody, err := chat.EncodePull(0)
	if err != nil {
		return 0, err
	}
	st, _ := d.chatStore(local)
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total int
		sem   = make(chan struct{}, 4)
	)
	for _, pr := range peers {
		if ctx.Err() != nil {
			break
		}
		peer, err := a2al.ParseAddress(pr.Peer)
		if err != nil || peer == local || d.isLocalAID(peer) {
			continue
		}
		if st != nil {
			if e, ok := st.Get(peer); ok && e.State == chat.StateBlocked {
				continue
			}
		}
		// Strictly enforce: never touch peer's custodian while a live direct conn exists.
		if conn, _ := d.liveChatConn(local, peer); conn != nil {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(peer a2al.Address) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			// Attempt a real direct chat.pull first: if peer answers over QUIC
			// (err == nil, even if EnvelopeDenied while pending), peer is online
			// and pulls/heals directly without touching peer's custodian.
			// If DHT 0x01 expired or direct dial fails (err != nil), fall back to custodian.
			if _, perr := d.chatDeliver(ctx, local, peer, chat.KindPull, pullBody, false); perr == nil {
				return
			}
			n, ferr := d.pickupFromPeerCustodian(ctx, local, peer)
			if ferr == nil && n > 0 {
				mu.Lock()
				total += n
				mu.Unlock()
			}
		}(peer)
	}
	wg.Wait()
	return total, nil
}

func (d *Daemon) fetchFromBox(
	ctx context.Context,
	local, custodianAID, boxOwner a2al.Address,
	custodianURI string,
	afterSeq uint64,
	isOwnBox bool,
) (fetched int, ackedStaged int, err error) {
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return 0, 0, err
	}
	chatSt, _ := d.chatStore(local)
	cursor := afterSeq
	persistedSeq := afterSeq
	anyPrefixBroken := false
	anyFetchedInPass := false
	retriedOutOfOrder := false

	for {
		if ctx.Err() != nil {
			return fetched, ackedStaged, ctx.Err()
		}
		resp, rerr := d.custodyRPC(ctx, local, custodianAID, protocol.CustodyReq{
			Op:       protocol.CustodyOpFetch,
			BoxOwner: boxOwner[:],
			AfterSeq: cursor,
			Limit:    custodyFetchPageSize,
		})
		if rerr != nil {
			return fetched, ackedStaged, rerr
		}
		if resp.Code != protocol.CustodyOK {
			return fetched, ackedStaged, nil
		}

		// Handle single-sided outbox pickup confirmations (owner only).
		var ackIDs [][]byte
		if isOwnBox && len(resp.AckedOutboxIDs) > 0 {
			matched := cs.ConsumeAckedOutbox(resp.AckedOutboxIDs)
			if len(matched) > 0 && chatSt != nil {
				for _, m := range matched {
					if peer, perr := a2al.ParseAddress(m.Peer); perr == nil {
						_ = chatSt.MarkSent(peer, m.Epoch, m.Seq)
						d.publishChat(local, "chat.status", map[string]any{
							"peer":   peer.String(),
							"epoch":  m.Epoch,
							"seq":    m.Seq,
							"status": chat.StatusSent,
						})
						ackedStaged++
					}
				}
			}
			ackIDs = append(ackIDs, resp.AckedOutboxIDs...)
		}

		// Track contiguous consumed prefix across ALL pages so an unconsumed item
		// on page 1 (e.g. out-of-order chat.msg arriving before chat.accept) is
		// NEVER range-deleted by a later page's UpToSeq, while consumed items on
		// any page are still individually acknowledged via AckIDs.
		var (
			pageMaxSeq     uint64
			ackedPrefixSeq uint64
		)
		for _, it := range resp.Items {
			if it.BoxSeq > pageMaxSeq {
				pageMaxSeq = it.BoxSeq
			}
			opened, oerr := d.h.OpenSealedEnvelopeFor(local, it.Payload)
			if oerr != nil {
				if errors.Is(oerr, protocol.ErrSealedKeyMismatch) {
					d.log.Warn("custody: sealed envelope key_id mismatch (key rotated?)", "local_aid", local.String(), "box_seq", it.BoxSeq)
				} else {
					d.log.Debug("custody: drop invalid sealed envelope", "local_aid", local.String(), "box_seq", it.BoxSeq, "err", oerr)
				}
				// Acknowledge unopenable/malformed poison pills so cursor never stalls forever.
				if len(it.MsgID) == 32 {
					ackIDs = append(ackIDs, it.MsgID)
				}
				if !anyPrefixBroken {
					ackedPrefixSeq = it.BoxSeq
				}
				continue
			}
			// Discard blocked peers immediately so spam cannot pin the fetch cursor.
			if chatSt != nil {
				if e, ok := chatSt.Get(opened.From); ok && e.State == chat.StateBlocked {
					if len(it.MsgID) == 32 {
						ackIDs = append(ackIDs, it.MsgID)
					}
					if !anyPrefixBroken {
						ackedPrefixSeq = it.BoxSeq
					}
					continue
				}
			}
			handled, cRes := d.consumeEnvelope(local, opened.From, opened.Kind, opened.Body)
			if handled && (cRes.Code == protocol.EnvelopeOK || cRes.Code == protocol.EnvelopePending) {
				// Persist verified sender public key only after the envelope is accepted.
				if len(opened.SenderPub) == ed25519.PublicKeySize {
					_, _ = cs.UpsertPeerRoutes(opened.From, opened.SenderPub, 0, nil, false)
				}
				fetched++
				anyFetchedInPass = true
				if len(it.MsgID) == 32 {
					ackIDs = append(ackIDs, it.MsgID)
				}
				if !anyPrefixBroken {
					ackedPrefixSeq = it.BoxSeq
				}
			} else {
				// Leave item unacked on custodian and halt range-ack prefix across pages.
				anyPrefixBroken = true
				d.log.Debug("custody: defer unconsumed envelope",
					"local_aid", local.String(), "from", opened.From.String(),
					"kind", opened.Kind, "box_seq", it.BoxSeq, "handled", handled, "code", cRes.Code)
			}
		}

		if ackedPrefixSeq > 0 || len(ackIDs) > 0 {
			ackResp, ackErr := d.custodyRPC(ctx, local, custodianAID, protocol.CustodyReq{
				Op:       protocol.CustodyOpAck,
				BoxOwner: boxOwner[:],
				UpToSeq:  ackedPrefixSeq,
				AckIDs:   ackIDs,
			})
			if ackErr != nil {
				return fetched, ackedStaged, ackErr
			}
			if ackResp.Code != protocol.CustodyOK {
				return fetched, ackedStaged, nil
			}
			if isOwnBox && ackedPrefixSeq > persistedSeq {
				persistedSeq = ackedPrefixSeq
				_ = cs.AdvanceFetchSeq(custodianURI, persistedSeq)
			}
		}

		if resp.HasMore && pageMaxSeq > cursor {
			cursor = pageMaxSeq
			continue
		}
		// One-shot retry pass when an earlier item was deferred while a later item
		// on the same sync succeeded (e.g. out-of-order chat.msg before chat.accept).
		if anyPrefixBroken && anyFetchedInPass && !retriedOutOfOrder {
			retriedOutOfOrder = true
			anyPrefixBroken = false
			anyFetchedInPass = false
			cursor = persistedSeq
			continue
		}
		break
	}
	return fetched, ackedStaged, nil
}

// stageChatMsgOnce deduplicates concurrent custody staging for the exact same
// (local, peer, epoch, seq) message (e.g. execChatSend racing with async chatWake)
// so we never burn double bandwidth or double custodian quota.
func (d *Daemon) stageOrDropChatMsg(ctx context.Context, local, peer a2al.Address, epoch, seq uint64, body []byte) (custodyDeliverResult, error) {
	if d.custody == nil {
		return custodyDeliverResult{}, errCustodyUnavailable
	}
	key := "msg|" + local.String() + "|" + peer.String() + "|" + formatUintPair(epoch, seq)
	val, err, _ := d.custody.flight.Do(key, func() (any, error) {
		if cs, cerr := d.custodyClientStore(local); cerr == nil && cs.IsStaged(peer, epoch, seq) {
			return custodyDeliverResult{Kind: custodyStaged}, nil
		}
		res, derr := d.deliverViaCustody(ctx, local, peer, chat.KindMsg, body)
		if derr != nil {
			return custodyDeliverResult{}, derr
		}
		if res.Kind == custodyStaged {
			if cs, cerr := d.custodyClientStore(local); cerr == nil {
				_ = cs.MarkStaged(res.MsgID, peer, epoch, seq, res.CustodianURI)
			}
		}
		return res, nil
	})
	if err != nil {
		return custodyDeliverResult{}, err
	}
	return val.(custodyDeliverResult), nil
}

func formatUintPair(a, b uint64) string {
	const digits = "0123456789"
	var buf [44]byte
	pos := len(buf)
	writeU := func(v uint64) {
		if v == 0 {
			pos--
			buf[pos] = '0'
			return
		}
		for v > 0 {
			pos--
			buf[pos] = digits[v%10]
			v /= 10
		}
	}
	writeU(b)
	pos--
	buf[pos] = ':'
	writeU(a)
	return string(buf[pos:])
}

// enqueueAsyncRoutesPush asynchronously sends local's current async routes and opPub
// to peer over direct connection (falling back to custody if peer is offline).
// Skips when local has never configured any custodian (route_seq == 0 && len(routes) == 0).
func (d *Daemon) enqueueAsyncRoutesPush(local, peer a2al.Address) {
	if d.syncOnly || d.custody == nil || d.h == nil || local == peer {
		return
	}
	cs, err := d.custodyClientStore(local)
	if err != nil {
		return
	}
	if routes, seq := cs.ExportRoutes(); seq == 0 && len(routes) == 0 {
		return
	}
	body, seq, err := d.buildAsyncRoutesBody(local)
	if err != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if d.isLocalAID(peer) {
			if _, res := d.consumeEnvelope(peer, local, custody.KindAsyncRoutes, body); res.Code == protocol.EnvelopeOK {
				_ = cs.MarkRoutePushed(peer, seq)
			}
			return
		}
		if conn, _ := d.liveChatConn(local, peer); conn != nil {
			if res, _, err := sendEnvelopeOn(ctx, conn, custody.KindAsyncRoutes, body); err == nil && res.Code == protocol.EnvelopeOK {
				_ = cs.MarkRoutePushed(peer, seq)
				return
			}
		}
		if conn, err := d.chatDial(ctx, local, peer); err == nil && conn != nil {
			if res, _, err := sendEnvelopeOn(ctx, conn, custody.KindAsyncRoutes, body); err == nil && res.Code == protocol.EnvelopeOK {
				_ = cs.MarkRoutePushed(peer, seq)
				return
			}
		}
		if cRes, cErr := d.deliverViaCustody(ctx, local, peer, custody.KindAsyncRoutes, body); cErr == nil && cRes.Kind == custodyDropped {
			_ = cs.MarkRoutePushed(peer, seq)
		}
	}()
}

// maybePushAsyncRoutesLive piggybacks an overdue async.routes update onto an
// already-live direct connection (called from settleChatUnsent on notePathLive;
// zero extra dials, zero background timers, no-op when no own routes exist).
func (d *Daemon) maybePushAsyncRoutesLive(ctx context.Context, local, peer a2al.Address, conn quic.Connection) {
	if d.custody == nil || d.h == nil || conn == nil || local == peer {
		return
	}
	cs := d.custody.peekClientStore(local)
	if cs == nil {
		return
	}
	if _, need := cs.NeedsRoutePush(peer); !need {
		return
	}
	if !d.chatMutual(local, peer) {
		return
	}
	body, seq, err := d.buildAsyncRoutesBody(local)
	if err != nil {
		return
	}
	if res, _, err := sendEnvelopeOn(ctx, conn, custody.KindAsyncRoutes, body); err == nil && res.Code == protocol.EnvelopeOK {
		_ = cs.MarkRoutePushed(peer, seq)
	}
}

// broadcastAsyncRoutesToContacts notifies mutual/out_pending contacts after bind/unbind.
func (d *Daemon) broadcastAsyncRoutesToContacts(local a2al.Address) {
	st := d.chats.peek(local)
	if st == nil {
		return
	}
	for _, c := range st.Contacts() {
		if c.State == chat.StateMutual || c.State == chat.StateOutPending {
			d.enqueueAsyncRoutesPush(local, c.Peer)
		}
	}
}

// enqueuePeerCustodyPickup triggers a bounded background single-sided pickup from
// peer's custodian after confirming peer is offline.
func (d *Daemon) enqueuePeerCustodyPickup(local, peer a2al.Address) {
	if d.syncOnly || d.custody == nil || local == peer {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_, _ = d.pickupFromPeerCustodian(ctx, local, peer)
	}()
}

// syncAllActiveCustodians pulls from bound own custodians for all local AIDs
// that have configured at least one own custodian route (skipping migrated agents).
// Called on cold-start settle and network recovery alongside wakeUnsentChats.
func (d *Daemon) syncAllActiveCustodians() {
	if d.custody == nil {
		return
	}
	d.resumeAllCustodyUploads()
	aids := make([]a2al.Address, 0, 4)
	if d.nodeAddr != (a2al.Address{}) {
		aids = append(aids, d.nodeAddr)
	}
	if d.reg != nil {
		d.regMu.RLock()
		entries := d.reg.List()
		d.regMu.RUnlock()
		for _, e := range entries {
			if e == nil || e.AID == d.nodeAddr || d.aidMigratedSentinel(e.AID) {
				continue
			}
			aids = append(aids, e.AID)
		}
	}
	for _, local := range aids {
		cs := d.custody.peekClientStore(local)
		if cs == nil {
			continue
		}
		if own, _ := cs.OwnRoutes(); len(own) == 0 {
			continue
		}
		local := local
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, _, _ = d.syncOwnCustodians(ctx, local)
		}()
	}
}

func (d *Daemon) aidMigratedSentinel(aid a2al.Address) bool {
	d.heartbeatMu.Lock()
	t, ok := d.heartbeatAt[aid]
	d.heartbeatMu.Unlock()
	return ok && t.IsZero()
}
