// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func envelopeSignalingOK(res EnvelopeResult, err error) bool {
	if err != nil {
		return false
	}
	switch res.Code {
	case protocol.EnvelopeOK, protocol.EnvelopePending, EnvelopePersisted:
		return true
	default:
		return false
	}
}

func signalingErr(res EnvelopeResult, err error) error {
	if envelopeSignalingOK(res, err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", chat.ErrSignaling, err)
	}
	switch res.Code {
	case protocol.EnvelopePowRequired:
		n := 0
		if len(res.Extra) > 0 {
			n = int(res.Extra[0])
		}
		return fmt.Errorf("%w: pow_required bits=%d", chat.ErrSignaling, n)
	case protocol.EnvelopeRetryLater:
		return fmt.Errorf("%w: retry_later", chat.ErrSignaling)
	default:
		return fmt.Errorf("%w: denied", chat.ErrSignaling)
	}
}

func (d *Daemon) chatDeliver(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
	if d.chatDeliverHook != nil {
		return d.chatDeliverHook(ctx, local, remote, kind, body, persist)
	}
	return d.chatDeliverReal(ctx, local, remote, kind, body, persist)
}

func (d *Daemon) chatDeliverReal(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
	if local == remote {
		return EnvelopeResult{}, chat.ErrSelf
	}
	d.touchHeartbeat(local)
	if d.isLocalAID(remote) {
		_, res := d.consumeEnvelope(remote, local, kind, body)
		if res.Code == 0 {
			res.Code = protocol.EnvelopeDenied
		}
		res.Code = protocol.NormalizeEnvelopeCode(res.Code)
		return res, nil
	}
	// Prefer an existing live outbound connection; otherwise borrow a live
	// inbound connection whose dialer advertised BidirectionalStreams (0x09)
	// before opening a new outbound QUIC connection.
	hasOutbound := d.connPool != nil && d.connPool.getLiveFor(local, remote, d.disableRelayDefault()) != nil
	if !hasOutbound && d.inboundConns != nil {
		if inConn := d.inboundConns.getLive(local, remote); inConn != nil {
			res, connDead, err := sendEnvelopeOn(ctx, inConn, kind, body)
			if err == nil {
				return res, nil
			}
			if connDead {
				// Three-no's: never retain, never Close, never write backoff.
				d.inboundConns.delete(local, remote, inConn)
			}
			if ctx.Err() != nil {
				if persist {
					return d.chatPersist(ctx, local, remote, kind, body)
				}
				return EnvelopeResult{}, err
			}
		}
	}
	conn, dialErr := d.chatDial(ctx, local, remote)
	if conn != nil {
		res, connDead, err := sendEnvelopeOn(ctx, conn, kind, body)
		if err == nil {
			return res, nil
		}
		if connDead && d.connPool != nil && d.connPool.evictUnheld(conn) && ctx.Err() == nil {
			conn2, err2 := d.chatDialRepair(ctx, local, remote)
			if conn2 != nil {
				res, connDead2, err := sendEnvelopeOn(ctx, conn2, kind, body)
				if err == nil {
					return res, nil
				}
				if connDead2 {
					d.connPool.evictUnheld(conn2)
				}
			}
			if err2 != nil {
				dialErr = err2
			} else {
				dialErr = err
			}
		} else {
			dialErr = err
		}
	}
	if persist {
		// Only after direct dial fails (peer confirmed offline), try blind custody
		// for signaling envelopes (chat_send handles msg drop/stage explicitly via
		// stageOrDropChatMsg; never stuff DHT ding/pull doorbells into custody).
		if kind != chat.KindDing && kind != chat.KindPull {
			if cRes, cErr := d.deliverViaCustody(ctx, local, remote, kind, body); cErr == nil && (cRes.Kind == custodyDropped || cRes.Kind == custodyStaged) {
				return EnvelopeResult{Code: EnvelopePersisted}, nil
			}
		}
		return d.chatPersist(ctx, local, remote, kind, body)
	}
	if dialErr != nil {
		return EnvelopeResult{}, dialErr
	}
	return EnvelopeResult{}, errEnvelopeUnavailable
}

// chatDial reuses a live outbound QUIC conn, otherwise waits on acquire.
// Same-daemon AIDs are handled by chatDeliverReal before this is called.
func (d *Daemon) chatDial(ctx context.Context, local, remote a2al.Address) (quic.Connection, error) {
	if d.connPool == nil {
		return nil, errEnvelopeUnavailable
	}
	nr := d.disableRelayDefault()
	if conn := d.connPool.getLiveFor(local, remote, nr); conn != nil {
		return conn, nil
	}
	var er *protocol.EndpointRecord
	if d.h != nil && d.h.Node() != nil {
		rec, _, err := d.resolveTracked(ctx, remote)
		if err != nil {
			return nil, err
		}
		er = rec
	}
	if er == nil {
		return nil, errEnvelopeUnavailable
	}
	conn, _, err := d.connPool.acquire(ctx, local, remote, er, nr, true)
	return conn, err
}

// chatDialRepair replaces a connection that just failed to open a stream.
// The wait is capped; a slow dial may still complete into the pool afterwards.
func (d *Daemon) chatDialRepair(ctx context.Context, local, remote a2al.Address) (quic.Connection, error) {
	if d.connPool == nil {
		return nil, errEnvelopeUnavailable
	}
	var er *protocol.EndpointRecord
	if d.h != nil && d.h.Node() != nil {
		rec, _, err := d.resolveTracked(ctx, remote)
		if err != nil {
			return nil, err
		}
		er = rec
	}
	if er == nil {
		return nil, errEnvelopeUnavailable
	}
	conn, _, err := d.connPool.acquireRepair(ctx, local, remote, er, d.disableRelayDefault(), true)
	return conn, err
}

func (d *Daemon) chatPersist(ctx context.Context, local, remote a2al.Address, kind string, body []byte) (EnvelopeResult, error) {
	inner, err := protocol.EncodeEnvelopeInner(kind, body)
	if err != nil {
		return EnvelopeResult{}, err
	}
	if _, err := d.execMailboxSend(ctx, local.String(), remote.String(), protocol.MailboxMsgEnvelope, inner); err != nil {
		return EnvelopeResult{}, err
	}
	return EnvelopeResult{Code: EnvelopePersisted}, nil
}

func (d *Daemon) enqueueChatWake(local, remote a2al.Address, sendPull bool) {
	if d.syncOnly || d.chats == nil {
		return
	}
	key := local.String() + "|" + remote.String()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
		defer cancel()
		_, _, _ = d.chats.flight.Do(key, func() (any, error) {
			d.chatWake(ctx, local, remote, sendPull)
			return nil, nil
		})
	}()
}

// enqueueChatHeal replies with accept then flushes. Used when an inbound
// invite means both sides already wanted the link (we were out_pending or
// already mutual). Accept is sent first so chat.msg is not denied on the peer.
func (d *Daemon) enqueueChatHeal(local, remote a2al.Address) {
	if d.syncOnly || d.chats == nil {
		return
	}
	key := "heal|" + local.String() + "|" + remote.String()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
		defer cancel()
		_, _, _ = d.chats.flight.Do(key, func() (any, error) {
			_, _ = d.chatDeliver(ctx, local, remote, chat.KindAccept, chat.EncodeEmpty(), true)
			d.chatFlush(ctx, local, remote)
			return nil, nil
		})
	}()
}

func (d *Daemon) hasPeerCustodyRoutes(local, peer a2al.Address) bool {
	if d.custody == nil || d.h == nil || local == peer || d.isLocalAID(peer) {
		return false
	}
	cs := d.custody.peekClientStore(local)
	if cs == nil {
		return false
	}
	pr, ok := cs.PeerRoutes(peer)
	return ok && len(pr.Routes) > 0
}

func (d *Daemon) chatWake(ctx context.Context, local, remote a2al.Address, sendPull bool) {
	// When woken by an explicit chat.ding (sendPull=true), there is no live
	// direct connection, and local already knows peer's custodian route(s),
	// start pickupFromPeerCustodian concurrently at t=0 BEFORE chatFlush and
	// KindPull so neither flush nor an offline dial against a stale 1h 0x01
	// blocks pickup. Direct chatDeliver(KindPull) still runs unshortened
	// (three-clock contract); if direct returns EnvelopeOK, cancel pickup.
	var (
		pickupDone   chan struct{}
		pickupCancel context.CancelFunc
	)
	if sendPull && d.hasPeerCustodyRoutes(local, remote) {
		if conn, _ := d.liveChatConn(local, remote); conn == nil {
			var pickupCtx context.Context
			pickupCtx, pickupCancel = context.WithCancel(ctx)
			pickupDone = make(chan struct{})
			defer func() {
				<-pickupDone
				pickupCancel()
			}()
			go func() {
				defer close(pickupDone)
				_, _ = d.pickupFromPeerCustodian(pickupCtx, local, remote)
			}()
		}
	}

	d.chatFlush(ctx, local, remote)
	if sendPull {
		// Seq is scoped per-epoch; never emit a cross-epoch MaxInSeq as Pull.After.
		body, err := chat.EncodePull(0)
		if err != nil {
			return
		}
		res, err := d.chatDeliver(ctx, local, remote, chat.KindPull, body, true)
		if err == nil && res.Code == protocol.EnvelopeOK {
			if pickupCancel != nil {
				pickupCancel()
			}
			return
		}
		// Fallback if pickup was not started concurrently (e.g. a live conn
		// existed at entry but died during flush/pull).
		if pickupDone == nil {
			_, _ = d.pickupFromPeerCustodian(ctx, local, remote)
		}
	}
}

func (d *Daemon) chatFlush(ctx context.Context, local, remote a2al.Address) {
	d.flushChatUnsent(ctx, local, remote, false)
}

func (d *Daemon) liveChatConn(local, remote a2al.Address) (quic.Connection, bool) {
	if d.connPool != nil {
		if conn := d.connPool.getLiveFor(local, remote, d.disableRelayDefault()); conn != nil {
			return conn, false
		}
	}
	if d.inboundConns != nil {
		if conn := d.inboundConns.getLive(local, remote); conn != nil {
			return conn, true
		}
	}
	return nil, false
}

// settleChatUnsent is the pathLive settler: only a live outbound or borrowable
// inbound conn, never acquire.
func (d *Daemon) settleChatUnsent(ctx context.Context, local, remote a2al.Address) {
	conn, _ := d.liveChatConn(local, remote)
	if conn == nil {
		return
	}
	if d.h != nil {
		d.h.CacheVerifiedConnPubkey(remote, conn)
	}
	d.flushChatUnsent(ctx, local, remote, true)
	d.maybePushAsyncRoutesLive(ctx, local, remote, conn)
}

// encodeChatMsg is the single outbound encoding point for all 1v1 chat messages
// (execChatSend, flushChatUnsent, wakeUnsentChats, onChatPull, stageOrDropChatMsg).
// For KindFile records, it re-attaches any persisted OutboundBlobRef for (peer, ref)
// from ClientStore without mutating chat.Rec or chat/store.go. If adding cas_ref
// pushes a large-caption file message over the 16 KiB envelope cap, it falls back
// to encoding without cas_ref so the message never stalls.
func (d *Daemon) encodeChatMsg(local, peer a2al.Address, rec chat.Rec) ([]byte, error) {
	m := chat.MsgFromRec(rec)
	if rec.Kind == chat.KindFile && rec.Ref != ([32]byte{}) && d.custody != nil {
		if cs := d.custody.peekClientStore(local); cs != nil {
			if ref, ok := cs.GetOutboundBlobRef(peer.String(), hex.EncodeToString(rec.Ref[:])); ok {
				ref.ObjectID = "" // redundant with m.Ref on the wire
				if raw, err := json.Marshal(ref); err == nil {
					m.CASRef = raw
				}
			}
		}
	}
	b, err := chat.EncodeMsg(m)
	if errors.Is(err, chat.ErrTooLarge) && len(m.CASRef) > 0 {
		m.CASRef = nil
		return chat.EncodeMsg(m)
	}
	return b, err
}

func (d *Daemon) flushChatUnsent(ctx context.Context, local, remote a2al.Address, liveOnly bool) {
	st, err := d.chatStore(local)
	if err != nil {
		return
	}
	e, ok := st.Get(remote)
	if !ok || e.State != chat.StateMutual {
		return
	}
	cs, _ := d.custodyClientStore(local)
	stagedAny := false
	for _, rec := range st.Unsent(remote) {
		body, err := d.encodeChatMsg(local, remote, rec)
		if err != nil {
			continue
		}
		var res EnvelopeResult
		if liveOnly {
			res, err = d.sendChatUnsentLive(ctx, local, remote, body)
		} else {
			res, err = d.chatDeliver(ctx, local, remote, chat.KindMsg, body, false)
		}
		if err == nil && res.Code == protocol.EnvelopeOK {
			_ = st.MarkSent(remote, rec.Epoch, rec.Seq)
			if cs != nil {
				_ = cs.ClearStagedForMsg(remote, rec.Epoch, rec.Seq)
			}
			d.publishChat(local, "chat.status", map[string]any{
				"peer":   remote.String(),
				"epoch":  rec.Epoch,
				"seq":    rec.Seq,
				"status": chat.StatusSent,
			})
			continue
		}
		if liveOnly {
			return
		}
		// Peer answered over QUIC with a business rejection (e.g. EnvelopeDenied):
		// peer is online, not offline — do not fall back to custody or chat.ding.
		if err == nil {
			break
		}
		// Peer confirmed offline on non-live flush: if this is an unstaged file
		// attachment and peer exposes a bearer blob custodian, stage it before
		// encoding and dropping the sealed chat.msg envelope.
		if rec.Kind == chat.KindFile && rec.Ref != ([32]byte{}) && cs != nil {
			objHex := hex.EncodeToString(rec.Ref[:])
			if _, hasOut := cs.GetOutboundBlobRef(remote.String(), objHex); !hasOut {
				if _, serr := d.stageObjectToCustodian(local, rec.Ref, "", remote, 0, true); serr == nil {
					if reBody, rerr := d.encodeChatMsg(local, remote, rec); rerr == nil {
						body = reBody
					}
				}
			}
		}
		// Peer confirmed offline on non-live flush: fall back to blind custody.
		cRes, cErr := d.stageOrDropChatMsg(ctx, local, remote, rec.Epoch, rec.Seq, body)
		if cErr == nil && cRes.Kind == custodyDropped {
			_ = st.MarkSent(remote, rec.Epoch, rec.Seq)
			if cs != nil {
				_ = cs.ClearStagedForMsg(remote, rec.Epoch, rec.Seq)
			}
			d.publishChat(local, "chat.status", map[string]any{
				"peer":   remote.String(),
				"epoch":  rec.Epoch,
				"seq":    rec.Seq,
				"status": chat.StatusSent,
			})
			continue
		}
		if cErr == nil && cRes.Kind == custodyStaged {
			stagedAny = true
			continue
		}
		break
	}
	if stagedAny {
		d.chatDing(ctx, local, remote)
	}
}

func (d *Daemon) sendChatUnsentLive(ctx context.Context, local, remote a2al.Address, body []byte) (EnvelopeResult, error) {
	if d.chatDeliverHook != nil {
		return d.chatDeliverHook(ctx, local, remote, chat.KindMsg, body, false)
	}
	conn, isInbound := d.liveChatConn(local, remote)
	if conn == nil {
		return EnvelopeResult{}, errEnvelopeUnavailable
	}
	res, connDead, err := sendEnvelopeOn(ctx, conn, chat.KindMsg, body)
	if err != nil && connDead {
		if isInbound {
			d.inboundConns.delete(local, remote, conn)
		} else if d.connPool != nil {
			d.connPool.evictUnheld(conn)
		}
	}
	return res, err
}

func (d *Daemon) chatDing(ctx context.Context, local, remote a2al.Address) {
	st, err := d.chatStore(local)
	if err != nil {
		return
	}
	if st.DingFresh(remote) {
		return
	}
	var res EnvelopeResult
	if d.chatDeliverHook != nil || d.isLocalAID(remote) {
		res, err = d.chatDeliver(ctx, local, remote, chat.KindDing, chat.EncodeEmpty(), true)
	} else {
		// All callers invoke chatDing immediately after a direct KindMsg failure.
		// Reuse SendEnvelope (live a2en conn with 0x08 check, else DHT mailbox
		// persist; never acquire/re-dial and never persist after a coarse code
		// like EnvelopeDenied).
		res, err = d.SendEnvelope(ctx, local, remote, chat.KindDing, chat.EncodeEmpty(), true)
	}
	if err != nil {
		return
	}
	if res.Code == protocol.EnvelopeOK || res.Code == EnvelopePersisted || res.Code == protocol.EnvelopePending {
		_ = st.TouchDing(remote)
	}
}

// wakeUnsentChats enqueues background delivery for local active AIDs that have
// unsent 1:1 messages queued for mutual peers. Called after a confirmed network
// change (once node publish succeeds) and after outage recovery so queued
// messages flush promptly without waiting for the next user action.
func (d *Daemon) wakeUnsentChats() {
	if d.chats == nil {
		return
	}
	aids := make([]a2al.Address, 0, 4)
	if d.nodeAddr != (a2al.Address{}) && d.aidHasHeartbeat(d.nodeAddr) {
		aids = append(aids, d.nodeAddr)
	}
	if d.reg != nil {
		d.regMu.RLock()
		entries := d.reg.List()
		d.regMu.RUnlock()
		for _, e := range entries {
			if e == nil || e.AID == d.nodeAddr || !d.aidHasHeartbeat(e.AID) {
				continue
			}
			aids = append(aids, e.AID)
		}
	}
	for _, local := range aids {
		st := d.chats.peek(local)
		if st == nil {
			continue
		}
		for _, c := range st.Contacts() {
			if c.State != chat.StateMutual {
				continue
			}
			if len(st.Unsent(c.Peer)) > 0 {
				d.enqueueChatWake(local, c.Peer, false)
			}
		}
	}
}
