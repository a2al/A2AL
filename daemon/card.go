// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

const envelopeKindCardGet = "card.get"

// relationCardPointer stores an AID's relation-scoped card pointer at
// {dataDir}/agents/{aid_hex}/relation-card.json (separate from DHT records).
// An empty CardHash indicates unset or cleared state.
type relationCardPointer struct {
	CardHash string `json:"card_hash"`
	TS       int64  `json:"ts"`
}

func (d *Daemon) initCard() {
	d.RegisterEnvelopeConsumer(envelopeKindCardGet, d.onCardGet)
}

func (d *Daemon) relationCardPath(aid a2al.Address) string {
	return filepath.Join(d.dataDir, "agents", hex.EncodeToString(aid[:]), "relation-card.json")
}

func (d *Daemon) getRelationCard(aid a2al.Address) (relationCardPointer, error) {
	d.cardMu.Lock()
	defer d.cardMu.Unlock()
	b, err := os.ReadFile(d.relationCardPath(aid))
	if err != nil {
		if os.IsNotExist(err) {
			return relationCardPointer{}, nil
		}
		return relationCardPointer{}, err
	}
	var ptr relationCardPointer
	if err := json.Unmarshal(b, &ptr); err != nil {
		return relationCardPointer{}, err
	}
	return ptr, nil
}

func (d *Daemon) setRelationCard(aid a2al.Address, rawHash string) (relationCardPointer, error) {
	norm := ""
	trimmed := strings.TrimSpace(rawHash)
	if trimmed != "" {
		id, err := parseHex32(trimmed)
		if err != nil {
			return relationCardPointer{}, errors.New("card_hash must be 64-char hex or empty")
		}
		norm = hex.EncodeToString(id[:])
	}
	ptr := relationCardPointer{
		CardHash: norm,
		TS:       time.Now().UnixMilli(),
	}
	d.cardMu.Lock()
	defer d.cardMu.Unlock()
	path := d.relationCardPath(aid)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return relationCardPointer{}, err
	}
	b, err := json.Marshal(ptr)
	if err != nil {
		return relationCardPointer{}, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return relationCardPointer{}, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return relationCardPointer{}, err
	}
	return ptr, nil
}

// onCardGet serves read-only card.get envelopes and returns EnvelopeDenied
// for non-relations or ACL-denied peers. Always returns consumed=true.
func (d *Daemon) onCardGet(local, remote a2al.Address, _ string, _ []byte) (bool, EnvelopeResult) {
	if local == d.nodeAddr || !d.casLocalHolder(local) {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	d.regMu.RLock()
	e := d.reg.Get(local)
	d.regMu.RUnlock()
	if e == nil || aclDenies(e.ACL, remote) {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	if !d.hasRelation(local, remote) {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	ptr, err := d.getRelationCard(local)
	if err != nil {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	b, err := json.Marshal(ptr)
	if err != nil {
		return true, EnvelopeResult{Code: protocol.EnvelopeDenied}
	}
	return true, EnvelopeResult{Code: protocol.EnvelopeOK, Extra: b}
}

func (d *Daemon) dialEnvelopeWithOpts(ctx context.Context, local, remote a2al.Address, noRelay, repair bool) (quic.Connection, error) {
	if d.connPool == nil {
		return nil, errEnvelopeUnavailable
	}
	if !repair {
		if conn := d.connPool.getLiveFor(local, remote, noRelay); conn != nil && (d.h == nil || d.h.PeerEnvelopeStream(conn)) {
			return conn, nil
		}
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
	if repair {
		conn, _, err := d.connPool.acquireRepair(ctx, local, remote, er, noRelay, true)
		return conn, err
	}
	conn, _, err := d.connPool.acquire(ctx, local, remote, er, noRelay, true)
	return conn, err
}

func (d *Daemon) queryPeerCard(ctx context.Context, local, remote a2al.Address, directOnly bool) (relationCardPointer, int, error) {
	d.touchHeartbeat(local)
	if local == remote {
		ptr, err := d.getRelationCard(local)
		if err != nil {
			return relationCardPointer{}, http.StatusInternalServerError, err
		}
		return ptr, http.StatusOK, nil
	}

	var res EnvelopeResult
	if d.isLocalAID(remote) {
		_, res = d.onCardGet(remote, local, envelopeKindCardGet, nil)
	} else {
		noRelay := directOnly || d.disableRelayDefault()
		var got bool
		// Reuse a live inbound connection when no outbound live connection exists;
		// otherwise dial outbound respecting noRelay.
		hasOutbound := d.connPool != nil && d.connPool.getLiveFor(local, remote, noRelay) != nil
		if !hasOutbound && d.inboundConns != nil {
			if inConn := d.inboundConns.getLive(local, remote); inConn != nil {
				r, connDead, err := sendEnvelopeOn(ctx, inConn, envelopeKindCardGet, nil)
				if err == nil {
					res = r
					got = true
				} else if connDead {
					d.inboundConns.delete(local, remote, inConn)
				} else if ctx.Err() != nil {
					return relationCardPointer{}, http.StatusBadGateway, err
				}
			}
		}
		if !got {
			conn, dialErr := d.dialEnvelopeWithOpts(ctx, local, remote, noRelay, false)
			if conn != nil {
				r, connDead, err := sendEnvelopeOn(ctx, conn, envelopeKindCardGet, nil)
				if err == nil {
					res = r
					got = true
				} else if connDead && d.connPool != nil && d.connPool.evictUnheld(conn) && ctx.Err() == nil {
					conn2, err2 := d.dialEnvelopeWithOpts(ctx, local, remote, noRelay, true)
					if conn2 != nil {
						r2, connDead2, err3 := sendEnvelopeOn(ctx, conn2, envelopeKindCardGet, nil)
						if err3 == nil {
							res = r2
							got = true
						} else {
							if connDead2 {
								d.connPool.evictUnheld(conn2)
							}
							dialErr = err3
						}
					} else if err2 != nil {
						dialErr = err2
					} else {
						dialErr = err
					}
				} else {
					dialErr = err
				}
			}
			if !got {
				switch {
				case errors.Is(dialErr, host.ErrRelayRequired):
					return relationCardPointer{}, http.StatusPreconditionFailed, dialErr
				case errors.Is(dialErr, host.ErrRelayQuotaExceeded):
					return relationCardPointer{}, http.StatusPaymentRequired, dialErr
				default:
					if dialErr == nil {
						dialErr = errEnvelopeUnavailable
					}
					return relationCardPointer{}, http.StatusBadGateway, dialErr
				}
			}
		}
	}

	if res.Code != protocol.EnvelopeOK {
		return relationCardPointer{}, http.StatusForbidden, errors.New("denied")
	}
	var ptr relationCardPointer
	if len(res.Extra) > 512 {
		return relationCardPointer{}, http.StatusBadGateway, errors.New("card response too large")
	}
	if len(res.Extra) > 0 {
		if err := json.Unmarshal(res.Extra, &ptr); err != nil {
			return relationCardPointer{}, http.StatusBadGateway, errors.New("invalid card response")
		}
		if trimmed := strings.TrimSpace(ptr.CardHash); trimmed != "" {
			id, err := parseHex32(trimmed)
			if err != nil {
				return relationCardPointer{}, http.StatusBadGateway, errors.New("invalid card_hash in response")
			}
			ptr.CardHash = hex.EncodeToString(id[:])
		} else {
			ptr.CardHash = ""
		}
	}
	return ptr, http.StatusOK, nil
}

func (d *Daemon) handleAgentCardGet(w http.ResponseWriter, r *http.Request) {
	aid, err := a2al.ParseAddress(r.PathValue("aid"))
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad aid"})
		return
	}
	if !d.casLocalHolder(aid) {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "not a local aid"})
		return
	}
	ptr, err := d.getRelationCard(aid)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, ptr)
}

func (d *Daemon) handleAgentCardPut(w http.ResponseWriter, r *http.Request) {
	aid, err := a2al.ParseAddress(r.PathValue("aid"))
	if err != nil {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad aid"})
		return
	}
	if !d.casLocalHolder(aid) {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "not a local aid"})
		return
	}
	var req struct {
		CardHash string `json:"card_hash"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	ptr, err := d.setRelationCard(aid, req.CardHash)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, ptr)
}

func (d *Daemon) handleAgentCardDelete(w http.ResponseWriter, r *http.Request) {
	aid, err := a2al.ParseAddress(r.PathValue("aid"))
	if err != nil {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad aid"})
		return
	}
	if !d.casLocalHolder(aid) {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "not a local aid"})
		return
	}
	drainRequestBody(r)
	ptr, err := d.setRelationCard(aid, "")
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, ptr)
}

func (d *Daemon) handleAgentPeerCardGet(w http.ResponseWriter, r *http.Request) {
	aid, err := a2al.ParseAddress(r.PathValue("aid"))
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad aid"})
		return
	}
	if !d.casLocalHolder(aid) {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "not a local aid"})
		return
	}
	peer, err := a2al.ParseAddress(r.PathValue("peer"))
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad peer"})
		return
	}
	directOnly, ok := parseOptionalBoolQuery(r.URL.Query().Get("direct_only"))
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad direct_only"})
		return
	}

	ptr, status, err := d.queryPeerCard(r.Context(), aid, peer, directOnly)
	if err != nil {
		switch status {
		case http.StatusForbidden:
			writeJSONStatus(w, http.StatusForbidden, map[string]string{"error": "denied"})
		case http.StatusPreconditionFailed:
			writeJSONStatus(w, http.StatusPreconditionFailed, map[string]string{"error": "relay_required"})
		case http.StatusPaymentRequired:
			writeJSONStatus(w, http.StatusPaymentRequired, map[string]string{"error": "relay_quota_exceeded"})
		default:
			writeJSONStatus(w, status, map[string]string{"error": err.Error()})
		}
		return
	}
	writeJSON(w, map[string]any{
		"peer":      peer.String(),
		"card_hash": ptr.CardHash,
		"ts":        ptr.TS,
	})
}
