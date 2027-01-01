// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/a2al/a2al/custody"
)

func (d *Daemon) registerCustodyRoutes(mux *http.ServeMux) {
	// Node-level custody host management routes (REST/CLI/UI only).
	mux.HandleFunc("GET /node/custody", d.handleCustodyHostStatus)
	mux.HandleFunc("PATCH /node/custody", d.handleCustodyHostConfig)
	mux.HandleFunc("POST /node/custody/vouchers", d.handleCustodyVoucherCreate)
	mux.HandleFunc("DELETE /node/custody/vouchers/{token}", d.handleCustodyVoucherRevoke)
	mux.HandleFunc("DELETE /node/custody/clients/{owner_aid}", d.handleCustodyClientRevoke)

	// Per-AID custody host management routes; GET is read-only without recording heartbeat.
	mux.HandleFunc("GET /agents/{aid}/custody/host", d.handleAgentCustodyHostStatus)
	mux.HandleFunc("PATCH /agents/{aid}/custody/host", d.withAgentMiddleware(d.handleAgentCustodyHostConfig))
	mux.HandleFunc("POST /agents/{aid}/custody/host/vouchers", d.withAgentMiddleware(d.handleAgentCustodyVoucherCreate))
	mux.HandleFunc("DELETE /agents/{aid}/custody/host/vouchers/{token}", d.withAgentMiddleware(d.handleAgentCustodyVoucherRevoke))
	mux.HandleFunc("DELETE /agents/{aid}/custody/host/clients/{owner_aid}", d.withAgentMiddleware(d.handleAgentCustodyClientRevoke))

	// Per-AID custody client routes; GET is read-only without recording heartbeat.
	mux.HandleFunc("GET /agents/{aid}/custody", d.handleCustodyInspectList)
	mux.HandleFunc("POST /agents/{aid}/custody/bind", d.withAgentMiddleware(d.handleCustodyBind))
	mux.HandleFunc("POST /agents/{aid}/custody/unbind", d.withAgentMiddleware(d.handleCustodyUnbind))
	mux.HandleFunc("POST /agents/{aid}/custody/sync", d.withAgentMiddleware(d.handleCustodySync))
	mux.HandleFunc("POST /agents/{aid}/custody/card/import", d.withAgentMiddleware(d.handleCustodyCardImport))

	// Encrypted blob staging and source-import routes; GET /custody/uploads is read-only.
	mux.HandleFunc("GET /agents/{aid}/custody/uploads", d.handleCustodyUploadsInspect)
	mux.HandleFunc("DELETE /agents/{aid}/custody/uploads/{task_id}", d.withAgentMiddleware(d.handleCustodyUploadCancel))
	mux.HandleFunc("POST /agents/{aid}/cas/{object_id}/stage", d.withAgentMiddleware(d.handleAgentCASStage))
	mux.HandleFunc("POST /agents/{aid}/cas/{object_id}/sources", d.withAgentMiddleware(d.handleAgentCASSourcesImport))
}

func (d *Daemon) handleCustodyHostStatus(w http.ResponseWriter, _ *http.Request) {
	out, err := d.execCustodyHostStatusFor(d.nodeAddr)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyHostConfig(w http.ResponseWriter, r *http.Request) {
	var patch custody.HostConfigPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	out, err := d.execCustodyHostConfigFor(d.nodeAddr, patch)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyVoucherCreate(w http.ResponseWriter, r *http.Request) {
	var req custody.VoucherCreateReq
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err.Error() != "EOF" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
	}
	out, err := d.execCustodyVoucherCreateFor(d.nodeAddr, req)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyVoucherRevoke(w http.ResponseWriter, r *http.Request) {
	out, err := d.execCustodyVoucherRevokeFor(d.nodeAddr, r.PathValue("token"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyClientRevoke(w http.ResponseWriter, r *http.Request) {
	out, err := d.execCustodyClientRevokeFor(d.nodeAddr, r.PathValue("owner_aid"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleAgentCustodyHostStatus(w http.ResponseWriter, r *http.Request) {
	aid, ok := inspectParseAID(w, r.PathValue("aid"))
	if !ok {
		return
	}
	out, err := d.execCustodyHostStatusFor(aid)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleAgentCustodyHostConfig(w http.ResponseWriter, r *http.Request) {
	aid, err := d.resolveAgentAID(r.PathValue("aid"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	var patch custody.HostConfigPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	out, err := d.execCustodyHostConfigFor(aid, patch)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleAgentCustodyVoucherCreate(w http.ResponseWriter, r *http.Request) {
	aid, err := d.resolveAgentAID(r.PathValue("aid"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	var req custody.VoucherCreateReq
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err.Error() != "EOF" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
	}
	out, err := d.execCustodyVoucherCreateFor(aid, req)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleAgentCustodyVoucherRevoke(w http.ResponseWriter, r *http.Request) {
	aid, err := d.resolveAgentAID(r.PathValue("aid"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	out, err := d.execCustodyVoucherRevokeFor(aid, r.PathValue("token"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleAgentCustodyClientRevoke(w http.ResponseWriter, r *http.Request) {
	aid, err := d.resolveAgentAID(r.PathValue("aid"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	out, err := d.execCustodyClientRevokeFor(aid, r.PathValue("owner_aid"))
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyInspectList(w http.ResponseWriter, r *http.Request) {
	aid, ok := inspectParseAID(w, r.PathValue("aid"))
	if !ok {
		return
	}
	out, err := d.custodyListFor(aid)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyBind(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Voucher string `json:"voucher"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	out, err := d.execCustodyBind(r.Context(), r.PathValue("aid"), body.Voucher)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyUnbind(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URI string `json:"uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	out, err := d.execCustodyUnbind(r.Context(), r.PathValue("aid"), body.URI)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodySync(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CheckOfflinePeers bool `json:"check_offline_peers,omitempty"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err.Error() != "EOF" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
	}
	out, err := d.execCustodySync(r.Context(), r.PathValue("aid"), body.CheckOfflinePeers)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyCardImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Card string `json:"card"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	out, err := d.execCustodyCardImport(r.PathValue("aid"), body.Card)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyUploadsInspect(w http.ResponseWriter, r *http.Request) {
	aid, ok := inspectParseAID(w, r.PathValue("aid"))
	if !ok {
		return
	}
	out, err := d.custodyUploadsFor(aid)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleCustodyUploadCancel(w http.ResponseWriter, r *http.Request) {
	deleteRemote, ok := parseOptionalBoolQuery(r.URL.Query().Get("delete_remote"))
	if !ok {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad delete_remote"})
		return
	}
	out, err := d.execCustodyUploadCancel(r.Context(), r.PathValue("aid"), r.PathValue("task_id"), deleteRemote)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleAgentCASStage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CustodianURI string `json:"custodian_uri,omitempty"`
		To           string `json:"to,omitempty"`
		TTLSec       uint32 `json:"ttl_sec,omitempty"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err.Error() != "EOF" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
	}
	out, err := d.execCASStage(r.PathValue("aid"), r.PathValue("object_id"), body.CustodianURI, body.To, body.TTLSec)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func (d *Daemon) handleAgentCASSourcesImport(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	var ref custody.EncryptedCASRef
	if err := json.Unmarshal(raw, &ref); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid encrypted cas ref"})
		return
	}
	if ref.Ver == 0 {
		var wrapped struct {
			CASRef custody.EncryptedCASRef `json:"cas_ref"`
		}
		if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.CASRef.Ver != 0 {
			ref = wrapped.CASRef
		}
	}
	out, err := d.execCASSourcesImport(r.PathValue("aid"), r.PathValue("object_id"), ref)
	if err != nil {
		writeCustodyErr(w, err)
		return
	}
	writeJSON(w, out)
}

func writeCustodyErr(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	switch {
	case errors.Is(err, custody.ErrNotFound), errors.Is(err, errNotFound), errors.Is(err, errCASObjectNotFound):
		code = http.StatusNotFound
	case errors.Is(err, errCustodyUnavailable):
		code = http.StatusBadGateway
	case errors.Is(err, custody.ErrBadVoucher), errors.Is(err, custody.ErrBadCard), errors.Is(err, custody.ErrBadParam), errors.Is(err, custody.ErrBadBlobRef):
		code = http.StatusBadRequest
	}
	writeJSONStatus(w, code, map[string]string{"error": err.Error()})
}
