// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

// The local write face of the object plane.
//
// Objects have two faces and they are deliberately not the same surface:
//
//	read   GET|HEAD /aid/{holder}/cas/{hash}           resource-addressing gateway;
//	                                                   any holder, local or remote;
//	                                                   remote access: deny-list, then
//	                                                   requester in the object's chat/group
//	                                                   cabinet or object explicitly marked
//	                                                   public (<= 256 KiB); no API token.
//	                                                   Identity-level public ACL alone does
//	                                                   not release unmarked files.
//	       GET      /agents/{aid}/cas/{hash}           identity get; this node's AIDs;
//	                                                   local-first, else fetch with
//	                                                   stored grant or hint; optional
//	                                                   max_bytes & direct_only=1; API token.
//	write  POST     /agents/{aid}/cas                  local agent API; this node's
//	                                                   AIDs only; guarded by the API
//	                                                   token; never reaches the wire.
//	scope  PUT|DEL  /agents/{aid}/cas/{hash}/public    explicit single-object public
//	                                                   opt-in (<= 256 KiB) / revoke; local
//	                                                   agent API with API token.
//	       PUT|DEL  /agents/{aid}/cas/{hash}/relations explicit single-object relations
//	                                                   opt-in (<= 2 MiB, mutual chat or
//	                                                   shared group) / revoke; API token.
//
// Writing is local only; authenticated uploads live under /agents/{aid}/cas
// rather than the unauthenticated /aid/ read gateway.

import (
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/group"
)

// handleAgentCASUpload streams a request body into the files_root sandbox and
// maps it as an object of aid. The response matches group_object_put so callers
// can use either entrance interchangeably.
//
// Optional query parameter:
//
//	name — original filename, for display only; path components are stripped.
func drainRequestBody(r *http.Request) {
	if r == nil || r.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_ = r.Body.Close()
}

func (d *Daemon) handleAgentCASUpload(w http.ResponseWriter, r *http.Request) {
	aid, err := a2al.ParseAddress(r.PathValue("aid"))
	if err != nil {
		drainRequestBody(r)
		http.Error(w, `{"error":"bad aid"}`, http.StatusBadRequest)
		return
	}
	// Only AIDs this node holds. A remote AID is not an error to retry against
	// some other node — this endpoint has no remote form at all.
	if !d.casLocalHolder(aid) {
		drainRequestBody(r)
		http.Error(w, `{"error":"not a local aid"}`, http.StatusNotFound)
		return
	}
	defer r.Body.Close()

	id, size, name, err := d.ingestCASObject(aid, r.Body, r.URL.Query().Get("name"))
	if err != nil {
		code := http.StatusInternalServerError
		if strings.Contains(err.Error(), "files_root") {
			// Nowhere to put the bytes is a configuration problem the caller
			// cannot fix by retrying.
			code = http.StatusConflict
		}
		writeJSONStatus(w, code, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, map[string]any{
		"object_id": hex.EncodeToString(id[:]),
		"size":      size,
		"name":      name,
		"url":       group.CASURL(aid, id),
	})
}

func (d *Daemon) handleAgentCASPublicPut(w http.ResponseWriter, r *http.Request) {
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
	id, err := parseHex32(r.PathValue("object_id"))
	if err != nil {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad object_id"})
		return
	}
	drainRequestBody(r)

	size, err := d.setCASPublic(aid, id, true)
	if err != nil {
		switch {
		case errors.Is(err, errCASObjectNotFound):
			writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "object not found"})
		case errors.Is(err, errCASObjectSizeChanged):
			writeJSONStatus(w, http.StatusGone, map[string]string{"error": "object size changed"})
		case errors.Is(err, errCASPublicTooLarge):
			writeJSONStatus(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error":     "public object exceeds 256 KiB limit",
				"max_bytes": casPublicMaxBytes,
				"size":      size,
			})
		default:
			writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		return
	}

	writeJSON(w, map[string]any{
		"object_id": hex.EncodeToString(id[:]),
		"public":    true,
		"size":      size,
		"url":       group.CASURL(aid, id),
	})
}

func (d *Daemon) handleAgentCASPublicDelete(w http.ResponseWriter, r *http.Request) {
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
	id, err := parseHex32(r.PathValue("object_id"))
	if err != nil {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad object_id"})
		return
	}
	drainRequestBody(r)

	if _, err := d.setCASPublic(aid, id, false); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, map[string]any{
		"object_id": hex.EncodeToString(id[:]),
		"public":    false,
	})
}

func (d *Daemon) handleAgentCASRelationsPut(w http.ResponseWriter, r *http.Request) {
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
	id, err := parseHex32(r.PathValue("object_id"))
	if err != nil {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad object_id"})
		return
	}
	drainRequestBody(r)

	size, err := d.setCASRelations(aid, id, true)
	if err != nil {
		switch {
		case errors.Is(err, errCASObjectNotFound):
			writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "object not found"})
		case errors.Is(err, errCASObjectSizeChanged):
			writeJSONStatus(w, http.StatusGone, map[string]string{"error": "object size changed"})
		case errors.Is(err, errCASRelationsTooLarge):
			writeJSONStatus(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error":     "relations object exceeds 2 MiB limit",
				"max_bytes": casRelationsMaxBytes,
				"size":      size,
			})
		default:
			writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		return
	}

	writeJSON(w, map[string]any{
		"object_id": hex.EncodeToString(id[:]),
		"relations": true,
		"size":      size,
		"url":       group.CASURL(aid, id),
	})
}

func (d *Daemon) handleAgentCASRelationsDelete(w http.ResponseWriter, r *http.Request) {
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
	id, err := parseHex32(r.PathValue("object_id"))
	if err != nil {
		drainRequestBody(r)
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad object_id"})
		return
	}
	drainRequestBody(r)

	if _, err := d.setCASRelations(aid, id, false); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, map[string]any{
		"object_id": hex.EncodeToString(id[:]),
		"relations": false,
	})
}
