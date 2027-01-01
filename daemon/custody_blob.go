// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

const (
	blobUploadProgressBytes = 512 << 10 // SSE progress throttle: >= 512 KiB
	blobUploadProgressEvery = time.Second
	blobUploadMaxAttempts   = 3
)

var errCustodyBlobUnavailable = errors.New("custody: encrypted blob unavailable")

// acceptCustodyBlobPut handles the streaming server side of CustodyOpBlobPut
// on an accepted a2cb QUIC stream:
//  1. Validate admission + acquire per-(owner, blob) write lock;
//  2. Send admission CustodyResp CBOR frame (0 wasted bytes on rejection);
//  3. Switch to idle-progress read deadline (+30s per chunk) and read exact Length bytes;
//  4. Re-verify policy/DropToken/box enabled, promote .part -> .blob on completion, send final CustodyResp.
func (d *Daemon) acceptCustodyBlobPut(targetLocal, caller a2al.Address, req protocol.CustodyReq, str quic.Stream) {
	hs := d.peekActiveCustodyHostStore(targetLocal)
	if hs == nil || req.Ver != protocol.CustodyProtoVersion || len(req.BoxOwner) != len(a2al.Address{}) {
		_ = protocol.WriteCustodyRespFrame(str, protocol.CustodyResp{Code: protocol.CustodyDenied})
		return
	}
	var boxOwner a2al.Address
	copy(boxOwner[:], req.BoxOwner)

	sess, ackResp := hs.BeginBlobPut(boxOwner, caller, req)
	if err := protocol.WriteCustodyRespFrame(str, ackResp); err != nil {
		if sess != nil {
			sess.Interrupt()
		}
		return
	}
	if sess == nil {
		return
	}

	// Switch from initial 15s handshake deadline to idle-progress streaming deadline.
	_ = str.SetWriteDeadline(time.Time{})
	if err := copyExactWithIdleDeadline(sess.File(), str, sess.Length(), custodyBlobIdleTimeout, func(dl time.Time) {
		_ = str.SetReadDeadline(dl)
	}); err != nil {
		sess.Interrupt()
		return
	}

	finalResp := sess.Finish()
	_ = str.SetWriteDeadline(time.Now().Add(custodyRPCTimeout))
	_ = protocol.WriteCustodyRespFrame(str, finalResp)
}

// acceptCustodyBlobGet handles the streaming server side of CustodyOpBlobGet:
//  1. Validate mTLS caller, committed state, expiry, read_token, To, and range;
//  2. Send header CustodyResp CBOR frame (identical CustodyDenied on any failure);
//  3. Switch to idle-progress write deadline (+30s per chunk) and stream exact WantLen bytes.
func (d *Daemon) acceptCustodyBlobGet(targetLocal, caller a2al.Address, req protocol.CustodyReq, str quic.Stream) {
	hs := d.peekActiveCustodyHostStore(targetLocal)
	if hs == nil || req.Ver != protocol.CustodyProtoVersion || len(req.BoxOwner) != len(a2al.Address{}) {
		_ = protocol.WriteCustodyRespFrame(str, protocol.CustodyResp{Code: protocol.CustodyDenied})
		return
	}
	var boxOwner a2al.Address
	copy(boxOwner[:], req.BoxOwner)

	hdl, code := hs.OpenBlobGet(boxOwner, caller, req)
	if code != protocol.CustodyOK || hdl == nil {
		_ = protocol.WriteCustodyRespFrame(str, protocol.CustodyResp{Code: protocol.CustodyDenied})
		return
	}
	defer hdl.File.Close()

	hdr := protocol.CustodyResp{
		Code:      protocol.CustodyOK,
		Offset:    hdl.Offset,
		TotalSize: hdl.TotalSize,
		Committed: true,
		ExpiresAt: hdl.ExpiresAt,
	}
	if err := protocol.WriteCustodyRespFrame(str, hdr); err != nil {
		return
	}
	_ = str.SetReadDeadline(time.Time{})
	_ = copyExactWithIdleDeadline(str, hdl.File, hdl.WantLen, custodyBlobIdleTimeout, func(dl time.Time) {
		_ = str.SetWriteDeadline(dl)
	})
}

func copyExactWithIdleDeadline(dst io.Writer, src io.Reader, n int64, idle time.Duration, setDeadline func(time.Time)) error {
	buf := make([]byte, 64<<10)
	var rem = n
	for rem > 0 {
		chunk := int64(len(buf))
		if rem < chunk {
			chunk = rem
		}
		if setDeadline != nil {
			setDeadline(time.Now().Add(idle))
		}
		nr, rerr := src.Read(buf[:chunk])
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if werr != nil {
				return werr
			}
			if nw != nr {
				return io.ErrShortWrite
			}
			rem -= int64(nr)
		}
		if rerr != nil {
			if rerr == io.EOF && rem == 0 {
				return nil
			}
			if rerr == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return rerr
		}
	}
	return nil
}

type idleDeadlineWriter struct {
	w    io.Writer
	str  quic.Stream
	idle time.Duration
}

func (w *idleDeadlineWriter) Write(p []byte) (int, error) {
	if w.str != nil {
		_ = w.str.SetWriteDeadline(time.Now().Add(w.idle))
	}
	return w.w.Write(p)
}

type idleDeadlineReader struct {
	r    io.Reader
	str  quic.Stream
	idle time.Duration
}

func (r *idleDeadlineReader) Read(p []byte) (int, error) {
	if r.str != nil {
		_ = r.str.SetReadDeadline(time.Now().Add(r.idle))
	}
	return r.r.Read(p)
}

func (d *Daemon) custodyBlobPutStream(
	ctx context.Context,
	local, custodianAID a2al.Address,
	req protocol.CustodyReq,
	srcPath string,
	expectedObjID [32]byte,
	codec *custody.BlobAEAD,
	onProgress func(writtenEnc int64) error,
) (protocol.CustodyResp, error) {
	if req.Ver == 0 {
		req.Ver = protocol.CustodyProtoVersion
	}
	req.Op = protocol.CustodyOpBlobPut

	f, err := os.Open(srcPath)
	if err != nil {
		return protocol.CustodyResp{}, fmt.Errorf("%w: open: %v", custody.ErrSourceModified, err)
	}
	defer f.Close()

	// Same-daemon fast path (no QUIC loopback required, same HostStore state machine).
	if d.isLocalCustodianTarget(custodianAID) {
		hs := d.peekActiveCustodyHostStore(custodianAID)
		if hs == nil || len(req.BoxOwner) != len(a2al.Address{}) {
			return protocol.CustodyResp{Code: protocol.CustodyDenied}, nil
		}
		var boxOwner a2al.Address
		copy(boxOwner[:], req.BoxOwner)
		sess, ack := hs.BeginBlobPut(boxOwner, local, req)
		if sess == nil {
			return ack, nil
		}
		if err := custody.StreamEncryptBlobFromOffset(f, expectedObjID, codec, req.Offset, sess.File(), onProgress); err != nil {
			sess.Interrupt()
			return protocol.CustodyResp{}, err
		}
		return sess.Finish(), nil
	}

	runOn := func(conn quic.Connection) (protocol.CustodyResp, bool, error) {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return protocol.CustodyResp{}, false, err
		}
		hsCtx, cancel := context.WithTimeout(ctx, custodyRPCTimeout)
		str, err := openLimited(hsCtx, conn, func(cctx context.Context, c quic.Connection) (quic.Stream, error) {
			return c.OpenStreamSync(cctx)
		})
		cancel()
		if err != nil {
			openErr := &errOpenStream{err}
			return protocol.CustodyResp{}, isStreamDeadConnErr(ctx, conn, openErr), openErr
		}
		stopCancel := context.AfterFunc(ctx, func() {
			str.CancelWrite(0)
			str.CancelRead(0)
		})
		defer func() {
			stopCancel()
			_ = str.Close()
		}()

		_ = str.SetDeadline(time.Now().Add(custodyRPCTimeout))
		if err := protocol.WriteCustodyReqFrame(str, req); err != nil {
			return protocol.CustodyResp{}, isStreamDeadConnErr(ctx, conn, err), err
		}
		ack, err := protocol.ReadCustodyRespFrame(str)
		if err != nil {
			return protocol.CustodyResp{}, isStreamDeadConnErr(ctx, conn, err), err
		}
		if ack.Code != protocol.CustodyOK {
			return ack, false, nil
		}

		// Raw ciphertext phase with idle-progress write deadline.
		_ = str.SetReadDeadline(time.Time{})
		dw := &idleDeadlineWriter{w: str, str: str, idle: custodyBlobIdleTimeout}
		if err := custody.StreamEncryptBlobFromOffset(f, expectedObjID, codec, req.Offset, dw, onProgress); err != nil {
			str.CancelWrite(1)
			return protocol.CustodyResp{}, false, err
		}
		// Close write side or keep open; server reads exact Length bytes and replies with final CustodyResp.
		_ = str.SetReadDeadline(time.Now().Add(custodyRPCTimeout))
		finalResp, err := protocol.ReadCustodyRespFrame(str)
		if err != nil {
			return protocol.CustodyResp{}, false, err
		}
		return finalResp, false, nil
	}

	nr := d.disableRelayDefault()
	conn, err := d.custodyDialWithOpts(ctx, local, custodianAID, nr)
	if err != nil {
		return protocol.CustodyResp{}, err
	}
	resp, connDead, err := runOn(conn)
	if err == nil {
		return resp, nil
	}
	if connDead && d.connPool != nil && d.connPool.evictUnheld(conn) && ctx.Err() == nil && !errors.Is(err, custody.ErrSourceModified) {
		conn2, err2 := d.custodyDialRepairWithOpts(ctx, local, custodianAID, nr)
		if conn2 != nil {
			resp2, connDead2, err3 := runOn(conn2)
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

func (d *Daemon) custodyBlobGetStream(
	ctx context.Context,
	local, custodianAID, boxOwner a2al.Address,
	blobID [custody.BlobIDSize]byte,
	readToken []byte,
	offset, length int64,
	noRelay bool,
	consume func(r io.Reader, resp protocol.CustodyResp) error,
) error {
	req := protocol.CustodyReq{
		Ver:       protocol.CustodyProtoVersion,
		Op:        protocol.CustodyOpBlobGet,
		BoxOwner:  boxOwner[:],
		BlobID:    blobID[:],
		Offset:    offset,
		Length:    length,
		ReadToken: readToken,
	}
	if d.isLocalCustodianTarget(custodianAID) {
		hs := d.peekActiveCustodyHostStore(custodianAID)
		if hs == nil {
			return errCustodyBlobUnavailable
		}
		hdl, code := hs.OpenBlobGet(boxOwner, local, req)
		if code != protocol.CustodyOK || hdl == nil {
			return errCustodyBlobUnavailable
		}
		defer hdl.File.Close()
		resp := protocol.CustodyResp{
			Code:      protocol.CustodyOK,
			Offset:    hdl.Offset,
			TotalSize: hdl.TotalSize,
			Committed: true,
			ExpiresAt: hdl.ExpiresAt,
		}
		return consume(io.LimitReader(hdl.File, hdl.WantLen), resp)
	}

	runOn := func(conn quic.Connection) (bool, error) {
		hsCtx, cancel := context.WithTimeout(ctx, custodyRPCTimeout)
		str, err := openLimited(hsCtx, conn, func(cctx context.Context, c quic.Connection) (quic.Stream, error) {
			return c.OpenStreamSync(cctx)
		})
		cancel()
		if err != nil {
			openErr := &errOpenStream{err}
			return isStreamDeadConnErr(ctx, conn, openErr), openErr
		}
		stopCancel := context.AfterFunc(ctx, func() {
			str.CancelRead(0)
			str.CancelWrite(0)
		})
		defer func() {
			stopCancel()
			_ = str.Close()
		}()

		_ = str.SetDeadline(time.Now().Add(custodyRPCTimeout))
		if err := protocol.WriteCustodyReqFrame(str, req); err != nil {
			return isStreamDeadConnErr(ctx, conn, err), err
		}
		resp, err := protocol.ReadCustodyRespFrame(str)
		if err != nil {
			return isStreamDeadConnErr(ctx, conn, err), err
		}
		if resp.Code != protocol.CustodyOK {
			return false, errCustodyBlobUnavailable
		}
		wantLen := resp.TotalSize - resp.Offset
		if length > 0 && length < wantLen {
			wantLen = length
		}
		if wantLen <= 0 {
			return false, errCustodyBlobUnavailable
		}
		_ = str.SetWriteDeadline(time.Time{})
		dr := &idleDeadlineReader{r: str, str: str, idle: custodyBlobIdleTimeout}
		if err := consume(io.LimitReader(dr, wantLen), resp); err != nil {
			str.CancelRead(1)
			return false, err
		}
		return false, nil
	}

	conn, err := d.custodyDialWithOpts(ctx, local, custodianAID, noRelay)
	if err != nil {
		return err
	}
	connDead, err := runOn(conn)
	if err == nil {
		return nil
	}
	if connDead && d.connPool != nil && d.connPool.evictUnheld(conn) && ctx.Err() == nil {
		conn2, err2 := d.custodyDialRepairWithOpts(ctx, local, custodianAID, noRelay)
		if conn2 != nil {
			connDead2, err3 := runOn(conn2)
			if err3 == nil {
				return nil
			}
			if connDead2 {
				d.connPool.evictUnheld(conn2)
			}
			return err3
		}
		if err2 != nil {
			return err2
		}
	}
	return err
}

func (d *Daemon) custodyUploadStore(local a2al.Address) (*custody.BlobUploadStore, error) {
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return nil, errNotFound
	}
	return d.custody.uploadStore(local)
}

func (d *Daemon) emitBlobUploadEvent(local a2al.Address, task custody.BlobUploadTask, activeCount int) {
	if d.bus == nil {
		return
	}
	payload := map[string]any{
		"task_id":        task.TaskID,
		"object_id":      task.ObjectID,
		"status":         task.Status,
		"uploaded_bytes": task.UploadedBytes,
		"total_bytes":    task.EncSize,
		"active_count":   activeCount,
	}
	if task.Error != "" {
		payload["error"] = task.Error
	}
	d.bus.Publish(Event{
		Type: "custody.upload",
		AID:  local,
		Data: payload,
		At:   time.Now(),
	})
}

func newUploadTaskID() string {
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	return "up_" + hex.EncodeToString(raw[:])
}

type blobStageResult struct {
	TaskID      string
	Status      string
	ActiveCount int
	Ref         custody.EncryptedCASRef
}

// stageObjectToCustodian deterministically prepares an EncryptedCASRef for objID,
// persists it into OutboundBlobRefs[(scopePeer, objHex)] BEFORE returning so all
// subsequent message encodings carry cas_ref, and schedules an async resumable upload.
//
// When targetPeer == zero (group or generic sharing), only an own custodian with
// RouteCapBlob is eligible (To="" and Sources length == 1).
// When targetPeer != zero and allowPeerInbound is true, if no own blob custodian
// is available, falls back to targetPeer's RouteCapBlob + bearer custodian
// (To=targetPeer, <= DefaultMaxInboundBlobSize).
func (d *Daemon) stageObjectToCustodian(
	local a2al.Address,
	objID [32]byte,
	custodianURI string,
	targetPeer a2al.Address,
	ttlSec uint32,
	allowPeerInbound bool,
) (blobStageResult, error) {
	if d.custody == nil {
		d.initCustody()
	}
	if d.custody == nil {
		return blobStageResult{}, errCustodyUnavailable
	}
	srcPath, size, ok := d.lookupLocalObject(local, objID)
	if !ok {
		return blobStageResult{}, errCASObjectNotFound
	}
	st, err := os.Stat(srcPath)
	if err != nil || st.IsDir() {
		return blobStageResult{}, errCASObjectNotFound
	}
	size = st.Size()
	mtime := st.ModTime().UnixNano()
	objHex := hex.EncodeToString(objID[:])

	cs, err := d.custodyClientStore(local)
	if err != nil {
		return blobStageResult{}, err
	}

	var (
		chosenURI string
		boxOwner  a2al.Address
		toAddrStr string
		inbound   bool
		authKind  string
		authData  string
		effTTL    uint32
		scopePeer string
	)
	if targetPeer != (a2al.Address{}) {
		scopePeer = targetPeer.String()
	}

	ownRecs, _ := cs.OwnRoutes()
	custodianURI = strings.TrimSpace(custodianURI)
	for _, own := range ownRecs {
		if custodianURI != "" && own.Route.URI != custodianURI {
			continue
		}
		if (own.Route.Caps & custody.RouteCapBlob) == 0 {
			continue
		}
		if _, ok := custody.ParseCustodianAID(own.Route.URI); !ok {
			continue
		}
		maxSize := own.MaxBlobSize
		if maxSize <= 0 {
			maxSize = custody.DefaultMaxBlobSize
		}
		_, encSize, lerr := custody.CalcBlobLayout(size, custody.DefaultBlobChunkSize)
		if lerr != nil {
			return blobStageResult{}, lerr
		}
		if encSize > maxSize {
			if custodianURI != "" {
				return blobStageResult{}, fmt.Errorf("custody: file size %d exceeds custodian max_blob_size %d", encSize, maxSize)
			}
			continue
		}
		chosenURI = own.Route.URI
		boxOwner = local
		toAddrStr = scopePeer
		effTTL = own.MaxBlobTTLSec
		if effTTL == 0 {
			effTTL = custody.DefaultBlobTTLSec
		}
		if ttlSec > 0 && ttlSec < effTTL {
			effTTL = ttlSec
		}
		break
	}

	if chosenURI == "" && custodianURI != "" {
		return blobStageResult{}, fmt.Errorf("custody: custodian %q is not bound with blob capability", custodianURI)
	}

	// Peer-inbound bearer fallback (strictly 1v1, NEVER group or generic shares).
	if chosenURI == "" && allowPeerInbound && targetPeer != (a2al.Address{}) {
		if pr, hasPeer := cs.PeerRoutes(targetPeer); hasPeer {
			_, encSize, lerr := custody.CalcBlobLayout(size, custody.DefaultBlobChunkSize)
			if lerr == nil && encSize <= custody.DefaultMaxInboundBlobSize {
				for _, r := range pr.Routes {
					if (r.Caps & custody.RouteCapBlob) == 0 {
						continue
					}
					if r.Auth == nil || r.Auth.Kind != protocol.CustodyAuthBearer || strings.TrimSpace(r.Auth.Data) == "" {
						continue
					}
					if _, ok := custody.ParseCustodianAID(r.URI); !ok {
						continue
					}
					chosenURI = r.URI
					boxOwner = targetPeer
					toAddrStr = targetPeer.String()
					inbound = true
					authKind = r.Auth.Kind
					authData = r.Auth.Data
					effTTL = custody.DefaultBlobTTLSec
					if ttlSec > 0 && ttlSec < effTTL {
						effTTL = ttlSec
					}
					break
				}
			}
		}
	}

	if chosenURI == "" {
		return blobStageResult{}, errCustodyUnavailable
	}

	us, err := d.custodyUploadStore(local)
	if err != nil {
		return blobStageResult{}, err
	}

	// Reuse an existing valid OutboundBlobRef for the exact same (scopePeer, objectID, custodianURI)
	// if not expired and matching size.
	nowUnix := time.Now().Unix()
	if prevRef, hasPrev := cs.GetOutboundBlobRef(scopePeer, objHex); hasPrev &&
		prevRef.Enc.PlainSize == size &&
		len(prevRef.Sources) == 1 &&
		prevRef.Sources[0].URI == chosenURI &&
		prevRef.Sources[0].BoxOwner == boxOwner.String() &&
		(prevRef.Sources[0].ExpiresAt == 0 || prevRef.Sources[0].ExpiresAt > nowUnix+60) {
		if prevTask, ok := us.FindByBlob(chosenURI, prevRef.Sources[0].BlobID); ok {
			if prevTask.Status == custody.UploadStatusDone || prevTask.IsActive() {
				return blobStageResult{
					TaskID:      prevTask.TaskID,
					Status:      prevTask.Status,
					ActiveCount: us.ActiveCount(),
					Ref:         prevRef,
				}, nil
			}
			// Re-queue failed/canceled task with fresh source stat.
			updated, _, uerr := us.Update(prevTask.TaskID, func(t *custody.BlobUploadTask) {
				t.SourcePath = srcPath
				t.SourceSize = size
				t.SourceMtime = mtime
				if t.Status == custody.UploadStatusCanceled {
					t.UploadedBytes = 0
				}
				t.Status = custody.UploadStatusPending
				t.Error = ""
				t.Retryable = true
			})
			if uerr == nil {
				active := us.ActiveCount()
				d.emitBlobUploadEvent(local, updated, active)
				d.kickBlobUpload(local, updated.TaskID)
				return blobStageResult{
					TaskID:      updated.TaskID,
					Status:      updated.Status,
					ActiveCount: active,
					Ref:         prevRef,
				}, nil
			}
		}
	}

	_, encSize, err := custody.CalcBlobLayout(size, custody.DefaultBlobChunkSize)
	if err != nil {
		return blobStageResult{}, err
	}
	blobID, key, baseNonce, readToken, err := custody.GenerateBlobSecrets()
	if err != nil {
		return blobStageResult{}, err
	}
	readTokenHash := custody.HashReadToken(readToken[:])
	blobHex := hex.EncodeToString(blobID[:])
	keyB64 := base64.RawURLEncoding.EncodeToString(key[:])
	nonceB64 := base64.RawURLEncoding.EncodeToString(baseNonce[:])
	rtB64 := base64.RawURLEncoding.EncodeToString(readToken[:])

	ref := custody.EncryptedCASRef{
		Ver:      1,
		ObjectID: objHex,
		Enc: custody.BlobEncMeta{
			Alg:       custody.BlobAlgAES256GCMChunkedV1,
			ChunkSize: custody.DefaultBlobChunkSize,
			Key:       keyB64,
			Nonce:     nonceB64,
			PlainSize: size,
			EncSize:   encSize,
		},
		Sources: []custody.BlobSource{
			{
				URI:       chosenURI,
				BoxOwner:  boxOwner.String(),
				BlobID:    blobHex,
				ReadToken: rtB64,
				ExpiresAt: nowUnix + int64(effTTL),
			},
		},
	}

	// Persist OutboundBlobRef BEFORE returning so every subsequent chat/group
	// encoding (including retries & pulls) deterministically carries cas_ref.
	if err := cs.PutOutboundBlobRef(scopePeer, objHex, ref); err != nil {
		return blobStageResult{}, err
	}

	task := custody.BlobUploadTask{
		TaskID:        newUploadTaskID(),
		OwnerAID:      local.String(),
		ObjectID:      objHex,
		SourcePath:    srcPath,
		SourceSize:    size,
		SourceMtime:   mtime,
		ScopePeer:     scopePeer,
		CustodianURI:  chosenURI,
		BoxOwner:      boxOwner.String(),
		To:            toAddrStr,
		Inbound:       inbound,
		AuthKind:      authKind,
		AuthData:      authData,
		BlobID:        blobHex,
		Key:           keyB64,
		Nonce:         nonceB64,
		ChunkSize:     custody.DefaultBlobChunkSize,
		PlainSize:     size,
		EncSize:       encSize,
		ReadTokenHash: hex.EncodeToString(readTokenHash[:]),
		TTLSec:        effTTL,
		Status:        custody.UploadStatusPending,
		Retryable:     true,
		CreatedAt:     nowUnix,
		UpdatedAt:     nowUnix,
	}
	if err := us.Upsert(task); err != nil {
		return blobStageResult{}, err
	}
	active := us.ActiveCount()
	d.emitBlobUploadEvent(local, task, active)
	d.kickBlobUpload(local, task.TaskID)

	return blobStageResult{
		TaskID:      task.TaskID,
		Status:      task.Status,
		ActiveCount: active,
		Ref:         ref,
	}, nil
}

func uploadInFlightKey(local a2al.Address, taskID string) string {
	return hex.EncodeToString(local[:]) + "|" + taskID
}

func (d *Daemon) kickBlobUpload(local a2al.Address, taskID string) {
	if d.custody == nil {
		return
	}
	key := uploadInFlightKey(local, taskID)
	d.custody.uploadMu.Lock()
	if _, running := d.custody.uploadInFlight[key]; running {
		d.custody.uploadMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.custody.uploadInFlight[key] = cancel
	d.custody.uploadMu.Unlock()

	go func() {
		defer func() {
			cancel()
			d.custody.uploadMu.Lock()
			delete(d.custody.uploadInFlight, key)
			d.custody.uploadMu.Unlock()
		}()
		select {
		case d.custody.uploadSem <- struct{}{}:
			defer func() { <-d.custody.uploadSem }()
		case <-ctx.Done():
			return
		}
		d.runBlobUploadTask(ctx, local, taskID)
	}()
}

func (d *Daemon) runBlobUploadTask(ctx context.Context, local a2al.Address, taskID string) {
	us, err := d.custodyUploadStore(local)
	if err != nil {
		return
	}
	task, ok := us.Get(taskID)
	if !ok || task.Status == custody.UploadStatusDone || task.Status == custody.UploadStatusCanceled {
		return
	}

	failTask := func(reason string, retryable bool) {
		updated, found, _ := us.Update(taskID, func(t *custody.BlobUploadTask) {
			if t.Status == custody.UploadStatusCanceled || t.Status == custody.UploadStatusDone {
				return
			}
			t.Status = custody.UploadStatusFailed
			t.Error = reason
			t.Retryable = retryable
		})
		if found {
			d.emitBlobUploadEvent(local, updated, us.ActiveCount())
		}
	}

	// Verify local source file has not been modified or removed before dialing.
	st, err := os.Stat(task.SourcePath)
	if err != nil || st.IsDir() || st.Size() != task.SourceSize || st.ModTime().UnixNano() != task.SourceMtime {
		failTask("source file modified or missing", false)
		return
	}

	custAID, ok := custody.ParseCustodianAID(task.CustodianURI)
	if !ok {
		failTask("unsupported custodian uri", false)
		return
	}
	boxOwner, err := a2al.ParseAddress(task.BoxOwner)
	if err != nil {
		failTask("invalid box_owner", false)
		return
	}
	objID, err := parseHex32(task.ObjectID)
	if err != nil {
		failTask("invalid object_id", false)
		return
	}
	blobID, err := parseHex32(task.BlobID)
	if err != nil {
		failTask("invalid blob_id", false)
		return
	}
	rth, err := parseHex32(task.ReadTokenHash)
	if err != nil {
		failTask("invalid read_token_hash", false)
		return
	}
	keyBytes, err := base64.RawURLEncoding.DecodeString(task.Key)
	if err != nil {
		failTask("invalid key", false)
		return
	}
	nonceBytes, err := base64.RawURLEncoding.DecodeString(task.Nonce)
	if err != nil {
		failTask("invalid nonce", false)
		return
	}
	codec, err := custody.NewBlobAEAD(keyBytes, nonceBytes, blobID, task.PlainSize, task.ChunkSize)
	if err != nil {
		failTask(err.Error(), false)
		return
	}

	var toBytes []byte
	if task.To != "" {
		toAddr, err := a2al.ParseAddress(task.To)
		if err != nil {
			failTask("invalid to", false)
			return
		}
		toBytes = toAddr[:]
	}
	var auth *protocol.CustodyAuth
	if task.AuthKind != "" {
		data, err := base64.RawURLEncoding.DecodeString(task.AuthData)
		if err != nil {
			failTask("invalid auth data", false)
			return
		}
		auth = &protocol.CustodyAuth{Kind: task.AuthKind, Data: data}
	}

	updated, found, _ := us.Update(taskID, func(t *custody.BlobUploadTask) {
		if t.Status != custody.UploadStatusCanceled {
			t.Status = custody.UploadStatusUploading
			t.Error = ""
		}
	})
	if !found || updated.Status == custody.UploadStatusCanceled {
		return
	}
	d.emitBlobUploadEvent(local, updated, us.ActiveCount())

	var lastErr string
	for attempt := 0; attempt < blobUploadMaxAttempts; attempt++ {
		if ctx.Err() != nil {
			return
		}
		if attempt > 0 {
			backoff := time.Duration(attempt*2) * time.Second
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}

		// Re-check local source (size, mtime) before every attempt.
		if st2, serr := os.Stat(task.SourcePath); serr != nil || st2.IsDir() || st2.Size() != task.SourceSize || st2.ModTime().UnixNano() != task.SourceMtime {
			failTask("source file modified or missing", false)
			return
		}

		// Query BlobStat to learn persisted server .part offset on resume/retry.
		var offset int64
		if attempt > 0 || updated.UploadedBytes > 0 {
			statResp, serr := d.custodyRPC(ctx, local, custAID, protocol.CustodyReq{
				Op:       protocol.CustodyOpBlobStat,
				BoxOwner: boxOwner[:],
				BlobID:   blobID[:],
				Auth:     auth,
			})
			if serr == nil && statResp.Code == protocol.CustodyOK {
				if statResp.Committed {
					doneTask, fnd, _ := us.Update(taskID, func(t *custody.BlobUploadTask) {
						t.Status = custody.UploadStatusDone
						t.UploadedBytes = t.EncSize
						t.Error = ""
						t.Retryable = false
					})
					if fnd {
						d.emitBlobUploadEvent(local, doneTask, us.ActiveCount())
					}
					return
				}
				if statResp.Offset >= 0 && statResp.Offset < task.EncSize {
					offset = statResp.Offset
				}
			}
		}

		var (
			sentTotal  = offset
			lastEmitB  = offset
			lastEmitAt = time.Now()
		)
		req := protocol.CustodyReq{
			Op:            protocol.CustodyOpBlobPut,
			BoxOwner:      boxOwner[:],
			To:            toBytes,
			TTL:           task.TTLSec,
			Auth:          auth,
			BlobID:        blobID[:],
			Offset:        offset,
			Length:        task.EncSize - offset,
			TotalSize:     task.EncSize,
			ReadTokenHash: rth[:],
		}
		resp, perr := d.custodyBlobPutStream(ctx, local, custAID, req, task.SourcePath, objID, codec, func(delta int64) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			sentTotal += delta
			now := time.Now()
			if sentTotal-lastEmitB >= blobUploadProgressBytes || now.Sub(lastEmitAt) >= blobUploadProgressEvery {
				lastEmitB = sentTotal
				lastEmitAt = now
				cur, fnd, _ := us.Update(taskID, func(t *custody.BlobUploadTask) {
					if sentTotal > t.UploadedBytes {
						t.UploadedBytes = sentTotal
					}
				})
				if fnd {
					d.emitBlobUploadEvent(local, cur, us.ActiveCount())
				}
			}
			return nil
		})
		if ctx.Err() != nil {
			return
		}
		if perr != nil {
			if errors.Is(perr, custody.ErrSourceModified) {
				failTask(perr.Error(), false)
				return
			}
			// Persist approximate progress so next resume starts with BlobStat.
			_, _, _ = us.Update(taskID, func(t *custody.BlobUploadTask) {
				if sentTotal > t.UploadedBytes {
					t.UploadedBytes = sentTotal
				}
			})
			lastErr = perr.Error()
			continue
		}

		switch resp.Code {
		case protocol.CustodyOK:
			if resp.Committed {
				doneTask, fnd, _ := us.Update(taskID, func(t *custody.BlobUploadTask) {
					t.Status = custody.UploadStatusDone
					t.UploadedBytes = t.EncSize
					t.Error = ""
					t.Retryable = false
				})
				if fnd {
					d.emitBlobUploadEvent(local, doneTask, us.ActiveCount())
				}
				return
			}
			// Partial put succeeded without final commit: persist offset and continue loop.
			_, _, _ = us.Update(taskID, func(t *custody.BlobUploadTask) {
				t.UploadedBytes = resp.Offset
			})
			lastErr = "incomplete upload"
			continue
		case protocol.CustodyDuplicate:
			doneTask, fnd, _ := us.Update(taskID, func(t *custody.BlobUploadTask) {
				t.Status = custody.UploadStatusDone
				t.UploadedBytes = t.EncSize
				t.Error = ""
				t.Retryable = false
			})
			if fnd {
				d.emitBlobUploadEvent(local, doneTask, us.ActiveCount())
			}
			return
		case protocol.CustodyTooLarge:
			failTask("custodian rejected blob: too_large", false)
			return
		case protocol.CustodyAuthRequired:
			failTask("custodian rejected blob: auth_required", false)
			return
		case protocol.CustodyQuotaFull:
			failTask("custodian rejected blob: quota_full", false)
			return
		default:
			// If offset > 0 failed with Denied (e.g. stale .part cleaned on server), retry once from 0.
			if offset > 0 {
				_, _, _ = us.Update(taskID, func(t *custody.BlobUploadTask) {
					t.UploadedBytes = 0
				})
				lastErr = fmt.Sprintf("custodian denied resume: code=%d", resp.Code)
				continue
			}
			failTask(fmt.Sprintf("custodian rejected blob: code=%d", resp.Code), false)
			return
		}
	}

	if lastErr == "" {
		lastErr = "upload failed"
	}
	// Mark retryable failure and drop active_count to 0 so mobile FGS releases cleanly;
	// cold-start / netchange / recoveryNotify will automatically resume via BlobStat.
	failTask(lastErr, true)
}

// cancelBlobUpload cancels an upload task immediately and optionally issues BlobDel
// when deleteRemote is true and the task targets the local AID's own box.
func (d *Daemon) cancelBlobUpload(ctx context.Context, local a2al.Address, taskID string, deleteRemote bool) (custody.BlobUploadSummary, error) {
	if d.custody == nil {
		return custody.BlobUploadSummary{}, errNotFound
	}
	us := d.custody.peekUploadStore(local)
	if us == nil {
		return custody.BlobUploadSummary{}, errNotFound
	}
	key := uploadInFlightKey(local, taskID)
	d.custody.uploadMu.Lock()
	cancelFn := d.custody.uploadInFlight[key]
	d.custody.uploadMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}

	updated, found, err := us.Update(taskID, func(t *custody.BlobUploadTask) {
		if t.Status != custody.UploadStatusDone {
			t.Status = custody.UploadStatusCanceled
			t.Error = ""
		}
		t.Retryable = false
	})
	if err != nil {
		return custody.BlobUploadSummary{}, err
	}
	if !found {
		return custody.BlobUploadSummary{}, errNotFound
	}
	d.emitBlobUploadEvent(local, updated, us.ActiveCount())

	if deleteRemote && !updated.Inbound {
		if custAID, ok := custody.ParseCustodianAID(updated.CustodianURI); ok {
			if blobID, berr := parseHex32(updated.BlobID); berr == nil {
				_, _ = d.custodyRPC(ctx, local, custAID, protocol.CustodyReq{
					Op:       protocol.CustodyOpBlobDel,
					BoxOwner: local[:],
					BlobID:   blobID[:],
				})
			}
		}
	}
	return updated.Summary(), nil
}

// resumeAllCustodyUploads re-queues pending or recent retryable blob uploads across
// all local AIDs (pure peek; creates zero directories or files for AIDs without uploads).
func (d *Daemon) resumeAllCustodyUploads() {
	if d.custody == nil {
		return
	}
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
	nowUnix := time.Now().Unix()
	for _, local := range aids {
		us := d.custody.peekUploadStore(local)
		if us == nil {
			continue
		}
		tasks := us.ResumableTasks(nowUnix)
		for _, t := range tasks {
			if t.Status == custody.UploadStatusFailed {
				updated, found, _ := us.Update(t.TaskID, func(u *custody.BlobUploadTask) {
					u.Status = custody.UploadStatusPending
					u.Error = ""
				})
				if found {
					d.emitBlobUploadEvent(local, updated, us.ActiveCount())
				}
			}
			d.kickBlobUpload(local, t.TaskID)
		}
	}
}

func (d *Daemon) closeCustody() {
	if d.custody == nil {
		return
	}
	d.custody.uploadMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(d.custody.uploadInFlight))
	for _, fn := range d.custody.uploadInFlight {
		if fn != nil {
			cancels = append(cancels, fn)
		}
	}
	d.custody.uploadMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}
