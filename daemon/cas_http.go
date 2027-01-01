// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/quic-go/quic-go"
)

// errCASPartReset signals that an existing .part was invalidated and removed
// (e.g. 416 offset mismatch or full-file SHA-256 mismatch after resume), so the
// caller may retry once cleanly from byte 0.
var errCASPartReset = errors.New("cas: part reset")

const casAdmissionDeadline = 5 * time.Second

// casHeaderDeadline bounds how long a peer may stall between passing a2cs
// admission and sending a complete HTTP request header (overridable in tests).
var casHeaderDeadline = 10 * time.Second

// acceptCAS handles a stream whose a2cs magic has already been consumed.
// Admission and ACL match a2s1; the remainder is HTTP/1.1 answered by the
// daemon (never bridged to service_tcp).
func (d *Daemon) acceptCAS(ac *host.AgentConn, str quic.Stream) {
	_ = str.SetDeadline(time.Now().Add(casAdmissionDeadline))
	d.handleCASStream(ac.Local, ac.Remote, ac.RemoteAddr(), str)
	_ = str.Close()
}

func (d *Daemon) handleCASStream(local, remote a2al.Address, src net.Addr, rw io.ReadWriter) {
	token, aerr := host.ReadServiceAdmission(rw)
	if aerr != nil {
		d.log.Debug("gateway: a2cs admission read", "err", aerr)
		return
	}
	allowed := d.casAdmitStream(local, remote, token, src)
	reason := ""
	if !allowed {
		reason = "denied"
	}
	if werr := host.WriteAccessResult(rw, allowed, reason); werr != nil {
		return
	}
	if !allowed {
		d.log.Warn("gateway: cas access denied", "local_aid", local.String(), "remote_aid", remote.String())
		return
	}
	// Keep a bounded header-read deadline across http.ReadRequest on both
	// forward and reverse a2cs streams so a Slowloris peer cannot pin a stream
	// goroutine after passing admission. serveCASHTTPAuth clears the deadline
	// once a valid request header is parsed so large files stream freely.
	if s, ok := rw.(interface{ SetDeadline(time.Time) error }); ok {
		_ = s.SetDeadline(time.Now().Add(casHeaderDeadline))
	}
	d.serveCASHTTPAuth(rw, local, remote, token, src)
}

func (d *Daemon) casAdmitStream(local, remote a2al.Address, token string, src net.Addr) bool {
	if local == d.nodeAddr {
		return d.decideNodeAdminAccess(remote, token, src)
	}
	d.regMu.RLock()
	e := d.reg.Get(local)
	d.regMu.RUnlock()
	if e == nil {
		return true
	}
	if d.aclIP.locked(src) {
		return false
	}
	if aclDenies(e.ACL, remote) {
		d.aclIP.noteFail(src)
		return false
	}
	if token != "" && e.ACL.Allows(remote, token) {
		d.aclIP.noteOK(src)
		if usedJoinPassword(e.ACL, remote, token) {
			d.recordJoinAID(local, remote)
		}
	}
	return true
}

func (d *Daemon) casObjectAllowed(local, remote a2al.Address, token string, src net.Addr, id [32]byte) bool {
	if local == d.nodeAddr {
		return d.decideNodeAdminAccess(remote, token, src)
	}
	d.regMu.RLock()
	e := d.reg.Get(local)
	d.regMu.RUnlock()
	if e == nil {
		return false
	}
	if d.aclIP.locked(src) {
		return false
	}
	if aclDenies(e.ACL, remote) {
		return false
	}
	return d.objectInCabinetWith(local, remote, id) ||
		d.casObjectIsPublic(local, id) ||
		(d.casObjectIsRelations(local, id) && d.hasRelation(local, remote))
}

func (d *Daemon) serveCASHTTP(rw io.ReadWriter, aid a2al.Address) {
	d.serveCASHTTPAuth(rw, aid, a2al.Address{}, "", nil)
}

func (d *Daemon) serveCASHTTPAuth(rw io.ReadWriter, aid, remote a2al.Address, token string, src net.Addr) {
	req, err := http.ReadRequest(bufio.NewReader(rw))
	if err != nil {
		return
	}
	defer req.Body.Close()
	if s, ok := rw.(interface{ SetDeadline(time.Time) error }); ok {
		_ = s.SetDeadline(time.Time{})
	}
	id, ok := group.ParseCASPath(req.URL.Path)
	out := &streamResponseWriter{w: rw}
	if !ok {
		http.Error(out, "not found", http.StatusNotFound)
		return
	}
	if !d.casObjectAllowed(aid, remote, token, src, id) {
		http.Error(out, "forbidden", http.StatusForbidden)
		return
	}
	if d.serveCASFile(out, req, aid, id) && (req.Method == http.MethodGet || req.Method == "") {
		d.noteCASServed(aid, remote, id)
	}
}

type streamResponseWriter struct {
	w           io.Writer
	hdr         http.Header
	wroteHeader bool
}

func (s *streamResponseWriter) Header() http.Header {
	if s.hdr == nil {
		s.hdr = make(http.Header)
	}
	return s.hdr
}

func (s *streamResponseWriter) Write(p []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	return s.w.Write(p)
}

func (s *streamResponseWriter) WriteHeader(code int) {
	if s.wroteHeader {
		return
	}
	s.wroteHeader = true
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	if s.hdr != nil {
		_ = s.hdr.Write(&b)
	}
	b.WriteString("Connection: close\r\n\r\n")
	_, _ = s.w.Write([]byte(b.String()))
}

func closeStreamOnCancel(ctx context.Context, s io.Closer) func() bool {
	return context.AfterFunc(ctx, func() {
		if cr, ok := s.(interface{ CancelRead(quic.StreamErrorCode) }); ok {
			cr.CancelRead(0)
		}
		if dl, ok := s.(interface{ SetDeadline(time.Time) error }); ok {
			_ = dl.SetDeadline(time.Now())
		}
		_ = s.Close()
	})
}

func (d *Daemon) fetchCASToFile(ctx context.Context, local, remote a2al.Address, id [32]byte, dest, token string) error {
	return d.fetchCASToFileWithOpts(ctx, local, remote, id, dest, token, d.disableRelayDefault(), 0)
}

func (d *Daemon) fetchCASToFileWithOpts(ctx context.Context, local, remote a2al.Address, id [32]byte, dest, token string, noRelay bool, maxBytes int64) error {
	stream, err := d.dialCASWithOpts(ctx, local, remote, token, noRelay)
	if err != nil {
		return err
	}
	defer stream.Close()
	stop := closeStreamOnCancel(ctx, stream)
	defer stop()
	return copyCASHTTPWithLimit(stream, id, dest, maxBytes)
}

func (d *Daemon) fetchCASToFileLive(ctx context.Context, local, remote a2al.Address, id [32]byte, dest, token string, directOnly bool) error {
	return d.fetchCASToFileLiveWithLimit(ctx, local, remote, id, dest, token, directOnly, 0)
}

// hasLiveCASConn reports whether a usable live Mode A connection (outbound
// connPool or borrowable inboundConns) currently exists for (local, remote)
// under the caller's directOnly constraint. Strictly read-only.
func (d *Daemon) hasLiveCASConn(local, remote a2al.Address, directOnly bool) bool {
	if d.connPool != nil && d.connPool.getLiveFor(local, remote, directOnly) != nil {
		return true
	}
	if d.inboundConns != nil && d.inboundConns.getLiveFor(local, remote, directOnly) != nil {
		return true
	}
	return false
}

func (d *Daemon) openLiveCASStream(ctx context.Context, local, remote a2al.Address, token string, directOnly bool) (quic.Stream, error) {
	var outErr error
	if d.connPool != nil {
		if conn := d.connPool.getLiveFor(local, remote, directOnly); conn != nil {
			stream, err := openLimited(ctx, conn, func(pctx context.Context, c quic.Connection) (quic.Stream, error) {
				return host.AdmitCASStream(pctx, c, token)
			})
			if err == nil {
				return stream, nil
			}
			if !isServiceDoorErr(err) && (ctx.Err() == nil || conn.Context().Err() != nil) {
				d.connPool.evictUnheld(conn)
			}
			if isServiceDoorErr(err) || ctx.Err() != nil {
				return nil, err
			}
			outErr = err
		}
	}
	// Opportunistically borrow an accepted bidirectional inbound connection
	// ("three no's": never retain, never Close, never write connPool backoff).
	// If an older dialer does not whitelist MagicCAS and closes the reverse
	// stream (io.EOF), keep the live inbound entry intact so envelopes continue
	// working and foreground callers fall back cleanly to outbound dial.
	if d.inboundConns != nil {
		if inConn := d.inboundConns.getLiveFor(local, remote, directOnly); inConn != nil {
			stream, err := openLimited(ctx, inConn, func(pctx context.Context, c quic.Connection) (quic.Stream, error) {
				return host.AdmitCASStream(pctx, c, token)
			})
			if err == nil {
				return stream, nil
			}
			if inConn.Context().Err() != nil {
				d.inboundConns.delete(local, remote, inConn)
			}
			return nil, err
		}
	}
	if outErr != nil {
		return nil, outErr
	}
	return nil, errCASNoLive
}

func (d *Daemon) fetchCASToFileLiveWithLimit(ctx context.Context, local, remote a2al.Address, id [32]byte, dest, token string, directOnly bool, maxBytes int64) error {
	stream, err := d.openLiveCASStream(ctx, local, remote, token, directOnly)
	if err != nil {
		return err
	}
	defer stream.Close()
	stop := closeStreamOnCancel(ctx, stream)
	defer stop()
	return copyCASHTTPWithLimit(stream, id, dest, maxBytes)
}

var errCASHeadUnsupported = errors.New("cas: head unsupported")

// verifyCASHeadLive probes remote authorization via a 0-byte HEAD on an
// existing live QUIC connection so a co-located AID can safely reuse a verified
// object in shared files_root without re-downloading bytes or bypassing scopes.
func (d *Daemon) verifyCASHeadLive(ctx context.Context, local, remote a2al.Address, id [32]byte, token string, directOnly bool) error {
	stream, err := d.openLiveCASStream(ctx, local, remote, token, directOnly)
	if err != nil {
		return err
	}
	defer stream.Close()
	stop := closeStreamOnCancel(ctx, stream)
	defer stop()
	return probeCASHead(stream, id)
}

func (d *Daemon) verifyCASHeadWithOpts(ctx context.Context, local, remote a2al.Address, id [32]byte, token string, noRelay bool) error {
	stream, err := d.dialCASWithOpts(ctx, local, remote, token, noRelay)
	if err != nil {
		return err
	}
	defer stream.Close()
	stop := closeStreamOnCancel(ctx, stream)
	defer stop()
	return probeCASHead(stream, id)
}

func probeCASHead(stream io.ReadWriter, id [32]byte) error {
	if dl, ok := stream.(interface{ SetDeadline(time.Time) error }); ok {
		_ = dl.SetDeadline(time.Now().Add(connPoolOpenProbeTimeout))
	}
	req, err := http.NewRequest(http.MethodHead, "http://cas"+group.CASPath(id), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Connection", "close")
	if err := req.Write(stream); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(stream, 4096), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusForbidden:
		return fmt.Errorf("%w: remote status %d", errCASForbidden, resp.StatusCode)
	case http.StatusNotFound:
		return fmt.Errorf("%w: remote status %d", errCASObjectNotFound, resp.StatusCode)
	case http.StatusMethodNotAllowed:
		return errCASHeadUnsupported
	default:
		return fmt.Errorf("cas: remote head status %d", resp.StatusCode)
	}
}

func copyCASHTTP(stream io.ReadWriter, id [32]byte, dest string) error {
	return copyCASHTTPWithLimit(stream, id, dest, 0)
}

func copyCASHTTPWithLimit(stream io.ReadWriter, id [32]byte, dest string, maxBytes int64) error {
	part := dest + ".part"
	var offset int64
	if st, err := os.Stat(part); err == nil && !st.IsDir() {
		offset = st.Size()
	}
	if maxBytes > 0 && offset > maxBytes {
		return errCASMaxBytesExceeded
	}

	req, err := http.NewRequest(http.MethodGet, "http://cas"+group.CASPath(id), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Connection", "close")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	if err := req.Write(stream); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(stream, 32*1024), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		if maxBytes > 0 && resp.ContentLength > maxBytes {
			return errCASMaxBytesExceeded
		}
		return writeCASFullLimited(resp.Body, resp.ContentLength, dest, id, maxBytes)

	case http.StatusPartialContent:
		if offset <= 0 {
			return fmt.Errorf("cas: unexpected 206 without local offset")
		}
		start, end, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
		if !ok || start != offset {
			return fmt.Errorf("cas: unusable 206 Content-Range %q for offset %d", resp.Header.Get("Content-Range"), offset)
		}
		wantSpan := end - start + 1
		if maxBytes > 0 && (total > maxBytes || offset+wantSpan > maxBytes) {
			return errCASMaxBytesExceeded
		}
		written, err := appendCASPart(resp.Body, part, offset, wantSpan)
		if err != nil {
			// Short read / broken stream: keep .part for next resume.
			return fmt.Errorf("cas: interrupted resume at %d/%d: %w", offset+written, total, err)
		}
		newSize := offset + written
		if newSize < total {
			// Server sent a valid partial sub-range before EOF; keep .part.
			return fmt.Errorf("cas: partial range %d/%d", newSize, total)
		}
		if err := finalizeCASPart(part, dest, id); err != nil {
			return fmt.Errorf("%w: %v", errCASPartReset, err)
		}
		return nil

	case http.StatusRequestedRangeNotSatisfiable:
		if offset <= 0 {
			return fmt.Errorf("cas: remote status %d", resp.StatusCode)
		}
		total, ok := parseUnsatisfiedContentRange(resp.Header.Get("Content-Range"))
		if ok && maxBytes > 0 && total > maxBytes {
			return errCASMaxBytesExceeded
		}
		if ok && offset == total {
			if err := finalizeCASPart(part, dest, id); err == nil {
				return nil
			}
			// finalizeCASPart already deleted the bad .part.
			return errCASPartReset
		}
		_ = os.Remove(part)
		return errCASPartReset

	case http.StatusForbidden:
		return fmt.Errorf("%w: remote status %d", errCASForbidden, resp.StatusCode)

	case http.StatusNotFound:
		return fmt.Errorf("%w: remote status %d", errCASObjectNotFound, resp.StatusCode)

	default:
		return fmt.Errorf("cas: remote status %d", resp.StatusCode)
	}
}
