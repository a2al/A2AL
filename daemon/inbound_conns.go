// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"sync"

	"github.com/a2al/a2al"
	"github.com/quic-go/quic-go"
)

// inboundConnKey identifies an accepted Mode A QUIC connection by its
// authenticated (local, remote) AID pair.
type inboundConnKey struct {
	local  a2al.Address
	remote a2al.Address
}

// inboundConnRegistry is a read-only borrowing index of live accepted Mode A
// QUIC connections whose dialer advertised a2r2 BidirectionalStreams (0x09).
//
// Ownership invariant ("Unidirectional Ownership + Reverse Protocol Stream
// Borrowing"):
//   - Only the dialer's modeAConnPool owns connection lifecycle (idle eviction,
//     retain/release, backoff).
//   - Acceptor-side consumers (e.g. a2en envelope / 1:1 chat) may borrow a
//     live connection from this registry to open a single short-lived protocol
//     stream, but MUST NEVER retain, Close, or record backoff against it.
//   - This registry has zero dependencies on modeAConnPool or gateway.
type inboundConnRegistry struct {
	mu    sync.RWMutex
	conns map[inboundConnKey]quic.Connection
}

func newInboundConnRegistry() *inboundConnRegistry {
	return &inboundConnRegistry{
		conns: make(map[inboundConnKey]quic.Connection),
	}
}

// put records conn as the latest borrowable inbound connection for (local, remote).
func (r *inboundConnRegistry) put(local, remote a2al.Address, conn quic.Connection) {
	if r == nil || conn == nil {
		return
	}
	r.mu.Lock()
	r.conns[inboundConnKey{local: local, remote: remote}] = conn
	r.mu.Unlock()
}

// delete removes conn for (local, remote) only if it is still the registered
// connection pointer, preventing a closing older connection from evicting a
// newer replacement.
func (r *inboundConnRegistry) delete(local, remote a2al.Address, conn quic.Connection) {
	if r == nil || conn == nil {
		return
	}
	key := inboundConnKey{local: local, remote: remote}
	r.mu.Lock()
	if r.conns[key] == conn {
		delete(r.conns, key)
	}
	r.mu.Unlock()
}

// getLive returns the registered inbound connection for (local, remote) if it
// is still alive, or nil otherwise. It never closes or mutates connection state.
func (r *inboundConnRegistry) getLive(local, remote a2al.Address) quic.Connection {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	conn := r.conns[inboundConnKey{local: local, remote: remote}]
	r.mu.RUnlock()
	if conn == nil || conn.Context().Err() != nil {
		return nil
	}
	return conn
}
