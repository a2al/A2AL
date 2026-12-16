// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/transport"
)

type countingTransport struct {
	transport.Transport
	sendCount atomic.Int32
}

func (c *countingTransport) Send(addr net.Addr, data []byte) error {
	c.sendCount.Add(1)
	// Swallow ErrUnknownPeer so sendAndWait waits for timeout just like UDP blackhole.
	_ = c.Transport.Send(addr, data)
	return nil
}

func closeHearsayID(self a2al.NodeID, xorByte byte) a2al.NodeID {
	out := self
	out[len(out)-1] ^= xorByte
	return out
}

func TestAbsorbNodeInfo_HearsayProbeDedupByIDAndAddr(t *testing.T) {
	netw := transport.NewMemNetwork()
	baseTr, err := netw.NewTransport("hearsay-dedup")
	if err != nil {
		t.Fatal(err)
	}
	ctr := &countingTransport{Transport: baseTr}
	ks := newMemKS(t)
	n, err := NewNode(Config{
		Transport: ctr,
		Keystore:  ks,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close(); baseTr.Close() })

	sharedIP := net.IPv4(94, 74, 88, 1).To4()
	id1 := closeHearsayID(n.nid, 0x01)
	id2 := closeHearsayID(n.nid, 0x02)

	ni1 := protocol.NodeInfo{NodeID: id1[:], IP: sharedIP, Port: 4121}
	ni2 := protocol.NodeInfo{NodeID: id2[:], IP: sharedIP, Port: 4121}

	// Simulate a FIND_NODE wave reporting the same NodeID and a second NodeID
	// sharing the same IP:port many times before the first PING times out.
	for i := 0; i < 10; i++ {
		n.absorbNodeInfo(ni1, a2al.NodeID{})
		n.absorbNodeInfo(ni2, a2al.NodeID{})
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && ctr.sendCount.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)

	if got := ctr.sendCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 in-flight hearsay PING for shared addr, got %d", got)
	}
}

func TestPingIdentityForID_AttributesFailureToClaimedIDWhenAddrOverwritten(t *testing.T) {
	netw := transport.NewMemNetwork()
	baseTr, err := netw.NewTransport("hearsay-attr")
	if err != nil {
		t.Fatal(err)
	}
	ctr := &countingTransport{Transport: baseTr}
	ks := newMemKS(t)
	n, err := NewNode(Config{
		Transport: ctr,
		Keystore:  ks,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close(); baseTr.Close() })

	deadAddr := &net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4121}
	id1 := closeHearsayID(n.nid, 0x03)
	id2 := closeHearsayID(n.nid, 0x04)

	// Bind id1 first, then overwrite addrToID with id2 on the same IP:port.
	n.bindPeerLive(id1, deadAddr, rankHearsay)
	n.bindPeerLive(id2, deadAddr, rankHearsay)
	if mapped, ok := n.lookupPeerID(deadAddr); !ok || mapped != id2 {
		t.Fatalf("expected addrToID to map to id2, got (%v, %v)", mapped, ok)
	}

	pctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := n.pingIdentityForID(pctx, id1, deadAddr); err == nil {
		t.Fatal("expected timeout error from unreachable addr")
	}

	n.healthMu.RLock()
	h1 := n.health[nodeIDKey(id1)]
	h2 := n.health[nodeIDKey(id2)]
	n.healthMu.RUnlock()

	if h1 == nil {
		t.Fatal("expected failure to be recorded on claimed id1")
	}
	if h2 != nil {
		t.Fatal("failure must not be misattributed to id2 via overwritten addrToID")
	}

	// Subsequent absorbNodeInfo for id1 must see hasHistory=true and emit zero PINGs.
	before := ctr.sendCount.Load()
	n.absorbNodeInfo(protocol.NodeInfo{NodeID: id1[:], IP: deadAddr.IP, Port: uint16(deadAddr.Port)}, a2al.NodeID{})
	time.Sleep(80 * time.Millisecond)
	if after := ctr.sendCount.Load(); after != before {
		t.Fatalf("expected no re-probe for id1 after recorded failure, sends went %d → %d", before, after)
	}
}
