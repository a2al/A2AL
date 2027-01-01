// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/a2al/a2al"
	acrypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/internal/pow"
	"github.com/a2al/a2al/protocol"
)

func genID(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, a2al.Address) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := acrypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, addr
}

func TestCardAndVoucherRoundTrip(t *testing.T) {
	pub, _, aid := genID(t)
	_, _, custAID := genID(t)

	// Bare AID backward compatibility (and FormatContactCard with no routes stays bare AID).
	if got := FormatContactCard(aid, pub, nil); got != aid.String() {
		t.Fatalf("FormatContactCard without routes should return bare AID, got %q", got)
	}
	bare, err := ParsePeerOrCard(aid.String())
	if err != nil || bare.AID != aid || len(bare.Routes) != 0 {
		t.Fatalf("ParsePeerOrCard bare failed: %+v err=%v", bare, err)
	}

	// Single-route card URI with ek + via + bt + unknown future query param.
	r := Route{
		URI:      FormatCustodianURI(custAID),
		Caps:     RouteCapEnvelope,
		Priority: 1,
		Auth:     &RouteAuth{Kind: protocol.CustodyAuthBearer, Data: "YWJjZGVm"},
	}
	uri := FormatContactCard(aid, pub, []Route{r}) + "&future_x=123"
	parsed, err := ParsePeerOrCard(uri)
	if err != nil {
		t.Fatalf("ParsePeerOrCard card: %v", err)
	}
	if parsed.AID != aid || !bytes.Equal(parsed.EncPub, pub) || len(parsed.Routes) != 1 {
		t.Fatalf("unexpected parsed card: %+v", parsed)
	}
	if gotCust, ok := ParseCustodianAID(parsed.Routes[0].URI); !ok || gotCust != custAID {
		t.Fatalf("ParseCustodianAID failed: %v %v", gotCust, ok)
	}
	if parsed.Routes[0].Auth == nil || parsed.Routes[0].Auth.Data != "YWJjZGVm" {
		t.Fatalf("unexpected bearer auth: %+v", parsed.Routes[0].Auth)
	}

	// Unknown scheme skipped cleanly.
	if _, ok := ParseCustodianAID("https://dropbox.example.com/v1"); ok {
		t.Fatalf("https:// should not parse as a2al:// custodian AID")
	}

	// Voucher encode/decode.
	enc, err := EncodeVoucher(VoucherPayload{URI: FormatCustodianURI(custAID), Token: "tok-123", Label: "Home PC", MaxMsgs: 200})
	if err != nil {
		t.Fatalf("EncodeVoucher: %v", err)
	}
	dec, err := DecodeVoucher(enc)
	if err != nil || dec.Token != "tok-123" || dec.Label != "Home PC" || dec.MaxMsgs != 200 {
		t.Fatalf("DecodeVoucher unexpected: %+v err=%v", dec, err)
	}
}

func TestHostStore_LifecycleQuotasSingleSidedPickupAndNoOracle(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenHostStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1770000000, 0)
	st.SetNow(func() time.Time { return now })

	alicePub, alicePriv, alice := genID(t)
	bobPub, bobPriv, bob := genID(t)
	_, _, charlie := genID(t)
	_, _, pc := genID(t)

	// Disabled by default: Bind denied, Fetch returns empty OK (no oracle).
	vRec, vEnc, err := st.CreateVoucher(FormatCustodianURI(pc), VoucherCreateReq{Label: "Alice Phone", MaxMsgs: 2, MaxTTLSec: 600})
	if err != nil {
		t.Fatal(err)
	}
	if vRec.Voucher != vEnc || vRec.ExpiresAt != now.Unix()+DefaultVoucherTTLSec {
		t.Fatalf("unexpected voucher record metadata: ttl=%d want=%d voucherMatch=%v", vRec.ExpiresAt-now.Unix(), DefaultVoucherTTLSec, vRec.Voucher == vEnc)
	}
	// Unredeemed voucher auto-prunes once past 5-minute TTL.
	expRec, _, err := st.CreateVoucher(FormatCustodianURI(pc), VoucherCreateReq{Label: "ShortLived", ExpiresSec: 300})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(301 * time.Second)
	for _, lv := range st.ListVouchers() {
		if lv.Token == expRec.Token {
			t.Fatalf("expired unredeemed voucher %s should have been auto-pruned", expRec.Token)
		}
	}
	// Re-mint vRec at current clock after advancing 301s.
	vRec, _, err = st.CreateVoucher(FormatCustodianURI(pc), VoucherCreateReq{Label: "Alice Phone", MaxMsgs: 2, MaxTTLSec: 600})
	if err != nil {
		t.Fatal(err)
	}
	if _, code := st.Bind(alice, vRec.Token); code != protocol.CustodyDenied {
		t.Fatalf("expected CustodyDenied when disabled, got %d", code)
	}
	if items, _, _, code := st.Fetch(alice, bob, 0, 10); code != protocol.CustodyOK || len(items) != 0 {
		t.Fatalf("disabled Fetch must return empty OK, got code=%d items=%d", code, len(items))
	}

	// Enable hosting and bind Alice.
	enabled := true
	powBits := 6
	if _, err := st.UpdateConfig(HostConfigPatch{Enabled: &enabled, PowBits: &powBits}); err != nil {
		t.Fatal(err)
	}
	stats, code := st.Bind(alice, vRec.Token)
	if code != protocol.CustodyOK || len(stats.DropToken) != 16 {
		t.Fatalf("Bind failed: code=%d stats=%+v", code, stats)
	}
	// Voucher cannot be redeemed by someone else.
	if _, code := st.Bind(bob, vRec.Token); code != protocol.CustodyDenied {
		t.Fatalf("expected CustodyDenied on voucher reuse by bob, got %d", code)
	}

	// Bob drops an inbound sealed envelope without auth → CustodyPowRequired.
	sealed1, err := protocol.SealEnvelope(bobPriv, bob, nil, alice, alicePub, "chat.msg", []byte(`{"body":"hi"}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, code, extra := st.Put(alice, bob, alice, sealed1, 0, nil); code != protocol.CustodyPowRequired || len(extra) != 1 || extra[0] != 6 {
		t.Fatalf("expected CustodyPowRequired(6), got code=%d extra=%v", code, extra)
	}

	// Bob solves PoW and drops successfully.
	nonce, err := pow.Solve(context.Background(), protocol.CustodyPurposePut, bob, alice, now.Unix(), 6)
	if err != nil {
		t.Fatal(err)
	}
	seq1, id1, code, _ := st.Put(alice, bob, alice, sealed1, 0, &protocol.CustodyAuth{
		Kind: protocol.CustodyAuthPow,
		Data: EncodeCustodyPow(now.Unix(), nonce),
	})
	if code != protocol.CustodyOK || seq1 != 1 {
		t.Fatalf("PoW Put failed: code=%d seq=%d", code, seq1)
	}
	// Idempotent duplicate returns CustodyDuplicate with same seq.
	if seqDup, _, code, _ := st.Put(alice, bob, alice, sealed1, 0, &protocol.CustodyAuth{Kind: protocol.CustodyAuthBearer, Data: stats.DropToken}); code != protocol.CustodyDuplicate || seqDup != seq1 {
		t.Fatalf("expected CustodyDuplicate seq=%d, got code=%d seq=%d", seq1, code, seqDup)
	}

	// Alice stages an outbox message to Bob (single-sided custody, no bearer/pow needed).
	staged1, err := protocol.SealEnvelope(alicePriv, alice, nil, bob, bobPub, "chat.msg", []byte(`{"body":"reply"}`), now)
	if err != nil {
		t.Fatal(err)
	}
	seq2, id2, code, _ := st.Put(alice, alice, bob, staged1, 0, nil)
	if code != protocol.CustodyOK || seq2 != 2 {
		t.Fatalf("Owner stage Put failed: code=%d seq=%d", code, seq2)
	}

	// Quota enforced (MaxMsgs=2 is now full).
	sealed3, err := protocol.SealEnvelope(bobPriv, bob, nil, alice, alicePub, "chat.msg", []byte(`{"body":"third"}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, code, _ := st.Put(alice, bob, alice, sealed3, 0, &protocol.CustodyAuth{Kind: protocol.CustodyAuthBearer, Data: stats.DropToken}); code != protocol.CustodyQuotaFull {
		t.Fatalf("expected CustodyQuotaFull, got %d", code)
	}

	// Charlie fetches from Alice's box → empty OK (strictly to==caller).
	if items, _, acked, code := st.Fetch(alice, charlie, 0, 10); code != protocol.CustodyOK || len(items) != 0 || len(acked) != 0 {
		t.Fatalf("charlie should see nothing: code=%d items=%d acked=%d", code, len(items), len(acked))
	}

	// Bob picks up Alice's staged message (cursor-based Fetch does NOT delete until Ack).
	bobItems, _, _, code := st.Fetch(alice, bob, 0, 10)
	if code != protocol.CustodyOK || len(bobItems) != 1 || !bytes.Equal(bobItems[0].MsgID, id2[:]) {
		t.Fatalf("bob pickup unexpected: code=%d items=%d", code, len(bobItems))
	}
	// Second Fetch with afterSeq=0 still sees item before Ack.
	bobItems2, _, _, _ := st.Fetch(alice, bob, 0, 10)
	if len(bobItems2) != 1 {
		t.Fatalf("Fetch must not destructively delete before Ack")
	}
	// Bob Acks → item deleted + outbox pickup tombstone recorded for Alice!
	if code := st.Ack(alice, bob, bobItems[0].BoxSeq, nil); code != protocol.CustodyOK {
		t.Fatalf("bob Ack failed: %d", code)
	}
	if bobItems3, _, _, _ := st.Fetch(alice, bob, 0, 10); len(bobItems3) != 0 {
		t.Fatalf("expected 0 items after Ack, got %d", len(bobItems3))
	}

	// Alice fetches → gets Bob's inbound item + AckedOutboxIDs containing id2!
	aliceItems, _, ackedOutbox, code := st.Fetch(alice, alice, 0, 10)
	if code != protocol.CustodyOK || len(aliceItems) != 1 || !bytes.Equal(aliceItems[0].MsgID, id1[:]) {
		t.Fatalf("alice Fetch unexpected: code=%d items=%d", code, len(aliceItems))
	}
	if len(ackedOutbox) != 1 || !bytes.Equal(ackedOutbox[0], id2[:]) {
		t.Fatalf("expected AckedOutboxIDs=[id2], got %d entries", len(ackedOutbox))
	}
	// Alice Acks both inbound item and outbox tombstone.
	st.Ack(alice, alice, aliceItems[0].BoxSeq, [][]byte{id2[:]})
	_, _, ackedAfter, _ := st.Fetch(alice, alice, 0, 10)
	if len(ackedAfter) != 0 {
		t.Fatalf("expected tombstones cleared after owner Ack, got %d", len(ackedAfter))
	}

	// TTL expiry test: store sealed3 then advance clock past 600s.
	if _, _, code, _ := st.Put(alice, bob, alice, sealed3, 0, &protocol.CustodyAuth{Kind: protocol.CustodyAuthBearer, Data: stats.DropToken}); code != protocol.CustodyOK {
		t.Fatalf("Put sealed3 failed: %d", code)
	}
	now = now.Add(601 * time.Second)
	if items, _, _, _ := st.Fetch(alice, alice, 0, 10); len(items) != 0 {
		t.Fatalf("expected expired item swept, got %d", len(items))
	}
}

func TestClientStore_RoutesMonotonicAndStagedTracking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custody.json")
	cs, err := OpenClientStore(path)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, peer := genID(t)
	_, _, pc1 := genID(t)
	_, _, pc2 := genID(t)

	now := time.Unix(1770000000, 0)
	cs.SetNow(func() time.Time { return now })
	if err := cs.AddOwnRoute(OwnRouteRecord{Route: Route{URI: FormatCustodianURI(pc1)}}); err != nil {
		t.Fatal(err)
	}
	routes, seq1 := cs.ExportRoutes()
	if seq1 < uint64(now.Unix()) || len(routes) != 1 {
		t.Fatalf("unexpected own routes: seq=%d len=%d", seq1, len(routes))
	}
	// Back-to-back mutation within the same second remains strictly monotonic.
	if err := cs.AddOwnRoute(OwnRouteRecord{Route: Route{URI: FormatCustodianURI(pc2)}}); err != nil {
		t.Fatal(err)
	}
	_, seq2 := cs.ExportRoutes()
	if seq2 <= seq1 {
		t.Fatalf("expected strict monotonic route_seq: seq1=%d seq2=%d", seq1, seq2)
	}
	// Reinstall on a new device later in time supersedes earlier seqs automatically.
	freshCS, err := OpenClientStore(filepath.Join(t.TempDir(), "fresh.json"))
	if err != nil {
		t.Fatal(err)
	}
	freshCS.SetNow(func() time.Time { return now.Add(10 * time.Second) })
	if err := freshCS.AddOwnRoute(OwnRouteRecord{Route: Route{URI: FormatCustodianURI(pc1)}}); err != nil {
		t.Fatal(err)
	}
	_, freshSeq := freshCS.ExportRoutes()
	if freshSeq <= seq2 {
		t.Fatalf("reinstalled store seq=%d should supersede old seq=%d", freshSeq, seq2)
	}
	// NeedsRoutePush / MarkRoutePushed tracking.
	if gotSeq, need := cs.NeedsRoutePush(peer); !need || gotSeq != seq2 {
		t.Fatalf("expected NeedsRoutePush=%d, got %d %v", seq2, gotSeq, need)
	}
	if err := cs.MarkRoutePushed(peer, seq2); err != nil {
		t.Fatal(err)
	}
	if _, need := cs.NeedsRoutePush(peer); need {
		t.Fatalf("expected NeedsRoutePush=false after MarkRoutePushed")
	}

	// Card import sets initial route when routeSeq == 0.
	updated, err := cs.UpsertPeerRoutes(peer, pub, 0, []Route{{URI: FormatCustodianURI(pc1)}}, true)
	if err != nil || !updated {
		t.Fatalf("card upsert failed: updated=%v err=%v", updated, err)
	}
	// Higher routeSeq replaces routes.
	updated, err = cs.UpsertPeerRoutes(peer, pub, 5, []Route{{URI: FormatCustodianURI(pc2)}}, false)
	if err != nil || !updated {
		t.Fatalf("seq=5 upsert failed: updated=%v err=%v", updated, err)
	}
	// Stale routeSeq=3 is ignored.
	updated, err = cs.UpsertPeerRoutes(peer, pub, 3, []Route{{URI: FormatCustodianURI(pc1)}}, false)
	if err != nil || updated {
		t.Fatalf("stale seq=3 should be ignored: updated=%v err=%v", updated, err)
	}
	pr, ok := cs.PeerRoutes(peer)
	if !ok || len(pr.Routes) != 1 || pr.Routes[0].URI != FormatCustodianURI(pc2) {
		t.Fatalf("unexpected peer routes: %+v", pr)
	}

	// Staged tracking + consume acked outbox.
	var mid [32]byte
	mid[0] = 0x42
	if err := cs.MarkStaged(mid, peer, 99, 1, FormatCustodianURI(pc1)); err != nil {
		t.Fatal(err)
	}
	if !cs.IsStaged(peer, 99, 1) {
		t.Fatalf("expected IsStaged=true")
	}
	// Re-open from disk to verify persistence.
	cs2, err := OpenClientStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cs2.IsStaged(peer, 99, 1) {
		t.Fatalf("expected persisted IsStaged=true")
	}
	matched := cs2.ConsumeAckedOutbox([][]byte{mid[:]})
	if len(matched) != 1 || matched[0].Epoch != 99 || matched[0].Seq != 1 {
		t.Fatalf("unexpected matched staged: %+v", matched)
	}
	if cs2.IsStaged(peer, 99, 1) {
		t.Fatalf("expected staged cleared after consume")
	}
}
