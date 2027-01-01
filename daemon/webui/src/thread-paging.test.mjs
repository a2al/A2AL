import test from 'node:test';
import assert from 'node:assert/strict';
import {
  THREAD_SNAP_MAX_ENTRIES,
  THREAD_REFRESH_LIMIT_CAP,
  buildChatInitialURL,
  buildChatPageURL,
  olderPageRange,
  computeChatRefreshQuery,
  capThreadSnap,
} from './thread-paging.js';

test('buildChatInitialURL omits after_seq so backend serves latest tail page', () => {
  const url = buildChatInitialURL('aidA', 'peerB', 50);
  assert.equal(url, '/agents/aidA/chat/peers/peerB?limit=50');
  assert.ok(!url.includes('after_seq='), 'initial chat load must not pin after_seq=0');
});

test('buildChatPageURL passes explicit after_seq and limit for older/tail pages', () => {
  const url = buildChatPageURL('aidA', 'peerB', 220, 50);
  assert.equal(url, '/agents/aidA/chat/peers/peerB?after_seq=220&limit=50');
});

test('olderPageRange paginates backwards cleanly down to index 1 and stops', () => {
  assert.equal(olderPageRange(0, 50), null);
  assert.equal(olderPageRange(1, 50), null);
  assert.deepEqual(olderPageRange(271, 50), { after: 220, limit: 50 });
  assert.deepEqual(olderPageRange(51, 50), { after: 0, limit: 50 });
  // Partial first page when oldest is 23 (items 1..22 remain).
  assert.deepEqual(olderPageRange(23, 50), { after: 0, limit: 22 });
  assert.deepEqual(olderPageRange(2, 50), { after: 0, limit: 1 });
});

test('computeChatRefreshQuery stays bounded even when an old local message sits far behind', () => {
  assert.deepEqual(computeChatRefreshQuery(320, null, 50), { after: 320, limit: 50 });
  assert.deepEqual(computeChatRefreshQuery(320, 315, 50), { after: 315, limit: 55 });
  // Very old staleAfter (idx 5 vs scanned 5000) must clamp to cap (200).
  const q = computeChatRefreshQuery(5000, 5, 50, THREAD_REFRESH_LIMIT_CAP);
  assert.equal(q.limit, THREAD_REFRESH_LIMIT_CAP);
  assert.equal(q.after, 5000 - (THREAD_REFRESH_LIMIT_CAP - 50));
});

test('capThreadSnap keeps newest entries and updates oldestSeq/oldestIdx for scroll-up', () => {
  const gEntries = Array.from({ length: 250 }, (_, i) => ({ seq: i + 1, id: `e${i + 1}` }));
  const gSnap = capThreadSnap('g', { entries: gEntries, oldestSeq: 1, headSeq: 250 }, THREAD_SNAP_MAX_ENTRIES);
  assert.equal(gSnap.entries.length, THREAD_SNAP_MAX_ENTRIES);
  assert.equal(gSnap.entries[0].seq, 151);
  assert.equal(gSnap.entries[gSnap.entries.length - 1].seq, 250);
  assert.equal(gSnap.oldestSeq, 151);

  const cEntries = Array.from({ length: 180 }, (_, i) => ({ idx: i + 1, body: `m${i + 1}` }));
  const cSnap = capThreadSnap('c', { entries: cEntries, oldestIdx: 1, scanned: 180 }, THREAD_SNAP_MAX_ENTRIES);
  assert.equal(cSnap.entries.length, THREAD_SNAP_MAX_ENTRIES);
  assert.equal(cSnap.entries[0].idx, 81);
  assert.equal(cSnap.oldestIdx, 81);
  assert.equal(cSnap.scanned, 180);

  // Under cap: untouched.
  const small = { entries: cEntries.slice(0, 20), oldestIdx: 1, scanned: 20 };
  assert.equal(capThreadSnap('c', small, THREAD_SNAP_MAX_ENTRIES), small);
});
