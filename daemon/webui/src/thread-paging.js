// Pure pagination and snapshot-capping helpers for group-bubble.js.
// Keeps WebUI lightweight as chat/group histories grow without altering daemon APIs.

export const THREAD_SNAP_MAX_ENTRIES = 100;
export const THREAD_REFRESH_LIMIT_CAP = 200;

// buildChatInitialURL omits after_seq so the daemon returns the latest `limit`
// entries (tail page) instead of starting at the oldest entry (seq 0).
export function buildChatInitialURL(aid, peer, limit) {
  return `/agents/${encodeURIComponent(aid)}/chat/peers/${encodeURIComponent(peer)}?limit=${encodeURIComponent(String(limit))}`;
}

export function buildChatPageURL(aid, peer, afterSeq, limit) {
  return `/agents/${encodeURIComponent(aid)}/chat/peers/${encodeURIComponent(peer)}?after_seq=${encodeURIComponent(String(afterSeq))}&limit=${encodeURIComponent(String(limit))}`;
}

// olderPageRange computes the { after, limit } window immediately preceding
// oldestOneBased (1-based seq for groups or 1-based idx for 1:1 chats).
// Returns null when already at the start of the log (oldestOneBased <= 1).
export function olderPageRange(oldestOneBased, pageSize) {
  const oldest = Number(oldestOneBased) || 0;
  const page = Math.max(1, Number(pageSize) || 50);
  if (oldest <= 1) return null;
  const end = oldest - 1;
  const after = Math.max(0, end - page);
  const limit = end - after;
  if (limit <= 0) return null;
  return { after, limit };
}

// computeChatRefreshQuery bounds tail-refresh queries so an old unstaged/local
// entry in a scrolled-back window never triggers an unbounded fetch.
export function computeChatRefreshQuery(chatScanned, staleAfter, pageSize, maxLimit = THREAD_REFRESH_LIMIT_CAP) {
  const scanned = Math.max(0, Number(chatScanned) || 0);
  const page = Math.max(1, Number(pageSize) || 50);
  const cap = Math.max(page, Number(maxLimit) || THREAD_REFRESH_LIMIT_CAP);
  let after = scanned;
  let limit = page;
  if (staleAfter != null && Number.isFinite(Number(staleAfter))) {
    const stale = Math.max(0, Number(staleAfter));
    // Only pull back as far as the bounded refresh window allows so tail polls stay O(1).
    const minAfter = Math.max(0, scanned - (cap - page));
    after = Math.max(minAfter, Math.min(stale, scanned));
    limit = Math.min(cap, Math.max(page, (scanned - after) + page));
  }
  return { after, limit };
}

// capThreadSnap trims persisted thread snapshots to the newest `maxEntries`
// items and adjusts oldestSeq / oldestIdx so restoring from localStorage still
// allows scrolling up cleanly to load older history from the daemon.
export function capThreadSnap(kind, data, maxEntries = THREAD_SNAP_MAX_ENTRIES) {
  if (!data || typeof data !== 'object') return data;
  const arr = Array.isArray(data.entries) ? data.entries : [];
  const cap = Math.max(1, Number(maxEntries) || THREAD_SNAP_MAX_ENTRIES);
  if (arr.length <= cap) return data;
  const trimmed = arr.slice(arr.length - cap);
  const first = trimmed[0];
  if (kind === 'g') {
    const oldestSeq = Number(first?.seq) || Number(data.oldestSeq) || 0;
    return { ...data, entries: trimmed, oldestSeq };
  }
  if (kind === 'c') {
    const oldestIdx = Number(first?.idx) || Number(data.oldestIdx) || 0;
    return { ...data, entries: trimmed, oldestIdx };
  }
  return { ...data, entries: trimmed };
}
