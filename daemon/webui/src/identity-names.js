import { getAliases, setAliasInBook, flushAddressBook } from './address-book.js';
import { getLocale } from './i18n.js';

export const PEER_NAME_TTL_MS = 5 * 60 * 1000;
// Align with daemon casPublicMaxBytes (256 KiB) so mobile agent.json cards with
// extra metadata never hit 413 while still bounding browser fetch size.
export const CARD_MAX_BYTES = 262144;
export const LEGACY_PLACEHOLDER_RE = /^(?:AI智能体|Agent|AIエージェント)\s+(\d+)$/i;

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const B64_RE = /^[A-Za-z0-9+/_-]{43,44}=?$/;

let deps = {
  getAliases,
  setAliasInBook,
  flushAddressBook,
  getLocale,
  now: () => Date.now(),
};

/** Override dependencies for unit testing. Pass partial object to reset or stub. */
export function configureIdentityNames(overrides = {}) {
  deps = {
    getAliases,
    setAliasInBook,
    flushAddressBook,
    getLocale,
    now: () => Date.now(),
    ...overrides,
  };
}

const ownAgents = new Map();        // aid -> agent object from GET /agents
const ownCards = new Map();         // aid -> { relCardHash, relName, relBrief, relDoc, pubCardHash, pubName, pubBrief, pubDoc, fetchedAt }
const peerRelations = new Map();    // `${localAid}|${peerAid}` -> { relCardHash, relName, relBrief, relCleared, fetchedAt }
const peerPublic = new Map();       // peerAid -> { pubCardHash, pubName, pubBrief, pubFetchedAt }
const fallbackNums = new Map();     // aid -> positive int (session-only, never persisted)
const inflightOwn = new Map();      // aid -> Promise
const inflightPeers = new Map();    // `${localAid}|${peerAid}` -> Promise
const listeners = new Set();

function edgeKey(localAid, peerAid) {
  return `${String(localAid || '')}|${String(peerAid || '')}`;
}

export function resetIdentityNameState() {
  ownAgents.clear();
  ownCards.clear();
  peerRelations.clear();
  peerPublic.clear();
  fallbackNums.clear();
  inflightOwn.clear();
  inflightPeers.clear();
  listeners.clear();
}

export function subscribeNames(fn) {
  if (typeof fn !== 'function') return () => {};
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function emitChange(aids) {
  const list = Array.isArray(aids) ? aids.filter(Boolean) : (aids ? [aids] : []);
  for (const fn of [...listeners]) {
    try { fn(list); } catch (_) {}
  }
}

export function isLegacyPlaceholder(name) {
  return LEGACY_PLACEHOLDER_RE.test(String(name || '').trim());
}

/**
 * Normalize a 32-byte SHA-256 card_hash from 64-char hex OR standard/url-safe
 * base64 (with or without '=' padding, as emitted by Go []byte JSON in GET /agents)
 * to 64-char lowercase hex.
 */
export function normalizeCardHashHex(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (HEX64_RE.test(s)) return s.toLowerCase();
  if (B64_RE.test(s)) {
    try {
      let std = s.replace(/-/g, '+').replace(/_/g, '/');
      while (std.length % 4 !== 0) std += '=';
      const bin = atob(std);
      if (bin.length !== 32) return '';
      let hex = '';
      for (let i = 0; i < 32; i++) {
        hex += bin.charCodeAt(i).toString(16).padStart(2, '0');
      }
      return hex;
    } catch (_) {
      return '';
    }
  }
  return '';
}

function fnv1a32(str, seed) {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i++) {
    h = Math.imul(h ^ str.charCodeAt(i), 16777619) >>> 0;
  }
  return h >>> 0;
}

/**
 * Deterministic 5x5 vertically symmetric geometric color-block SVG identicon
 * derived from AID. Zero external dependencies, light/dark theme friendly via
 * CSS vars (--id-bg-l, --id-fg-l, --id-fg2-l). Never interpolates AID text.
 */
export function aidIdenticonSvg(aid) {
  const key = String(aid || '');
  const h1 = fnv1a32(key, 2166136261);
  const h2 = fnv1a32(`${key}#id2`, 2654435761);
  const hue = h1 % 360;
  const hue2 = (hue + 28 + (h2 % 48)) % 360;

  const bg = `hsl(${hue},38%,var(--id-bg-l,91%))`;
  const fg1 = `hsl(${hue},60%,var(--id-fg-l,44%))`;
  const fg2 = `hsl(${hue2},56%,var(--id-fg2-l,52%))`;

  // 15 half-grid bits: 5 rows x 3 columns (cols 3,4 mirror cols 1,0).
  let bits = (h1 ^ (h2 >>> 7)) & 0x7fff;
  const countBits = (m) => {
    let n = 0;
    for (let b = 0; b < 15; b++) if (m & (1 << b)) n++;
    return n;
  };
  let filled = countBits(bits);
  for (let b = 0; b < 15 && filled < 6; b++) {
    const idx = (b * 7 + (h2 % 15)) % 15;
    if (!(bits & (1 << idx))) {
      bits |= 1 << idx;
      filled++;
    }
  }
  for (let b = 0; b < 15 && filled > 11; b++) {
    const idx = (b * 11 + (h1 % 15)) % 15;
    if (bits & (1 << idx)) {
      bits &= ~(1 << idx);
      filled--;
    }
  }

  let rects = `<rect width="7" height="7" fill="${bg}"/>`;
  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 5; c++) {
      const mc = c < 3 ? c : 4 - c;
      const bitIdx = r * 3 + mc;
      if (!(bits & (1 << bitIdx))) continue;
      const useAccent = ((h2 >>> bitIdx) & 3) === 0;
      const fill = useAccent ? fg2 : fg1;
      rects += `<rect x="${c + 1}" y="${r + 1}" width="1" height="1" rx="0.18" fill="${fill}"/>`;
    }
  }
  return `<svg class="aid-identicon" viewBox="0 0 7 7" aria-hidden="true">${rects}</svg>`;
}

export function aidIdenticonHTML(aid, cls = 'gb-av', attrs = '') {
  const extra = attrs ? ` ${attrs}` : '';
  return `<div class="${cls} aid-av-id"${extra}>${aidIdenticonSvg(aid)}</div>`;
}

function fallbackPrefix() {
  const loc = String(deps.getLocale() || 'en').toLowerCase();
  if (loc.startsWith('zh')) return 'AI智能体 ';
  if (loc.startsWith('ja')) return 'AIエージェント ';
  return 'Agent ';
}

/**
 * In-memory session-stable unnamed fallback ("Agent N" or localized equivalent).
 * Never writes to address_book.json. Skips integer suffixes already claimed
 * by legacy placeholders in address_book.json or other session fallbacks.
 */
export function fallbackNameFor(aid) {
  const key = String(aid || '');
  if (!key) return `${fallbackPrefix()}1`;
  let num = fallbackNums.get(key);
  if (!num) {
    const used = new Set(fallbackNums.values());
    const aliases = deps.getAliases() || {};
    for (const v of Object.values(aliases)) {
      const m = LEGACY_PLACEHOLDER_RE.exec(String(v || '').trim());
      if (m) used.add(parseInt(m[1], 10));
    }
    num = 1;
    while (used.has(num)) num++;
    fallbackNums.set(key, num);
  }
  return `${fallbackPrefix()}${num}`;
}

export function isOwnAid(aid) {
  return !!aid && ownAgents.has(aid);
}

export function getOwnAgent(aid) {
  return ownAgents.get(aid) || null;
}

export function getOwnCardState(aid) {
  return ownCards.get(aid) || null;
}

export function getPeerRelationState(localAid, peerAid) {
  return peerRelations.get(edgeKey(localAid, peerAid)) || null;
}

export function getPeerPublicState(peerAid) {
  return peerPublic.get(peerAid) || null;
}

/**
 * True iff this local AID has an explicit public Agent Card hung on 0x02.
 * Strictly inspects card presentation fields (name / brief / card_hash) so
 * CLI-authored skills or service-inferred protocols never light the card lamp.
 */
export function hasPublicAgentCard(agent, cardState = null) {
  const p = agent?.profile;
  const c = cardState || (agent?.aid ? ownCards.get(agent.aid) : null) || {};
  const pubName = String(p?.name || c.pubName || '').trim();
  const pubBrief = String(p?.brief || c.pubBrief || '').trim();
  const pubHash = normalizeCardHashHex(p?.card_hash) || c.pubCardHash || '';
  return Boolean(pubName || pubBrief || pubHash);
}

/**
 * Return each plane's stored values for an own AID:
 *  - Nickname plane (directed/internal): localName (address_book) & relName (relation-card)
 *  - Public Agent Card plane (broadcast DHT 0x02): pubName / pubBrief / hasPublicCard
 */
export function getOwnTierValues(aid) {
  const key = String(aid || '');
  const ag = ownAgents.get(key);
  const card = ownCards.get(key) || {};
  const rawLocal = String((deps.getAliases() || {})[key] || '').trim();
  const localName = rawLocal && !isLegacyPlaceholder(rawLocal) ? rawLocal : '';
  const relName = String(card.relName || '').trim();
  const relBrief = String(card.relBrief || '').trim();
  const pubName = String(ag?.profile?.name || card.pubName || '').trim();
  const pubBrief = String(ag?.profile?.brief || card.pubBrief || '').trim();
  const nicknameScope = relName ? 'relations' : 'local';
  return {
    localName,
    relName,
    relBrief,
    pubName,
    pubBrief,
    nicknameScope,
    hasRelCard: !!card.relCardHash,
    hasPublicCard: hasPublicAgentCard(ag, card),
  };
}

/** Seed local node's agents list from GET /agents. */
export function seedOwnAgents(agents) {
  if (!Array.isArray(agents)) return;
  const nextIds = new Set();
  const changed = [];
  for (const ag of agents) {
    if (!ag?.aid) continue;
    nextIds.add(ag.aid);
    const prev = ownAgents.get(ag.aid);
    const prevName = prev?.profile?.name || '';
    const prevBrief = prev?.profile?.brief || '';
    const prevHash = normalizeCardHashHex(prev?.profile?.card_hash);
    const nextName = ag.profile?.name || '';
    const nextBrief = ag.profile?.brief || '';
    const nextHash = normalizeCardHashHex(ag.profile?.card_hash);
    ownAgents.set(ag.aid, ag);
    if (!prev || prevName !== nextName || prevBrief !== nextBrief || prevHash !== nextHash) {
      changed.push(ag.aid);
    }
  }
  for (const oldAid of [...ownAgents.keys()]) {
    if (!nextIds.has(oldAid)) {
      ownAgents.delete(oldAid);
      ownCards.delete(oldAid);
      changed.push(oldAid);
    }
  }
  if (changed.length) emitChange(changed);
}

/** Feed a freshly resolved 0x02 profile (e.g. from Discover) into cache. */
export function seedPublicProfile(aid, profile) {
  if (!aid) return;
  const pubName = String(profile?.name || '').trim();
  const pubBrief = String(profile?.brief || '').trim();
  const pubCardHash = normalizeCardHashHex(profile?.card_hash);
  if (ownAgents.has(aid)) {
    const cur = ownCards.get(aid) || {};
    if (cur.pubName !== pubName || cur.pubBrief !== pubBrief || cur.pubCardHash !== pubCardHash) {
      ownCards.set(aid, { ...cur, pubName, pubBrief, pubCardHash });
      emitChange(aid);
    }
    return;
  }
  const prev = peerPublic.get(aid) || {};
  const changed = prev.pubName !== pubName || prev.pubBrief !== pubBrief || prev.pubCardHash !== pubCardHash;
  peerPublic.set(aid, {
    pubName,
    pubBrief,
    pubCardHash,
    pubFetchedAt: deps.now(),
  });
  if (changed) emitChange(aid);
}

/**
 * Pure display-name resolver for both own AIDs and remote AIDs.
 *
 * Own AID (two orthogonal planes: Nickname for directed/internal use vs Public Agent Card on 0x02):
 *   1. relation (directed friend/group nickname in relation-card.json)
 *   2. local (hand-written local nickname in address_book.json, non-legacy)
 *   3. public (hung Public Agent Card name on 0x02 — used automatically when no nickname is set)
 *   4. legacy placeholder (kept as-is when no real network name exists)
 *   5. in-memory fallback ("Agent N" or localized equivalent)
 *
 * Remote AID (relation lookup strictly scoped to opts.viewerAid):
 *   1. local_remark (non-legacy address_book.aliases[aid])
 *   2. relation (peerRelations[viewerAid|aid], unless relCleared)
 *   3. public (peerPublic[aid] 0x02 Agent Card name)
 *   4. legacy placeholder (kept as-is when no real network name exists)
 *   5. optional extraFallback (e.g. custody voucher label)
 *   6. in-memory fallback ("Agent N" or localized equivalent)
 */
export function resolveDisplayName(aid, opts = {}) {
  const key = String(aid || '');
  const aliases = deps.getAliases() || {};
  const rawLocal = String(aliases[key] || '').trim();
  const legacy = isLegacyPlaceholder(rawLocal);

  if (ownAgents.has(key)) {
    const ag = ownAgents.get(key);
    const card = ownCards.get(key) || {};
    const pubName = String(ag?.profile?.name || card.pubName || '').trim();
    const relName = String(card.relName || '').trim();
    const pubBrief = String(ag?.profile?.brief || card.pubBrief || '').trim();
    const relBrief = String(card.relBrief || '').trim();
    const hasPubCard = hasPublicAgentCard(ag, card);
    const nicknameScope = relName ? 'relations' : 'local';

    if (relName) {
      return {
        name: relName,
        source: 'relation',
        nicknameScope,
        hasPublicCard: hasPubCard,
        pubName,
        isFallback: false,
        isOwn: true,
        netName: relName,
        netSource: 'relation',
        hasRemark: false,
        brief: relBrief || pubBrief,
      };
    }
    if (rawLocal && !legacy) {
      return {
        name: rawLocal,
        source: 'local',
        nicknameScope,
        hasPublicCard: hasPubCard,
        pubName,
        isFallback: false,
        isOwn: true,
        netName: pubName,
        netSource: pubName ? 'public' : '',
        hasRemark: false,
        brief: pubBrief || relBrief,
      };
    }
    if (pubName) {
      return {
        name: pubName,
        source: 'public',
        nicknameScope,
        hasPublicCard: hasPubCard,
        pubName,
        isFallback: false,
        isOwn: true,
        netName: pubName,
        netSource: 'public',
        hasRemark: false,
        brief: pubBrief,
      };
    }
    if (rawLocal && legacy) {
      return {
        name: rawLocal,
        source: 'legacy_placeholder',
        nicknameScope,
        hasPublicCard: hasPubCard,
        pubName,
        isFallback: true,
        isOwn: true,
        netName: '',
        netSource: '',
        hasRemark: false,
        brief: pubBrief || relBrief,
      };
    }
    return {
      name: fallbackNameFor(key),
      source: 'fallback',
      nicknameScope,
      hasPublicCard: hasPubCard,
      pubName,
      isFallback: true,
      isOwn: true,
      netName: '',
      netSource: '',
      hasRemark: false,
      brief: pubBrief || relBrief,
    };
  }

  const viewerAid = String(opts.viewerAid || '');
  const rel = viewerAid ? (peerRelations.get(edgeKey(viewerAid, key)) || {}) : {};
  const pub = peerPublic.get(key) || {};
  const relName = !rel.relCleared ? String(rel.relName || '').trim() : '';
  const pubName = String(pub.pubName || '').trim();
  const netName = relName || pubName;
  const netSource = relName ? 'relation' : (pubName ? 'public' : '');
  const extraFallback = String(opts.extraFallback || '').trim();

  if (rawLocal && !legacy) {
    return {
      name: rawLocal,
      source: 'local_remark',
      nicknameScope: 'local',
      hasPublicCard: !!pubName,
      pubName,
      isFallback: false,
      isOwn: false,
      netName,
      netSource,
      hasRemark: true,
      brief: (!rel.relCleared && rel.relBrief) || pub.pubBrief || '',
    };
  }
  if (netName) {
    return {
      name: netName,
      source: netSource,
      nicknameScope: netSource === 'relation' ? 'relations' : 'local',
      hasPublicCard: !!pubName,
      pubName,
      isFallback: false,
      isOwn: false,
      netName,
      netSource,
      hasRemark: false,
      brief: (!rel.relCleared && rel.relBrief) || pub.pubBrief || '',
    };
  }
  if (rawLocal && legacy) {
    return {
      name: rawLocal,
      source: 'legacy_placeholder',
      nicknameScope: 'local',
      hasPublicCard: false,
      pubName: '',
      isFallback: true,
      isOwn: false,
      netName: '',
      netSource: '',
      hasRemark: false,
      brief: '',
    };
  }
  if (extraFallback) {
    return {
      name: extraFallback,
      source: 'extra_fallback',
      nicknameScope: 'local',
      hasPublicCard: false,
      pubName: '',
      isFallback: false,
      isOwn: false,
      netName: '',
      netSource: '',
      hasRemark: false,
      brief: '',
    };
  }
  return {
    name: fallbackNameFor(key),
    source: 'fallback',
    nicknameScope: 'local',
    hasPublicCard: false,
    pubName: '',
    isFallback: true,
    isOwn: false,
    netName: '',
    netSource: '',
    hasRemark: false,
    brief: '',
  };
}

export function displayNameOf(aid, opts) {
  return resolveDisplayName(aid, opts).name;
}

/**
 * Editable local remark for a remote AID. Returns '' if unset or only a legacy
 * placeholder, so the input starts clean instead of making users delete "Agent 1".
 */
export function editableLocalRemarkOf(aid) {
  const raw = String((deps.getAliases() || {})[aid] || '').trim();
  if (!raw || isLegacyPlaceholder(raw)) return '';
  return raw;
}

/** Persist (or delete when blank) a local remark for a remote AID. */
export async function setLocalRemark(aid, remark, { flush = false } = {}) {
  if (!aid) return;
  deps.setAliasInBook(aid, String(remark || '').trim());
  emitChange(aid);
  if (flush) await deps.flushAddressBook();
}

function parseCardDoc(raw) {
  if (!raw) return null;
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw;
  if (typeof raw === 'string') {
    try {
      const j = JSON.parse(raw);
      return j && typeof j === 'object' && !Array.isArray(j) ? j : null;
    } catch (_) {
      return null;
    }
  }
  return null;
}

function hasExtraCardFields(doc) {
  if (!doc || typeof doc !== 'object') return false;
  for (const k of Object.keys(doc)) {
    if (k !== 'schema' && k !== 'name' && k !== 'brief') return true;
  }
  return false;
}

async function readLocalCASCardDoc(api, aid, hashHex) {
  if (!hashHex) return null;
  try {
    const raw = await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(hashHex)}?max_bytes=${CARD_MAX_BYTES}`);
    return parseCardDoc(raw);
  } catch (_) {
    return null;
  }
}

async function readPeerCASCardDoc(api, localAid, peerAid, hashHex) {
  if (!hashHex) return null;
  try {
    const qs = `hint=${encodeURIComponent(peerAid)}&direct_only=1&max_bytes=${CARD_MAX_BYTES}`;
    const raw = await api(`/agents/${encodeURIComponent(localAid)}/cas/${encodeURIComponent(hashHex)}?${qs}`);
    return parseCardDoc(raw);
  } catch (_) {
    return null;
  }
}

/**
 * Hydrate an own AID's relation-card pointer and local CAS agent.json docs.
 * Pure loopback local reads — zero network traffic, zero heartbeat side effect.
 */
export async function hydrateOwnCard(api, aid, { force = false } = {}) {
  if (!api || !aid) return ownCards.get(aid) || null;
  const existing = ownCards.get(aid);
  if (!force && existing && deps.now() - (existing.fetchedAt || 0) < PEER_NAME_TTL_MS) {
    return existing;
  }
  if (!force && inflightOwn.has(aid)) return inflightOwn.get(aid);

  const task = (async () => {
    const prev = ownCards.get(aid) || {};
    const next = {
      relCardHash: prev.relCardHash || '',
      relName: prev.relName || '',
      relBrief: prev.relBrief || '',
      relDoc: prev.relDoc || null,
      pubCardHash: prev.pubCardHash || '',
      pubName: prev.pubName || '',
      pubBrief: prev.pubBrief || '',
      pubDoc: prev.pubDoc || null,
      fetchedAt: deps.now(),
    };

    try {
      const ptr = await api(`/agents/${encodeURIComponent(aid)}/card`);
      const relHash = normalizeCardHashHex(ptr?.card_hash);
      next.relCardHash = relHash;
      if (!relHash) {
        next.relName = '';
        next.relBrief = '';
        next.relDoc = null;
      } else if (relHash !== prev.relCardHash || !prev.relDoc || force) {
        const doc = await readLocalCASCardDoc(api, aid, relHash);
        next.relDoc = doc;
        next.relName = String(doc?.name || '').trim();
        next.relBrief = String(doc?.brief || '').trim();
      }
    } catch (_) {
      // Keep prior state on transient error.
    }

    const ag = ownAgents.get(aid);
    const pubHash = normalizeCardHashHex(ag?.profile?.card_hash);
    next.pubCardHash = pubHash;
    if (!pubHash) {
      next.pubDoc = null;
      next.pubName = String(ag?.profile?.name || '').trim();
      next.pubBrief = String(ag?.profile?.brief || '').trim();
    } else if (pubHash !== prev.pubCardHash || !prev.pubDoc || force) {
      const doc = await readLocalCASCardDoc(api, aid, pubHash);
      next.pubDoc = doc;
      next.pubName = String(ag?.profile?.name || doc?.name || '').trim();
      next.pubBrief = String(ag?.profile?.brief || doc?.brief || '').trim();
    }

    const changed = prev.relCardHash !== next.relCardHash
      || prev.relName !== next.relName
      || prev.relBrief !== next.relBrief
      || prev.pubCardHash !== next.pubCardHash
      || prev.pubName !== next.pubName
      || prev.pubBrief !== next.pubBrief;
    ownCards.set(aid, next);
    if (changed) emitChange(aid);
    return next;
  })();

  inflightOwn.set(aid, task);
  try {
    return await task;
  } finally {
    inflightOwn.delete(aid);
  }
}

export async function hydrateOwnCards(api, agents, { concurrency = 4 } = {}) {
  if (!api || !Array.isArray(agents) || !agents.length) return;
  const queue = agents.map((a) => a?.aid).filter(Boolean);
  let idx = 0;
  const worker = async () => {
    while (idx < queue.length) {
      const aid = queue[idx++];
      await hydrateOwnCard(api, aid).catch(() => {});
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));
}

/**
 * Lazy on-demand peer name hydration, strictly keyed per (localAid, peerAid)
 * for relation cards so a 403/clear on one local AID never pollutes another
 * local AID on the same daemon.
 *
 * Rules aligned with Mobile App interop:
 *  - direct_only=1 on both peer card.get and CAS fetch (never allocates TURN)
 *  - max_bytes=262144 cap on CAS fetch (matches casPublicMaxBytes)
 *  - 5-minute TTL + inflight dedup per edge
 *  - card.get returning 200 with card_hash === "" (or 403) sets relCleared=true
 *    for this edge so stale cached relation names are NEVER resurrected.
 */
export async function hydratePeerName(api, localAid, peerAid, { force = false } = {}) {
  if (!api || !localAid || !peerAid) return null;
  if (ownAgents.has(peerAid)) return hydrateOwnCard(api, peerAid, { force });

  const eKey = edgeKey(localAid, peerAid);
  const prevRel = peerRelations.get(eKey);
  if (!force && prevRel && deps.now() - (prevRel.fetchedAt || 0) < PEER_NAME_TTL_MS) {
    return prevRel;
  }
  if (!force && inflightPeers.has(eKey)) return inflightPeers.get(eKey);

  const task = (async () => {
    const curRel = peerRelations.get(eKey) || {};
    const curPub = peerPublic.get(peerAid) || {};
    const nextRel = {
      relCardHash: curRel.relCardHash || '',
      relName: curRel.relName || '',
      relBrief: curRel.relBrief || '',
      relCleared: !!curRel.relCleared,
      fetchedAt: deps.now(),
    };
    const nextPub = {
      pubCardHash: curPub.pubCardHash || '',
      pubName: curPub.pubName || '',
      pubBrief: curPub.pubBrief || '',
      pubFetchedAt: curPub.pubFetchedAt || 0,
    };

    // 1. Relation card pointer for this (localAid, peerAid) edge (direct-only, never TURN).
    try {
      const res = await api(
        `/agents/${encodeURIComponent(localAid)}/peers/${encodeURIComponent(peerAid)}/card?direct_only=1`,
      );
      const relHash = normalizeCardHashHex(res?.card_hash);
      if (!relHash) {
        nextRel.relCleared = true;
        nextRel.relCardHash = '';
        nextRel.relName = '';
        nextRel.relBrief = '';
      } else {
        nextRel.relCleared = false;
        if (relHash !== curRel.relCardHash || !curRel.relName || force) {
          const doc = await readPeerCASCardDoc(api, localAid, peerAid, relHash);
          if (doc) {
            nextRel.relCardHash = relHash;
            nextRel.relName = String(doc.name || '').trim();
            nextRel.relBrief = String(doc.brief || '').trim();
          }
        }
      }
    } catch (e) {
      if (e?.status === 403) {
        nextRel.relCleared = true;
        nextRel.relCardHash = '';
        nextRel.relName = '';
        nextRel.relBrief = '';
      }
      // On 412 (relay_required) / 502 (offline): preserve cached state silently.
    }

    // 2. Public 0x02 fallback (shared across local AIDs; only fetched when needed & stale).
    const pubStale = !curPub.pubFetchedAt || (deps.now() - curPub.pubFetchedAt >= PEER_NAME_TTL_MS);
    const needPublic = (!nextRel.relName || nextRel.relCleared) && (pubStale || force);
    if (needPublic) {
      try {
        const res = await api(`/resolve/${encodeURIComponent(peerAid)}/records?type=2`);
        const records = Array.isArray(res?.records) ? res.records : [];
        const prof = records.find((r) => r && r.profile)?.profile || null;
        if (prof) {
          let pubName = String(prof.name || '').trim();
          let pubBrief = String(prof.brief || '').trim();
          const pubHash = normalizeCardHashHex(prof.card_hash);
          if (!pubName && pubHash) {
            const doc = await readPeerCASCardDoc(api, localAid, peerAid, pubHash);
            if (doc) {
              pubName = String(doc.name || '').trim();
              if (!pubBrief) pubBrief = String(doc.brief || '').trim();
            }
          }
          nextPub.pubName = pubName;
          nextPub.pubBrief = pubBrief;
          nextPub.pubCardHash = pubHash;
        } else {
          nextPub.pubName = '';
          nextPub.pubBrief = '';
          nextPub.pubCardHash = '';
        }
        nextPub.pubFetchedAt = deps.now();
        peerPublic.set(peerAid, nextPub);
      } catch (_) {
        // Keep previous public name on transient resolve error.
      }
    }

    const changed = curRel.relName !== nextRel.relName
      || curRel.relBrief !== nextRel.relBrief
      || !!curRel.relCleared !== !!nextRel.relCleared
      || curPub.pubName !== nextPub.pubName
      || curPub.pubBrief !== nextPub.pubBrief;
    peerRelations.set(eKey, nextRel);
    if (changed) emitChange(peerAid);
    return nextRel;
  })();

  inflightPeers.set(eKey, task);
  try {
    return await task;
  } finally {
    inflightPeers.delete(eKey);
  }
}

export function isPeerNameStale(localAid, peerAid) {
  if (!localAid || !peerAid || ownAgents.has(peerAid)) return false;
  const cur = peerRelations.get(edgeKey(localAid, peerAid));
  if (!cur || !cur.fetchedAt) return true;
  return deps.now() - cur.fetchedAt >= PEER_NAME_TTL_MS;
}

/** Bounded-concurrency batch peer hydration (default concurrency 3, max 20). */
export async function hydratePeerNamesBatch(api, localAid, peerAids, { concurrency = 3, maxCount = 20 } = {}) {
  if (!api || !localAid || !Array.isArray(peerAids)) return;
  const seen = new Set();
  const queue = [];
  for (const aid of peerAids) {
    if (!aid || aid === localAid || seen.has(aid)) continue;
    seen.add(aid);
    if (ownAgents.has(aid)) {
      const existing = ownCards.get(aid);
      if (!existing || deps.now() - (existing.fetchedAt || 0) >= PEER_NAME_TTL_MS) {
        queue.push(aid);
      }
      if (queue.length >= maxCount) break;
      continue;
    }
    if (!isPeerNameStale(localAid, aid)) continue;
    queue.push(aid);
    if (queue.length >= maxCount) break;
  }
  if (!queue.length) return;
  let idx = 0;
  const worker = async () => {
    while (idx < queue.length) {
      const peer = queue[idx++];
      await hydratePeerName(api, localAid, peer).catch(() => {});
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));
}

async function uploadCardDoc(api, aid, doc) {
  const res = await api(`/agents/${encodeURIComponent(aid)}/cas?name=agent.json`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(doc),
  });
  const id = normalizeCardHashHex(res?.object_id);
  if (!id) throw new Error('CAS upload did not return object_id');
  return id;
}

function profileHasRemainingFields(p) {
  if (!p) return false;
  return Boolean(
    (p.name && p.name.trim())
    || (p.brief && p.brief.trim())
    || (Array.isArray(p.protocols) && p.protocols.length)
    || (Array.isArray(p.skills) && p.skills.length)
    || (Array.isArray(p.modalities) && p.modalities.length)
    || (p.card_hash && String(p.card_hash).trim())
    || (p.meta && Object.keys(p.meta).length),
  );
}

function buildPreservedProfileBody(existingProfile, overrides = {}) {
  const base = existingProfile || {};
  const out = {
    name: overrides.name !== undefined ? overrides.name : (base.name || ''),
    brief: overrides.brief !== undefined ? overrides.brief : (base.brief || ''),
    protocols: overrides.protocols !== undefined
      ? overrides.protocols
      : (Array.isArray(base.protocols) ? [...base.protocols] : []),
    skills: Array.isArray(base.skills) ? [...base.skills] : [],
    modalities: overrides.modalities !== undefined
      ? overrides.modalities
      : (Array.isArray(base.modalities) ? [...base.modalities] : []),
    card_hash: overrides.card_hash !== undefined
      ? overrides.card_hash
      : normalizeCardHashHex(base.card_hash),
  };
  if (base.meta && typeof base.meta === 'object' && Object.keys(base.meta).length) {
    out.meta = { ...base.meta };
  }
  return out;
}

async function syncPublicProfile(api, aid, existingProfile, overrides) {
  const nextBody = buildPreservedProfileBody(existingProfile, overrides);
  const hadProfile = !!existingProfile;
  if (!profileHasRemainingFields(nextBody)) {
    if (hadProfile) {
      await api(`/agents/${encodeURIComponent(aid)}/profile`, { method: 'DELETE' });
    }
    return null;
  }
  await api(`/agents/${encodeURIComponent(aid)}/profile`, {
    method: 'POST',
    body: JSON.stringify(nextBody),
  });
  return nextBody;
}

/**
 * Plane 1 — Save an own AID's communication nickname ('local' | 'relations').
 *
 * Hard boundaries:
 *  - Staying in 'local' writes ONLY address_book.json (never touches relation-card
 *    or 0x02, protecting Mobile avatar-only relation cards and hung Agent Cards).
 *  - Saving 'relations' writes ONLY relation-card.json + relations CAS (preserving
 *    Mobile avatar/avatar_full/unknown keys); never deletes address_book and never
 *    touches 0x02.
 *  - Explicit downgrade ('relations' -> 'local' with withdrawRelation=true) withdraws
 *    ONLY relation-card.json after writing address_book; never touches 0x02.
 *  - Optional shortcut syncPublicCard=true (when name is non-empty) also publishes/updates
 *    0x02.name via savePublicAgentCard so users can hang out a quick card in one step.
 */
export async function saveOwnNickname(api, aid, {
  name,
  scope = 'local',
  withdrawRelation = false,
  syncPublicCard = false,
  agent = null,
} = {}) {
  if (!api || !aid) throw new Error('missing api or aid');
  const trimmedName = String(name || '').trim();
  const targetScope = scope === 'relations' ? 'relations' : 'local';
  const ag = agent || ownAgents.get(aid) || { aid };

  const cardState = (await hydrateOwnCard(api, aid, { force: true })) || {};
  const oldRelHash = cardState.relCardHash || '';
  const oldRelDoc = cardState.relDoc || (oldRelHash ? await readLocalCASCardDoc(api, aid, oldRelHash) : null);

  let nextRelHash = oldRelHash;
  let nextRelDoc = oldRelDoc;

  if (targetScope === 'local') {
    deps.setAliasInBook(aid, trimmedName);
    await deps.flushAddressBook();

    if (withdrawRelation && oldRelHash) {
      await api(`/agents/${encodeURIComponent(aid)}/card`, { method: 'DELETE' });
      await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(oldRelHash)}/relations`, { method: 'DELETE' }).catch(() => {});
      nextRelHash = '';
      nextRelDoc = null;
    }
  } else {
    // targetScope === 'relations'
    const baseDoc = oldRelDoc || {};
    const keepCard = Boolean(trimmedName || baseDoc.brief || hasExtraCardFields(baseDoc));
    if (keepCard) {
      const mergedDoc = {
        ...baseDoc,
        schema: baseDoc.schema || 'a2al.agent.card/v1',
      };
      if (trimmedName) mergedDoc.name = trimmedName;
      else delete mergedDoc.name;

      const newHash = await uploadCardDoc(api, aid, mergedDoc);
      await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(newHash)}/relations`, { method: 'PUT' });
      await api(`/agents/${encodeURIComponent(aid)}/card`, {
        method: 'PUT',
        body: JSON.stringify({ card_hash: newHash }),
      });
      if (oldRelHash && oldRelHash !== newHash) {
        await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(oldRelHash)}/relations`, { method: 'DELETE' }).catch(() => {});
      }
      nextRelHash = newHash;
      nextRelDoc = mergedDoc;
    } else if (oldRelHash) {
      await api(`/agents/${encodeURIComponent(aid)}/card`, { method: 'DELETE' });
      await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(oldRelHash)}/relations`, { method: 'DELETE' }).catch(() => {});
      nextRelHash = '';
      nextRelDoc = null;
    }
  }

  ownAgents.set(aid, ownAgents.get(aid) || ag);
  ownCards.set(aid, {
    ...(ownCards.get(aid) || cardState),
    relCardHash: nextRelHash,
    relName: String(nextRelDoc?.name || '').trim(),
    relBrief: String(nextRelDoc?.brief || '').trim(),
    relDoc: nextRelDoc,
    fetchedAt: deps.now(),
  });

  // Optional one-step shortcut to hang out / sync the public Agent Card name.
  if (syncPublicCard && trimmedName) {
    await savePublicAgentCard(api, aid, {
      name: trimmedName,
      includeProfileFields: false,
      agent: ownAgents.get(aid) || ag,
    });
  } else {
    emitChange(aid);
  }
  return resolveDisplayName(aid);
}

/**
 * Plane 2 — Publish or update an own AID's Public Agent Card (RecType 0x02).
 * Completely independent from address_book.json and relation-card.json; preserves
 * existing skills/meta and any Mobile/CLI fields inside an existing public card_hash.
 */
export async function savePublicAgentCard(api, aid, {
  name,
  brief,
  protocols,
  modalities,
  includeProfileFields = true,
  agent = null,
} = {}) {
  if (!api || !aid) throw new Error('missing api or aid');
  const trimmedName = String(name || '').trim();
  const ag = agent || ownAgents.get(aid) || { aid };
  const existingProfile = ag.profile || null;
  const oldPubHash = normalizeCardHashHex(existingProfile?.card_hash);
  const cardState = ownCards.get(aid) || {};
  const oldPubDoc = cardState.pubDoc || (oldPubHash ? await readLocalCASCardDoc(api, aid, oldPubHash) : null);

  let newPubHash = oldPubHash;
  let nextPubDoc = oldPubDoc;
  if (oldPubHash) {
    const basePubDoc = oldPubDoc || {};
    const mergedPub = {
      ...basePubDoc,
      schema: basePubDoc.schema || 'a2al.agent.card/v1',
    };
    if (trimmedName) mergedPub.name = trimmedName;
    else delete mergedPub.name;
    if (includeProfileFields) {
      const b = String(brief || '').trim();
      if (b) mergedPub.brief = b;
      else delete mergedPub.brief;
    }
    if (trimmedName || mergedPub.brief || hasExtraCardFields(basePubDoc)) {
      newPubHash = await uploadCardDoc(api, aid, mergedPub);
      await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(newPubHash)}/public`, { method: 'PUT' });
      if (oldPubHash !== newPubHash) {
        await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(oldPubHash)}/public`, { method: 'DELETE' }).catch(() => {});
      }
      nextPubDoc = mergedPub;
    } else {
      await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(oldPubHash)}/public`, { method: 'DELETE' }).catch(() => {});
      newPubHash = '';
      nextPubDoc = null;
    }
  }

  const overrides = {
    name: trimmedName,
    card_hash: newPubHash,
  };
  if (includeProfileFields) {
    overrides.brief = String(brief || '').trim();
    overrides.protocols = Array.isArray(protocols) ? protocols : [];
    overrides.modalities = Array.isArray(modalities) ? modalities : [];
  }
  const nextPubProfile = await syncPublicProfile(api, aid, existingProfile, overrides);

  ownAgents.set(aid, { ...ag, profile: nextPubProfile });
  ownCards.set(aid, {
    ...(ownCards.get(aid) || cardState),
    pubCardHash: normalizeCardHashHex(nextPubProfile?.card_hash),
    pubName: String(nextPubProfile?.name || nextPubDoc?.name || '').trim(),
    pubBrief: String(nextPubProfile?.brief || nextPubDoc?.brief || '').trim(),
    pubDoc: nextPubDoc,
    fetchedAt: deps.now(),
  });
  emitChange(aid);
  return resolveDisplayName(aid);
}

/**
 * Plane 2 — Withdraw Public Agent Card presentation from DHT 0x02.
 * Clears ONLY card presentation fields (name, brief, card_hash, protocols,
 * modalities) and revokes old public CAS scope, preserving CLI-authored skills
 * and meta; falls back to DELETE /profile only when no override fields remain.
 * Never touches address_book.json or relation-card.json.
 */
export async function withdrawPublicAgentCard(api, aid, { agent = null } = {}) {
  if (!api || !aid) throw new Error('missing api or aid');
  const ag = agent || ownAgents.get(aid) || { aid };
  const existingProfile = ag.profile || null;
  const oldPubHash = normalizeCardHashHex(existingProfile?.card_hash);

  const nextPubProfile = existingProfile
    ? await syncPublicProfile(api, aid, existingProfile, {
        name: '',
        brief: '',
        card_hash: '',
        protocols: [],
        modalities: [],
      })
    : null;

  if (oldPubHash) {
    await api(`/agents/${encodeURIComponent(aid)}/cas/${encodeURIComponent(oldPubHash)}/public`, { method: 'DELETE' }).catch(() => {});
  }

  ownAgents.set(aid, { ...ag, profile: nextPubProfile });
  ownCards.set(aid, {
    ...(ownCards.get(aid) || {}),
    pubCardHash: '',
    pubName: '',
    pubBrief: '',
    pubDoc: null,
    fetchedAt: deps.now(),
  });
  emitChange(aid);
  return resolveDisplayName(aid);
}
