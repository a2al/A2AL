import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CARD_MAX_BYTES,
  PEER_NAME_TTL_MS,
  isLegacyPlaceholder,
  normalizeCardHashHex,
  aidIdenticonSvg,
  fallbackNameFor,
  seedOwnAgents,
  seedPublicProfile,
  resolveDisplayName,
  editableLocalRemarkOf,
  setLocalRemark,
  hasPublicAgentCard,
  getOwnTierValues,
  hydrateOwnCard,
  hydratePeerName,
  hydratePeerNamesBatch,
  saveOwnNickname,
  savePublicAgentCard,
  withdrawPublicAgentCard,
  configureIdentityNames,
  resetIdentityNameState,
} from './identity-names.js';

function makeEnv(initialAliases = {}, locale = 'zh-CN') {
  const aliases = { ...initialAliases };
  let nowVal = 1_700_000_000_000;
  let flushCount = 0;
  resetIdentityNameState();
  configureIdentityNames({
    getAliases: () => aliases,
    setAliasInBook: (aid, val) => {
      const s = String(val || '').trim();
      if (s) aliases[aid] = s;
      else delete aliases[aid];
    },
    flushAddressBook: async () => { flushCount++; },
    getLocale: () => locale,
    now: () => nowVal,
  });
  return {
    aliases,
    get flushCount() { return flushCount; },
    advance(ms) { nowVal += ms; },
  };
}

function makeFakeHex(ch) {
  return ch.repeat(64);
}

test('isLegacyPlaceholder detects zh/en/ja auto-placeholders only', () => {
  assert.equal(isLegacyPlaceholder('AI智能体 1'), true);
  assert.equal(isLegacyPlaceholder('Agent 88'), true);
  assert.equal(isLegacyPlaceholder('agent 4'), true);
  assert.equal(isLegacyPlaceholder('AIエージェント 12'), true);
  assert.equal(isLegacyPlaceholder('x1 demo'), false);
  assert.equal(isLegacyPlaceholder('Agent Zero'), false);
  assert.equal(isLegacyPlaceholder('ag250'), false);
});

test('normalizeCardHashHex accepts 64-hex, std base64, and url-safe unpadded base64', () => {
  const hex = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  assert.equal(normalizeCardHashHex(hex.toUpperCase()), hex);
  const bytes = Buffer.from(hex, 'hex');
  const stdB64 = bytes.toString('base64');
  const urlB64 = stdB64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.equal(normalizeCardHashHex(stdB64), hex);
  assert.equal(normalizeCardHashHex(urlB64), hex);
  assert.equal(normalizeCardHashHex('short'), '');
  assert.equal(normalizeCardHashHex(''), '');
});

test('aidIdenticonSvg is deterministic, distinct, balanced, and does not embed raw AID', () => {
  const aid1 = 'A0546C12B642EAc83DA232283c43521B5AC8D44a91';
  const aid2 = 'a0Bf4d7d34E9B7d89C404F4D13F96dBE43fB0793eD';
  const svg1a = aidIdenticonSvg(aid1);
  const svg1b = aidIdenticonSvg(aid1);
  const svg2 = aidIdenticonSvg(aid2);
  assert.equal(svg1a, svg1b);
  assert.notEqual(svg1a, svg2);
  assert.equal(svg1a.includes(aid1), false);
  assert.match(svg1a, /^<svg class="aid-identicon" viewBox="0 0 7 7"/);
  const rectCount = (svg1a.match(/<rect /g) || []).length;
  assert.ok(rectCount >= 7 && rectCount <= 26, `unexpected rect count ${rectCount}`);
});

test('fallbackNameFor never writes to address_book and skips existing placeholder numbers', () => {
  const env = makeEnv({ peer1: 'Agent 1', peer2: 'AI智能体 2' }, 'zh-CN');
  assert.equal(fallbackNameFor('A0_new_1'), 'AI智能体 3');
  assert.equal(fallbackNameFor('A0_new_2'), 'AI智能体 4');
  assert.equal(fallbackNameFor('A0_new_1'), 'AI智能体 3');
  assert.deepEqual(env.aliases, { peer1: 'Agent 1', peer2: 'AI智能体 2' });
});

test('remote resolution: local remark > relation > public > legacy placeholder > extraFallback > fallback', async () => {
  const env = makeEnv({ peerA: 'Agent 3', peerB: '手工备注' }, 'zh-CN');
  const localAid = 'A0_local';

  assert.equal(resolveDisplayName('peerA', { viewerAid: localAid }).name, 'Agent 3');
  assert.equal(resolveDisplayName('peerA', { viewerAid: localAid }).source, 'legacy_placeholder');
  assert.equal(editableLocalRemarkOf('peerA'), '');

  seedPublicProfile('peerA', { name: 'Cursor' });
  assert.equal(resolveDisplayName('peerA', { viewerAid: localAid }).name, 'Cursor');
  assert.equal(resolveDisplayName('peerA', { viewerAid: localAid }).source, 'public');

  seedPublicProfile('peerB', { name: 'RemotePublic' });
  assert.equal(resolveDisplayName('peerB', { viewerAid: localAid }).name, '手工备注');
  assert.equal(resolveDisplayName('peerB', { viewerAid: localAid }).netName, 'RemotePublic');

  await setLocalRemark('peerB', '', { flush: true });
  assert.equal('peerB' in env.aliases, false);
  assert.equal(resolveDisplayName('peerB', { viewerAid: localAid }).name, 'RemotePublic');

  assert.equal(resolveDisplayName('peerC', { extraFallback: '驿站1' }).name, '驿站1');
});

test('peerNames isolated per (localAid, peerAid), uses direct_only=1 & 256KiB cap', async () => {
  makeEnv({}, 'en');
  const localA = 'A0_local_A';
  const localB = 'A0_local_B';
  const peerX = 'A0_peer_X';
  const cardHash = makeFakeHex('a');
  const seenUrls = [];

  const api = async (url) => {
    seenUrls.push(url);
    if (url.startsWith(`/agents/${localA}/peers/${peerX}/card`)) {
      const err = new Error('denied');
      err.status = 403;
      throw err;
    }
    if (url.startsWith(`/agents/${localB}/peers/${peerX}/card`)) {
      return { peer: peerX, card_hash: cardHash, ts: 1 };
    }
    if (url.startsWith(`/agents/${localB}/cas/${cardHash}`)) {
      return { schema: 'a2al.agent.card/v1', name: '好友小明', brief: 'hi' };
    }
    if (url.startsWith(`/resolve/${peerX}/records?type=2`)) {
      return { records: [{ profile: { name: '公开小明' } }] };
    }
    throw new Error(`unexpected url ${url}`);
  };

  await hydratePeerName(api, localB, peerX);
  assert.equal(resolveDisplayName(peerX, { viewerAid: localB }).name, '好友小明');

  await hydratePeerName(api, localA, peerX);
  assert.equal(resolveDisplayName(peerX, { viewerAid: localA }).name, '公开小明');
  assert.equal(resolveDisplayName(peerX, { viewerAid: localB }).name, '好友小明');

  assert.equal(CARD_MAX_BYTES, 262144);
  assert.ok(seenUrls.some((u) => u.includes(`/peers/${peerX}/card?direct_only=1`)));
  assert.ok(seenUrls.some((u) => u.includes(`direct_only=1&max_bytes=262144`)));
});

test('relCleared anti-stale-cache on card_hash="" and preserve cache on transient 502', async () => {
  const env = makeEnv({}, 'en');
  const local = 'A0_local';
  const peer = 'A0_peer';
  const h1 = makeFakeHex('b');
  let mode = 'rel';

  const api = async (url) => {
    if (url.includes('/peers/')) {
      if (mode === 'rel') return { peer, card_hash: h1, ts: 1 };
      if (mode === 'offline') {
        const e = new Error('offline');
        e.status = 502;
        throw e;
      }
      return { peer, card_hash: '', ts: 2 };
    }
    if (url.includes(`/cas/${h1}`)) return { name: '旧关系名' };
    if (url.includes('/resolve/')) return { records: [{ profile: { name: '公开兜底名' } }] };
    throw new Error(`unexpected ${url}`);
  };

  await hydratePeerName(api, local, peer);
  assert.equal(resolveDisplayName(peer, { viewerAid: local }).name, '旧关系名');

  env.advance(PEER_NAME_TTL_MS + 1000);
  mode = 'offline';
  await hydratePeerName(api, local, peer);
  assert.equal(resolveDisplayName(peer, { viewerAid: local }).name, '旧关系名');

  env.advance(PEER_NAME_TTL_MS + 1000);
  mode = 'cleared';
  await hydratePeerName(api, local, peer);
  assert.equal(resolveDisplayName(peer, { viewerAid: local }).name, '公开兜底名');
});

test('own AID display priority: relation > local > public > legacy placeholder; lamp strictly checks card presentation fields', () => {
  makeEnv({
    A0_dual: 'x1 demo',
    A0_legacy: 'Agent 3',
    A0_skills_only: '',
  }, 'zh-CN');

  seedOwnAgents([
    { aid: 'A0_dual', profile: { name: 's Demo Agent', brief: 'demo' } },
    { aid: 'A0_legacy', profile: { name: 'Cursor' } },
    { aid: 'A0_skills_only', profile: { skills: ['lang.translate'], protocols: ['mcp'] } },
  ]);

  // Dual coexistence: local manual name wins title; pubName exposed for sub-row ref; lamp ON
  const dual = resolveDisplayName('A0_dual');
  assert.equal(dual.name, 'x1 demo');
  assert.equal(dual.pubName, 's Demo Agent');
  assert.equal(dual.hasPublicCard, true);

  // Legacy placeholder yields to public card name
  const leg = resolveDisplayName('A0_legacy');
  assert.equal(leg.name, 'Cursor');
  assert.equal(leg.source, 'public');
  assert.equal(leg.hasPublicCard, true);

  // Skills/protocols-only profile does NOT light the Agent Card lamp
  assert.equal(hasPublicAgentCard({ aid: 'A0_skills_only', profile: { skills: ['lang.translate'], protocols: ['mcp'] } }), false);
  assert.equal(resolveDisplayName('A0_skills_only').hasPublicCard, false);
});

test('two-plane isolation: nickname never touches 0x02 or avatar-only relation card; shortcut sync & card withdraw preserve skills/meta', async () => {
  const env = makeEnv({ A0_own: 'x1 demo' }, 'zh-CN');
  const aid = 'A0_own';
  const avatarOnlyRelHash = makeFakeHex('1');
  const casStore = new Map([
    // Mobile avatar-only relation card (no name!)
    [avatarOnlyRelHash, { schema: 'a2al.agent.card/v1', avatar: 'hash_av_1', avatar_full: 'hash_av_full', custom_x: 42 }],
  ]);
  let cardPtr = avatarOnlyRelHash;
  let storedProfile = {
    name: 's Demo Agent',
    brief: 'old brief',
    skills: ['lang.translate'],
    protocols: ['mcp'],
    modalities: ['text'],
    meta: { url: 'https://example.com' },
  };
  const ops = [];
  let uploadCounter = 2;

  const api = async (url, opt = {}) => {
    const method = opt.method || 'GET';
    ops.push(`${method} ${url}`);
    if (url === `/agents/${aid}/card` && method === 'GET') return { card_hash: cardPtr, ts: 1 };
    if (url === `/agents/${aid}/card` && method === 'PUT') {
      cardPtr = JSON.parse(opt.body).card_hash;
      return { card_hash: cardPtr, ts: 2 };
    }
    if (url === `/agents/${aid}/card` && method === 'DELETE') {
      cardPtr = '';
      return { card_hash: '', ts: 3 };
    }
    if (url.startsWith(`/agents/${aid}/cas?`) && method === 'POST') {
      const newHash = makeFakeHex(String(uploadCounter++));
      casStore.set(newHash, JSON.parse(opt.body));
      return { object_id: newHash };
    }
    const casGet = url.match(new RegExp(`^/agents/${aid}/cas/([0-9a-f]{64})\\?`));
    if (casGet && method === 'GET') return casStore.get(casGet[1]);
    if (url.includes('/relations') || url.includes('/public')) return { ok: true };
    if (url === `/agents/${aid}/profile` && method === 'POST') {
      storedProfile = JSON.parse(opt.body);
      return { ok: true };
    }
    if (url === `/agents/${aid}/profile` && method === 'DELETE') {
      storedProfile = null;
      return { ok: true };
    }
    throw new Error(`unexpected ${method} ${url}`);
  };

  seedOwnAgents([{ aid, profile: storedProfile }]);
  await hydrateOwnCard(api, aid, { force: true });

  // 1. Staying in 'local' writes ONLY address_book: MUST NOT delete Mobile avatar-only relation card OR touch 0x02!
  ops.length = 0;
  await saveOwnNickname(api, aid, { name: 'x1 本机改名', scope: 'local', withdrawRelation: false, syncPublicCard: false });
  assert.equal(env.aliases[aid], 'x1 本机改名');
  assert.equal(cardPtr, avatarOnlyRelHash, 'must preserve Mobile avatar-only relation card');
  assert.equal(storedProfile.name, 's Demo Agent', 'must not touch 0x02');
  assert.equal(ops.some((o) => o.startsWith('DELETE ') || o.includes('/profile')), false);

  // 2. Saving 'relations' preserves Mobile avatar/avatar_full/custom_x, preserves address_book, does not touch 0x02!
  await saveOwnNickname(api, aid, { name: '好友小明', scope: 'relations', syncPublicCard: false });
  assert.equal(env.aliases[aid], 'x1 本机改名', 'must preserve address_book');
  assert.equal(storedProfile.name, 's Demo Agent', 'must not touch 0x02');
  assert.equal(casStore.get(cardPtr).name, '好友小明');
  assert.equal(casStore.get(cardPtr).avatar, 'hash_av_1');
  assert.equal(casStore.get(cardPtr).custom_x, 42);
  assert.equal(resolveDisplayName(aid).name, '好友小明');
  assert.equal(resolveDisplayName(aid).pubName, 's Demo Agent');

  // 3. Shortcut syncPublicCard=true updates 0x02.name while preserving brief/skills/meta!
  await saveOwnNickname(api, aid, { name: '同步名', scope: 'relations', syncPublicCard: true });
  assert.equal(storedProfile.name, '同步名');
  assert.equal(storedProfile.brief, 'old brief');
  assert.deepEqual(storedProfile.skills, ['lang.translate']);
  assert.deepEqual(storedProfile.meta, { url: 'https://example.com' });

  // 4. Explicit downgrade from relations -> local (withdrawRelation=true) withdraws ONLY relation-card, NEVER 0x02!
  await saveOwnNickname(api, aid, { name: '回本机名', scope: 'local', withdrawRelation: true, syncPublicCard: false });
  assert.equal(cardPtr, '');
  assert.equal(env.aliases[aid], '回本机名');
  assert.equal(storedProfile.name, '同步名', 'downgrading nickname must not touch 0x02');

  // 5. Updating Public Agent Card via Plane 2 does NOT touch address_book or relation-card
  await savePublicAgentCard(api, aid, {
    name: '公域新名片',
    brief: 'new brief',
    protocols: ['a2a'],
    modalities: ['text', 'image'],
    includeProfileFields: true,
  });
  assert.equal(env.aliases[aid], '回本机名');
  assert.equal(storedProfile.name, '公域新名片');
  assert.deepEqual(storedProfile.skills, ['lang.translate']);
  assert.equal(getOwnTierValues(aid).hasPublicCard, true);

  // 6. Withdrawing Public Agent Card clears presentation fields, preserves CLI skills/meta (POST not DELETE), lamp turns OFF!
  ops.length = 0;
  await withdrawPublicAgentCard(api, aid);
  assert.equal(ops.includes(`POST /agents/${aid}/profile`), true);
  assert.equal(ops.includes(`DELETE /agents/${aid}/profile`), false);
  assert.equal(storedProfile.name, '');
  assert.equal(storedProfile.brief, '');
  assert.deepEqual(storedProfile.protocols, []);
  assert.deepEqual(storedProfile.modalities, []);
  assert.deepEqual(storedProfile.skills, ['lang.translate']);
  assert.deepEqual(storedProfile.meta, { url: 'https://example.com' });
  assert.equal(env.aliases[aid], '回本机名', 'withdraw must not touch address_book');
  assert.equal(getOwnTierValues(aid).hasPublicCard, false);

  // 7. When NO skills/meta exist, withdraw calls DELETE /profile cleanly
  const aid2 = 'A0_plain';
  let plainProf = { name: 'PlainCard', brief: 'hi' };
  const ops2 = [];
  const api2 = async (url, opt = {}) => {
    ops2.push(`${opt.method || 'GET'} ${url}`);
    if (url === `/agents/${aid2}/profile` && opt.method === 'DELETE') {
      plainProf = null;
      return { ok: true };
    }
    return {};
  };
  seedOwnAgents([{ aid: aid2, profile: plainProf }]);
  await withdrawPublicAgentCard(api2, aid2);
  assert.equal(ops2.includes(`DELETE /agents/${aid2}/profile`), true);
  assert.equal(plainProf, null);
  assert.equal(getOwnTierValues(aid2).hasPublicCard, false);
});

test('hydratePeerNamesBatch bounds concurrency and deduplicates', async () => {
  makeEnv({}, 'en');
  let active = 0;
  let maxActive = 0;
  const seen = new Set();

  const api = async (url) => {
    if (url.includes('/peers/')) {
      active++;
      maxActive = Math.max(maxActive, active);
      await new Promise((r) => setTimeout(r, 10));
      active--;
      seen.add(url);
      return { card_hash: '' };
    }
    return { records: [] };
  };

  const peers = ['p1', 'p2', 'p3', 'p4', 'p5', 'p1', 'p2'];
  await hydratePeerNamesBatch(api, 'A0_me', peers, { concurrency: 3, maxCount: 20 });
  assert.equal(seen.size, 5);
  assert.ok(maxActive <= 3, `maxActive=${maxActive} exceeded concurrency 3`);
});
