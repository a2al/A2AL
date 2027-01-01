import test from 'node:test';
import assert from 'node:assert/strict';
import { mountCustodyHost } from './custody-host-panel.js';
import { configureIdentityNames, resetIdentityNameState } from './identity-names.js';

function makeDomEnv() {
  const listeners = new Map();
  let nextTimerId = 1;
  const intervals = new Map();

  const origDoc = globalThis.document;
  const origSetInterval = globalThis.setInterval;
  const origClearInterval = globalThis.clearInterval;

  globalThis.document = {
    hidden: false,
    activeElement: null,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
  };
  globalThis.setInterval = (fn, ms) => {
    const id = nextTimerId++;
    intervals.set(id, { fn, ms });
    return id;
  };
  globalThis.clearInterval = (id) => {
    intervals.delete(id);
  };

  function createMount({ hidden = false } = {}) {
    const el = {
      innerHTML: '',
      isConnected: true,
      _hidden: hidden,
      closest(sel) {
        return sel === '.hidden' && el._hidden ? el : null;
      },
      querySelector(sel) {
        if (sel === '#cpTog' || sel === '#cpAdvSave' || sel === '#cpVCreate') {
          return { onclick: null, disabled: false, classList: { toggle() {} } };
        }
        if (sel === '#cpAdv') return { addEventListener() {}, open: false };
        if (sel === '#cpVLabel') return { value: '', addEventListener() {}, focus() {} };
        return null;
      },
      _qrButtons: [],
      querySelectorAll(sel) {
        if (sel === '[data-qr-voucher]') return el._qrButtons;
        return [];
      },
    };
    return el;
  }

  async function fireIntervals() {
    for (const { fn } of [...intervals.values()]) {
      await fn();
    }
  }

  function restore() {
    globalThis.document = origDoc;
    globalThis.setInterval = origSetInterval;
    globalThis.clearInterval = origClearInterval;
  }

  return {
    createMount,
    fireIntervals,
    intervalCount: () => intervals.size,
    visListenerCount: () => listeners.get('visibilitychange')?.size || 0,
    triggerVisible: () => {
      for (const fn of [...(listeners.get('visibilitychange') || [])]) fn();
    },
    restore,
  };
}

function makeCtx(apiImpl) {
  const toasts = [];
  const modals = [];
  const ctx = {
    t: (k, params) => (params ? `${k}:${JSON.stringify(params)}` : k),
    api: apiImpl,
    toast: (msg, type) => toasts.push({ msg, type }),
    relTime: () => 'in 5m',
    copyText: () => {},
    openModal(opts) {
      let closed = false;
      const entry = {
        opts,
        closed: false,
        close() {
          if (closed) return;
          closed = true;
          entry.closed = true;
          opts.onClose?.();
        },
      };
      modals.push(entry);
      return { close: entry.close };
    },
  };
  return { ctx, toasts, modals };
}

test('steady state with 0 active vouchers starts zero intervals and zero visibility listeners', () => {
  const env = makeDomEnv();
  resetIdentityNameState();
  configureIdentityNames({ getAliases: () => ({}) });
  try {
    let calls = 0;
    const { ctx } = makeCtx(async () => { calls++; return {}; });
    const mount = env.createMount();
    const panel = mountCustodyHost(mount, ctx, {
      config: { enabled: true },
      clients: [],
      vouchers: [],
    });
    assert.equal(env.intervalCount(), 0);
    assert.equal(env.visListenerCount(), 0);
    assert.equal(calls, 0);
    panel.destroy();
  } finally {
    env.restore();
  }
});

test('401/403 stops polling immediately without error toast; transient errors keep polling until redeemed', async () => {
  const env = makeDomEnv();
  resetIdentityNameState();
  const owner = 'a00e45634033f85a41Db27732aF87A59Bb692aBa33';
  configureIdentityNames({ getAliases: () => ({ [owner]: 'My Remark' }) });
  const future = Math.floor(Date.now() / 1000) + 300;
  try {
    // Part A: 401 immediately stops timer and emits zero error toast.
    let calls401 = 0;
    const a = makeCtx(async () => {
      calls401++;
      const err = new Error('unauthorized');
      err.status = 401;
      throw err;
    });
    const mountA = env.createMount();
    const panelA = mountCustodyHost(mountA, a.ctx, {
      config: { enabled: true },
      clients: [],
      vouchers: [{ token: 'tok-401', voucher: 'a2al-voucher1:x', label: 'Phone', expires_at: future }],
    });
    assert.equal(env.intervalCount(), 1);
    await env.fireIntervals();
    assert.equal(calls401, 1);
    assert.equal(env.intervalCount(), 0);
    assert.equal(env.visListenerCount(), 0);
    assert.equal(a.toasts.length, 0);
    panelA.destroy();

    // Part B: transient error keeps timer alive, then next tick redeems and stops cleanly using local remark.
    let callsB = 0;
    const b = makeCtx(async () => {
      callsB++;
      if (callsB === 1) throw new Error('network down');
      return {
        config: { enabled: true },
        clients: [{ owner_aid: owner, label: 'Phone', used_msgs: 0, max_msgs: 500, used_bytes: 0, max_bytes: 1024 }],
        vouchers: [{ token: 'tok-ok', label: 'Phone', expires_at: future, redeemed_by: owner }],
      };
    });
    const mountB = env.createMount();
    const panelB = mountCustodyHost(mountB, b.ctx, {
      config: { enabled: true },
      clients: [],
      vouchers: [{ token: 'tok-ok', voucher: 'a2al-voucher1:y', label: 'Phone', expires_at: future }],
    });
    assert.equal(env.intervalCount(), 1);
    await env.fireIntervals(); // transient network fail
    assert.equal(env.intervalCount(), 1);
    assert.equal(b.toasts.length, 0);
    await env.fireIntervals(); // redeemed!
    assert.equal(env.intervalCount(), 0);
    assert.equal(env.visListenerCount(), 0);
    assert.equal(b.toasts.length, 1);
    assert.equal(b.toasts[0].type, 'ok');
    assert.ok(b.toasts[0].msg.includes('My Remark'));
    panelB.destroy();
  } finally {
    env.restore();
  }
});

test('hidden inline panel stops polling on syncWatch; detached mount self-destroys cleanly', async () => {
  const env = makeDomEnv();
  resetIdentityNameState();
  configureIdentityNames({ getAliases: () => ({}) });
  const future = Math.floor(Date.now() / 1000) + 300;
  try {
    let calls = 0;
    const { ctx } = makeCtx(async () => { calls++; return { config: { enabled: true }, clients: [], vouchers: [] }; });
    const mount = env.createMount({ hidden: true });
    const panel = mountCustodyHost(mount, ctx, {
      config: { enabled: true },
      clients: [],
      vouchers: [{ token: 'tok-h', voucher: 'a2al-voucher1:z', label: 'P', expires_at: future }],
    });
    // Initially hidden -> zero polling.
    assert.equal(env.intervalCount(), 0);

    // Expand -> starts polling.
    mount._hidden = false;
    panel.syncWatch();
    assert.equal(env.intervalCount(), 1);
    assert.equal(env.visListenerCount(), 1);

    // Collapse -> stops polling immediately.
    mount._hidden = true;
    panel.syncWatch();
    assert.equal(env.intervalCount(), 0);
    assert.equal(env.visListenerCount(), 0);

    // Re-expand then detach DOM (simulating tab switch / renderMain) -> self-destroys on next tick.
    mount._hidden = false;
    panel.syncWatch();
    assert.equal(env.intervalCount(), 1);
    mount.isConnected = false;
    await env.fireIntervals();
    assert.equal(env.intervalCount(), 0);
    assert.equal(env.visListenerCount(), 0);
    assert.equal(calls, 0);
  } finally {
    env.restore();
  }
});

test('stale in-flight poll response is discarded when reload() advances generation', async () => {
  const env = makeDomEnv();
  resetIdentityNameState();
  configureIdentityNames({ getAliases: () => ({}) });
  const future = Math.floor(Date.now() / 1000) + 300;
  try {
    let resolvePoll;
    let callNum = 0;
    const { ctx } = makeCtx(() => {
      callNum++;
      if (callNum === 1) {
        return new Promise((res) => { resolvePoll = res; });
      }
      return Promise.resolve({ config: { enabled: true }, clients: [], vouchers: [] });
    });
    const mount = env.createMount();
    let lastChanged = null;
    const panel = mountCustodyHost(mount, ctx, {
      config: { enabled: true },
      clients: [],
      vouchers: [{ token: 'tok-stale', voucher: 'a2al-voucher1:s', label: 'S', expires_at: future }],
    });
    panel.setOnChange((st) => { lastChanged = st; });

    // Start poll tick (remains in flight).
    const pollPromise = env.fireIntervals();
    // Meanwhile explicit refresh returns 0 vouchers (revoked).
    await panel.refresh();
    assert.equal(lastChanged.vouchers.length, 0);
    assert.equal(env.intervalCount(), 0);

    // Now the stale poll resolves with the old voucher still present -> must be ignored!
    resolvePoll({
      config: { enabled: true },
      clients: [],
      vouchers: [{ token: 'tok-stale', voucher: 'a2al-voucher1:s', label: 'S', expires_at: future }],
    });
    await pollPromise;
    assert.equal(lastChanged.vouchers.length, 0);
    assert.equal(env.intervalCount(), 0);
    panel.destroy();
  } finally {
    env.restore();
  }
});

test('opening a new QR closes the prior QR, and reload() closes activeQr silently when its voucher is gone', async () => {
  const env = makeDomEnv();
  resetIdentityNameState();
  configureIdentityNames({ getAliases: () => ({}) });
  const future = Math.floor(Date.now() / 1000) + 300;
  try {
    const { ctx, toasts, modals } = makeCtx(async () => ({
      config: { enabled: true },
      clients: [],
      vouchers: [],
    }));
    const mount = env.createMount();
    const btn1 = { onclick: null, closest: () => ({ dataset: { token: 'tok-1' } }) };
    const btn2 = { onclick: null, closest: () => ({ dataset: { token: 'tok-2' } }) };
    mount._qrButtons = [btn1, btn2];

    const panel = mountCustodyHost(mount, ctx, {
      config: { enabled: true },
      clients: [],
      vouchers: [
        { token: 'tok-1', voucher: 'a2al-voucher1:one', label: 'One', expires_at: future },
        { token: 'tok-2', voucher: 'a2al-voucher1:two', label: 'Two', expires_at: future },
      ],
    });

    btn1.onclick();
    assert.equal(modals.length, 1);
    assert.equal(modals[0].closed, false);

    btn2.onclick();
    assert.equal(modals.length, 2);
    assert.equal(modals[0].closed, true);
    assert.equal(modals[1].closed, false);

    // Local reload (e.g. after revoking last voucher) sees tok-2 gone -> closes QR silently with 0 toasts.
    await panel.refresh();
    assert.equal(modals[1].closed, true);
    assert.equal(env.intervalCount(), 0);
    assert.equal(toasts.length, 0);
    panel.destroy();
  } finally {
    env.restore();
  }
});
