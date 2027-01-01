import { setLoading } from '../util.js';
import { getToken, setToken, api } from '../api.js';
import { vaultSave, vaultIsLocked, vaultHasStored, vaultUnlock, vaultClear,
         shadowHas, shadowSave, shadowClear, shadowVerify } from '../vault.js';
import { lampHTML, mountRemoteAdmin } from '../remote-admin-panel.js';
import { custodyLampHTML, mountCustodyHost } from '../custody-host-panel.js';
import { QR_ICON_SVG, openQrModal } from '../qr.js';

const RESTART_FIELDS = new Set([
  'listen_addr',
  'quic_listen_addr',
  'bootstrap',
  'disable_upnp',
  'fallback_host',
  'min_observed_peers',
  'api_addr',
  'key_dir',
  'signal_listen_addr',
]);

const CFG_DEFAULTS = {
  listen_addr: ':4121',
  quic_listen_addr: '',
  bootstrap: [],
  disable_upnp: false,
  fallback_host: '',
  min_observed_peers: 3,
  api_addr: '127.0.0.1:2121',
  api_token: '',
  key_dir: '',
  log_format: 'text',
  log_level: 'info',
  auto_publish: true,
  signal_listen_addr: '',
  turn_servers: [],
  disable_relay: false,
  inbound_relay: 'accept',
};

const CFG_EMPTY_NOTES = {
  quic_listen_addr: 'shared with Tangled port',
  fallback_host: 'disabled',
  key_dir: '<data-dir>/keys/',
  api_token: 'no authentication',
  signal_listen_addr: 'same port as listen_addr',
  inbound_relay: 'accept',
};

const NAT = {
  full_cone: { key: 'node.nat.full_cone', cls: 'b-green' },
  restricted: { key: 'node.nat.restricted', cls: 'b-yellow' },
  port_restricted: { key: 'node.nat.port_restricted', cls: 'b-yellow' },
  symmetric: { key: 'node.nat.symmetric', cls: 'b-red' },
  unknown: { key: 'node.nat.unknown', cls: 'b-gray' },
};

function cfgIsEmpty(k, val) {
  if (Array.isArray(val)) return val.length === 0;
  if (typeof val === 'boolean') return val === false;
  return val === '' || val === null || val === undefined;
}

function cfgIsDefault(k, val) {
  const def = CFG_DEFAULTS[k];
  if (Array.isArray(def)) return Array.isArray(val) && val.length === 0;
  if (k === 'inbound_relay') return !val || val === 'accept';
  if (typeof def === 'boolean') return Boolean(val) === def;
  return val === def;
}

function normTurnType(t) {
  if (!t || t === 'static') return 'static';
  if (t === 'rest_api') return 'http';
  return t;
}

function turnServerURLs(ts) {
  const out = [];
  const seen = new Set();
  const add = (u) => {
    const s = (u || '').trim();
    if (s && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  };
  add(ts?.url);
  for (const u of (ts?.urls || [])) add(u);
  return out;
}

function normalizeTurnListForCompare(list) {
  return (Array.isArray(list) ? list : []).map((ts) => {
    const typ = normTurnType(ts?.credential_type);
    const urls = turnServerURLs(ts);
    const obj = { credential_type: typ };
    if (urls.length === 1) obj.url = urls[0];
    else if (urls.length > 1) obj.urls = urls;
    if (ts?.username) obj.username = ts.username;
    if (ts?.credential) obj.credential = ts.credential;
    if (ts?.credential_url) obj.credential_url = ts.credential_url;
    const meth = (ts?.method || (typ === 'http' ? 'POST' : '')).toUpperCase();
    if (typ === 'http' && meth) obj.method = meth;
    if (ts?.headers && Object.keys(ts.headers).length > 0) {
      const sorted = {};
      for (const hk of Object.keys(ts.headers).sort()) sorted[hk] = ts.headers[hk];
      obj.headers = sorted;
    }
    if (ts?.body) obj.body = ts.body;
    if (ts?.ttl_seconds > 0) obj.ttl_seconds = Number(ts.ttl_seconds);
    if (ts?.sign_aid) obj.sign_aid = true;
    return obj;
  });
}

export async function renderNode(mount, ctx) {
  const { t, api, toast, relTime, shortAid, esc, setToken } = ctx;
  const root = document.createElement('div');
  root.className = 'node-view';
  mount.appendChild(root);

  let host = null;
  let stats = null;
  let status = null;
  let ra = { enabled: false };
  let custodyState = { config: { enabled: false } };
  try {
    [host, stats, status, ra, custodyState] = await Promise.all([
      api('/debug/host'),
      api('/debug/stats'),
      api('/status'),
      api('/node/remote-admin').catch(() => ({ enabled: false })),
      api('/node/custody').catch(() => ({ config: { enabled: false } })),
    ]);
  } catch (e) {
    root.innerHTML = `<p style="color:var(--error)">${esc(t('common.error', { msg: e.message }))}</p>`;
    return;
  }

  const nat = NAT[host.nat_type_label] || NAT.unknown;
  const natStCls = nat.cls === 'b-green' ? 'st-ok' : nat.cls === 'b-yellow' ? 'st-warn' : nat.cls === 'b-red' ? 'st-err' : 'st-off';

  const card = document.createElement('div');
  card.className = 'card';
  card.innerHTML = `
    <div class="card-h" style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <span>${esc(t('node.title'))}</span>
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
        <button type="button" class="btn btn-secondary btn-sm" id="custodyOpen" style="flex-shrink:0">
          ${custodyLampHTML(!!(custodyState.config && custodyState.config.enabled))} ${esc(t('custody.host.btn'))}
        </button>
        <button type="button" class="btn btn-secondary btn-sm" id="raOpen" style="flex-shrink:0">
          ${lampHTML(!!ra.enabled, esc)} ${esc(t('node.ra.btn'))}
        </button>
      </div>
    </div>
    <div class="card-b" style="display:flex;flex-direction:column;gap:9px">
      <div class="k-tile node-aid-tile">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0">
            <span class="meta-label">${esc(t('node.aid'))}</span>
            <span class="mono" style="font-weight:600">${esc(shortAid(host.address))}</span>
            <button type="button" class="btn btn-ghost btn-xs" data-copy-node title="${esc(t('common.copy'))}">⧉</button>
            <button type="button" class="btn btn-ghost btn-xs" data-qr-node title="${esc(t('common.qr'))}">${QR_ICON_SVG}</button>
          </div>
          <button type="button" class="btn btn-secondary btn-xs" id="showFullAid">${esc(t('node.full_aid'))}</button>
        </div>
        <pre id="fullAid" class="hidden mono" style="font-size:12px;white-space:pre-wrap;word-break:break-all;margin:7px 0 0;padding-top:7px;border-top:1px dashed var(--border)">${esc(host.address)}</pre>
      </div>
      <div class="node-meta-grid">
        <div class="k-tile node-tile">
          <div class="node-tile-lbl">${esc(t('node.dht'))} / ${esc(t('node.quic'))}</div>
          <div class="mono" style="font-size:12.5px">${esc(t('node.dht'))}: ${esc(host.dht_addr || '—')}</div>
          <div class="mono" style="font-size:12.5px">${esc(t('node.quic'))}: ${esc(host.quic_addr || '—')}</div>
        </div>
        <div class="k-tile node-tile">
          <div class="node-tile-lbl">${esc(t('node.nat'))} / ${esc(t('node.observed'))}</div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:2px">
            <span class="k-state ${natStCls}"><i class="st-dot"></i>${esc(t(nat.key))}</span>
          </div>
          ${host.observed_host ? `<div class="mono muted" style="font-size:12px;margin-top:4px;word-break:break-all">${esc(t('node.observed'))}: ${esc(host.observed_host)}:${esc(String(host.observed_port))}</div>` : ''}
        </div>
        <div class="k-tile node-tile" style="display:flex;flex-direction:column;justify-content:space-between">
          <div class="node-tile-lbl">${esc(t('node.visible_peers'))}</div>
          <div style="font-weight:700;font-size:1.35rem;line-height:1.15">${esc(String(stats.total_peers ?? 0))}</div>
        </div>
      </div>
      <div class="k-tile node-pub-tile">
        <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap">
          <span class="meta-label">${esc(t('node.auto_refresh'))}</span>
          <span class="k-state ${status.auto_publish ? 'st-ok' : 'st-off'}"><i class="st-dot"></i>${status.auto_publish ? esc(t('node.auto_refresh.on')) : esc(t('node.auto_refresh.off'))}</span>
          <button type="button" class="btn btn-secondary btn-xs" id="togPub">${status.auto_publish ? esc(t('node.auto_refresh.disable')) : esc(t('node.auto_refresh.enable'))}</button>
        </div>
        <div class="muted" style="font-size:12px">
          ${esc(t('node.last_refresh', { ago: status.node_last_publish_at ? relTime(status.node_last_publish_at) : '—' }))}
          · ${esc(t('node.next_refresh', { eta: status.node_next_republish_estimate ? relTime(status.node_next_republish_estimate) : '—' }))}
        </div>
      </div>
      <div id="custodyMount" class="ra-inline hidden"></div>
      <div id="raMount" class="ra-inline hidden"></div>
    </div>`;
  root.appendChild(card);
  card.querySelector('[data-copy-node]').onclick = () => {
    navigator.clipboard.writeText(host.address).then(() => toast(t('common.copied'), 'ok', 1200));
  };
  card.querySelector('[data-qr-node]').onclick = () => openQrModal(ctx, {
    title: t('qr.title.node'),
    kind: 'aid',
    value: host.address,
  });
  card.querySelector('#showFullAid').onclick = () => {
    card.querySelector('#fullAid').classList.toggle('hidden');
  };
  card.querySelector('#togPub').onclick = async (ev) => {
    const b = ev.currentTarget;
    setLoading(b, true);
    try {
      await api('/config', {
        method: 'PATCH',
        body: JSON.stringify({ auto_publish: !status.auto_publish }),
      });
      toast('ok', 'ok');
      ctx.onRefresh?.();
    } catch (e) {
      toast(t('common.error', { msg: e.message }), 'err');
    } finally {
      setLoading(b, false);
    }
  };

  const custodyMount = card.querySelector('#custodyMount');
  const custodyPanel = mountCustodyHost(custodyMount, ctx, custodyState, {
    nodeAutoPublishOff: !status.auto_publish,
  });
  const custodyBtn = card.querySelector('#custodyOpen');
  const syncCustodyLamp = (st) => {
    custodyBtn.innerHTML = `${custodyLampHTML(!!(st && st.config && st.config.enabled))} ${esc(t('custody.host.btn'))}`;
  };
  custodyPanel.setOnChange(syncCustodyLamp);

  const raMount = card.querySelector('#raMount');
  const raPanel = mountRemoteAdmin(raMount, ctx, ra);
  const raBtn = card.querySelector('#raOpen');
  const syncRaLamp = (st) => {
    raBtn.innerHTML = `${lampHTML(!!(st && st.enabled), esc)} ${esc(t('node.ra.btn'))}`;
  };
  raPanel.setOnChange(syncRaLamp);

  custodyBtn.onclick = () => {
    const opening = custodyMount.classList.contains('hidden');
    custodyMount.classList.toggle('hidden');
    if (opening) {
      raMount.classList.add('hidden');
      custodyPanel.refresh();
    } else {
      custodyPanel.syncWatch();
    }
  };
  raBtn.onclick = () => {
    const opening = raMount.classList.contains('hidden');
    raMount.classList.toggle('hidden');
    if (opening) {
      custodyMount.classList.add('hidden');
      custodyPanel.syncWatch();
    }
  };

  const cfgCard = document.createElement('div');
  cfgCard.className = 'card';
  cfgCard.innerHTML = `<div class="card-h" style="display:flex;align-items:center;justify-content:space-between;gap:8px"><span>${esc(t('node.config.title'))}</span><div id="cfgActs" style="display:flex;gap:6px"></div></div><div class="card-b" id="cfgMount" style="padding:0"></div>`;
  root.appendChild(cfgCard);
  const cfgActs = cfgCard.querySelector('#cfgActs');
  const cfgMount = cfgCard.querySelector('#cfgMount');

  let schema = {};
  let cfg = {};
  try {
    const [sch, cf] = await Promise.all([api('/config/schema'), api('/config')]);
    schema = typeof sch === 'string' ? JSON.parse(sch) : sch;
    cfg = cf;
  } catch (e) {
    cfgMount.style.padding = '14px 18px';
    cfgMount.textContent = t('common.error', { msg: e.message });
    return;
  }

  let editing = false;
  const props = Object.keys(schema.properties || {});

  function renderCfg() {
    if (editing) return renderCfgEdit();
    cfgActs.innerHTML = `<button type="button" class="btn btn-secondary btn-sm" id="cfgEd">${esc(t('node.config.edit'))}</button>`;
    cfgMount.innerHTML = '';
    const grid = document.createElement('div');
    grid.className = 'cfg-grid';
    for (const k of props) {
      const val = cfg[k];
      const row = document.createElement('div');
      row.className = 'cfg-row';
      const keyEl = document.createElement('div');
      keyEl.className = 'cfg-row-k';
      keyEl.textContent = k;
      if (RESTART_FIELDS.has(k)) {
        const sp = document.createElement('span');
        sp.className = 'restart-badge';
        sp.textContent = t('node.config.restart_needed');
        sp.title = t('node.config.restart_tooltip');
        keyEl.appendChild(sp);
      }
      const valEl = document.createElement('div');
      valEl.className = 'cfg-row-v';
      if (k === 'api_token' && val === '***') {
        valEl.innerHTML = `<span class="badge k-tag">set</span>`;
      } else if (k === 'turn_servers' && Array.isArray(val) && val.length > 0) {
        const list = document.createElement('div');
        list.style.cssText = 'display:flex;flex-direction:column;gap:5px';
        for (const ts of val) {
          const item = document.createElement('div');
          item.style.cssText = 'display:flex;flex-wrap:wrap;align-items:center;gap:6px;font-size:12.5px';
          const typ = normTurnType(ts.credential_type);
          const urls = turnServerURLs(ts);
          const target = urls.length ? urls.join(', ') : (ts.credential_url || '—');
          const meta = [];
          if (ts.username) meta.push(`user=${ts.username}`);
          if (ts.credential === '***') meta.push('cred=***');
          if (ts.sign_aid) meta.push('sign_aid');
          if (ts.ttl_seconds > 0) meta.push(`ttl=${ts.ttl_seconds}s`);
          item.innerHTML = `<span class="badge k-tag">${esc(typ)}</span><span class="mono" style="word-break:break-all">${esc(target)}</span>${meta.length ? `<span class="muted">${esc(meta.join(' · '))}</span>` : ''}`;
          list.appendChild(item);
        }
        valEl.appendChild(list);
      } else if (cfgIsEmpty(k, val)) {
        const note = CFG_EMPTY_NOTES[k];
        valEl.textContent = note ? `— (${note})` : '—';
        if (note) valEl.classList.add('muted');
      } else if (Array.isArray(val)) {
        valEl.textContent = val.length ? val.join(', ') : '—';
      } else if (typeof val === 'boolean') {
        valEl.textContent = String(val);
      } else {
        valEl.textContent = String(val);
      }
      if (!cfgIsDefault(k, val) && !cfgIsEmpty(k, val)) {
        const d = document.createElement('div');
        d.className = 'muted';
        d.style.fontSize = '0.72rem';
        d.textContent = `${t('node.config.default')}: ${JSON.stringify(CFG_DEFAULTS[k])}`;
        valEl.appendChild(d);
      }
      row.appendChild(keyEl);
      row.appendChild(valEl);
      grid.appendChild(row);
    }
    cfgMount.appendChild(grid);
    cfgActs.querySelector('#cfgEd').onclick = () => {
      editing = true;
      renderCfg();
    };
  }

  function renderCfgEdit() {
    cfgActs.innerHTML = `<button type="button" class="btn btn-secondary btn-sm" id="cfgCx">${esc(t('node.config.cancel'))}</button>
      <button type="button" class="btn btn-primary btn-sm" id="cfgSv">${esc(t('node.config.save'))}</button>`;
    cfgMount.innerHTML = `<div class="cfg-grid" id="cfgForm"></div>`;
    const form = cfgMount.querySelector('#cfgForm');
    const inputs = {};
    const propSchemas = schema.properties || {};

    function createTurnEditor(initialList) {
      const wrap = document.createElement('div');
      wrap.style.cssText = 'display:flex;flex-direction:column;gap:8px;width:100%';
      const cards = document.createElement('div');
      cards.style.cssText = 'display:flex;flex-direction:column;gap:8px';
      wrap.appendChild(cards);

      function addCard(ts = {}) {
        const box = document.createElement('div');
        box.className = 'k-tile';
        box.style.cssText = 'display:flex;flex-direction:column;gap:6px;padding:8px 10px';
        const initType = normTurnType(ts.credential_type);
        const hdrLines = ts.headers
          ? Object.keys(ts.headers).sort().map((hk) => `${hk}: ${ts.headers[hk]}`).join('\n')
          : '';
        box.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
            <select data-f="credential_type" style="width:auto">
              <option value="static"${initType === 'static' ? ' selected' : ''}>static</option>
              <option value="hmac"${initType === 'hmac' ? ' selected' : ''}>hmac</option>
              <option value="http"${initType === 'http' ? ' selected' : ''}>http</option>
            </select>
            <button type="button" class="btn btn-ghost btn-xs" data-rm>×</button>
          </div>
          <label data-g="urls" style="display:flex;flex-direction:column;gap:2px;font-size:12px">
            <span class="muted">TURN URL(s) (one per line)</span>
            <textarea data-f="urls" rows="2" style="width:100%" placeholder="turn:turn.example.com:3478?transport=udp"></textarea>
          </label>
          <label data-g="credential_url" style="display:flex;flex-direction:column;gap:2px;font-size:12px">
            <span class="muted">Credential URL (http/https)</span>
            <input type="text" data-f="credential_url" style="width:100%" placeholder="https://turn.example.com/v1/credentials" />
          </label>
          <div data-g="http_opts" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:12px">
            <label style="display:flex;align-items:center;gap:4px"><span class="muted">Method</span>
              <select data-f="method" style="width:auto">
                <option value="POST"${(ts.method || 'POST').toUpperCase() === 'POST' ? ' selected' : ''}>POST</option>
                <option value="GET"${(ts.method || '').toUpperCase() === 'GET' ? ' selected' : ''}>GET</option>
              </select>
            </label>
            <label style="display:flex;align-items:center;gap:4px;cursor:pointer">
              <input type="checkbox" data-f="sign_aid"${ts.sign_aid ? ' checked' : ''} />
              <span>sign_aid (a2al-http-v1)</span>
            </label>
          </div>
          <label data-g="username" style="display:flex;flex-direction:column;gap:2px;font-size:12px">
            <span class="muted">Username</span>
            <input type="text" data-f="username" style="width:100%" placeholder="optional for hmac (defaults to node AID)" />
          </label>
          <label data-g="credential" style="display:flex;flex-direction:column;gap:2px;font-size:12px">
            <span class="muted">Credential / Secret / Authorization (keep *** to preserve)</span>
            <input type="text" data-f="credential" style="width:100%" autocomplete="off" spellcheck="false" />
          </label>
          <label data-g="ttl" style="display:flex;flex-direction:column;gap:2px;font-size:12px">
            <span class="muted">TTL seconds (optional, default 3600)</span>
            <input type="number" data-f="ttl_seconds" min="0" style="width:100%" />
          </label>
          <label data-g="headers" style="display:flex;flex-direction:column;gap:2px;font-size:12px">
            <span class="muted">Headers (Key: Value per line, keep *** to preserve)</span>
            <textarea data-f="headers" rows="2" style="width:100%" autocomplete="off" spellcheck="false"></textarea>
          </label>
          <label data-g="body" style="display:flex;flex-direction:column;gap:2px;font-size:12px">
            <span class="muted">Body (optional, keep *** to preserve)</span>
            <textarea data-f="body" rows="2" style="width:100%" autocomplete="off" spellcheck="false"></textarea>
          </label>`;
        box.querySelector('[data-f="urls"]').value = turnServerURLs(ts).join('\n');
        box.querySelector('[data-f="credential_url"]').value = ts.credential_url || '';
        box.querySelector('[data-f="username"]').value = ts.username || '';
        box.querySelector('[data-f="credential"]').value = ts.credential || '';
        box.querySelector('[data-f="ttl_seconds"]').value = ts.ttl_seconds > 0 ? String(ts.ttl_seconds) : '';
        box.querySelector('[data-f="headers"]').value = hdrLines;
        box.querySelector('[data-f="body"]').value = ts.body || '';

        const typeSel = box.querySelector('[data-f="credential_type"]');
        const syncVis = () => {
          const typ = typeSel.value;
          const isHTTP = typ === 'http';
          const isHMAC = typ === 'hmac';
          box.querySelector('[data-g="credential_url"]').style.display = isHTTP ? 'flex' : 'none';
          box.querySelector('[data-g="http_opts"]').style.display = isHTTP ? 'flex' : 'none';
          box.querySelector('[data-g="headers"]').style.display = isHTTP ? 'flex' : 'none';
          box.querySelector('[data-g="body"]').style.display = isHTTP ? 'flex' : 'none';
          box.querySelector('[data-g="username"]').style.display = isHTTP ? 'none' : 'flex';
          box.querySelector('[data-g="ttl"]').style.display = isHMAC ? 'flex' : 'none';
        };
        typeSel.onchange = syncVis;
        syncVis();
        box.querySelector('[data-rm]').onclick = () => box.remove();
        cards.appendChild(box);
      }

      for (const ts of (Array.isArray(initialList) ? initialList : [])) {
        addCard(ts);
      }
      const addBtn = document.createElement('button');
      addBtn.type = 'button';
      addBtn.className = 'btn btn-secondary btn-xs';
      addBtn.style.alignSelf = 'flex-start';
      addBtn.textContent = '+ TURN';
      addBtn.onclick = () => addCard({ credential_type: 'hmac' });
      wrap.appendChild(addBtn);

      wrap.readValue = () => {
        const list = [];
        for (const box of cards.children) {
          const typ = box.querySelector('[data-f="credential_type"]').value;
          const urls = box.querySelector('[data-f="urls"]').value
            .split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
          const item = { credential_type: typ };
          if (urls.length === 1) item.url = urls[0];
          else if (urls.length > 1) item.urls = urls;
          if (typ === 'http') {
            const curl = box.querySelector('[data-f="credential_url"]').value.trim();
            if (curl) item.credential_url = curl;
            const meth = box.querySelector('[data-f="method"]').value;
            if (meth) item.method = meth;
            if (box.querySelector('[data-f="sign_aid"]').checked) item.sign_aid = true;
            const hdrRaw = box.querySelector('[data-f="headers"]').value.split(/\r?\n/);
            const hdrs = {};
            for (const line of hdrRaw) {
              const idx = line.indexOf(':');
              if (idx > 0) {
                const hk = line.slice(0, idx).trim();
                const hv = line.slice(idx + 1).trim();
                if (hk) hdrs[hk] = hv;
              }
            }
            if (Object.keys(hdrs).length > 0) item.headers = hdrs;
            const bval = box.querySelector('[data-f="body"]').value;
            if (bval) item.body = bval;
          } else {
            const uval = box.querySelector('[data-f="username"]').value.trim();
            if (uval) item.username = uval;
            if (typ === 'hmac') {
              const ttl = parseInt(box.querySelector('[data-f="ttl_seconds"]').value.trim(), 10);
              if (!Number.isNaN(ttl) && ttl > 0) item.ttl_seconds = ttl;
            }
          }
          const cval = box.querySelector('[data-f="credential"]').value.trim();
          if (cval) item.credential = cval;
          list.push(item);
        }
        return list;
      };
      return wrap;
    }

    for (const k of props) {
      const row = document.createElement('div');
      row.className = 'cfg-row';
      const keyEl = document.createElement('div');
      keyEl.className = 'cfg-row-k';
      keyEl.textContent = k;
      if (RESTART_FIELDS.has(k)) {
        const sp = document.createElement('span');
        sp.className = 'restart-badge';
        sp.textContent = t('node.config.restart_needed');
        sp.title = t('node.config.restart_tooltip');
        keyEl.appendChild(sp);
      }
      const valEl = document.createElement('div');
      valEl.className = 'cfg-row-v';
      const v = cfg[k];
      const ps = propSchemas[k] || {};
      let inp;
      if (k === 'turn_servers') {
        inp = createTurnEditor(v);
      } else if (k === 'bootstrap') {
        inp = document.createElement('textarea');
        inp.rows = 2;
        inp.style.width = '100%';
        inp.value = Array.isArray(v) ? v.join('\n') : '';
      } else if (Array.isArray(ps.enum)) {
        inp = document.createElement('select');
        inp.style.width = '100%';
        const cur = v || CFG_DEFAULTS[k] || ps.enum[0];
        for (const optVal of ps.enum) {
          const opt = document.createElement('option');
          opt.value = optVal;
          opt.textContent = optVal;
          if (optVal === cur) opt.selected = true;
          inp.appendChild(opt);
        }
      } else if (ps.type === 'boolean' || typeof v === 'boolean') {
        inp = document.createElement('input');
        inp.type = 'checkbox';
        inp.checked = !!v;
      } else {
        inp = document.createElement('input');
        inp.type = 'text';
        inp.style.width = '100%';
        inp.value = v === '***' ? '' : v != null ? String(v) : '';
      }
      inp.dataset.key = k;
      valEl.appendChild(inp);
      row.appendChild(keyEl);
      row.appendChild(valEl);
      form.appendChild(row);
      inputs[k] = inp;
    }
    cfgActs.querySelector('#cfgCx').onclick = () => {
      editing = false;
      renderCfg();
    };
    cfgActs.querySelector('#cfgSv').onclick = async (ev) => {
      const b = ev.currentTarget;
      setLoading(b, true);
      const patch = {};
      for (const k of props) {
        const inp = inputs[k];
        const orig = cfg[k];
        const ps = propSchemas[k] || {};
        if (k === 'turn_servers') {
          const next = inp.readValue();
          if (JSON.stringify(normalizeTurnListForCompare(next)) !== JSON.stringify(normalizeTurnListForCompare(orig))) {
            patch[k] = next;
          }
        } else if (k === 'bootstrap') {
          const lines = inp.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
          if (JSON.stringify(lines) !== JSON.stringify(orig || [])) patch[k] = lines;
        } else if (Array.isArray(ps.enum)) {
          const curOrig = orig || CFG_DEFAULTS[k] || ps.enum[0];
          if (inp.value !== curOrig) patch[k] = inp.value;
        } else if (ps.type === 'boolean' || typeof orig === 'boolean') {
          if (inp.checked !== Boolean(orig)) patch[k] = inp.checked;
        } else {
          const s = inp.value.trim();
          if (k === 'min_observed_peers') {
            const n = parseInt(s, 10);
            if (!Number.isNaN(n) && n !== orig) patch[k] = n;
          } else if (s !== String(orig === '***' ? '' : orig ?? '')) {
            patch[k] = s;
          }
        }
      }
      try {
        const out = await api('/config', { method: 'PATCH', body: JSON.stringify(patch) });
        if (out.restart_required?.length) {
          toast(t('node.config.restart_notice', { fields: out.restart_required.join(', ') }), 'warn', 6000);
        } else toast('ok', 'ok');
        const cf = await api('/config');
        cfg = cf;
        editing = false;
        renderCfg();
      } catch (e) {
        toast(t('common.error', { msg: e.message }), 'err');
      } finally {
        setLoading(b, false);
      }
    };
  }

  renderCfg();

  // ── Token card (restored at bottom below Configuration) ────────────────────
  const tok = document.createElement('div');
  tok.className = 'card';
  root.appendChild(tok);
  renderTokenCard();

  function genToken() {
    const arr = new Uint8Array(32);
    crypto.getRandomValues(arr);
    return btoa(String.fromCharCode(...arr)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  }

  function renderTokenCard() {
    const active = getToken();
    const remembered = vaultHasStored();

    if (active) {
      // ── Has token: display/edit mode ──
      const short = active.length > 16
        ? active.slice(0, 6) + '…' + active.slice(-4)
        : active;
      const hasPw = vaultIsLocked() || shadowHas();
      tok.innerHTML = `
        <div class="card-h">${esc(t('node.token.label'))}</div>
        <div class="card-b" id="tokDisplay" style="display:flex;gap:.5rem;align-items:center;flex-wrap:wrap">
          <code class="mono" style="flex:1;min-width:8rem;background:var(--surface2,#f5f5f5);padding:.2rem .5rem;border-radius:4px">${esc(short)}</code>
          <button type="button" class="btn btn-ghost btn-sm" id="tokCopy">${esc(t('common.copy'))}</button>
          <button type="button" class="btn btn-secondary btn-sm" id="tokEdit">${esc(t('common.edit'))}</button>
        </div>
        <div class="card-b" id="tokEditArea" style="display:none;flex-direction:column;gap:.5rem">
          <div style="display:flex;gap:.5rem;flex-wrap:wrap">
            <input type="text" id="tokInput" style="flex:1;min-width:12rem;font-family:monospace" autocomplete="off" spellcheck="false" />
            <button type="button" class="btn btn-ghost btn-sm" id="tokGen">${esc(t('node.token.generate'))}</button>
          </div>
          ${hasPw
            ? `<input type="password" id="tokPw" placeholder="${esc(t('node.token.pw_verify_ph'))}" autocomplete="current-password" style="max-width:20rem" />`
            : `<label style="display:flex;align-items:center;gap:.5rem;cursor:pointer">
                 <input type="checkbox" id="tokRemember" ${remembered ? 'checked' : ''} />
                 <span style="font-size:.85rem">${esc(t('node.token.remember'))}</span>
               </label>
               <p id="tokPwHint" class="muted" style="font-size:.8rem;margin:-.25rem 0 0 1.5rem">${esc(t('node.token.pw_hint'))}</p>`
          }
          <div style="display:flex;gap:.5rem">
            <button type="button" class="btn btn-primary btn-sm" id="tokSave">${esc(t('common.save'))}</button>
            <button type="button" class="btn btn-ghost btn-sm" id="tokCancel">${esc(t('common.cancel'))}</button>
          </div>
        </div>`;

      tok.querySelector('#tokCopy').onclick = () => {
        navigator.clipboard.writeText(active).then(() => toast(t('common.copied'), 'ok', 1200));
      };
      tok.querySelector('#tokEdit').onclick = () => {
        tok.querySelector('#tokInput').value = active;
        tok.querySelector('#tokDisplay').style.display = 'none';
        tok.querySelector('#tokEditArea').style.display = 'flex';
        tok.querySelector('#tokInput').focus();
      };
      tok.querySelector('#tokCancel').onclick = () => {
        tok.querySelector('#tokDisplay').style.display = 'flex';
        tok.querySelector('#tokEditArea').style.display = 'none';
      };
      tok.querySelector('#tokGen').onclick = () => {
        tok.querySelector('#tokInput').value = genToken();
      };
      tok.querySelector('#tokSave').onclick = async () => {
        const v   = tok.querySelector('#tokInput').value.trim();
        const isDelete = v === '';
        if (!confirm(t(isDelete ? 'node.token.delete_confirm' : 'node.token.overwrite_confirm'))) return;
        const btn = tok.querySelector('#tokSave');
        setLoading(btn, true);
        try {
          if (hasPw) {
            const pw = tok.querySelector('#tokPw')?.value ?? '';
            // Verify password against vault (if locked) or shadow.
            if (vaultIsLocked()) {
              try { await vaultUnlock(pw); } catch { toast(t('node.token.vault_wrong_pw'), 'err'); return; }
            } else {
              if (!await shadowVerify(pw)) { toast(t('node.token.vault_wrong_pw'), 'err'); return; }
            }
            await api('/config', { method: 'PATCH', body: JSON.stringify({ api_token: v }) });
            setToken(v);
            if (isDelete) {
              vaultClear();
              await shadowSave(pw); // keep Web UI protected even without a token
            } else {
              await vaultSave(v, pw); // upgrade/maintain vault encryption
              shadowClear();
            }
          } else {
            await api('/config', { method: 'PATCH', body: JSON.stringify({ api_token: v }) });
            setToken(v);
            if (isDelete) {
              vaultClear();
            } else if (tok.querySelector('#tokRemember')?.checked) {
              await vaultSave(v, '');
            } else {
              vaultClear();
            }
          }
          renderTokenCard();
          toast(isDelete ? t('node.token.deleted') : t('node.token.saved'), 'ok');
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(btn, false);
        }
      };

    } else {
      // ── No token: open access ──
      const hasPw = shadowHas();
      tok.innerHTML = `
        <div class="card-h">${esc(t('node.token.label'))}</div>
        <div class="card-b">
          <p class="muted" style="margin:0 0 .75rem">${esc(t('node.token.none_hint'))}</p>
          <div style="display:flex;gap:.5rem;flex-wrap:wrap">
            <input type="text" id="tokInput" style="flex:1;min-width:12rem;font-family:monospace" placeholder="${esc(t('node.token.paste_ph'))}" autocomplete="off" spellcheck="false" />
            <button type="button" class="btn btn-ghost btn-sm" id="tokGen">${esc(t('node.token.generate'))}</button>
          </div>
          ${hasPw
            ? `<input type="password" id="tokPw" placeholder="${esc(t('node.token.pw_verify_ph'))}" autocomplete="current-password" style="max-width:20rem;margin-top:.4rem" />`
            : ''}
          <div style="margin-top:.5rem;display:flex;gap:.5rem;flex-wrap:wrap;align-items:center">
            <button type="button" class="btn btn-primary btn-sm" id="tokApply">${esc(t('node.token.apply'))}</button>
            ${!hasPw ? `<label style="display:flex;align-items:center;gap:.4rem;cursor:pointer">
              <input type="checkbox" id="tokRemember" />
              <span style="font-size:.85rem">${esc(t('node.token.remember'))}</span>
            </label>` : ''}
          </div>
        </div>`;

      tok.querySelector('#tokGen').onclick = () => {
        tok.querySelector('#tokInput').value = genToken();
      };
      tok.querySelector('#tokApply').onclick = async () => {
        const v = tok.querySelector('#tokInput').value.trim();
        if (!v) return;
        const btn = tok.querySelector('#tokApply');
        setLoading(btn, true);
        try {
          if (hasPw) {
            const pw = tok.querySelector('#tokPw')?.value ?? '';
            if (!await shadowVerify(pw)) { toast(t('node.token.vault_wrong_pw'), 'err'); return; }
            await api('/config', { method: 'PATCH', body: JSON.stringify({ api_token: v }) });
            setToken(v);
            await vaultSave(v, pw); // promote shadow → vault, keep password
            shadowClear();
          } else {
            await api('/config', { method: 'PATCH', body: JSON.stringify({ api_token: v }) });
            setToken(v);
            if (tok.querySelector('#tokRemember')?.checked) {
              await vaultSave(v, '');
            }
          }
          renderTokenCard();
          toast(t('node.token.saved'), 'ok');
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(btn, false);
        }
      };
    }
  }

  const dbg = document.createElement('div');
  dbg.className = 'muted';
  dbg.style.cssText = 'margin-top:1rem;font-size:.8rem';
  dbg.innerHTML = `${esc(t('node.debug.title'))}:
    <a href="/debug/routing" target="_blank" rel="noopener">${esc(t('node.debug.routing'))}</a> ·
    <a href="/debug/store" target="_blank" rel="noopener">${esc(t('node.debug.store'))}</a> ·
    <a href="/debug/stats" target="_blank" rel="noopener">${esc(t('node.debug.connections'))}</a>`;
  root.appendChild(dbg);
}
