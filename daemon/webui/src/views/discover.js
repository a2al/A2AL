import {
  esc,
  shortAid,
  aidExpandHTML,
  toggleAidExpand,
  setLoading,
  base64ToUtf8,
  labelAid,
  isAccessDenied,
  isNoInbound,
  isInboundUnreachable,
  isLinkReachableConnectError,
} from '../util.js';
import {
  resolveDisplayName,
  displayNameOf,
  editableLocalRemarkOf,
  setLocalRemark,
  seedOwnAgents,
  seedPublicProfile,
} from '../identity-names.js';
import { loadFavs, addFav, removeFav, isFaved } from './favorites.js';
import { QR_ICON_SVG, openQrModal } from '../qr.js';

const NAT_TYPE_KEYS = {
  0: 'node.nat.unknown',
  1: 'node.nat.full_cone',
  2: 'node.nat.restricted',
  3: 'node.nat.port_restricted',
  4: 'node.nat.symmetric',
};
function natLabel(t, n) {
  if (n == null) return '—';
  return t(NAT_TYPE_KEYS[n] ?? 'node.nat.unknown');
}

function accessRetryHTML(t, requesterAid) {
  const hint = t('connect.access_denied_hint', { aid: '\u0001' }).split('\u0001').map(esc).join(aidExpandHTML(requesterAid));
  return `<p style="color:var(--error);margin:0">${esc(t('connect.access_denied'))}</p><p class="muted" style="margin:.2rem 0 0;font-size:.83rem">${hint}</p>
      <div class="acl-join-retry">
        <input type="password" data-join-secret autocomplete="off" placeholder="${esc(t('discover.access_token'))}" />
        <button type="button" class="btn btn-secondary btn-sm" data-join-retry>${esc(t('discover.access_retry'))}</button>
      </div>`;
}

function isPortInUse(e) {
  return e && e.status === 409 && e.message === 'port_in_use';
}

function actionFailHTML(e, t, requesterAid, opts) {
  if (isPortInUse(e)) {
    return `<p style="color:var(--error);margin:0">${esc(t('discover.tunnel.port_in_use', { port: opts && opts.port }))}</p>
      <button type="button" class="btn btn-secondary btn-sm" data-port-random style="margin-top:.35rem">${esc(t('discover.tunnel.port_use_random'))}</button>`;
  }
  if (isAccessDenied(e)) {
    return accessRetryHTML(t, requesterAid);
  }
  if (isNoInbound(e)) {
    return `<p style="color:var(--error);margin:0">${esc(t('connect.no_inbound'))}</p><p class="muted" style="margin:.2rem 0 0;font-size:.83rem">${esc(t('connect.no_inbound_hint'))}</p>`;
  }
  if (isInboundUnreachable(e)) {
    return `<p style="color:var(--error);margin:0">${esc(t('connect.inbound_unreachable'))}</p><p class="muted" style="margin:.2rem 0 0;font-size:.83rem">${esc(t('connect.inbound_unreachable_hint'))}</p>`;
  }
  if (e.status === 402) {
    return `<p style="color:var(--error);margin:0">${esc(t('connect.relay_quota_exceeded'))}</p><p class="muted" style="margin:.2rem 0 0;font-size:.83rem">${esc(t('connect.relay_quota_exceeded_hint'))}</p>`;
  }
  const is412 = e.status === 412;
  return `<p style="color:var(--error);margin:0">${esc(is412 ? t('connect.no_direct_path') : t('connect.peer_offline'))}</p><p class="muted" style="margin:.2rem 0 0;font-size:.83rem">${esc(is412 ? t('connect.relay_required_hint') : t('connect.unreachable_hint'))}</p>`;
}

function bindAccessRetry(root, e, onRetry) {
  if (!isAccessDenied(e)) return;
  const btn = root.querySelector('[data-join-retry]');
  const inp = root.querySelector('[data-join-secret]');
  if (!btn) return;
  btn.onclick = () => onRetry((inp?.value || '').trim());
  inp?.focus();
}

function utf8ToBase64(s) {
  const bytes = new TextEncoder().encode(s);
  let bin = '';
  bytes.forEach((b) => { bin += String.fromCharCode(b); });
  return btoa(bin);
}

function fmtShortDT(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const mo = String(d.getMonth() + 1).padStart(2, '0');
  const dy = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${mo}-${dy} ${hh}:${mm}`;
}

function parseCard(j) {
  if (!j || typeof j !== 'object') return null;
  const name = j.name || j.title || j.serverInfo?.name || '';
  const version = j.version || j.apiVersion || j.serverInfo?.version || '';
  let tools = [];
  if (Array.isArray(j.tools)) {
    tools = j.tools.map((x) => (typeof x === 'string' ? x : x.name || x.id || '')).filter(Boolean);
  } else if (j.tools && typeof j.tools === 'object') {
    tools = Object.keys(j.tools);
  }
  let caps = '';
  if (j.capabilities && typeof j.capabilities === 'object') {
    caps = Object.entries(j.capabilities).map(([k, v]) => `${k}: ${v}`).join(', ');
  }
  const url = j.url || j.serverUrl || j.mcpEndpoint || '';
  return { name, version, caps, tools, url, raw: j };
}

async function fetchAgentCard(api, aid) {
  const paths = ['/.well-known/agent.json', '/.well-known/mcp.json'];
  for (const path of paths) {
    try {
      const r = await api(`/fetch/${encodeURIComponent(aid)}`, {
        method: 'POST',
        body: JSON.stringify({ path }),
      });
      if (r.status >= 200 && r.status < 300) {
        const j = JSON.parse(base64ToUtf8(r.body));
        return { json: j, path };
      }
    } catch (_) {}
  }
  return null;
}

const QUICK = ['lang', 'gen', 'sense', 'data', 'reason', 'code', 'tool'];
const SVC_CARD_STYLE = 'margin-bottom:.4rem;padding:.55rem .7rem;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm)';

function svcCardHtml(svc) {
  const topic  = svc.topic || svc.Topic || svc.service || '';
  const protos = (svc.protocols || []).map((p) => `<span class="k-tag mono">${esc(p)}</span>`).join('');
  const tags   = (svc.tags || []).map((x) => `<span style="font-size:.77rem;color:var(--muted)">#${esc(x)}</span>`).join(' ');
  return `
    <div style="display:flex;flex-wrap:wrap;gap:5px;align-items:center;margin-bottom:${svc.name || svc.brief || tags ? '.2rem' : '0'}">
      <span class="svc-name">${esc(topic)}</span>${protos}
    </div>
    ${svc.name  ? `<div style="font-size:.86rem;font-weight:600;color:var(--text)">${esc(svc.name)}</div>` : ''}
    ${tags       ? `<div style="margin-top:.12rem">${tags}</div>` : ''}
    ${svc.brief  ? `<div class="muted" style="font-size:.82rem;line-height:1.45;margin-top:.14rem">${esc(svc.brief)}</div>` : ''}`;
}

function metaSummary(meta) {
  if (!meta || typeof meta !== 'object') return '';
  const parts = Object.entries(meta).slice(0, 6).map(([k, v]) => {
    let val = v && typeof v === 'object' ? JSON.stringify(v) : String(v);
    if (val.length > 40) val = val.slice(0, 40) + '\u2026';
    return `${esc(k)}: ${esc(val)}`;
  });
  return parts.join(' &middot; ');
}

export async function renderDiscover(mount, ctx) {
  const { t, api, toast, copyText, isStale } = ctx;
  let agents = [];
  let nodeAid = '';
  try {
    const r = await api('/agents');
    agents = r.agents || [];
    seedOwnAgents(agents);
  } catch (_) {}
  try {
    const st = await api('/status');
    nodeAid = st.node_aid || '';
  } catch (_) {}

  const agentOpts = agents.length === 0
    ? `<option value="">${esc(t('discover.myagent.empty'))}</option>`
    : `<option value="">${esc(t('discover.myagent.pick'))}</option>${agents.map((a) =>
        `<option value="${esc(a.aid)}">${esc(labelAid(a.aid))}</option>`).join('')}`;

  function buildMsgFormHTML() {
    if (agents.length === 0) {
      return `<p class="muted" style="margin:0;font-size:.86rem">${esc(t('discover.msg.need_agent'))}</p>`;
    }
    return `<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end">
      <div style="flex:0 0 auto">
        <label style="display:block;font-size:.77rem;color:var(--muted);margin-bottom:3px">${esc(t('discover.msg.from'))}</label>
        <select data-msg-from>${agents.map((a) => `<option value="${esc(a.aid)}">${esc(labelAid(a.aid))}</option>`).join('')}</select>
      </div>
      <div style="flex:1;min-width:10rem">
        <label style="display:block;font-size:.77rem;color:var(--muted);margin-bottom:3px">${esc(t('discover.msg.body'))}</label>
        <input type="text" data-msg-txt style="width:100%" />
      </div>
      <button type="button" class="btn btn-primary btn-sm" data-msg-go>${esc(t('discover.msg.submit'))}</button>
    </div>`;
  }

  const LBL = 'display:block;font-size:.77rem;color:var(--muted);margin-bottom:3px';

  const wrap = document.createElement('div');
  wrap.innerHTML = `
    <div class="discover-tabs" role="tablist">
      <button type="button" class="active" data-tab="aid">${esc(t('discover.tab.aid'))}</button>
      <button type="button" data-tab="svc">${esc(t('discover.tab.service'))}</button>
      <button type="button" data-tab="fav">${esc(t('discover.tab.favorites'))}</button>
    </div>

    <!-- Tab: AID query -->
    <div id="tabAid" class="discover-tab-panel">
      <div class="discover-search-card">
        <div class="discover-search">
          <input type="text" id="dAid" placeholder="${esc(t('discover.aid.placeholder'))}" class="mono" />
          <div class="discover-search-aid-ctrls">
            <select id="dMyAg">${agentOpts}</select>
            <button type="button" class="btn btn-primary" id="dQuery">${esc(t('discover.query'))}</button>
          </div>
        </div>
        <p class="muted aid-err hidden" id="dAidErr"></p>
      </div>
    </div>

    <!-- Tab: service search -->
    <div id="tabSvc" class="discover-tab-panel hidden">
      <div class="discover-search-card">
        <p class="muted" style="margin:0 0 10px">${esc(t('discover.subtitle'))}</p>
        <div class="discover-search" style="margin-bottom:10px">
          <input type="text" id="dq" placeholder="${esc(t('discover.placeholder'))}" />
          <button type="button" class="btn btn-primary" id="ds">${esc(t('discover.search'))}</button>
        </div>
        <div class="cat-btns" id="dqCat"></div>
      </div>
      <div id="dSvcOut"></div>
    </div>

    <!-- Tab: favorites -->
    <div id="tabFav" class="discover-tab-panel hidden">
      <div class="card">
        <div class="fav-toolbar" style="display:flex;justify-content:space-between;align-items:center;padding:10px 14px;background:var(--surface-2);border-bottom:1px solid var(--border-soft);flex-wrap:wrap">
          <button type="button" class="btn btn-secondary btn-sm" id="dFavAddToggle">+ ${esc(t('discover.fav.add_btn'))}</button>
          <div>
            <span class="muted" style="font-size:.79rem;margin-right:4px">${esc(t('discover.fav.sort'))}:</span>
            <button type="button" class="btn btn-secondary btn-xs" data-fav-sort="alias" id="dFavSortAlias">${esc(t('discover.fav.sort.alias'))}</button>
            <button type="button" class="btn btn-secondary btn-xs" data-fav-sort="skill" id="dFavSortSkill">${esc(t('discover.fav.sort.skill'))}</button>
            <button type="button" class="btn btn-soft btn-xs active" data-fav-sort="addedAt" id="dFavSortTime">${esc(t('discover.fav.sort.time'))} ↓</button>
          </div>
        </div>
        <div id="dFavAddForm" class="fav-add-form" style="display:none;border-bottom:1px solid var(--border-soft);padding:12px 14px">
          <div class="fav-add-grid">
            <div class="field form-grid-wide" style="margin-bottom:0">
              <label style="${LBL}">AID <span class="muted" style="font-size:.73rem">(${esc(t('common.required'))})</span></label>
              <input type="text" id="dFavAid" placeholder="${esc(t('discover.fav.aid_ph'))}" class="mono" style="width:100%" />
            </div>
            <div class="field" style="margin-bottom:0">
              <label style="${LBL}">${esc(t('agent.remark.label'))} <span class="muted" style="font-size:.73rem">(${esc(t('common.optional'))})</span></label>
              <input type="text" id="dFavAlias" maxlength="48" placeholder="${esc(t('agent.remark.placeholder'))}" style="width:100%" />
              <div class="hint">${esc(t('agent.remark.hint'))}</div>
            </div>
            <div class="field" style="margin-bottom:0">
              <label style="${LBL}">${esc(t('discover.fav.skill_lbl'))} <span class="muted" style="font-size:.73rem">(${esc(t('common.optional'))})</span></label>
              <input type="text" id="dFavSkill" style="width:100%" />
            </div>
            <div class="field" style="margin-bottom:0">
              <label style="${LBL}">${esc(t('discover.fav.protocols_lbl'))} <span class="muted" style="font-size:.73rem">(${esc(t('common.optional'))})</span></label>
              <input type="text" id="dFavProtos" placeholder="http, mcp" style="width:100%" />
            </div>
            <div class="fav-add-actions form-grid-wide">
              <button type="button" class="btn btn-secondary btn-sm" id="dFavFetch">${esc(t('discover.fav.fetch'))}</button>
              <button type="button" class="btn btn-primary btn-sm" id="dFavAdd">${esc(t('discover.fav.add'))}</button>
            </div>
          </div>
        </div>
        <div id="dFavList"></div>
      </div>
    </div>

    <div id="dOp" class="card hidden"></div>`;

  if (isStale?.()) return;
  mount.appendChild(wrap);

  /* ── Outer refs ────────────────────────────────────────── */
  const tabAid      = wrap.querySelector('#tabAid');
  const tabSvc      = wrap.querySelector('#tabSvc');
  const tabFavEl    = wrap.querySelector('#tabFav');
  const aidInput    = wrap.querySelector('#dAid');
  const myAg        = wrap.querySelector('#dMyAg');
  const opArea      = wrap.querySelector('#dOp');
  const aidErr      = wrap.querySelector('#dAidErr');
  const svcOut      = wrap.querySelector('#dSvcOut');
  const q           = wrap.querySelector('#dq');
  const cat         = wrap.querySelector('#dqCat');

  const favTunnels  = new Map();
  let mainQueryAid  = '';
  let inlineDetailCtrl = null;
  let svcExpandedCard  = null;

  wrap.addEventListener('click', (ev) => {
    const el = ev.target.closest('.aid-expand');
    if (el) toggleAidExpand(el);
  });

  let favSortBy  = 'addedAt';
  let favSortAsc = false;

  /* ── Category quick-fill ───────────────────────────────── */
  for (const c of QUICK) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = c + '.';
    b.onclick = () => {
      q.value = (q.value || '').trim() ? `${c}.${q.value.replace(/^\w+\./, '')}` : `${c}.`;
      q.focus();
    };
    cat.appendChild(b);
  }

  /* ── Tunnel port helpers ───────────────────────────────── */
  const TUNNEL_PORT_KEY = 'a2al.tunnelLocalPort';

  function aidKey(aid) {
    return String(aid || '').toLowerCase();
  }

  function loadPortMap() {
    try {
      const raw = localStorage.getItem(TUNNEL_PORT_KEY);
      if (!raw || raw[0] !== '{') {
        if (raw) localStorage.removeItem(TUNNEL_PORT_KEY);
        return {};
      }
      const obj = JSON.parse(raw);
      return obj && typeof obj === 'object' ? obj : {};
    } catch (_) {
      return {};
    }
  }

  function savedTunnelPort(remoteAid) {
    const n = Number(loadPortMap()[aidKey(remoteAid)]);
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 0;
  }

  function setSavedTunnelPort(remoteAid, port) {
    const m = loadPortMap();
    const k = aidKey(remoteAid);
    if (!port) delete m[k];
    else m[k] = port;
    if (Object.keys(m).length === 0) localStorage.removeItem(TUNNEL_PORT_KEY);
    else localStorage.setItem(TUNNEL_PORT_KEY, JSON.stringify(m));
  }

  function listenPortOf(listen) {
    const i = String(listen || '').lastIndexOf(':');
    if (i < 0) return 0;
    const n = Number(listen.slice(i + 1));
    return Number.isInteger(n) ? n : 0;
  }

  function tunnelPortControls(btnClass, remoteAid) {
    const saved = savedTunnelPort(remoteAid);
    const label = saved ? t('discover.tunnel.port_edit') : t('discover.tunnel.port_modify');
    return `<input type="text" inputmode="numeric" data-tunnel-port class="${saved ? '' : 'hidden'}" placeholder="${esc(t('discover.tunnel.port_ph'))}" value="${saved ? esc(String(saved)) : ''}" disabled style="width:6.5rem;height:30px;min-height:30px" />
      <button type="button" class="btn btn-secondary ${btnClass}" data-tunnel-port-btn>${esc(label)}</button>`;
  }

  function bindTunnelPortEditor(root, remoteAid) {
    const input = root.querySelector('[data-tunnel-port]');
    const btn = root.querySelector('[data-tunnel-port-btn]');
    if (!input || !btn) return;
    let editing = false;
    const showIdle = () => {
      editing = false;
      const saved = savedTunnelPort(remoteAid);
      input.disabled = true;
      if (!saved) {
        input.value = '';
        input.classList.add('hidden');
        btn.textContent = t('discover.tunnel.port_modify');
        return;
      }
      input.value = String(saved);
      input.classList.remove('hidden');
      btn.textContent = t('discover.tunnel.port_edit');
    };
    btn.onclick = () => {
      if (!editing) {
        editing = true;
        input.classList.remove('hidden');
        input.disabled = false;
        btn.textContent = t('discover.tunnel.port_save');
        input.focus();
        return;
      }
      const raw = input.value.trim();
      if (raw === '') {
        setSavedTunnelPort(remoteAid, 0);
        toast(t('discover.tunnel.port_cleared'), 'ok');
        showIdle();
        return;
      }
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        toast(t('discover.tunnel.port_invalid'), 'warn');
        return;
      }
      setSavedTunnelPort(remoteAid, n);
      toast(t('discover.tunnel.port_saved'), 'ok');
      showIdle();
    };
  }

  function bindPortRandom(root, remoteAid, retry) {
    const btn = root.querySelector('[data-port-random]');
    if (!btn) return;
    btn.onclick = () => {
      setSavedTunnelPort(remoteAid, 0);
      retry();
    };
  }

  async function findOrOpenTunnel(remoteAid, token) {
    let port = savedTunnelPort(remoteAid);
    if (!port) {
      try {
        const aidNorm = remoteAid.toLowerCase();
        const { tunnels = [] } = await api('/tunnel');
        const existing = tunnels.find((t) => (t.remote_aid || '').toLowerCase() === aidNorm);
        const n = listenPortOf(existing && existing.listen);
        if (n) port = n;
      } catch (_) {}
    }
    const body = {};
    if (token) body.access_token = token;
    if (port) body.local_port = port;
    try {
      return await api(`/tunnel/${encodeURIComponent(remoteAid)}`, { method: 'POST', body: JSON.stringify(body) });
    } catch (e) {
      if (port) e.localPort = port;
      throw e;
    }
  }

  /** Priority-weighted Tunnel Box HTML shared between AID detail & Favorites */
  function buildTunnelCardHTML(tr, remoteAid, btnCls = 'btn-sm') {
    const relayBadge = tr.is_relayed ? `<span class="k-mode md-warn">⚡ ${esc(t('tunnel.relayed'))}</span>` : '';
    return `
      <div class="tunnel-box">
        <div class="tunnel-status-row">
          <span class="k-state st-ok"><span class="st-dot"></span>${esc(t('discover.tunnel.ok'))}</span>
          ${relayBadge}
        </div>
        <div class="tunnel-main-row">
          <div class="tunnel-focus-left">
            <code class="mono tunnel-addr-pill">${esc(tr.listen)}</code>
            <button type="button" class="btn btn-secondary ${btnCls}" data-tcp>⧉ ${esc(t('common.copy'))}</button>
            ${tunnelPortControls(btnCls, remoteAid)}
          </div>
          <div class="tunnel-kill-btns">
            <button type="button" class="btn btn-secondary ${btnCls}" data-tclose>${esc(t('discover.tunnel.close'))}</button>
            <button type="button" class="btn btn-danger ${btnCls}" data-treset>${esc(t('discover.tunnel.reset'))}</button>
          </div>
        </div>
        <div class="tunnel-foot-row">
          <div class="tunnel-open-right">
            <button type="button" class="btn btn-soft ${btnCls}" data-topen>${esc(t('discover.tunnel.open'))}</button>
            ${tr.https_url ? `<button type="button" class="btn btn-secondary ${btnCls}" data-topen-https>${esc(t('discover.tunnel.open_https'))}</button>` : ''}
          </div>
          ${tr.https_url ? `<span class="tunnel-cert-note">${esc(t('discover.tunnel.open_hint'))}</span>` : ''}
        </div>
      </div>`;
  }

  function wireTunnelCardHandlers(container, tr, remoteAid, onClose, onResetOk) {
    container.querySelector('[data-tcp]').onclick = () => copyText(tr.listen);
    bindTunnelPortEditor(container, remoteAid);
    container.querySelector('[data-topen]').onclick = () => window.open('http://' + tr.listen, '_blank', 'noopener');
    const httpsBtn = container.querySelector('[data-topen-https]');
    if (httpsBtn && tr.https_url) httpsBtn.onclick = () => window.open(tr.https_url, '_blank', 'noopener');
    container.querySelector('[data-tclose]').onclick = async () => {
      try { await api(`/tunnel/${encodeURIComponent(tr.id)}`, { method: 'DELETE' }); } catch (_) {}
      onClose();
    };
    container.querySelector('[data-treset]').onclick = async () => {
      try {
        await api(`/tunnel/${encodeURIComponent(tr.id)}/reset`, { method: 'POST', body: '{}' });
        onResetOk();
      } catch (e) {
        toast(t('common.error', { msg: e.message }), 'err');
      }
    };
  }

  function fmtEndpointsLines(ep) {
    if (ep == null) return '<div>—</div>';
    const items = Array.isArray(ep)
      ? ep.map((x) => String(x).trim()).filter(Boolean)
      : String(ep).split(',').map((x) => x.trim()).filter(Boolean);
    if (!items.length) return '<div>—</div>';
    return items.map((x) => `<div>${esc(x)}</div>`).join('');
  }

  /* ── Shared Target AID Detail Component (Used by AID Query AND inline in Service Search) ── */
  function createAidDetailController(container, { inline = false } = {}) {
    container.innerHTML = `
      ${inline ? `
        <div class="result-inline-status">
          <span style="font-size:.77rem;font-weight:700;color:var(--muted)">${esc(t('discover.result.node_status'))}</span>
          <div data-role="status-badge" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap"></div>
        </div>
        <div data-role="target-profile" class="hidden" style="padding:10px 16px;background:var(--surface-2);border-top:1px solid var(--border-soft)"></div>
      ` : `
        <div class="disc-id-head">
          <div class="disc-id-row1">
            <div class="disc-id-left">
              <span class="meta-label" style="font-size:.76rem;text-transform:uppercase;letter-spacing:.04em">${esc(t('discover.target'))}</span>
              <span class="disc-id-alias hidden" data-role="alias"></span>
              <button type="button" class="btn btn-secondary btn-xs" data-role="star"></button>
            </div>
            <div data-role="status-badge" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end"></div>
          </div>
          <div class="disc-id-aidrow">
            <div class="disc-id-aidleft">
              <code class="mono disc-id-aid" data-role="aid"></code>
              <button type="button" class="btn btn-ghost btn-xs" data-role="cp" title="${esc(t('common.copy'))}">\u29c9</button>
              <button type="button" class="btn btn-ghost btn-xs" data-role="qr" title="${esc(t('common.qr'))}">${QR_ICON_SVG}</button>
            </div>
            <span class="muted" style="font-size:.77rem" data-role="last-seen-top"></span>
          </div>
          <div data-role="target-profile" class="hidden" style="margin-top:4px;padding-top:6px;border-top:1px dashed var(--border-soft)"></div>
        </div>
      `}
      <div class="disc-actions-band">
        <div data-role="query-strip" class="discover-query-strip hidden" aria-hidden="true"></div>
        <div class="disc-action-btns">
          <button type="button" class="btn btn-secondary btn-sm" data-role="btn-tunnel">${esc(t('discover.tunnel.btn2'))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-role="btn-oneshot">${esc(t('discover.oneshot.btn'))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-role="btn-req">${esc(t('discover.req.title'))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-role="btn-proxy">${esc(t('discover.aidproxy.btn'))}</button>
        </div>
        <div data-role="action-out" class="disc-op-block hidden"></div>
      </div>

      <div class="disc-info-grid">
        <div class="k-tile disc-tile">
          <div class="disc-tile-title">${esc(t('discover.capabilities'))}</div>
          <div data-role="profile"></div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;padding-top:6px;border-top:1px solid var(--border-soft)">
            <button type="button" class="btn btn-secondary btn-xs" data-role="btn-cache">
              ${esc(t('discover.cache_btn'))} <span data-role="cache-chev" style="font-size:.7em;opacity:.65">\u25be</span>
            </button>
            <button type="button" class="btn btn-secondary btn-xs" data-role="btn-card">
              ${esc(t('discover.card'))} <span data-role="card-chev" style="font-size:.7em;opacity:.65">\u25be</span>
            </button>
          </div>
          <div data-role="local-svc" class="hidden" style="margin-top:4px"></div>
          <div data-role="card-out" class="hidden" style="margin-top:4px"></div>
        </div>

        <div class="k-tile disc-tile">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:6px">
            <button type="button" class="btn btn-secondary btn-xs disc-net-toggle" data-role="btn-net" aria-expanded="false">
              <span>${esc(t('discover.network'))}</span>
              <span data-role="net-chev" class="disc-net-chev" aria-hidden="true"><svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4.5L6 7.5L9 4.5"/></svg></span>
            </button>
            <div style="display:flex;align-items:center;gap:6px">
              <span data-role="ping-out" class="muted" style="font-size:.78rem"></span>
              <button type="button" class="btn btn-secondary btn-xs" data-role="btn-ping">⚡ ${esc(t('discover.ping'))}</button>
            </div>
          </div>
          <div data-role="resolve" class="hidden" style="font-size:.82rem;color:var(--muted);padding-top:6px;border-top:1px solid var(--border-soft)">${esc(t('discover.resolve.idle'))}</div>
        </div>
      </div>

      <div class="disc-mailbox-band">
        <div style="display:flex;align-items:center;justify-content:flex-start;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn btn-secondary btn-sm" data-role="btn-msg">${esc(t('discover.msg.send'))}</button>
        </div>
        <div data-role="msg-panel" class="hidden" style="margin-top:8px;padding-top:8px;border-top:1px solid var(--border-soft)">
          ${buildMsgFormHTML()}
        </div>
      </div>`;

    const R = (name) => container.querySelector(`[data-role="${name}"]`);
    const aliasEl          = R('alias');
    const aidEl            = R('aid');
    const cpBtn            = R('cp');
    const qrBtn            = R('qr');
    const starBtn          = R('star');
    const lastSeenTopEl    = R('last-seen-top');
    const targetProfileBox = R('target-profile');
    const statusBadge      = R('status-badge');
    const queryStrip       = R('query-strip');
    const profileBox       = R('profile');
    const localSvcBox      = R('local-svc');
    const cardOut          = R('card-out');
    const cacheBtn         = R('btn-cache');
    const cacheChev        = R('cache-chev');
    const cardBtn          = R('btn-card');
    const cardChev         = R('card-chev');
    const netBtn           = R('btn-net');
    const netChev          = R('net-chev');
    const resolveBox       = R('resolve');
    const actionOut        = R('action-out');
    const tunnelBtn        = R('btn-tunnel');
    const oneshotBtn       = R('btn-oneshot');
    const reqBtn           = R('btn-req');
    const aidproxyBtn      = R('btn-proxy');
    const msgBtn           = R('btn-msg');
    const msgPanel         = R('msg-panel');
    const pingBtn          = R('btn-ping');
    const pingOut          = R('ping-out');

    const msgFromEl = container.querySelector('[data-msg-from]');
    if (agents.length === 1 && msgFromEl) msgFromEl.value = agents[0].aid;

    let currentAid      = '';
    let queryGen        = 0;
    let currentTunnelId = null;
    let oneshotTimer    = null;
    let cardFetched     = false;
    let activeActionBtn = null;
    let msgBtnActive    = false;
    let lastServices    = [];
    let lastProfile     = null;
    let destroyed       = false;

    const queryStale = (gen) => destroyed || gen !== queryGen || isStale?.();
    const setQuerying = (on) => queryStrip.classList.toggle('hidden', !on);

    const allActionBtns = [tunnelBtn, oneshotBtn, reqBtn, aidproxyBtn];
    function deactivateActions() {
      allActionBtns.forEach((b) => { b.classList.remove('btn-primary'); b.classList.add('btn-secondary'); });
      activeActionBtn = null;
      actionOut.classList.add('hidden');
      actionOut.innerHTML = '';
    }
    function activateAction(btn) {
      if (activeActionBtn === btn) { deactivateActions(); return false; }
      allActionBtns.forEach((b) => { b.classList.remove('btn-primary'); b.classList.add('btn-secondary'); });
      btn.classList.remove('btn-secondary');
      btn.classList.add('btn-primary');
      activeActionBtn = btn;
      actionOut.classList.remove('hidden');
      actionOut.innerHTML = '';
      return true;
    }

    function setStatus(pingOk, ttlValid, lastSeenStr, noteTitle = '', noteHint = '') {
      let cls = 'st-off', dotCls = 'st-ring', label = t('discover.status.checking');
      if (pingOk === null) {
        cls = 'st-off'; dotCls = 'st-ring'; label = t('discover.status.checking');
      } else if (!pingOk) {
        cls = 'st-off'; dotCls = 'st-ring'; label = t('discover.status.offline');
      } else if (ttlValid) {
        cls = 'st-ok'; dotCls = 'st-dot'; label = t('discover.status.online');
      } else {
        cls = 'st-warn'; dotCls = 'st-dot'; label = t('discover.status.expired');
      }
      if (lastSeenTopEl) {
        lastSeenTopEl.textContent = lastSeenStr ? `${t('discover.last_seen')} ${lastSeenStr}` : '';
      }
      const seenHtml = (inline && lastSeenStr)
        ? `<span class="muted" style="font-size:.77rem">${esc(t('discover.last_seen'))} ${esc(lastSeenStr)}</span>`
        : '';
      const noteHtml = noteTitle
        ? `<div style="font-size:.78rem;line-height:1.35;width:100%;text-align:right"><div style="color:var(--error)">${esc(noteTitle)}</div>${noteHint ? `<div class="muted">${esc(noteHint)}</div>` : ''}</div>`
        : '';
      statusBadge.innerHTML = `<span class="k-state ${cls}"><span class="${dotCls}"></span>${esc(label)}</span>${seenHtml}${noteHtml}`;
    }

    function renderTargetIdentity(aid, profile) {
      const res = resolveDisplayName(aid);
      if (aliasEl) {
        const faved = isFaved(aid);
        const showLabel = (res.hasRemark || faved) ? res.name : '';
        aliasEl.classList.toggle('hidden', !showLabel);
        aliasEl.textContent = showLabel;
      }
      if (aidEl) aidEl.textContent = aid;
      if (cpBtn) cpBtn.onclick = () => copyText(aid);
      if (qrBtn) qrBtn.onclick = () => openQrModal(ctx, {
        title: t('qr.title.peer'),
        subtitle: !res.isFallback ? res.name : (profile?.name || ''),
        kind: 'aid',
        value: aid,
      });

      const name = profile?.name || '';
      const brief = profile?.brief || '';
      if (!name && !brief) {
        targetProfileBox.classList.add('hidden');
        targetProfileBox.innerHTML = '';
        return;
      }
      targetProfileBox.classList.remove('hidden');
      targetProfileBox.innerHTML = `
        ${name ? `<div style="font-weight:600;font-size:.9rem;color:var(--text)">${esc(name)}</div>` : ''}
        ${brief ? `<div class="muted" style="font-size:.83rem;line-height:1.45;margin-top:2px">${esc(brief)}</div>` : ''}`;
    }

    function updateStar(aid) {
      if (!starBtn) return;
      const faved = isFaved(aid);
      starBtn.innerHTML = faved ? `\u2605 ${esc(t('discover.fav.starred'))}` : `\u2606 ${esc(t('discover.fav.star'))}`;
      starBtn.style.color = faved ? 'var(--warn)' : '';
      starBtn.onclick = () => {
        if (isFaved(aid)) return;
        const skill = (lastProfile?.skills || [])[0] || lastServices[0]?.topic || '';
        const protocols = lastProfile?.protocols || lastServices[0]?.protocols || [];
        addFav(aid, null, skill, protocols);
        updateStar(aid);
        renderTargetIdentity(aid, lastProfile);
        renderFavList();
        toast(t('discover.fav.toast_added'), 'ok');
      };
    }

    async function fetchCapabilityDetail(skills, btn, out) {
      setLoading(btn, true);
      out.innerHTML = `<p class="muted" style="font-size:.83rem">${esc(t('common.loading'))}</p>`;
      try {
        const results = await Promise.allSettled(
          skills.map((s) => api('/discover', { method: 'POST', body: JSON.stringify({ services: [s] }) })),
        );
        const target = currentAid.toLowerCase();
        const entries = [];
        for (const r of results) {
          if (r.status !== 'fulfilled') continue;
          for (const e of r.value.entries || []) {
            if ((e.aid || '').toLowerCase() === target) entries.push(e);
          }
        }
        out.innerHTML = entries.length
          ? entries.map((e) => `<div style="${SVC_CARD_STYLE}">${svcCardHtml(e)}</div>`).join('')
          : `<p class="muted" style="font-size:.83rem;margin:0">${esc(t('discover.capabilities.detail_empty'))}</p>`;
      } catch (_) {
        out.innerHTML = `<p style="color:var(--error);font-size:.83rem;margin:0">${esc(t('discover.capabilities.detail_failed'))}</p>`;
      } finally {
        setLoading(btn, false);
      }
    }

    function renderCapabilities(services, profile) {
      if (services && services.length) {
        profileBox.innerHTML = services.map((svc) => `<div style="${SVC_CARD_STYLE}">${svcCardHtml(svc)}</div>`).join('');
        return;
      }
      const skills = profile?.skills || [];
      if (!skills.length) {
        profileBox.innerHTML = `<p class="muted" style="margin:2px 0;font-size:.84rem">${esc(t('discover.profile.none'))}</p>`;
        return;
      }
      const protocols  = profile?.protocols || [];
      const modalities = profile?.modalities || [];
      const meta       = metaSummary(profile?.meta);
      profileBox.innerHTML = `
        <div style="display:flex;flex-wrap:wrap;gap:5px 8px;align-items:center">
          ${skills.map((s) => `<span class="svc-name">${esc(s)}</span>`).join('')}
        </div>
        ${protocols.length ? `<div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:4px;align-items:center">
          <span class="muted" style="font-size:.76rem">${esc(t('discover.profile.protocols'))}</span>
          ${protocols.map((p) => `<span class="k-tag mono">${esc(p)}</span>`).join('')}
        </div>` : ''}
        ${modalities.length ? `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;align-items:center">
          <span class="muted" style="font-size:.76rem">${esc(t('discover.profile.modalities'))}</span>
          ${modalities.map((m) => `<span class="k-tag">${esc(m)}</span>`).join('')}
        </div>` : ''}
        ${meta ? `<div class="muted" style="font-size:.76rem;margin-top:5px">${meta}</div>` : ''}
        <button type="button" class="btn btn-secondary btn-xs" data-cap-detail-btn style="margin-top:8px">${esc(t('discover.capabilities.detail_btn'))}</button>
        <div data-cap-detail-out style="margin-top:6px"></div>`;
      const detailBtn = profileBox.querySelector('[data-cap-detail-btn]');
      const detailOut = profileBox.querySelector('[data-cap-detail-out]');
      detailBtn.onclick = () => fetchCapabilityDetail(skills, detailBtn, detailOut);
    }

    function renderLocalServices(list) {
      if (!list || !list.length) {
        localSvcBox.innerHTML = `<p class="muted" style="margin:0;font-size:.83rem">${esc(t('discover.cache_empty'))}</p>`;
        return;
      }
      localSvcBox.innerHTML = list.map((svc) => `<div style="${SVC_CARD_STYLE}">${svcCardHtml(svc)}</div>`).join('');
    }

    cacheBtn.onclick = () => {
      const willOpen = localSvcBox.classList.contains('hidden');
      localSvcBox.classList.toggle('hidden', !willOpen);
      cacheChev.textContent = willOpen ? '\u25b4' : '\u25be';
      cacheBtn.classList.toggle('btn-soft', willOpen);
      cacheBtn.classList.toggle('btn-secondary', !willOpen);
      if (willOpen) {
        cardOut.classList.add('hidden');
        cardChev.textContent = '\u25be';
        cardBtn.classList.remove('btn-soft');
        cardBtn.classList.add('btn-secondary');
      }
    };

    cardBtn.onclick = async (ev) => {
      if (!currentAid) return;
      const willOpen = cardOut.classList.contains('hidden');
      cardOut.classList.toggle('hidden', !willOpen);
      cardChev.textContent = willOpen ? '\u25b4' : '\u25be';
      cardBtn.classList.toggle('btn-soft', willOpen);
      cardBtn.classList.toggle('btn-secondary', !willOpen);
      if (willOpen) {
        localSvcBox.classList.add('hidden');
        cacheChev.textContent = '\u25be';
        cacheBtn.classList.remove('btn-soft');
        cacheBtn.classList.add('btn-secondary');
      }
      if (!willOpen || cardFetched) return;
      cardFetched = true;
      const b = ev.currentTarget;
      setLoading(b, true);
      cardOut.innerHTML = `<p class="muted" style="font-size:.83rem;margin:0">${esc(t('discover.card.fetching'))}</p>`;
      try {
        const got = await fetchAgentCard(api, currentAid);
        if (!got) {
          cardOut.innerHTML = `<p class="muted" style="margin:0;font-size:.83rem">${esc(t('discover.card_failed'))}</p>`;
          return;
        }
        const p = parseCard(got.json);
        cardOut.innerHTML = `
          <div style="font-size:.75rem;color:var(--muted);margin-bottom:4px">${esc(got.path)}</div>
          <div style="display:grid;grid-template-columns:auto 1fr;gap:3px 10px;font-size:.82rem">
            <span class="muted">${esc(t('discover.detail.card.name'))}</span><span>${esc(p.name)}</span>
            <span class="muted">${esc(t('discover.detail.card.ver'))}</span><span class="mono">${esc(p.version)}</span>
            ${p.caps ? `<span class="muted">${esc(t('discover.detail.card.caps'))}</span><span>${esc(p.caps)}</span>` : ''}
            ${p.tools.length ? `<span class="muted">${esc(t('discover.detail.card.tools'))}</span><span class="mono">${esc(p.tools.join(', '))}</span>` : ''}
          </div>
          ${p.url ? `<div style="margin-top:5px"><a href="${esc(p.url)}" target="_blank" rel="noopener" style="font-size:.82rem">${esc(p.url)}</a></div>` : ''}`;
      } catch (e) {
        cardOut.innerHTML = `<p style="color:var(--error);margin:0;font-size:.83rem">${esc(t('common.error', { msg: e.message }))}</p>`;
      } finally {
        setLoading(b, false);
      }
    };

    async function loadProfileAndServices(aid, gen) {
      try {
        const [profRes, agRes] = await Promise.allSettled([
          api(`/resolve/${encodeURIComponent(aid)}/records?type=2`),
          api(`/agents/${encodeURIComponent(aid)}`),
        ]);
        if (queryStale(gen)) return;

        lastServices = agRes.status === 'fulfilled' ? (agRes.value.services || []) : [];
        renderLocalServices(lastServices);

        const records = profRes.status === 'fulfilled' ? (profRes.value.records || []) : [];
        const profRecord = Array.isArray(records) ? records.find((r) => r.profile) : null;
        lastProfile = profRecord ? profRecord.profile : null;
        if (lastProfile) seedPublicProfile(currentAid, lastProfile);
        renderTargetIdentity(currentAid, lastProfile);
        renderCapabilities(lastServices, lastProfile);
        updateStar(currentAid);
      } catch (_) {
        if (queryStale(gen)) return;
        lastServices = [];
        lastProfile = null;
        renderTargetIdentity(currentAid, null);
        renderCapabilities([], null);
      }
    }

    function paintMainTunnel(tr, onDeniedRetry) {
      if (tr.allowed === false) {
        currentTunnelId = null;
        actionOut.innerHTML = `
          <p style="color:var(--success);margin:0 0 6px;font-size:.88rem">${esc(t('discover.tunnel.connected'))}</p>
          ${accessRetryHTML(t, nodeAid)}`;
        bindAccessRetry(actionOut, { status: 403 }, onDeniedRetry);
        return;
      }
      currentTunnelId = tr.id;
      actionOut.innerHTML = buildTunnelCardHTML(tr, currentAid, 'btn-sm');
      wireTunnelCardHandlers(
        actionOut, tr, currentAid,
        () => {
          currentTunnelId = null;
          actionOut.innerHTML = `<p class="muted" style="margin:0">${esc(t('discover.tunnel.closed'))}</p>`;
          deactivateActions();
        },
        () => {
          currentTunnelId = null;
          actionOut.innerHTML = `<p class="muted" style="margin:0">${esc(t('discover.tunnel.reset_ok'))}</p>`;
          deactivateActions();
        },
      );
    }

    async function runMainTunnel(btn, token) {
      setLoading(btn, true);
      actionOut.innerHTML = `<p class="muted">${esc(t('common.loading'))}</p>`;
      try {
        paintMainTunnel(await findOrOpenTunnel(currentAid, token), (tok) => runMainTunnel(btn, tok));
      } catch (e) {
        actionOut.innerHTML = actionFailHTML(e, t, nodeAid, { port: e.localPort || savedTunnelPort(currentAid) });
        bindAccessRetry(actionOut, e, (tok) => runMainTunnel(btn, tok));
        bindPortRandom(actionOut, currentAid, () => runMainTunnel(btn));
      } finally {
        setLoading(btn, false);
      }
    }
    tunnelBtn.onclick = async (ev) => {
      if (!currentAid) return;
      if (!activateAction(tunnelBtn)) return;
      await runMainTunnel(ev.currentTarget);
    };

    async function runOneshot(btn, token) {
      setLoading(btn, true);
      actionOut.innerHTML = `<p class="muted">${esc(t('common.loading'))}</p>`;
      if (oneshotTimer) { clearInterval(oneshotTimer); oneshotTimer = null; }
      try {
        const cr = await api(`/connect/${encodeURIComponent(currentAid)}`, { method: 'POST', body: JSON.stringify(token ? { access_token: token } : {}) });
        if (cr.allowed === false) {
          actionOut.innerHTML = `
            <p style="color:var(--success);margin:0 0 6px;font-size:.88rem">${esc(t('discover.tunnel.connected'))}</p>
            ${accessRetryHTML(t, nodeAid)}`;
          bindAccessRetry(actionOut, { status: 403 }, (tok) => runOneshot(btn, tok));
          return;
        }
        let remaining = 30;
        actionOut.innerHTML = `
          <div class="tunnel-box">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
              <span class="k-state st-ok"><span class="st-dot"></span>${esc(t('discover.oneshot.ok'))}</span>
              <span class="muted" style="font-size:.78rem" data-oneshot-cd>${esc(t('discover.oneshot.countdown', { n: remaining }))}</span>
            </div>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <code class="mono tunnel-addr-pill">${esc(cr.tunnel)}</code>
              <button type="button" class="btn btn-secondary btn-sm" data-oneshot-cp>⧉ ${esc(t('common.copy'))}</button>
            </div>
            <p class="muted" style="margin:0;font-size:.8rem">${esc(t('discover.oneshot.hint'))}</p>
          </div>`;
        actionOut.querySelector('[data-oneshot-cp]').onclick = () => copyText(cr.tunnel);
        oneshotTimer = setInterval(() => {
          remaining--;
          const cd = actionOut.querySelector('[data-oneshot-cd]');
          if (remaining <= 0) {
            clearInterval(oneshotTimer); oneshotTimer = null;
            actionOut.innerHTML = `<p class="muted" style="margin:0">${esc(t('discover.oneshot.expired'))}</p>`;
            deactivateActions(); return;
          }
          if (cd) cd.textContent = t('discover.oneshot.countdown', { n: remaining });
        }, 1000);
      } catch (e) {
        actionOut.innerHTML = actionFailHTML(e, t, nodeAid);
        bindAccessRetry(actionOut, e, (tok) => runOneshot(btn, tok));
      } finally {
        setLoading(btn, false);
      }
    }
    oneshotBtn.onclick = async (ev) => {
      if (!currentAid) return;
      if (!activateAction(oneshotBtn)) return;
      await runOneshot(ev.currentTarget);
    };

    aidproxyBtn.onclick = () => {
      if (!currentAid) return;
      if (!activateAction(aidproxyBtn)) return;
      const url = `${window.location.origin}/aid/${encodeURIComponent(currentAid)}/`;
      actionOut.innerHTML = `
        <div class="k-tile" style="padding:10px 12px">
          <div class="muted" style="font-size:.78rem;margin-bottom:4px">${esc(t('discover.aidproxy.label'))}</div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px">
            <a class="mono" href="${esc(url)}" target="_blank" rel="noopener" style="font-size:.84rem;word-break:break-all">${esc(url)}</a>
            <button type="button" class="btn btn-secondary btn-xs" data-proxy-cp>⧉ ${esc(t('common.copy'))}</button>
          </div>
          <p class="muted" style="font-size:.78rem;margin:0">${esc(t('discover.aidproxy.hint'))}</p>
        </div>`;
      actionOut.querySelector('[data-proxy-cp]').onclick = () => copyText(url);
    };

    function mountReq() {
      actionOut.innerHTML = `
        <div class="k-tile" style="padding:12px">
          <div style="font-size:.88rem;font-weight:700;margin-bottom:3px">${esc(t('discover.req.title'))}</div>
          <p class="muted" style="font-size:.78rem;margin:0 0 8px">&#128274; ${esc(t('discover.req.encrypted'))}</p>
          <div class="field">
            <label>${esc(t('discover.req.identity'))}</label>
            <select data-rq-aid><option value="">${esc(t('discover.req.node_identity'))}</option>${agents.map((a) =>
              `<option value="${esc(a.aid)}">${esc(shortAid(a.aid))}</option>`).join('')}</select>
          </div>
          <div class="field" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
            <select data-rq-m><option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option><option>PATCH</option></select>
            <input type="text" data-rq-p style="flex:1;min-width:8rem" placeholder="/" value="/" />
            <button type="button" class="btn btn-primary btn-sm" data-rq-go>${esc(t('discover.req.send'))}</button>
          </div>
          <div class="muted" style="font-size:.77rem;margin:-4px 0 8px" data-rq-proxy></div>
          <div class="field hidden" data-rq-bodyw>
            <label>${esc(t('discover.req.body'))}</label>
            <textarea data-rq-b rows="3" style="width:100%" class="mono"></textarea>
          </div>
          <div style="font-size:.84rem;font-weight:600;margin-bottom:4px">${esc(t('discover.req.response'))}</div>
          <pre class="resp" data-rq-out></pre>
          <div class="muted" data-rq-meta style="margin-top:4px"></div>
        </div>`;
      const m = actionOut.querySelector('[data-rq-m]');
      const bw = actionOut.querySelector('[data-rq-bodyw]');
      const proxyHintEl = actionOut.querySelector('[data-rq-proxy]');
      const pathInp = actionOut.querySelector('[data-rq-p]');
      const updateProxyHint = () => {
        const path = pathInp.value || '/';
        const url = `${window.location.origin}/aid/${encodeURIComponent(currentAid)}${path.startsWith('/') ? '' : '/'}${path}`;
        proxyHintEl.innerHTML = `${esc(t('discover.req.proxy_hint'))} <a href="${esc(url)}" target="_blank" rel="noopener" class="mono" style="font-size:.83em;word-break:break-all">${esc(url)}</a>`;
      };
      pathInp.addEventListener('input', updateProxyHint);
      updateProxyHint();
      m.onchange = () => bw.classList.toggle('hidden', !['POST', 'PUT', 'PATCH'].includes(m.value));
      async function sendReq(token) {
        if (!currentAid) return;
        const btn = actionOut.querySelector('[data-rq-go]');
        setLoading(btn, true);
        const path = pathInp.value.trim() || '/';
        const method = m.value;
        const localAid = actionOut.querySelector('[data-rq-aid]').value;
        const t0 = performance.now();
        try {
          const fetchBody = { method, path };
          if (localAid) fetchBody.local_aid = localAid;
          if (token) fetchBody.access_token = token;
          if (['POST', 'PUT', 'PATCH'].includes(method)) {
            fetchBody.body_base64 = utf8ToBase64(actionOut.querySelector('[data-rq-b]').value || '{}');
            fetchBody.headers = { 'Content-Type': ['application/json'] };
          }
          const r = await api(`/fetch/${encodeURIComponent(currentAid)}`, {
            method: 'POST', body: JSON.stringify(fetchBody),
          });
          const text = base64ToUtf8(r.body);
          let disp = text;
          try { disp = JSON.stringify(JSON.parse(text), null, 2); } catch (_) {}
          actionOut.querySelector('[data-rq-out]').textContent = disp || '(empty)';
          const statusColor = r.status < 300 ? 'var(--success)' : r.status < 500 ? 'var(--warn)' : 'var(--error)';
          const truncNote = r.truncated ? `  \u26a0 ${esc(t('discover.req.truncated'))}` : '';
          actionOut.querySelector('[data-rq-meta]').innerHTML =
            `<span style="color:${statusColor};font-weight:600">${r.status}</span>  &bull;  ${Math.round(performance.now() - t0)} ms${truncNote}`;
        } catch (e) {
          actionOut.querySelector('[data-rq-out]').textContent = isAccessDenied(e)
            ? t('connect.access_denied')
            : isNoInbound(e)
              ? t('connect.no_inbound')
              : isInboundUnreachable(e)
                ? t('connect.inbound_unreachable')
                : e.message;
          if (isAccessDenied(e)) {
            actionOut.querySelector('[data-rq-meta]').innerHTML = actionFailHTML(e, t, localAid || nodeAid);
            bindAccessRetry(actionOut, e, (tok) => sendReq(tok));
          } else {
            actionOut.querySelector('[data-rq-meta]').textContent = '';
          }
        } finally {
          setLoading(btn, false);
        }
      }
      actionOut.querySelector('[data-rq-go]').onclick = () => sendReq();
    }
    reqBtn.onclick = () => { if (!currentAid) return; if (!activateAction(reqBtn)) return; mountReq(); };

    msgBtn.onclick = () => {
      msgBtnActive = !msgBtnActive;
      msgPanel.classList.toggle('hidden', !msgBtnActive);
      msgBtn.classList.toggle('btn-primary', msgBtnActive);
      msgBtn.classList.toggle('btn-secondary', !msgBtnActive);
    };

    const msgGo = container.querySelector('[data-msg-go]');
    if (msgGo) {
      msgGo.onclick = async (ev) => {
        if (!currentAid) return;
        const from = container.querySelector('[data-msg-from]')?.value;
        if (!from) { toast(t('discover.msg.need_from'), 'warn'); return; }
        const txt = container.querySelector('[data-msg-txt]')?.value;
        if (!txt) return;
        setLoading(ev.currentTarget, true);
        try {
          await api(`/agents/${encodeURIComponent(from)}/mailbox/send`, {
            method: 'POST',
            body: JSON.stringify({ recipient: currentAid, msg_type: 3, body_base64: utf8ToBase64(txt) }),
          });
          toast(t('common.sent'), 'ok');
          const inp = container.querySelector('[data-msg-txt]');
          if (inp) inp.value = '';
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(ev.currentTarget, false);
        }
      };
    }

    pingBtn.onclick = async (ev) => {
      if (!currentAid) return;
      const btn = ev.currentTarget;
      setLoading(btn, true);
      pingOut.style.color = '';
      pingOut.textContent = t('common.loading');
      const t0 = performance.now();
      try {
        await api(`/connect/${encodeURIComponent(currentAid)}`, { method: 'POST', body: '{}' });
        pingOut.textContent = t('discover.ping.ok', { ms: Math.round(performance.now() - t0) });
        pingOut.style.color = 'var(--success)';
      } catch (e) {
        if (isLinkReachableConnectError(e)) {
          pingOut.textContent = t('discover.ping.ok', { ms: Math.round(performance.now() - t0) });
          pingOut.style.color = 'var(--success)';
        } else {
          pingOut.textContent = e.status === 402 ? t('connect.relay_quota_exceeded')
            : e.status === 412 ? t('connect.no_direct_path')
            : t('connect.peer_offline');
          pingOut.style.color = 'var(--error)';
        }
      } finally {
        setLoading(btn, false);
      }
    };

    if (netBtn) {
      netBtn.onclick = () => {
        const willOpen = resolveBox.classList.contains('hidden');
        resolveBox.classList.toggle('hidden', !willOpen);
        netBtn.classList.toggle('open', willOpen);
        netBtn.classList.toggle('btn-soft', willOpen);
        netBtn.classList.toggle('btn-secondary', !willOpen);
        netBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      };
    }

    async function runQuery(raw) {
      const gen = ++queryGen;
      currentAid = raw;
      lastServices = [];
      lastProfile = null;
      renderTargetIdentity(currentAid, null);
      updateStar(currentAid);

      setQuerying(true);
      setStatus(null, false, null);
      profileBox.innerHTML = `<p class="muted" style="font-size:.84rem">${esc(t('common.loading'))}</p>`;
      localSvcBox.innerHTML = '';
      localSvcBox.classList.add('hidden');
      cacheChev.textContent = '\u25be';
      cacheBtn.classList.remove('btn-soft');
      cacheBtn.classList.add('btn-secondary');
      cardOut.innerHTML = '';
      cardOut.classList.add('hidden');
      cardChev.textContent = '\u25be';
      cardBtn.classList.remove('btn-soft');
      cardBtn.classList.add('btn-secondary');
      cardFetched = false;
      resolveBox.classList.add('hidden');
      if (netBtn) {
        netBtn.classList.remove('open', 'btn-soft');
        netBtn.classList.add('btn-secondary');
        netBtn.setAttribute('aria-expanded', 'false');
      }
      resolveBox.style.color = 'var(--muted)';
      resolveBox.textContent = t('common.loading');
      pingOut.textContent = '';
      if (oneshotTimer) { clearInterval(oneshotTimer); oneshotTimer = null; }
      if (currentTunnelId) {
        api(`/tunnel/${encodeURIComponent(currentTunnelId)}`, { method: 'DELETE' }).catch(() => {});
        currentTunnelId = null;
      }
      deactivateActions();
      msgPanel.classList.add('hidden');
      msgBtnActive = false;
      msgBtn.classList.remove('btn-primary');
      msgBtn.classList.add('btn-secondary');

      function showUnavailable() {
        setQuerying(false);
        resolveBox.style.color = 'var(--error)';
        resolveBox.innerHTML = `<p style="margin:0">${esc(t('discover.resolve.unavailable'))}</p><p class="muted" style="margin:3px 0 0;font-size:.81rem">${esc(t('discover.resolve.unavailable_hint'))}</p>`;
        setStatus(false, false, null, t('discover.resolve.unavailable'), t('discover.resolve.unavailable_hint'));
        renderTargetIdentity(currentAid, null);
        renderCapabilities([], null);
      }

      function showEndpoint(r) {
        setQuerying(false);
        const nowS = Math.floor(Date.now() / 1000);
        const ttlValid = !!(r.timestamp && r.ttl && (r.timestamp + r.ttl > nowS));
        const lastSeenStr = fmtShortDT(r.timestamp);
        resolveBox.style.color = '';
        resolveBox.innerHTML = `
          <div class="disc-net-meta">
            <div style="display:flex;align-items:center;gap:5px"><span class="muted">${esc(t('discover.resolve.net_type'))}</span><span class="k-tag">${esc(natLabel(t, r.nat_type))}</span></div>
            <div><span class="muted">${esc(t('discover.resolve.revision'))} / ${esc(t('discover.resolve.ttl'))}: </span><span class="mono" style="color:var(--text-2)">${esc(String(r.seq ?? '—'))} / ${esc(String(r.ttl ?? '—'))} s</span></div>
            <div><span class="muted">${esc(t('discover.last_seen'))}: </span><span style="color:var(--text-2)">${esc(lastSeenStr)}</span></div>
          </div>
          <div>
            <div class="muted" style="font-size:11.5px">${esc(t('discover.resolve.net_addr'))}</div>
            <div class="mono disc-addr-block">${fmtEndpointsLines(r.endpoints)}</div>
          </div>`;
        setStatus(null, ttlValid, lastSeenStr);
        api(`/connect/${encodeURIComponent(currentAid)}`, { method: 'POST', body: '{}' })
          .then(() => { if (!queryStale(gen)) setStatus(true, ttlValid, lastSeenStr); })
          .catch((e) => { if (!queryStale(gen)) setStatus(e.status === 412 || e.status === 402 || isLinkReachableConnectError(e), ttlValid, lastSeenStr); });
        loadProfileAndServices(currentAid, gen);
      }

      let resRes;
      try {
        resRes = { status: 'fulfilled', value: await api(`/resolve/${encodeURIComponent(currentAid)}`, { method: 'POST', body: '{}' }) };
      } catch (reason) {
        resRes = { status: 'rejected', reason };
      }
      if (queryStale(gen)) return;
      if (resRes.status === 'fulfilled') showEndpoint(resRes.value);
      else showUnavailable();
    }

    function destroy() {
      destroyed = true;
      queryGen++;
      if (oneshotTimer) { clearInterval(oneshotTimer); oneshotTimer = null; }
      if (currentTunnelId) {
        api(`/tunnel/${encodeURIComponent(currentTunnelId)}`, { method: 'DELETE' }).catch(() => {});
        currentTunnelId = null;
      }
    }

    return { runQuery, updateStar, renderTargetIdentity, destroy, getLast: () => ({ currentAid, lastProfile, lastServices }) };
  }

  const mainDetail = createAidDetailController(opArea, { inline: false });

  function runMainQuery() {
    const raw = aidInput.value.trim();
    aidErr.classList.add('hidden');
    if (!raw) { aidErr.textContent = t('discover.aid.required'); aidErr.classList.remove('hidden'); return; }
    mainQueryAid = raw;
    opArea.classList.remove('hidden');
    mainDetail.runQuery(raw);
  }
  wrap.querySelector('#dQuery').onclick = runMainQuery;
  aidInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runMainQuery(); });
  myAg.onchange = () => { if (myAg.value) aidInput.value = myAg.value; };

  /* ── Tab switching ─────────────────────────────────────── */
  function switchTab(which) {
    wrap.querySelectorAll('.discover-tabs button').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-tab') === which);
    });
    tabAid.classList.toggle('hidden', which !== 'aid');
    tabSvc.classList.toggle('hidden', which !== 'svc');
    tabFavEl.classList.toggle('hidden', which !== 'fav');
    if (which === 'aid' && mainQueryAid) {
      opArea.classList.remove('hidden');
    } else {
      opArea.classList.add('hidden');
    }
    if (which === 'fav') renderFavList();
  }
  wrap.querySelectorAll('.discover-tabs button').forEach((btn) => {
    btn.onclick = () => switchTab(btn.getAttribute('data-tab'));
  });

  /* ── Favorites: sort controls ──────────────────────────── */
  const favSortAlias = wrap.querySelector('#dFavSortAlias');
  const favSortSkill = wrap.querySelector('#dFavSortSkill');
  const favSortTime  = wrap.querySelector('#dFavSortTime');
  const sortBtnMap   = { alias: favSortAlias, skill: favSortSkill, addedAt: favSortTime };
  const sortKeyNames = { alias: t('discover.fav.sort.alias'), skill: t('discover.fav.sort.skill'), addedAt: t('discover.fav.sort.time') };

  function updateSortBtns() {
    Object.entries(sortBtnMap).forEach(([key, btn]) => {
      const active = key === favSortBy;
      btn.classList.toggle('active', active);
      btn.classList.toggle('btn-soft', active);
      btn.classList.toggle('btn-secondary', !active);
      btn.textContent = sortKeyNames[key] + (active ? (favSortAsc ? ' \u2191' : ' \u2193') : '');
    });
  }

  Object.entries(sortBtnMap).forEach(([key, btn]) => {
    btn.onclick = () => {
      if (favSortBy === key) { favSortAsc = !favSortAsc; } else { favSortBy = key; favSortAsc = true; }
      updateSortBtns();
      renderFavList();
    };
  });

  /* ── Favorites: add form toggle ────────────────────────── */
  const dFavAddToggle = wrap.querySelector('#dFavAddToggle');
  const dFavAddForm   = wrap.querySelector('#dFavAddForm');
  const dFavAid       = wrap.querySelector('#dFavAid');
  const dFavAlias     = wrap.querySelector('#dFavAlias');
  const dFavSkill     = wrap.querySelector('#dFavSkill');
  const dFavProtos    = wrap.querySelector('#dFavProtos');
  const dFavFetch     = wrap.querySelector('#dFavFetch');
  const dFavAdd       = wrap.querySelector('#dFavAdd');

  dFavAddToggle.onclick = () => {
    const open = dFavAddForm.style.display !== 'none';
    dFavAddForm.style.display = open ? 'none' : '';
    dFavAddToggle.textContent = open ? `+ ${t('discover.fav.add_btn')}` : `\u2715 ${t('common.cancel')}`;
    dFavAddToggle.classList.toggle('btn-soft', !open);
    dFavAddToggle.classList.toggle('btn-secondary', open);
    if (!open) dFavAid.focus();
  };

  dFavFetch.onclick = async () => {
    const aid = dFavAid.value.trim();
    if (!aid) { dFavAid.focus(); return; }
    setLoading(dFavFetch, true);
    try {
      const [profRes, agRes] = await Promise.allSettled([
        api(`/resolve/${encodeURIComponent(aid)}/records?type=2`),
        api(`/agents/${encodeURIComponent(aid)}`),
      ]);
      let skill = '', protos = '', gotName = '';
      if (profRes.status === 'fulfilled') {
        const records = profRes.value.records || [];
        const prof = records.find((r) => r.profile)?.profile;
        if (prof) {
          seedPublicProfile(aid, prof);
          gotName = (prof.name || '').trim();
          skill = (prof.skills || [])[0] || '';
          protos = (prof.protocols || []).join(', ');
        }
      }
      if (!skill && agRes.status === 'fulfilled') {
        const svcs = agRes.value.services || [];
        if (svcs.length) { skill = svcs[0].topic || ''; protos = (svcs[0].protocols || []).join(', '); }
      }
      if (skill) dFavSkill.value = skill;
      if (protos) dFavProtos.value = protos;
      if (gotName && !dFavAlias.value.trim()) dFavAlias.placeholder = gotName;
      if (!skill && !protos && !gotName) toast(t('discover.fav.fetch_empty'), 'warn');
    } catch (e) {
      toast(t('common.error', { msg: e.message }), 'err');
    } finally {
      setLoading(dFavFetch, false);
    }
  };

  dFavAdd.onclick = () => {
    const aid = dFavAid.value.trim();
    if (!aid) { dFavAid.focus(); return; }
    const alias = dFavAlias.value.trim();
    const skill = dFavSkill.value.trim();
    const protocols = dFavProtos.value.split(',').map((s) => s.trim()).filter(Boolean);
    const result = addFav(aid, alias, skill, protocols);
    if (!result.added) { toast(t('discover.fav.dup'), 'warn'); return; }
    dFavAid.value = ''; dFavAlias.value = ''; dFavSkill.value = ''; dFavProtos.value = '';
    dFavAddForm.style.display = 'none';
    dFavAddToggle.textContent = `+ ${t('discover.fav.add_btn')}`;
    dFavAddToggle.classList.add('btn-secondary');
    dFavAddToggle.classList.remove('btn-soft');
    renderFavList();
    if (mainQueryAid) mainDetail.updateStar(mainQueryAid);
  };
  dFavAid.addEventListener('keydown', (e) => { if (e.key === 'Enter') dFavAdd.click(); });

  /* ── Favorites: list rendering ─────────────────────────── */
  function renderFavList() {
    const container = wrap.querySelector('#dFavList');
    if (!container) return;
    const list = loadFavs();
    container.innerHTML = '';
    if (list.length === 0) {
      container.innerHTML = `<p class="muted" style="font-size:.86rem;padding:16px 14px">${esc(t('discover.fav.empty'))}</p>`;
      return;
    }
    list.sort((a, b) => {
      let av, bv;
      if (favSortBy === 'alias') { av = (displayNameOf(a.aid) || '').toLowerCase(); bv = (displayNameOf(b.aid) || '').toLowerCase(); }
      else if (favSortBy === 'skill') { av = (a.skill || '').toLowerCase(); bv = (b.skill || '').toLowerCase(); }
      else { av = a.addedAt || 0; bv = b.addedAt || 0; }
      if (av < bv) return favSortAsc ? -1 : 1;
      if (av > bv) return favSortAsc ? 1 : -1;
      return 0;
    });
    list.forEach((fav, index) => container.appendChild(buildFavRow(fav, index)));
  }

  function truncate(str, max) {
    if (!str) return '';
    return str.length > max ? str.slice(0, max - 1) + '\u2026' : str;
  }

  function buildFavRow(fav) {
    const rowWrap = document.createElement('div');
    rowWrap.className = 'fav-row';

    const resolved = resolveDisplayName(fav.aid);
    const favAlias = resolved.name;
    const remarkVal = editableLocalRemarkOf(fav.aid);
    const remarkHint = resolved.netName
      ? t('agent.remark.hint_with_net', { net: resolved.netName })
      : t('agent.remark.hint');
    const protos = (fav.protocols || []);
    const shownProtos = protos.slice(0, 2).map((p) =>
      `<span class="k-tag mono">${esc(truncate(p, 10))}</span>`).join('');
    const moreProtos = protos.length > 2
      ? `<span class="muted" style="font-size:.75rem">+${protos.length - 2}</span>` : '';
    const skillBadge = fav.skill
      ? `<span class="k-tag mono" style="max-width:9.5rem;overflow:hidden;text-overflow:ellipsis;display:inline-block;vertical-align:middle" title="${esc(fav.skill)}">${esc(truncate(fav.skill, 18))}</span>`
      : '';

    rowWrap.innerHTML = `
      <div class="fav-row-main">
        <div class="fav-row-info">
          <strong class="fav-alias-val" style="font-size:.92rem">${esc(favAlias)}</strong>
          <button type="button" class="btn btn-ghost btn-xs" data-alias-edit title="${esc(t('agent.remark.set'))}">&#9998;</button>
          ${aidExpandHTML(fav.aid)}
          <button type="button" class="btn btn-ghost btn-xs" data-cp title="${esc(t('common.copy'))}">\u29c9</button>
          <button type="button" class="btn btn-ghost btn-xs" data-qr title="${esc(t('common.qr'))}">${QR_ICON_SVG}</button>
          ${skillBadge}${shownProtos}${moreProtos}
        </div>
        <div class="fav-row-acts">
          <button type="button" class="btn btn-secondary btn-sm" data-act="tunnel">${esc(t('discover.tunnel.btn2'))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-act="aidproxy">${esc(t('discover.aidproxy.btn'))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-act="msg">${esc(t('discover.msg.send'))}</button>
          <button type="button" class="btn btn-secondary btn-sm" data-act="detail">${esc(t('discover.fav.detail'))}</button>
          <button type="button" class="btn btn-danger btn-sm" data-act="del">${esc(t('discover.fav.del'))}</button>
        </div>
      </div>
      <div class="fav-alias-form field" style="display:none;margin:0;max-width:20rem">
        <label>${esc(t('agent.remark.label'))}</label>
        <div style="display:flex;gap:6px;align-items:center">
          <input type="text" class="fav-alias-input" maxlength="48" value="${esc(remarkVal)}" placeholder="${esc(resolved.netName || t('agent.remark.placeholder'))}" style="max-width:14rem" />
          <button type="button" class="btn btn-primary btn-xs" data-alias-save>${esc(t('common.save'))}</button>
          <button type="button" class="btn btn-ghost btn-xs" data-alias-cancel>&#10005;</button>
        </div>
        <div class="hint">${esc(remarkHint)}</div>
      </div>
      <div class="fav-panel" style="display:none;padding-top:8px;border-top:1px solid var(--border-soft)"></div>`;

    rowWrap.querySelector('[data-cp]').onclick = () => copyText(fav.aid);
    rowWrap.querySelector('[data-qr]').onclick = () => openQrModal(ctx, {
      title: t('qr.title.peer'),
      subtitle: aliasVal?.textContent || favAlias,
      kind: 'aid',
      value: fav.aid,
    });

    const aliasForm  = rowWrap.querySelector('.fav-alias-form');
    const aliasInput = rowWrap.querySelector('.fav-alias-input');
    const aliasVal   = rowWrap.querySelector('.fav-alias-val');
    rowWrap.querySelector('[data-alias-edit]').onclick = () => {
      const open = aliasForm.style.display !== 'none';
      aliasForm.style.display = open ? 'none' : '';
      if (!open) {
        aliasInput.value = editableLocalRemarkOf(fav.aid);
        aliasInput.focus();
      }
    };
    const closeAliasForm = () => { aliasForm.style.display = 'none'; };
    const saveAlias = () => {
      const v = aliasInput.value.trim();
      setLocalRemark(fav.aid, v);
      const next = resolveDisplayName(fav.aid);
      aliasVal.textContent = next.name;
      aliasInput.value = editableLocalRemarkOf(fav.aid);
      aliasForm.style.display = 'none';
    };
    rowWrap.querySelector('[data-alias-save]').onclick = saveAlias;
    rowWrap.querySelector('[data-alias-cancel]').onclick = closeAliasForm;
    aliasInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); saveAlias(); } if (e.key === 'Escape') closeAliasForm(); });

    const panel = rowWrap.querySelector('.fav-panel');
    const actBtns = rowWrap.querySelectorAll('[data-act]');
    const DEFAULT_CLS = { tunnel: 'btn-secondary', aidproxy: 'btn-secondary', msg: 'btn-secondary', detail: 'btn-secondary', del: 'btn-danger' };

    function deactivateFavBtns() {
      actBtns.forEach((b) => {
        b.classList.remove('btn-primary');
        b.classList.add(DEFAULT_CLS[b.getAttribute('data-act')] || 'btn-secondary');
      });
      panel.style.display = 'none';
      panel.innerHTML = '';
      delete rowWrap.dataset.activeAction;
    }

    actBtns.forEach((btn) => {
      btn.onclick = async () => {
        const action = btn.getAttribute('data-act');
        if (action === 'detail') { aidInput.value = fav.aid; switchTab('aid'); runMainQuery(); return; }
        const isActive = rowWrap.dataset.activeAction === action;
        deactivateFavBtns();
        if (isActive) return;
        rowWrap.dataset.activeAction = action;
        if (action !== 'del') { btn.classList.remove(DEFAULT_CLS[action] || 'btn-secondary'); btn.classList.add('btn-primary'); }
        panel.style.display = '';
        if (action === 'tunnel')        await setupFavTunnel(fav, panel, deactivateFavBtns);
        else if (action === 'aidproxy') setupFavAidproxy(fav, panel);
        else if (action === 'msg')      setupFavMsg(fav, panel);
        else if (action === 'del')      setupFavDel(fav, panel, deactivateFavBtns);
      };
    });

    return rowWrap;
  }

  async function setupFavTunnel(fav, panel, deactivateFavBtns, token) {
    panel.innerHTML = `<p class="muted" style="font-size:.86rem">${esc(t('common.loading'))}</p>`;
    try {
      const tr = await findOrOpenTunnel(fav.aid, token);
      if (tr.allowed === false) {
        panel.innerHTML = `
          <p style="color:var(--success);margin:0 0 6px;font-size:.86rem">${esc(t('discover.tunnel.connected'))}</p>
          ${accessRetryHTML(t, nodeAid)}`;
        bindAccessRetry(panel, { status: 403 }, (tok) => setupFavTunnel(fav, panel, deactivateFavBtns, tok));
        return;
      }
      favTunnels.set(fav.id, tr.id);
      panel.innerHTML = buildTunnelCardHTML(tr, fav.aid, 'btn-xs');
      wireTunnelCardHandlers(
        panel, tr, fav.aid,
        () => { favTunnels.delete(fav.id); deactivateFavBtns(); },
        () => {
          favTunnels.delete(fav.id);
          panel.innerHTML = `<p class="muted" style="margin:0;font-size:.85rem">${esc(t('discover.tunnel.reset_ok'))}</p>`;
          deactivateFavBtns();
        },
      );
    } catch (e) {
      panel.innerHTML = actionFailHTML(e, t, nodeAid, { port: e.localPort || savedTunnelPort(fav.aid) });
      bindAccessRetry(panel, e, (tok) => setupFavTunnel(fav, panel, deactivateFavBtns, tok));
      bindPortRandom(panel, fav.aid, () => setupFavTunnel(fav, panel, deactivateFavBtns));
    }
  }

  function setupFavAidproxy(fav, panel) {
    const url = `${window.location.origin}/aid/${encodeURIComponent(fav.aid)}/`;
    panel.innerHTML = `
      <div class="muted" style="font-size:.78rem;margin-bottom:3px">${esc(t('discover.aidproxy.label'))}</div>
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:3px">
        <a class="mono" href="${esc(url)}" target="_blank" rel="noopener" style="font-size:.84rem;word-break:break-all">${esc(url)}</a>
        <button type="button" class="btn btn-secondary btn-xs" data-ap-cp>⧉ ${esc(t('common.copy'))}</button>
      </div>
      <p class="muted" style="font-size:.77rem;margin:0">${esc(t('discover.aidproxy.hint'))}</p>`;
    panel.querySelector('[data-ap-cp]').onclick = () => copyText(url);
  }

  function setupFavMsg(fav, panel) {
    panel.innerHTML = buildMsgFormHTML();
    const sel = panel.querySelector('[data-msg-from]');
    if (!sel) return;
    if (agents.length === 1) sel.value = agents[0].aid;
    panel.querySelector('[data-msg-go]').onclick = async (ev) => {
      const from = sel.value;
      if (!from) { toast(t('discover.msg.need_from'), 'warn'); return; }
      const txt = panel.querySelector('[data-msg-txt]').value;
      if (!txt) return;
      const btn = ev.currentTarget;
      setLoading(btn, true);
      try {
        await api(`/agents/${encodeURIComponent(from)}/mailbox/send`, {
          method: 'POST',
          body: JSON.stringify({ recipient: fav.aid, msg_type: 3, body_base64: utf8ToBase64(txt) }),
        });
        toast(t('common.sent'), 'ok');
        panel.querySelector('[data-msg-txt]').value = '';
      } catch (e) {
        toast(t('common.error', { msg: e.message }), 'err');
      } finally {
        setLoading(btn, false);
      }
    };
  }

  function setupFavDel(fav, panel, deactivateFn) {
    panel.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span style="font-size:.86rem">${esc(t('discover.fav.del_confirm'))} <strong>${esc(displayNameOf(fav.aid))}</strong>？</span>
        <button type="button" class="btn btn-danger btn-xs" data-del-ok>${esc(t('discover.fav.del_ok'))}</button>
        <button type="button" class="btn btn-secondary btn-xs" data-del-cancel>${esc(t('common.cancel'))}</button>
      </div>`;
    panel.querySelector('[data-del-ok]').onclick = () => {
      const tid = favTunnels.get(fav.id);
      if (tid) { api(`/tunnel/${encodeURIComponent(tid)}`, { method: 'DELETE' }).catch(() => {}); favTunnels.delete(fav.id); }
      removeFav(fav.id);
      renderFavList();
      if (mainQueryAid === fav.aid) mainDetail.updateStar(fav.aid);
    };
    panel.querySelector('[data-del-cancel]').onclick = () => deactivateFn();
  }

  /* ── Service search (AID-first, Alias visible, lazy on-demand inline Details) ── */
  function searchResultIdentityHtml(aid) {
    const faved = isFaved(aid);
    const res = resolveDisplayName(aid);
    const showName = (faved || !res.isFallback) ? res.name : '';
    const showFavTag = faved || res.hasRemark;
    return `
      <div class="result-ident" data-identity>
        ${showName ? `
          <div class="result-alias-row">
            <span class="result-alias">${esc(showName)}</span>
            ${showFavTag ? `<span class="k-tag">${esc(t('discover.result.fav_alias'))}</span>` : ''}
          </div>
        ` : ''}
        <div class="result-aid-row${showName ? ' has-alias' : ''}">
          <code class="mono result-aid-code">${esc(aid)}</code>
          <button type="button" class="btn btn-secondary btn-xs" data-cp style="flex-shrink:0">⧉ ${esc(t('common.copy'))}</button>
          <button type="button" class="btn btn-ghost btn-xs" data-qr title="${esc(t('common.qr'))}" style="flex-shrink:0">${QR_ICON_SVG}</button>
        </div>
      </div>`;
  }

  function wireSearchResultIdentity(row, aid) {
    const block = row.querySelector('[data-identity]');
    if (block) block.outerHTML = searchResultIdentityHtml(aid);
    const cp = row.querySelector('[data-cp]');
    if (cp) cp.onclick = () => copyText(aid);
    const qr = row.querySelector('[data-qr]');
    if (qr) qr.onclick = () => {
      const res = resolveDisplayName(aid);
      openQrModal(ctx, {
        title: t('qr.title.peer'),
        subtitle: !res.isFallback ? res.name : '',
        kind: 'aid',
        value: aid,
      });
    };
  }

  function collapseInlineDetail() {
    if (inlineDetailCtrl) {
      inlineDetailCtrl.destroy();
      inlineDetailCtrl = null;
    }
    if (svcExpandedCard) {
      const mountBox = svcExpandedCard.querySelector('[data-inline-detail]');
      const detBtn = svcExpandedCard.querySelector('[data-detail]');
      if (mountBox) { mountBox.classList.add('hidden'); mountBox.innerHTML = ''; }
      if (detBtn) {
        detBtn.classList.remove('btn-soft');
        detBtn.classList.add('btn-secondary');
        detBtn.textContent = `${t('discover.result.detail')} ▾`;
      }
      svcExpandedCard = null;
    }
  }

  async function search() {
    const term = q.value.trim();
    if (!term) return;
    collapseInlineDetail();
    const btn = wrap.querySelector('#ds');
    setLoading(btn, true);
    svcOut.innerHTML = `<p class="muted">${esc(t('common.loading'))}</p>`;
    try {
      const r = await api('/discover', { method: 'POST', body: JSON.stringify({ services: [term] }) });
      const entries = r.entries || [];
      svcOut.innerHTML = '';
      const count = document.createElement('p');
      count.className = 'muted';
      count.style.margin = '0 0 8px';
      count.textContent = t('discover.results.count', { n: entries.length });
      svcOut.appendChild(count);
      if (!entries.length) {
        svcOut.appendChild(Object.assign(document.createElement('p'), { className: 'muted', textContent: t('discover.results.empty') }));
        return;
      }
      for (const e of entries) {
        const row = document.createElement('div');
        row.className = 'result-row';
        const aid = e.aid || '';
        const svc = e.service || '';
        const protos = (e.protocols || []).map((p) => `<span class="k-tag mono">${esc(p)}</span>`).join('');
        const tags = (e.tags || []).map((x) => `<span style="color:var(--muted)">#${esc(x)}</span>`).join(' ');
        const faved = isFaved(aid);
        row.innerHTML = `
          <div class="result-summary">
            <div class="result-top">
              ${searchResultIdentityHtml(aid)}
              <div style="display:flex;gap:6px;flex-shrink:0">
                <button type="button" class="btn btn-secondary btn-icon" data-star title="${esc(t(faved ? 'discover.fav.starred' : 'discover.fav.star'))}" style="color:${faved ? 'var(--warn)' : 'var(--muted)'}">${faved ? '\u2605' : '\u2606'}</button>
                <button type="button" class="btn btn-secondary btn-sm" data-detail>${esc(t('discover.result.detail'))} ▾</button>
              </div>
            </div>
            <div class="result-svc-line">
              <code class="mono result-svc-topic">${esc(svc)}</code>
              ${protos}
              ${e.name ? `<span style="color:var(--text-2);font-weight:500">· ${esc(e.name)}</span>` : ''}
            </div>
            ${(e.brief || tags) ? `<div class="result-brief">${esc(e.brief || '')} ${tags}</div>` : ''}
          </div>
          <div data-inline-detail class="hidden"></div>`;

        wireSearchResultIdentity(row, aid);

        const starBtn = row.querySelector('[data-star]');
        starBtn.onclick = () => {
          if (isFaved(aid)) return;
          addFav(aid, null, e.service, e.protocols || []);
          starBtn.textContent = '\u2605';
          starBtn.style.color = 'var(--warn)';
          starBtn.title = t('discover.fav.starred');
          wireSearchResultIdentity(row, aid);
          toast(t('discover.fav.toast_added'), 'ok');
          if (mainQueryAid) mainDetail.updateStar(mainQueryAid);
          renderFavList();
        };

        const detBtn = row.querySelector('[data-detail]');
        const inlineBox = row.querySelector('[data-inline-detail]');
        detBtn.onclick = () => {
          const isAlreadyOpen = svcExpandedCard === row;
          collapseInlineDetail();
          if (isAlreadyOpen) return;
          svcExpandedCard = row;
          detBtn.classList.remove('btn-secondary');
          detBtn.classList.add('btn-soft');
          detBtn.textContent = `${t('discover.result.detail')} ▴`;
          inlineBox.classList.remove('hidden');
          inlineDetailCtrl = createAidDetailController(inlineBox, { inline: true });
          inlineDetailCtrl.runQuery(aid);
        };

        svcOut.appendChild(row);
      }
    } catch (e) {
      svcOut.innerHTML = `<p style="color:var(--error)">${esc(t('discover.search.failed'))}</p><p class="muted" style="font-size:.84rem;margin:3px 0 0">${esc(t('discover.search.failed_hint'))}</p>`;
    } finally {
      setLoading(btn, false);
    }
  }
  wrap.querySelector('#ds').onclick = search;
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') search(); });
}
