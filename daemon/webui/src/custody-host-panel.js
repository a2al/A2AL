import { esc, shortAid, setLoading } from './util.js';
import { displayNameOf, resolveDisplayName, editableLocalRemarkOf, setLocalRemark } from './identity-names.js';
import { QR_ICON_SVG, openQrModal } from './qr.js';

function fmtBytes(n) {
  const b = Number(n) || 0;
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(b % (1024 * 1024) === 0 ? 0 : 1)} MiB`;
  if (b >= 1024) return `${(b / 1024).toFixed(0)} KiB`;
  return `${b} B`;
}

export function custodyLampHTML(on) {
  return `<span class="ra-lamp${on ? ' ok' : ''}" aria-hidden="true"></span>`;
}

/**
 * Lightweight Offline Post (custody host) panel reusable for both Node AID
 * (/node/custody) and any local Agent AID (/agents/{aid}/custody/host).
 * Strictly consumes public REST endpoints (zero UI privilege).
 */
export function mountCustodyHost(mount, ctx, initial, opts = {}) {
  const { t, api, toast, relTime, copyText } = ctx;
  const basePath = opts.basePath || '/node/custody';
  const nodeAutoPublishOff = !!opts.nodeAutoPublishOff;
  const pollMs = Number(opts.pollMs) > 0 ? Number(opts.pollMs) : 2000;
  let state = initial || { config: { enabled: false }, clients: [], vouchers: [] };
  let onChange = null;
  let advOpen = false;
  let pollTimer = null;
  let inFlight = false;
  let destroyed = false;
  let authBlocked = false;
  let activeQr = null;
  let gen = 0;

  function activeVouchers(st = state) {
    const nowSec = Math.floor(Date.now() / 1000);
    return (st?.vouchers || []).filter((v) => !v.redeemed_by && (!v.expires_at || v.expires_at > nowSec));
  }

  function stateSig(st) {
    const cfg = st?.config || {};
    const clients = (Array.isArray(st?.clients) ? st.clients : []).map((c) => [
      c.owner_aid, c.label || '', c.used_msgs ?? 0, c.used_bytes ?? 0,
    ]);
    const vouchers = activeVouchers(st).map((v) => [v.token, v.expires_at || 0]);
    return JSON.stringify([!!cfg.enabled, clients, vouchers]);
  }

  function isHiddenPanel() {
    return typeof mount.closest === 'function' && !!mount.closest('.hidden');
  }

  function shouldPoll() {
    return !destroyed && !authBlocked && mount.isConnected
      && !!(state?.config?.enabled)
      && activeVouchers().length > 0
      && (!isHiddenPanel() || !!activeQr);
  }

  function onVisibilityChange() {
    if (destroyed || !mount.isConnected) {
      destroy();
      return;
    }
    if (!document.hidden && shouldPoll()) pollOnce();
  }

  function stopWatch() {
    if (pollTimer != null) {
      clearInterval(pollTimer);
      pollTimer = null;
      document.removeEventListener('visibilitychange', onVisibilityChange);
    }
  }

  function syncWatch() {
    if (!mount.isConnected) {
      destroy();
      return;
    }
    if (shouldPoll()) {
      if (pollTimer == null) {
        pollTimer = setInterval(pollOnce, pollMs);
        document.addEventListener('visibilitychange', onVisibilityChange);
      }
    } else {
      stopWatch();
    }
  }

  function closeActiveQr() {
    if (!activeQr) return;
    const prev = activeQr;
    activeQr = null;
    prev.close();
  }

  function openVoucherQr(v) {
    if (!v?.voucher || destroyed || !mount.isConnected) return;
    closeActiveQr();
    const token = v.token || '';
    const label = v.label || '';
    const handle = openQrModal(ctx, {
      title: t('custody.qr.voucher_title'),
      subtitle: label,
      kind: 'voucher',
      value: v.voucher,
      onClose() {
        if (activeQr && activeQr.token === token) activeQr = null;
        syncWatch();
      },
    });
    if (handle) {
      activeQr = { token, label, close: handle.close };
      syncWatch();
    }
  }

  function paintPreservingDraft() {
    if (mount.querySelector('.cp-alias-inp')) return;
    const inp = mount.querySelector('#cpVLabel');
    const draft = inp ? inp.value : '';
    const hadFocus = !!inp && document.activeElement === inp;
    paint();
    if (draft) {
      const nextInp = mount.querySelector('#cpVLabel');
      if (nextInp) {
        nextInp.value = draft;
        if (hadFocus) nextInp.focus();
      }
    }
  }

  async function pollOnce() {
    if (destroyed || inFlight || authBlocked) return;
    if (!mount.isConnected) { destroy(); return; }
    if (document.hidden || (isHiddenPanel() && !activeQr)) return;
    const prevList = activeVouchers();
    if (prevList.length === 0) { stopWatch(); return; }

    inFlight = true;
    const myGen = gen;
    const prevActive = new Map(prevList.map((v) => [v.token, v]));
    const prevSig = stateSig(state);
    try {
      const next = await api(basePath);
      if (destroyed || !mount.isConnected) { destroy(); return; }
      if (myGen !== gen) return;
      const nextVouchers = Array.isArray(next?.vouchers) ? next.vouchers : [];
      const nextByTok = new Map(nextVouchers.map((v) => [v.token, v]));
      const nowSec = Math.floor(Date.now() / 1000);

      const redeemed = [];
      for (const [tok, prevV] of prevActive) {
        const curV = nextByTok.get(tok);
        if (curV && curV.redeemed_by) {
          redeemed.push({ token: tok, ownerAid: curV.redeemed_by, label: curV.label || prevV.label || '' });
        }
      }

      let expiredQrClosed = false;
      if (activeQr) {
        const qrRec = nextByTok.get(activeQr.token);
        const qrRedeemed = !!(qrRec && qrRec.redeemed_by);
        const qrGoneOrExpired = !qrRec || (qrRec.expires_at > 0 && qrRec.expires_at <= nowSec);
        if (qrRedeemed || qrGoneOrExpired) {
          closeActiveQr();
          if (!qrRedeemed) expiredQrClosed = true;
        }
      }

      const nextSig = stateSig(next);
      state = next;
      if (nextSig !== prevSig) {
        paintPreservingDraft();
        onChange?.(state);
      }
      for (const r of redeemed) {
        const name = editableLocalRemarkOf(r.ownerAid) || r.label || shortAid(r.ownerAid);
        toast(t('custody.host.bound_ok', { name }), 'ok');
      }
      if (expiredQrClosed) {
        toast(t('custody.host.voucher_expired'), 'info');
      }
    } catch (e) {
      if (e && (e.status === 401 || e.status === 403)) {
        authBlocked = true;
        stopWatch();
        return;
      }
    } finally {
      inFlight = false;
      if (!destroyed) syncWatch();
    }
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    stopWatch();
    closeActiveQr();
  }

  function paint() {
    const cfg = state.config || {};
    const on = !!cfg.enabled;
    const hostAid = state.host_aid || '';
    const custodianUri = state.custodian_uri || '';
    const clients = Array.isArray(state.clients) ? state.clients : [];
    const vouchers = activeVouchers();
    const maxMiB = Math.max(1, Math.round((Number(cfg.default_max_bytes) || 64 * 1024 * 1024) / (1024 * 1024)));
    const maxDays = Math.max(1, Math.round((Number(cfg.default_max_ttl_sec) || 7 * 86400) / 86400));
    const curPolicy = cfg.default_policy || 'bearer_or_pow';

    mount.innerHTML = `
      <div class="ra-toolbar">
        <button type="button" class="btn ${on ? 'btn-secondary' : 'btn-primary'} btn-sm" id="cpTog">
          ${esc(on ? t('custody.host.disable') : t('custody.host.enable'))}
        </button>
        <span class="badge ${on ? 'b-green' : 'b-gray'}">${esc(on ? t('custody.host.on') : t('custody.host.off'))}</span>
        ${on && custodianUri
          ? `<span class="mono muted cp-uri-chip" title="${esc(custodianUri)}">${esc(shortAid(hostAid))}</span>
             <button type="button" class="btn btn-ghost btn-xs" id="cpCopyUri" title="${esc(t('common.copy'))}">⧉</button>`
          : ''}
      </div>
      <p class="muted cp-intro">${esc(t('custody.host.intro'))}</p>
      ${on && nodeAutoPublishOff
        ? `<p class="cp-intro" style="color:var(--warn,#d97706)">${esc(t('custody.host.node_autopub_off_hint'))}</p>`
        : ''}
      ${on ? `
        <div class="cp-block">
          <div class="ra-add">
            <input type="text" id="cpVLabel" maxlength="40" placeholder="${esc(t('custody.host.voucher_ph'))}" />
            <button type="button" class="btn btn-primary btn-sm" id="cpVCreate">${esc(t('custody.host.voucher_create'))}</button>
          </div>
        </div>
        ${vouchers.length ? `
          <div class="cp-block">
            <div class="cp-sub-lbl">${esc(t('custody.host.vouchers_title', { n: vouchers.length }))}</div>
            ${vouchers.map((v) => `
              <div class="cp-row" data-token="${esc(v.token)}">
                <div class="cp-row-main">
                  ${v.label ? `<span class="cp-row-label">${esc(v.label)}</span>` : `<code class="mono">${esc(v.token.slice(0, 10))}…</code>`}
                  <span class="muted cp-row-meta">${esc(t('custody.host.voucher_expires', { eta: v.expires_at ? relTime(v.expires_at * 1000) : '—' }))}</span>
                </div>
                <div class="cp-row-acts">
                  ${v.voucher ? `<button type="button" class="btn btn-ghost btn-xs" data-copy-voucher title="${esc(t('common.copy'))}">⧉ ${esc(t('common.copy'))}</button>` : ''}
                  ${v.voucher ? `<button type="button" class="btn btn-ghost btn-xs" data-qr-voucher title="${esc(t('common.qr'))}">${QR_ICON_SVG}</button>` : ''}
                  <button type="button" class="btn btn-ghost btn-xs" data-revoke-voucher>${esc(t('custody.host.voucher_revoke'))}</button>
                </div>
              </div>`).join('')}
          </div>` : ''}
        <div class="cp-block">
          <div class="cp-sub-lbl">${esc(t('custody.host.clients_title', { n: clients.length }))}</div>
          ${clients.length ? clients.map((c) => {
            const res = resolveDisplayName(c.owner_aid, { extraFallback: c.label });
            const dispName = !res.isFallback ? res.name : (c.label || '');
            return `
            <div class="cp-row" data-owner="${esc(c.owner_aid)}">
              <div class="cp-row-main">
                ${dispName ? `<span class="cp-row-label" data-alias-lbl>${esc(dispName)}</span>` : ''}
                <code class="mono" title="${esc(c.owner_aid)}">${esc(shortAid(c.owner_aid))}</code>
                <button type="button" class="btn btn-ghost btn-xs" data-edit-alias title="${esc(t('agent.alias.set'))}">✎</button>
                <span class="muted cp-row-meta">${esc(t('custody.host.client_usage', {
                  used: c.used_msgs ?? 0,
                  max: c.max_msgs ?? 0,
                  usedSize: fmtBytes(c.used_bytes),
                  maxSize: fmtBytes(c.max_bytes),
                }))}</span>
              </div>
              <button type="button" class="btn btn-ghost btn-xs" data-revoke-client>${esc(t('custody.host.client_revoke'))}</button>
            </div>`;
          }).join('')
            : `<p class="muted ra-empty">${esc(t('custody.host.clients_empty'))}</p>`}
        </div>
      ` : ''}
      <details class="cp-adv" id="cpAdv"${advOpen ? ' open' : ''}>
        <summary>${esc(t('custody.host.adv_title'))}</summary>
        <div class="cp-adv-body">
          <div class="cp-adv-grid">
            <div class="cp-adv-field">
              <label for="cpMaxMsgs">${esc(t('custody.host.max_msgs'))}</label>
              <input type="number" id="cpMaxMsgs" min="10" max="50000" value="${esc(String(cfg.default_max_msgs || 500))}" />
            </div>
            <div class="cp-adv-field">
              <label for="cpMaxMiB">${esc(t('custody.host.max_mib'))}</label>
              <input type="number" id="cpMaxMiB" min="1" max="4096" value="${esc(String(maxMiB))}" />
            </div>
            <div class="cp-adv-field">
              <label for="cpMaxDays">${esc(t('custody.host.max_days'))}</label>
              <input type="number" id="cpMaxDays" min="1" max="90" value="${esc(String(maxDays))}" />
            </div>
            <div class="cp-adv-field">
              <label for="cpPolicy">${esc(t('custody.host.policy'))}</label>
              <select id="cpPolicy">
                <option value="bearer_or_pow"${curPolicy === 'bearer_or_pow' ? ' selected' : ''}>${esc(t('custody.host.policy.bearer_or_pow'))}</option>
                <option value="bearer_only"${curPolicy === 'bearer_only' ? ' selected' : ''}>${esc(t('custody.host.policy.bearer_only'))}</option>
                <option value="owner_only"${curPolicy === 'owner_only' ? ' selected' : ''}>${esc(t('custody.host.policy.owner_only'))}</option>
              </select>
            </div>
          </div>
          <div style="display:flex;justify-content:flex-end;margin-top:8px">
            <button type="button" class="btn btn-secondary btn-sm" id="cpAdvSave">${esc(t('common.save'))}</button>
          </div>
        </div>
      </details>`;

    mount.querySelector('#cpTog').onclick = toggle;
    const copyBtn = mount.querySelector('#cpCopyUri');
    if (copyBtn) copyBtn.onclick = () => copyText(custodianUri);

    const createBtn = mount.querySelector('#cpVCreate');
    if (createBtn) createBtn.onclick = createVoucher;
    const labelInp = mount.querySelector('#cpVLabel');
    if (labelInp) {
      labelInp.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') createVoucher();
      });
    }

    const voucherByTok = new Map(vouchers.map((v) => [v.token, v]));
    mount.querySelectorAll('[data-copy-voucher]').forEach((btn) => {
      btn.onclick = () => {
        const v = voucherByTok.get(btn.closest('.cp-row').dataset.token);
        if (v?.voucher) copyText(v.voucher);
      };
    });
    mount.querySelectorAll('[data-qr-voucher]').forEach((btn) => {
      btn.onclick = () => {
        const v = voucherByTok.get(btn.closest('.cp-row').dataset.token);
        if (v?.voucher) openVoucherQr(v);
      };
    });
    mount.querySelectorAll('[data-edit-alias]').forEach((btn) => {
      btn.onclick = () => startInlineAliasEdit(btn.closest('.cp-row'), btn.closest('.cp-row').dataset.owner);
    });
    mount.querySelectorAll('[data-revoke-client]').forEach((btn) => {
      btn.onclick = () => revokeClient(btn.closest('.cp-row').dataset.owner, btn);
    });
    mount.querySelectorAll('[data-revoke-voucher]').forEach((btn) => {
      btn.onclick = () => revokeVoucher(btn.closest('.cp-row').dataset.token, btn);
    });

    const advEl = mount.querySelector('#cpAdv');
    advEl.addEventListener('toggle', () => { advOpen = advEl.open; });
    mount.querySelector('#cpAdvSave').onclick = saveAdvanced;
  }

  function startInlineAliasEdit(row, targetAid) {
    if (!row || !targetAid || row.querySelector('.cp-alias-inp')) return;
    const main = row.querySelector('.cp-row-main');
    const cur = editableLocalRemarkOf(targetAid);
    const inp = document.createElement('input');
    inp.type = 'text';
    inp.className = 'cp-alias-inp';
    inp.maxLength = 48;
    inp.value = cur;
    inp.placeholder = t('agent.remark.placeholder');
    main.innerHTML = '';
    main.appendChild(inp);
    inp.focus();
    inp.select();
    let done = false;
    const finish = (save) => {
      if (done) return;
      done = true;
      if (save) setLocalRemark(targetAid, inp.value.trim());
      paint();
    };
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); finish(true); }
      if (e.key === 'Escape') { e.preventDefault(); finish(false); }
    });
    inp.addEventListener('blur', () => finish(true));
  }

  async function reload() {
    authBlocked = false;
    const myGen = ++gen;
    const next = await api(basePath);
    if (destroyed || !mount.isConnected) {
      destroy();
      return;
    }
    if (myGen !== gen) return;
    state = next;
    if (!(state?.config?.enabled) || (activeQr && !activeVouchers().some((v) => v.token === activeQr.token))) {
      closeActiveQr();
    }
    paint();
    onChange?.(state);
    syncWatch();
  }

  async function toggle(ev) {
    const b = ev.currentTarget;
    setLoading(b, true);
    gen++;
    try {
      await api(basePath, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !(state.config && state.config.enabled) }),
      });
      await reload();
    } catch (e) {
      toast(t('common.error', { msg: e.message }), 'err');
    } finally {
      setLoading(b, false);
    }
  }

  async function createVoucher() {
    const btn = mount.querySelector('#cpVCreate');
    const label = (mount.querySelector('#cpVLabel')?.value || '').trim();
    if (!btn) return;
    setLoading(btn, true);
    gen++;
    try {
      const body = label ? { label } : {};
      const out = await api(`${basePath}/vouchers`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      await reload();
      if (out?.voucher) {
        openVoucherQr({
          token: out.record?.token || '',
          label,
          voucher: out.voucher,
        });
      }
    } catch (e) {
      toast(t('common.error', { msg: e.message }), 'err');
    } finally {
      setLoading(btn, false);
    }
  }

  async function revokeClient(ownerAid, btn) {
    if (!ownerAid || !confirm(t('custody.host.client_revoke_confirm'))) return;
    setLoading(btn, true);
    gen++;
    try {
      await api(`${basePath}/clients/${encodeURIComponent(ownerAid)}`, { method: 'DELETE' });
      await reload();
    } catch (e) {
      toast(t('common.error', { msg: e.message }), 'err');
    } finally {
      setLoading(btn, false);
    }
  }

  async function revokeVoucher(token, btn) {
    if (!token) return;
    setLoading(btn, true);
    gen++;
    try {
      await api(`${basePath}/vouchers/${encodeURIComponent(token)}`, { method: 'DELETE' });
      await reload();
    } catch (e) {
      toast(t('common.error', { msg: e.message }), 'err');
    } finally {
      setLoading(btn, false);
    }
  }

  async function saveAdvanced(ev) {
    const b = ev.currentTarget;
    const maxMsgs = parseInt(mount.querySelector('#cpMaxMsgs')?.value || '', 10);
    const maxMiB = parseInt(mount.querySelector('#cpMaxMiB')?.value || '', 10);
    const maxDays = parseInt(mount.querySelector('#cpMaxDays')?.value || '', 10);
    const policy = mount.querySelector('#cpPolicy')?.value || 'bearer_or_pow';
    const patch = { default_policy: policy };
    if (Number.isFinite(maxMsgs) && maxMsgs > 0) patch.default_max_msgs = maxMsgs;
    if (Number.isFinite(maxMiB) && maxMiB > 0) patch.default_max_bytes = maxMiB * 1024 * 1024;
    if (Number.isFinite(maxDays) && maxDays > 0) patch.default_max_ttl_sec = maxDays * 86400;
    setLoading(b, true);
    gen++;
    try {
      await api(basePath, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      toast(t('custody.host.saved'), 'ok');
      await reload();
    } catch (e) {
      toast(t('common.error', { msg: e.message }), 'err');
    } finally {
      setLoading(b, false);
    }
  }

  paint();
  syncWatch();

  return {
    setOnChange(fn) { onChange = fn; },
    enabled() { return !!(state.config && state.config.enabled); },
    refresh() {
      return reload().catch((e) => {
        if (e && (e.status === 401 || e.status === 403)) {
          authBlocked = true;
          stopWatch();
        }
      });
    },
    syncWatch,
    destroy,
  };
}

/**
 * Open Offline Post hosting modal for an individual local Agent AID
 * (mounted from the Agent card's service tile, reusing mountCustodyHost).
 */
export function openCustodyHostModal(ctx, agent) {
  const { t, api, openModal, onRefresh } = ctx;
  const aid = agent.aid;
  const alias = displayNameOf(aid);
  const basePath = `/agents/${encodeURIComponent(aid)}/custody/host`;
  let prevEnabled = !!agent.custody_host_enabled;
  let dirty = false;
  let panel = null;
  let modalClosed = false;

  openModal({
    title: t('custody.host.btn'),
    wide: true,
    body: `
      <div class="pub-modal-card">
        <div class="pub-modal-identity-row profile-modal-identity-row">
          <span class="pub-modal-alias">${esc(alias)}</span>
          <span class="mono muted">${esc(shortAid(aid))}</span>
        </div>
      </div>
      <div id="cpAgentHostMount" class="ra-inline" style="margin-top:0">
        <span class="muted">${esc(t('common.loading'))}</span>
      </div>`,
    onMount(root) {
      const mount = root.querySelector('#cpAgentHostMount');
      api(basePath).then((st) => {
        if (modalClosed || !mount.isConnected) return;
        prevEnabled = !!(st?.config?.enabled);
        panel = mountCustodyHost(mount, ctx, st, { basePath });
        panel.setOnChange((next) => {
          const nextOn = !!(next?.config?.enabled);
          if (nextOn !== prevEnabled) {
            prevEnabled = nextOn;
            dirty = true;
          }
        });
      }).catch((e) => {
        if (modalClosed || !mount.isConnected) return;
        mount.innerHTML = `<p style="color:var(--error);margin:0;font-size:.83rem">${esc(t('common.error', { msg: e.message }))}</p>`;
      });
    },
    onClose() {
      modalClosed = true;
      panel?.destroy();
      panel = null;
      if (dirty) onRefresh?.();
    },
  });
}
