import { esc, shortAid, setLoading } from './util.js';
import { displayNameOf, resolveDisplayName, editableLocalRemarkOf, setLocalRemark } from './identity-names.js';

function fmtBytes(n) {
  const b = Number(n) || 0;
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(b % (1024 * 1024) === 0 ? 0 : 1)} MiB`;
  if (b >= 1024) return `${(b / 1024).toFixed(0)} KiB`;
  return `${b} B`;
}

function parseCustodianAid(uri) {
  const s = String(uri || '').trim();
  if (!s.startsWith('a2al://')) return '';
  return s.slice('a2al://'.length).split(/[/?#]/)[0].trim();
}

function shortCustodianUri(uri) {
  const aid = parseCustodianAid(uri);
  if (aid) return shortAid(aid);
  return String(uri || '').trim();
}

/**
 * Lightweight per-AID Offline Delegation (client) modal.
 * Direction: delegate THIS identity's offline messages to a trusted Offline Post.
 * Strictly consumes public /agents/{aid}/custody* endpoints (GET has no heartbeat).
 */
export function openCustodyAgentModal(ctx, agent) {
  const { t, api, toast, openModal } = ctx;
  const aid = agent.aid;
  const alias = displayNameOf(aid);

  openModal({
    title: t('custody.delegate.title'),
    wide: true,
    body: `
      <div class="pub-modal-card">
        <div class="pub-modal-identity-row profile-modal-identity-row">
          <span class="pub-modal-alias">${esc(alias)}</span>
          <span class="mono muted">${esc(shortAid(aid))}</span>
        </div>
      </div>

      <div class="cp-guide-box">
        <div class="cp-guide-lead">${esc(t('custody.delegate.lead'))}</div>
        <details class="cp-why-push">
          <summary>${esc(t('custody.delegate.why_no_push_q'))}</summary>
          <p class="muted">${esc(t('custody.delegate.why_no_push_a'))}</p>
        </details>
      </div>

      <div id="cpDelegateBody" style="margin-top:1rem">
        <span class="muted">${esc(t('common.loading'))}</span>
      </div>`,
    onMount(root) {
      const bodyEl = root.querySelector('#cpDelegateBody');
      let state = { routes: [] };

      function paint() {
        const routes = Array.isArray(state.routes) ? state.routes : [];
        const hasRoutes = routes.length > 0;

        if (!hasRoutes) {
          bodyEl.innerHTML = `
            <div class="cp-steps">
              <div class="cp-step">
                <span class="cp-step-num">1</span>
                <div>
                  <div class="cp-step-title">${esc(t('custody.delegate.step1_title'))}</div>
                  <div class="muted cp-step-desc">${esc(t('custody.delegate.step1_desc'))}</div>
                </div>
              </div>
              <div class="cp-step">
                <span class="cp-step-num">2</span>
                <div style="flex:1;min-width:0">
                  <div class="cp-step-title">${esc(t('custody.delegate.step2_title'))}</div>
                  <div class="muted cp-step-desc">${esc(t('custody.delegate.step2_desc'))}</div>
                  <div style="display:flex;gap:.35rem;margin-top:.55rem;flex-wrap:wrap">
                    <input type="text" id="cpBindVoucher" placeholder="${esc(t('custody.delegate.bind_ph'))}" style="flex:1;min-width:12rem" autocomplete="off" spellcheck="false" />
                    <button type="button" class="btn btn-primary btn-sm" id="cpBindBtn">${esc(t('custody.delegate.bind_btn'))}</button>
                  </div>
                </div>
              </div>
            </div>
            <div class="pub-modal-section" style="margin-top:1rem">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
                <span class="muted" style="font-size:.8rem">${esc(t('custody.delegate.peer_sync_hint'))}</span>
                <button type="button" class="btn btn-ghost btn-sm" id="cpSyncPeers">${esc(t('custody.delegate.sync_peers'))}</button>
              </div>
            </div>`;
        } else {
          bodyEl.innerHTML = `
            <label class="cp-sec-lbl">${esc(t('custody.delegate.routes_title'))}</label>
            <div id="cpRoutes" style="margin-top:.4rem">
              ${routes.map((r) => {
                const uri = r.route?.uri || '';
                const custAid = parseCustodianAid(uri);
                const res = custAid ? resolveDisplayName(custAid, { extraFallback: r.label }) : null;
                const dispName = (res && !res.isFallback) ? res.name : (r.label || '');
                const days = Math.max(1, Math.round((Number(r.max_ttl_sec) || 7 * 86400) / 86400));
                const meta = (r.max_msgs || r.max_bytes)
                  ? t('custody.delegate.route_meta', {
                      msgs: r.max_msgs || 0,
                      size: fmtBytes(r.max_bytes),
                      days,
                    })
                  : '';
                return `
                  <div class="cp-row" data-uri="${esc(uri)}" data-cust-aid="${esc(custAid)}">
                    <div class="cp-row-main">
                      ${dispName ? `<span class="cp-row-label" data-alias-lbl>${esc(dispName)}</span>` : ''}
                      <code class="mono" title="${esc(uri)}">${esc(shortCustodianUri(uri))}</code>
                      ${custAid ? `<button type="button" class="btn btn-ghost btn-xs" data-edit-alias title="${esc(t('agent.alias.set'))}">✎</button>` : ''}
                      ${meta ? `<span class="muted cp-row-meta">${esc(meta)}</span>` : ''}
                    </div>
                    <button type="button" class="btn btn-ghost btn-xs" data-unbind>${esc(t('custody.delegate.unbind_btn'))}</button>
                  </div>`;
              }).join('')}
            </div>
            <p class="muted" style="margin:.45rem 0 0;font-size:.79rem;line-height:1.45">${esc(t('custody.delegate.active_note'))}</p>

            <div class="pub-modal-section" style="margin-top:1rem">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
                <label class="cp-sec-lbl" style="margin:0">${esc(t('custody.delegate.sync_title'))}</label>
                <div style="display:flex;gap:6px;flex-wrap:wrap">
                  <button type="button" class="btn btn-secondary btn-sm" id="cpSyncOwn">${esc(t('custody.delegate.sync_own'))}</button>
                  <button type="button" class="btn btn-ghost btn-sm" id="cpSyncPeers">${esc(t('custody.delegate.sync_peers'))}</button>
                </div>
              </div>
            </div>

            <details class="cp-adv" style="margin-top:1rem">
              <summary>${esc(t('custody.delegate.add_backup'))}</summary>
              <div style="display:flex;gap:.35rem;margin-top:.55rem;flex-wrap:wrap">
                <input type="text" id="cpBindVoucher" placeholder="${esc(t('custody.delegate.bind_ph'))}" style="flex:1;min-width:12rem" autocomplete="off" spellcheck="false" />
                <button type="button" class="btn btn-primary btn-sm" id="cpBindBtn">${esc(t('custody.delegate.bind_btn'))}</button>
              </div>
            </details>`;
        }

        const voucherInp = bodyEl.querySelector('#cpBindVoucher');
        const bindBtn = bodyEl.querySelector('#cpBindBtn');
        if (bindBtn && voucherInp) {
          bindBtn.onclick = () => bind(voucherInp, bindBtn);
          voucherInp.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') bind(voucherInp, bindBtn);
          });
        }
        bodyEl.querySelectorAll('[data-edit-alias]').forEach((btn) => {
          const row = btn.closest('.cp-row');
          btn.onclick = () => startInlineAliasEdit(row, row.dataset.custAid);
        });
        bodyEl.querySelectorAll('[data-unbind]').forEach((btn) => {
          btn.onclick = () => unbind(btn.closest('.cp-row').dataset.uri, btn);
        });
        const syncOwnBtn = bodyEl.querySelector('#cpSyncOwn');
        if (syncOwnBtn) syncOwnBtn.onclick = () => runSync(false, syncOwnBtn);
        const syncPeersBtn = bodyEl.querySelector('#cpSyncPeers');
        if (syncPeersBtn) syncPeersBtn.onclick = () => runSync(true, syncPeersBtn);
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
        state = await api(`/agents/${encodeURIComponent(aid)}/custody`);
        paint();
      }

      async function bind(inp, btn) {
        const voucher = (inp.value || '').trim();
        if (!voucher) return;
        setLoading(btn, true);
        try {
          await api(`/agents/${encodeURIComponent(aid)}/custody/bind`, {
            method: 'POST',
            body: JSON.stringify({ voucher }),
          });
          inp.value = '';
          toast(t('custody.delegate.bind_ok'), 'ok');
          await reload();
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(btn, false);
        }
      }

      async function unbind(uri, btn) {
        if (!uri || !confirm(t('custody.delegate.unbind_confirm'))) return;
        setLoading(btn, true);
        try {
          await api(`/agents/${encodeURIComponent(aid)}/custody/unbind`, {
            method: 'POST',
            body: JSON.stringify({ uri }),
          });
          toast(t('custody.delegate.unbind_ok'), 'ok');
          await reload();
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(btn, false);
        }
      }

      async function runSync(checkOfflinePeers, btn) {
        setLoading(btn, true);
        try {
          const out = await api(`/agents/${encodeURIComponent(aid)}/custody/sync`, {
            method: 'POST',
            body: JSON.stringify({ check_offline_peers: checkOfflinePeers }),
          });
          const fetched = Number(out?.fetched) || 0;
          const acked = Number(out?.acked_staged) || 0;
          const partialErr = out?.own_error || out?.peer_error || '';
          if (partialErr) {
            toast(t('custody.delegate.sync_warn', { fetched, err: partialErr }), 'warn', 5000);
          } else if (fetched > 0 || acked > 0) {
            toast(t('custody.delegate.sync_ok', { fetched, acked }), 'ok');
          } else {
            toast(t('custody.delegate.sync_none'), 'info');
          }
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(btn, false);
        }
      }

      reload().catch((e) => {
        bodyEl.innerHTML = `<p style="color:var(--error);margin:0;font-size:.83rem">${esc(t('common.error', { msg: e.message }))}</p>`;
      });
    },
  });
}
