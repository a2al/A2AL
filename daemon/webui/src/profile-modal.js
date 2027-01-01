import {
  esc,
  shortAid,
  setLoading,
  parseTags,
  fetchAgentCardForAgent,
  profileDraftFromAgent,
  profileDraftFromCardJson,
  mergeProfileDraft,
  agentCardUrlFromServiceTcp,
} from './util.js';
import {
  aidIdenticonHTML,
  resolveDisplayName,
  getOwnTierValues,
  hasPublicAgentCard,
  hydrateOwnCard,
  saveOwnNickname,
  savePublicAgentCard,
  withdrawPublicAgentCard,
  getOwnAgent,
} from './identity-names.js';

/** Status lamp matching custodyLampHTML visual language (green when hung, gray when off). */
export function cardLampHTML(on) {
  return `<span class="ra-lamp${on ? ' ok' : ''}" aria-hidden="true"></span>`;
}

/** Shown next to own AID title only when directed friend/group nickname is active. */
export function nicknameBadgeHTML(t, scope) {
  if (scope === 'relations') {
    return `<span class="k-tag vis-tag vis-relations">${esc(t('nickname.badge.relations'))}</span>`;
  }
  return '';
}

function scopeSegHTML(t, active) {
  const opts = [
    ['local', t('nickname.scope.local')],
    ['relations', t('nickname.scope.relations')],
  ];
  return `<div class="vis-seg" role="radiogroup" aria-label="${esc(t('nickname.scope.label'))}">${opts
    .map(([v, lbl]) => `<button type="button" class="vis-seg-btn${active === v ? ' active' : ''}" data-scope="${v}" aria-pressed="${active === v ? 'true' : 'false'}">${esc(lbl)}</button>`)
    .join('')}</div>`;
}

function scopeHintText(t, scope, pubName) {
  if (scope === 'relations') return t('nickname.scope.relations_hint');
  if (pubName) return t('nickname.scope.local_hint_with_card', { card: pubName });
  return t('nickname.scope.local_hint');
}

function syncCardLabelText(t, tiers) {
  if (!tiers.hasPublicCard) return t('nickname.sync_card.hang');
  if (tiers.pubName) return t('nickname.sync_card.update_named', { card: tiers.pubName });
  return t('nickname.sync_card.update');
}

function tierStoredNickname(tiers, scope) {
  return scope === 'relations' ? tiers.relName : tiers.localName;
}

/**
 * Mount the unified inline Communication Nickname editor for any own AID
 * (used by Agents card ✎ and Session header ✏).
 *
 * Plane 1 (directed / internal): 2-state scope ('local' | 'relations')
 * + optional unchecked shortcut checkbox to hang out / sync the Public Agent Card name.
 * Never withdraws a hung Public Agent Card from here.
 */
export function mountOwnNameEditor(container, { ctx, agent, heading = '', onSaved, onCancel }) {
  const { t, api, toast } = ctx;
  const aid = agent?.aid;
  if (!container || !aid) return;

  const initialRes = resolveDisplayName(aid);
  let tiers = getOwnTierValues(aid);
  let initialScope = tiers.nicknameScope;
  let scope = initialScope;
  const initVal = tierStoredNickname(tiers, scope);
  const initPh = tiers.pubName
    ? t('nickname.placeholder_with_card', { card: tiers.pubName })
    : (initialRes.isFallback ? initialRes.name : t('agent.name.placeholder'));

  container.innerHTML = `
    <div class="own-name-ed">
      ${heading ? `<div class="own-name-heading">${esc(heading)}</div>` : ''}
      <label>${esc(t('nickname.label'))}</label>
      <input type="text" class="own-name-inp" maxlength="48"
        value="${esc(initVal)}" placeholder="${esc(initPh)}" />
      <div class="own-name-vis-row">
        <span class="own-name-vis-lbl">${esc(t('nickname.scope.label'))}</span>
        ${scopeSegHTML(t, scope)}
      </div>
      <div class="hint own-name-hint">${esc(scopeHintText(t, scope, tiers.pubName))}</div>
      <label class="own-name-sync-chk">
        <input type="checkbox" data-sync-card ${initVal ? '' : 'disabled'} />
        <span data-sync-card-lbl>${esc(syncCardLabelText(t, tiers))}</span>
      </label>
      <div class="own-name-acts">
        <button type="button" class="btn btn-primary btn-xs" data-own-save>${esc(t('common.save'))}</button>
        <button type="button" class="btn btn-secondary btn-xs" data-own-cancel>${esc(t('common.cancel'))}</button>
      </div>
    </div>`;

  const inp = container.querySelector('.own-name-inp');
  const hintEl = container.querySelector('.own-name-hint');
  const syncChk = container.querySelector('[data-sync-card]');
  const syncLbl = container.querySelector('[data-sync-card-lbl]');
  const saveBtn = container.querySelector('[data-own-save]');
  const cancelBtn = container.querySelector('[data-own-cancel]');
  let scopeTouched = false;
  let nameEdited = false;

  const updateSyncEnabled = () => {
    const hasName = !!inp.value.trim();
    syncChk.disabled = !hasName;
    if (!hasName) syncChk.checked = false;
  };

  const setScope = (nextScope, { syncInput = false } = {}) => {
    scope = nextScope === 'relations' ? 'relations' : 'local';
    container.querySelectorAll('[data-scope]').forEach((b) => {
      const on = b.dataset.scope === scope;
      b.classList.toggle('active', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    tiers = getOwnTierValues(aid);
    if (hintEl) hintEl.textContent = scopeHintText(t, scope, tiers.pubName);
    if (syncInput && !nameEdited) {
      const stored = tierStoredNickname(tiers, scope);
      if (stored) inp.value = stored;
    }
    updateSyncEnabled();
  };

  container.querySelectorAll('[data-scope]').forEach((b) => {
    b.onclick = () => {
      scopeTouched = true;
      setScope(b.dataset.scope, { syncInput: true });
    };
  });
  inp.addEventListener('input', () => {
    nameEdited = true;
    updateSyncEnabled();
  });

  // Refresh loopback relation-card state in case Mobile/CLI updated it externally.
  hydrateOwnCard(api, aid).then(() => {
    if (scopeTouched || nameEdited || !container.isConnected) return;
    tiers = getOwnTierValues(aid);
    initialScope = tiers.nicknameScope;
    setScope(initialScope, { syncInput: false });
    inp.value = tierStoredNickname(tiers, initialScope);
    if (syncLbl) syncLbl.textContent = syncCardLabelText(t, tiers);
    updateSyncEnabled();
  }).catch(() => {});

  const doSave = async () => {
    tiers = getOwnTierValues(aid);
    const isRelDowngrade = initialScope === 'relations' && scope === 'local' && tiers.hasRelCard;
    if (isRelDowngrade && !confirm(t('nickname.downgrade_rel_confirm'))) return;

    const trimmed = inp.value.trim();
    const syncPublicCard = !!syncChk.checked && !!trimmed;

    setLoading(saveBtn, true);
    try {
      const latestAgent = getOwnAgent(aid) || agent;
      const res = await saveOwnNickname(api, aid, {
        name: trimmed,
        scope,
        withdrawRelation: isRelDowngrade,
        syncPublicCard,
        agent: latestAgent,
      });
      toast(t(syncPublicCard ? 'nickname.saved_with_card' : 'common.sent'), 'ok');
      onSaved?.(res);
    } catch (e) {
      toast(t('common.error', { msg: e.message || e }), 'err');
    } finally {
      setLoading(saveBtn, false);
    }
  };

  saveBtn.onclick = doSave;
  cancelBtn.onclick = () => onCancel?.();
  inp.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); doSave(); }
    if (e.key === 'Escape') { e.preventDefault(); onCancel?.(); }
  });
  inp.focus();
  inp.select();
}

function applyDraftToForm(root, draft) {
  root.querySelector('#pfName').value = draft.name || '';
  root.querySelector('#pfBrief').value = draft.brief || '';
  root.querySelector('#pfProtos').value = (draft.protocols || []).join(' ');
  root.querySelector('#pfModalities').value = (draft.modalities || []).join(' ');
}

function readDraftFromForm(root) {
  return {
    name: root.querySelector('#pfName').value.trim(),
    brief: root.querySelector('#pfBrief').value.trim(),
    protocols: parseTags(root.querySelector('#pfProtos').value),
    modalities: parseTags(root.querySelector('#pfModalities').value),
  };
}

/**
 * Plane 2 — Public Agent Card (RecType 0x02) modal.
 * Pure DHT broadcast presentation (Discover, Agent Wall, community showcase);
 * independent of Capabilities and independent of communication nicknames.
 */
export function openProfileModal(ctx, agent) {
  const { t, api, toast, openModal, onRefresh } = ctx;
  const latestAg = getOwnAgent(agent.aid) || agent;
  const resolved = resolveDisplayName(agent.aid);
  const hung = hasPublicAgentCard(latestAg);
  let draft = profileDraftFromAgent(latestAg);
  let cardUrl = agentCardUrlFromServiceTcp(latestAg.service_tcp) || '';
  let lastCard = null;

  openModal({
    title: t('card.modal.title'),
    wide: true,
    noBackdropClose: true,
    body: `
      <div class="pub-modal-card">
        <div class="pub-modal-identity-row profile-modal-identity-row">
          ${aidIdenticonHTML(agent.aid, 'gb-av')}
          <span class="pub-modal-alias">${esc(draft.name || resolved.name)}</span>
          <span class="k-tag card-status-pill${hung ? ' is-on' : ''}">${cardLampHTML(hung)} ${esc(t(hung ? 'card.status.hung' : 'card.status.none'))}</span>
          <span class="mono muted">${esc(shortAid(agent.aid))}</span>
        </div>
        <div class="profile-modal-scope">${esc(t('card.modal.scope_hint'))}</div>
      </div>

      <div class="pub-modal-tool-box">
        <button type="button" class="btn btn-secondary btn-sm" id="pfFill">${esc(t('profile.modal.fill_from_card'))}</button>
        <span class="hint">${esc(t('profile.modal.fill_from_card.hint'))}</span>
      </div>

      <div class="pub-modal-section" style="margin-top:1.3rem;padding-top:1.3rem">
        <div class="field">
          <label>${esc(t('card.modal.name'))}</label>
          <input type="text" id="pfName" maxlength="48" value="${esc(draft.name)}" placeholder="${esc(t('profile.modal.name_placeholder'))}" />
          <div class="hint">${esc(t('card.modal.name_hint'))}</div>
        </div>
        <div class="field" style="margin-bottom:0">
          <label>${esc(t('profile.modal.brief'))}</label>
          <textarea id="pfBrief" rows="2" style="width:100%" placeholder="${esc(t('profile.modal.brief_placeholder'))}">${esc(draft.brief)}</textarea>
          <div class="hint">${esc(t('profile.modal.brief_hint'))}</div>
        </div>
      </div>

      <details class="pub-modal-section">
        <summary>${esc(t('profile.modal.advanced'))}</summary>
        <div class="form-grid-2" style="margin-top:.85rem">
          <div class="field" style="margin-bottom:0">
            <label>${esc(t('profile.modal.protocols'))}</label>
            <input type="text" id="pfProtos" value="${esc((draft.protocols || []).join(' '))}" placeholder="${esc(t('profile.modal.protocols_placeholder'))}" />
            <div class="hint">${esc(t('profile.modal.tags_hint'))}</div>
          </div>
          <div class="field" style="margin-bottom:0">
            <label>${esc(t('profile.modal.modalities'))}</label>
            <input type="text" id="pfModalities" value="${esc((draft.modalities || []).join(' '))}" placeholder="${esc(t('profile.modal.modalities_placeholder'))}" />
            <div class="hint">${esc(t('profile.modal.tags_hint'))}</div>
          </div>
        </div>
      </details>

      <div class="pub-modal-actions card-modal-actions">
        ${hung ? `<button type="button" class="btn btn-danger btn-sm" id="pfWithdraw" style="margin-right:auto">${esc(t('card.modal.withdraw'))}</button>` : ''}
        <button type="button" class="btn btn-secondary" data-close>${esc(t('common.cancel'))}</button>
        <button type="button" class="btn btn-primary" id="pfSave">${esc(t(hung ? 'card.modal.update' : 'card.modal.hang'))}</button>
      </div>`,
    onMount(root, { close }) {
      const fillBtn = root.querySelector('#pfFill');
      const withdrawBtn = root.querySelector('#pfWithdraw');

      function updateFillBtn() {
        fillBtn.disabled = !lastCard && !latestAg.service_tcp;
      }
      updateFillBtn();

      async function loadCard(silent) {
        const got = await fetchAgentCardForAgent(api, agent.aid, latestAg.service_tcp);
        if (!got) {
          if (!silent) toast(t('profile.modal.source.none'), 'warn');
          cardUrl = '';
          lastCard = null;
          updateFillBtn();
          return null;
        }
        lastCard = got.json;
        cardUrl = got.url;
        return got;
      }

      async function applyFromCard({ overwrite, silent }) {
        const got = overwrite
          ? await loadCard(silent)
          : (lastCard ? { json: lastCard, url: cardUrl } : await loadCard(silent));
        if (!got) return;
        const incoming = profileDraftFromCardJson(got.json);
        draft = mergeProfileDraft(readDraftFromForm(root), incoming, { overwrite });
        applyDraftToForm(root, draft);
        updateFillBtn();
        if (!silent) toast(t('profile.modal.fill_ok'), 'ok');
      }

      fillBtn.onclick = async (ev) => {
        const b = ev.currentTarget;
        setLoading(b, true);
        try {
          await applyFromCard({ overwrite: true, silent: false });
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(b, false);
        }
      };

      if (withdrawBtn) {
        withdrawBtn.onclick = async (ev) => {
          if (!confirm(t('card.modal.withdraw_confirm'))) return;
          const b = ev.currentTarget;
          setLoading(b, true);
          try {
            await withdrawPublicAgentCard(api, agent.aid, { agent: getOwnAgent(agent.aid) || latestAg });
            toast(t('card.modal.withdrawn'), 'ok');
            close();
            onRefresh();
          } catch (e) {
            toast(t('common.error', { msg: e.message }), 'err');
          } finally {
            setLoading(b, false);
          }
        };
      }

      root.querySelector('#pfSave').onclick = async (ev) => {
        draft = readDraftFromForm(root);
        if (!draft.name && !draft.brief && !draft.protocols.length && !draft.modalities.length) {
          toast(t('card.modal.empty_warn'), 'warn');
          return;
        }
        const b = ev.currentTarget;
        setLoading(b, true);
        try {
          await savePublicAgentCard(api, agent.aid, {
            name: draft.name,
            brief: draft.brief,
            protocols: draft.protocols,
            modalities: draft.modalities,
            includeProfileFields: true,
            agent: getOwnAgent(agent.aid) || latestAg,
          });
          toast(t('common.sent'), 'ok');
          close();
          onRefresh();
        } catch (e) {
          toast(t('common.error', { msg: e.message }), 'err');
        } finally {
          setLoading(b, false);
        }
      };

      (async () => {
        try {
          await applyFromCard({ overwrite: false, silent: true });
        } catch (_) {}
      })();
    },
  });
}
