import { setAliasOf } from '../util.js';
import { getFavorites, setFavorites } from '../address-book.js';

export function loadFavs() {
  return getFavorites();
}

export function isFaved(aid) {
  return loadFavs().some((f) => f.aid === aid);
}

/**
 * Add an AID to favorites.
 * Returns { added: true } or { added: false, reason: 'dup' }.
 * Only stores a local remark when the user explicitly supplied one — never
 * writes an auto-generated placeholder into address_book.json.
 */
export function addFav(aid, alias, skill, protocols) {
  const list = loadFavs().slice();
  if (list.some((f) => f.aid === aid)) return { added: false, reason: 'dup' };
  const trimmed = String(alias || '').trim();
  if (trimmed) setAliasOf(aid, trimmed);
  const id = list.length === 0 ? 1 : Math.max(...list.map((f) => f.id)) + 1;
  list.push({
    id,
    aid,
    skill: skill || '',
    protocols: Array.isArray(protocols) ? protocols : [],
    addedAt: Date.now(),
  });
  setFavorites(list);
  return { added: true };
}

export function removeFav(id) {
  setFavorites(loadFavs().filter((f) => f.id !== id));
}
