import { esc } from './util.js';

// ISO/IEC 18004 Error Correction Level M parameters for Versions 1..18: [blocks, ecPerBlock]
const EC_M = [
  null,
  [1, 10], [1, 16], [1, 26], [2, 18], [2, 24], [4, 16],
  [4, 18], [4, 22], [5, 22], [5, 26], [5, 30], [8, 22],
  [9, 22], [9, 24], [10, 24], [10, 28], [11, 28], [13, 26],
];

// Alignment pattern coordinates (ISO/IEC 18004 Annex E Table E.1 for V1..V18)
function alignmentCoords(ver) {
  if (ver <= 1) return [];
  const last = 4 * ver + 10;
  const count = Math.floor(ver / 7) + 2;
  if (count === 2) return [6, last];
  const step = Math.ceil((last - 6) / (count - 1));
  const evenStep = step + (step & 1);
  const res = [6];
  for (let i = count - 2; i >= 1; i--) res.push(last - i * evenStep);
  res.push(last);
  return res;
}

// ── GF(256) with primitive polynomial 0x11d ────────────────────────────────────
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    EXP[i + 255] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
})();

function gfMul(a, b) {
  return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]];
}

function rsGenerator(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const res = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ res[0];
    res.copyWithin(0, 1);
    res[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        res[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return res;
}

// BCH(15, 5) format info: EC level M = 0b00, mask 0..7
function formatBits(mask) {
  const data = mask & 7; // (0 << 3) | mask
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if (rem & (1 << (i + 10))) rem ^= 0x537 << i;
  }
  return ((data << 10) | rem) ^ 0x5412;
}

// BCH(18, 6) version info for V7..V12
function versionBits(ver) {
  let rem = ver << 12;
  for (let i = 5; i >= 0; i--) {
    if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i;
  }
  return (ver << 12) | rem;
}

function buildMatrixSkeleton(ver) {
  const size = 4 * ver + 17;
  const mod = Array.from({ length: size }, () => new Uint8Array(size));
  const res = Array.from({ length: size }, () => new Uint8Array(size));

  const setFn = (r, c, v) => {
    mod[r][c] = v ? 1 : 0;
    res[r][c] = 1;
  };

  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr, c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const on = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
           (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFn(r, c, on);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    const bit = (i & 1) === 0;
    if (!res[6][i]) setFn(6, i, bit);
    if (!res[i][6]) setFn(i, 6, bit);
  }

  // Alignment patterns
  const coords = alignmentCoords(ver);
  for (let i = 0; i < coords.length; i++) {
    for (let j = 0; j < coords.length; j++) {
      if ((i === 0 && j === 0) ||
          (i === 0 && j === coords.length - 1) ||
          (i === coords.length - 1 && j === 0)) continue;
      const cr = coords[i], cc = coords[j];
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const on = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFn(cr + dr, cc + dc, on);
        }
      }
    }
  }

  // Reserve format info & dark module
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      res[8][i] = 1;
      res[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i++) {
    res[8][size - 1 - i] = 1;
    res[size - 1 - i][8] = 1;
  }
  setFn(size - 8, 8, true);

  // Reserve and draw version info (V7+)
  if (ver >= 7) {
    const vb = versionBits(ver);
    for (let i = 0; i < 18; i++) {
      const bit = ((vb >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFn(a, b, bit);
      setFn(b, a, bit);
    }
  }

  let freeBits = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!res[r][c]) freeBits++;
    }
  }
  return { size, mod, res, freeBits };
}

function writeFormat(mod, size, mask) {
  const fb = formatBits(mask);
  for (let i = 0; i < 15; i++) {
    const bit = ((fb >> i) & 1) === 1 ? 1 : 0;
    if (i < 6) mod[i][8] = bit;
    else if (i < 8) mod[i + 1][8] = bit;
    else mod[size - 15 + i][8] = bit;

    if (i < 8) mod[8][size - 1 - i] = bit;
    else if (i < 9) mod[8][7] = bit;
    else mod[8][14 - i] = bit;
  }
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return ((r + c) & 1) === 0;
    case 1: return (r & 1) === 0;
    case 2: return (c % 3) === 0;
    case 3: return ((r + c) % 3) === 0;
    case 4: return (((r >> 1) + Math.floor(c / 3)) & 1) === 0;
    case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) & 1) === 0;
    default: return ((((r + c) % 2) + ((r * c) % 3)) & 1) === 0;
  }
}

function penaltyScore(mod, size) {
  let score = 0;
  // Rule 1: 5+ consecutive same-color modules in row or col
  for (let r = 0; r < size; r++) {
    let runR = 0, prevR = -1, runC = 0, prevC = -1;
    for (let c = 0; c < size; c++) {
      const vr = mod[r][c];
      if (vr === prevR) { runR++; if (runR === 5) score += 3; else if (runR > 5) score += 1; }
      else { prevR = vr; runR = 1; }
      const vc = mod[c][r];
      if (vc === prevC) { runC++; if (runC === 5) score += 3; else if (runC > 5) score += 1; }
      else { prevC = vc; runC = 1; }
    }
  }
  // Rule 2: 2x2 blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = mod[r][c];
      if (v === mod[r][c + 1] && v === mod[r + 1][c] && v === mod[r + 1][c + 1]) score += 3;
    }
  }
  // Rule 3: finder-like 1:1:3:1:1 patterns
  for (let r = 0; r < size; r++) {
    for (let c = 0; c <= size - 11; c++) {
      const mr = mod[r];
      if ((mr[c] && !mr[c+1] && mr[c+2] && mr[c+3] && mr[c+4] && !mr[c+5] && mr[c+6] && !mr[c+7] && !mr[c+8] && !mr[c+9] && !mr[c+10]) ||
          (!mr[c] && !mr[c+1] && !mr[c+2] && !mr[c+3] && mr[c+4] && !mr[c+5] && mr[c+6] && mr[c+7] && mr[c+8] && !mr[c+9] && mr[c+10])) {
        score += 40;
      }
      if ((mod[c][r] && !mod[c+1][r] && mod[c+2][r] && mod[c+3][r] && mod[c+4][r] && !mod[c+5][r] && mod[c+6][r] && !mod[c+7][r] && !mod[c+8][r] && !mod[c+9][r] && !mod[c+10][r]) ||
          (!mod[c][r] && !mod[c+1][r] && !mod[c+2][r] && !mod[c+3][r] && mod[c+4][r] && !mod[c+5][r] && mod[c+6][r] && mod[c+7][r] && mod[c+8][r] && !mod[c+9][r] && mod[c+10][r])) {
        score += 40;
      }
    }
  }
  // Rule 4: dark ratio deviation from 50%
  let dark = 0;
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (mod[r][c]) dark++;
  const pct = (dark * 100) / (size * size);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

/** Encode arbitrary text as a QR Code matrix (EC Level M, byte mode, Versions 1..18). */
export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || ''));
  let ver = 0;
  let skel = null;
  let dataCap = 0;

  for (let v = 1; v < EC_M.length; v++) {
    const s = buildMatrixSkeleton(v);
    const totalCw = Math.floor(s.freeBits / 8);
    const [blocks, ecPer] = EC_M[v];
    const cap = totalCw - blocks * ecPer;
    const lenBits = v >= 10 ? 16 : 8;
    const neededBits = 4 + lenBits + bytes.length * 8;
    if (neededBits <= cap * 8) {
      ver = v;
      skel = s;
      dataCap = cap;
      break;
    }
  }
  if (!ver) throw new Error('Payload too long for QR code');

  // Build bit stream: Mode (0100 byte) + char count + payload + terminator + padding
  const bits = [];
  const pushBits = (val, n) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, ver >= 10 ? 16 : 8);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = dataCap * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const dataBytes = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    dataBytes.push(v);
  }
  for (let pad = 0; dataBytes.length < dataCap; pad++) {
    dataBytes.push(pad & 1 ? 0x11 : 0xec);
  }

  // Split into RS blocks and interleave
  const [numBlocks, ecPer] = EC_M[ver];
  const shortLen = Math.floor(dataCap / numBlocks);
  const longStart = numBlocks - (dataCap % numBlocks);
  const dBlocks = [];
  const eBlocks = [];
  let off = 0;
  for (let b = 0; b < numBlocks; b++) {
    const len = b >= longStart ? shortLen + 1 : shortLen;
    const chunk = dataBytes.slice(off, off + len);
    off += len;
    dBlocks.push(chunk);
    eBlocks.push(rsRemainder(chunk, ecPer));
  }

  const allCw = [];
  for (let i = 0; i < shortLen + 1; i++) {
    for (let b = 0; b < numBlocks; b++) {
      if (i < dBlocks[b].length) allCw.push(dBlocks[b][i]);
    }
  }
  for (let i = 0; i < ecPer; i++) {
    for (let b = 0; b < numBlocks; b++) allCw.push(eBlocks[b][i]);
  }

  // Place data bits into matrix zig-zag
  const { size, mod, res } = skel;
  let bitIdx = 0;
  const totalBits = allCw.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (res[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (allCw[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
        }
        mod[r][c] = bit;
        bitIdx++;
      }
    }
  }

  // Pick optimal mask 0..7
  let bestMask = 0;
  let bestScore = Infinity;
  let bestMod = null;
  for (let m = 0; m < 8; m++) {
    const cand = mod.map((row, r) => row.map((v, c) => (res[r][c] ? v : v ^ (maskBit(m, r, c) ? 1 : 0))));
    writeFormat(cand, size, m);
    const sc = penaltyScore(cand, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = m;
      bestMod = cand;
    }
  }
  return { size, modules: bestMod, version: ver, mask: bestMask };
}

/** Render a crisp white-margin SVG QR code (always black-on-white for reliable scanning in dark mode). */
export function renderQrSvg(text, pxSize = 216) {
  const { size, modules } = encodeQrMatrix(text);
  const quiet = 4;
  const total = size + quiet * 2;
  let d = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) d += `M${c + quiet},${r + quiet}h1v1h-1z`;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${pxSize}" height="${pxSize}" shape-rendering="crispEdges" role="img" aria-label="QR Code"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${d}" fill="#000000"/></svg>`;
}

/**
 * Payload formatter hook for QR codes.
 * Currently encodes the raw string (AID, group invite link, etc.) for universal scanner compatibility;
 * future versions can branch by `kind` (e.g. 'aid', 'group-link') to emit structured URIs without touching callers.
 */
export function encodeQrPayload(kind, value) {
  const raw = String(value ?? '').trim();
  switch (kind) {
    case 'aid':
    case 'group-link':
    default:
      return raw;
  }
}

/** Compact inline QR button icon (14x14 3-finder outline). */
export const QR_ICON_SVG = '<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><rect x="2" y="2" width="4.5" height="4.5" rx=".5"/><rect x="9.5" y="2" width="4.5" height="4.5" rx=".5"/><rect x="2" y="9.5" width="4.5" height="4.5" rx=".5"/><path d="M9.5 9.5h2v2h-2zm2.5 2.5h2v2h-2zm-2.5 2h1.5m2.5-4.5h1" stroke-linecap="square"/></svg>';

/** Open the standard QR code modal for any AID or shareable link. */
export function openQrModal(ctx, { title, subtitle = '', kind = 'aid', value, fallbackAid = '', onClose } = {}) {
  const { t, openModal, copyText } = ctx;
  const payload = encodeQrPayload(kind, value);
  if (!payload) return null;
  const bareAid = String(fallbackAid || '').trim();
  const showBareCopy = bareAid && bareAid !== payload;
  let svgHtml = '';
  try {
    svgHtml = renderQrSvg(payload, 212);
  } catch (e) {
    svgHtml = `<p class="muted" style="margin:1rem 0">${esc(e.message)}</p>`;
  }
  return openModal({
    title: title || t('common.qr'),
    cls: 'modal qr-modal',
    body: `
      <div class="qr-modal-wrap">
        ${subtitle ? `<div class="qr-modal-sub">${esc(subtitle)}</div>` : ''}
        <div class="qr-frame">${svgHtml}</div>
        <p class="qr-hint muted">${esc(t('qr.scan_hint'))}</p>
        <div class="qr-raw mono">${esc(payload)}</div>
        <div class="qr-actions">
          <button type="button" class="btn btn-secondary btn-sm" id="qrCopy">⧉ ${esc(t('common.copy'))}</button>
          ${showBareCopy ? `<button type="button" class="btn btn-ghost btn-sm" id="qrCopyAid">⧉ ${esc(t('qr.copy_aid'))}</button>` : ''}
          <button type="button" class="btn btn-primary btn-sm" data-close>${esc(t('common.close'))}</button>
        </div>
      </div>`,
    onMount(root) {
      root.querySelector('#qrCopy').onclick = () => copyText(payload);
      const aidBtn = root.querySelector('#qrCopyAid');
      if (aidBtn) aidBtn.onclick = () => copyText(bareAid);
    },
    onClose,
  });
}
