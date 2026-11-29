// Regenerates docs/img/*.svg from the real code and a real run (nothing is drawn by hand):
//   suspect-decay.svg   the recency weight used by suspects.mjs, with the worked example's points
//   hash-chain.svg      a real 4-entry ledger, a one-entry edit, and a fully recomputed forgery
//   sample-size.svg     required users per arm vs the smallest lift worth detecting (from planSampleSize)
//   replay-terminal.svg a captured run of `npm run demo:incident` (paths shortened)
// Usage: node scripts/make-figures.mjs
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { addEntry, load, entryHash, GENESIS } from '../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import { planSampleSize } from '../skills/flagsmith-prove-it/scripts/verdict.mjs';

const root = new URL('..', import.meta.url).pathname;
const out = (name, svg) => { writeFileSync(join(root, 'docs/img', name), svg); console.log('wrote docs/img/' + name); };
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const FONT = "font-family=\"ui-monospace,SFMono-Regular,Menlo,Consolas,monospace\"";
const SANS = "font-family=\"system-ui,-apple-system,Segoe UI,Roboto,sans-serif\"";

// ---------- 1. recency decay ----------
{
  const W = 860, H = 420, L = 70, R = 30, T = 50, B = 70;
  const X = (h) => L + (h / 12) * (W - L - R);
  const Y = (v) => T + (1 - v) * (H - T - B);
  const curve = (w) => Array.from({ length: 121 }, (_, i) => { const h = i / 10; return `${i ? 'L' : 'M'}${X(h).toFixed(1)},${Y(w * Math.pow(0.5, h / 3)).toFixed(1)}`; }).join(' ');
  const pt = (h, w, color, label, dx = 10, dy = -10) => {
    const v = w * Math.pow(0.5, h / 3);
    return `<circle cx="${X(h)}" cy="${Y(v)}" r="6" fill="${color}" stroke="#fff" stroke-width="2"/><text x="${X(h) + dx}" y="${Y(v) + dy}" font-size="13" fill="#111" ${SANS}>${esc(label)} = ${v.toFixed(3)}</text>`;
  };
  const grid = [0, 0.25, 0.5, 0.75, 1].map((v) => `<line x1="${L}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}" stroke="#e5e7eb"/><text x="${L - 10}" y="${Y(v) + 4}" text-anchor="end" font-size="12" fill="#444" ${SANS}>${v}</text>`).join('');
  const ticks = [0, 3, 6, 9, 12].map((h) => `<line x1="${X(h)}" x2="${X(h)}" y1="${T}" y2="${H - B}" stroke="#f1f5f9"/><text x="${X(h)}" y="${H - B + 22}" text-anchor="middle" font-size="12" fill="#444" ${SANS}>${h} h</text>`).join('');
  out('suspect-decay.svg', `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Recency weight decays by half every 3 hours">
<rect width="${W}" height="${H}" rx="12" fill="#ffffff" stroke="#e5e7eb"/>
<text x="${W / 2}" y="28" text-anchor="middle" font-size="16" font-weight="600" fill="#111" ${SANS}>Recency weight of an audit-log change: w · 2^(−Δh / 3)</text>
${grid}${ticks}
<line x1="${L}" x2="${L}" y1="${T}" y2="${H - B}" stroke="#94a3b8"/><line x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}" stroke="#94a3b8"/>
<text x="${W / 2}" y="${H - 22}" text-anchor="middle" font-size="13" fill="#333" ${SANS}>Δh: hours between the change and the incident start (only changes BEFORE the incident count)</text>
<text transform="translate(18 ${(T + H - B) / 2}) rotate(-90)" text-anchor="middle" font-size="13" fill="#333" ${SANS}>weight</text>
<path d="${curve(1)}" fill="none" stroke="#2563eb" stroke-width="3"/><path d="${curve(0.4)}" fill="none" stroke="#9333ea" stroke-width="3" stroke-dasharray="7 5"/>
<rect x="${X(5.3)}" y="${T + 14}" width="${X(12) - X(5.3) - 8}" height="62" rx="8" fill="#f8fafc" stroke="#e5e7eb"/>
<line x1="${X(5.3) + 14}" x2="${X(5.3) + 46}" y1="${T + 36}" y2="${T + 36}" stroke="#2563eb" stroke-width="3"/><text x="${X(5.3) + 56}" y="${T + 40}" font-size="13" fill="#111" ${SANS}>w = 1.0  flag value change (FEATURE_STATE)</text>
<line x1="${X(5.3) + 14}" x2="${X(5.3) + 46}" y1="${T + 60}" y2="${T + 60}" stroke="#9333ea" stroke-width="3" stroke-dasharray="7 5"/><text x="${X(5.3) + 56}" y="${T + 64}" font-size="13" fill="#111" ${SANS}>w = 0.4  flag created or edited (FEATURE)</text>
${[3, 6, 9].map((h) => `<line x1="${X(h)}" x2="${X(h)}" y1="${Y(Math.pow(0.5, h / 3))}" y2="${H - B}" stroke="#2563eb" stroke-dasharray="2 4" opacity=".5"/>`).join('')}
<text x="${X(3) + 6}" y="${Y(0.5) - 8}" font-size="12" fill="#2563eb" ${SANS}>half-life: 0.5 at 3 h</text>
${pt(6 / 60, 1, '#16a34a', 'new_pricing changed 6 min before', 14, 22)}
${pt(95 / 60, 1, '#dc2626', 'dark_mode changed 95 min before', 12, -12)}
${pt(42 / 60, 0.4, '#9333ea', 'new_pricing created 42 min before', 12, -12)}
</svg>`);
}

// ---------- 2. hash chain: honest, edited, forged ----------
{
  const dir = mkdtempSync(join(tmpdir(), 'fig-'));
  const f = join(dir, 'l.jsonl');
  const mk = (phase, note, ts, data = {}) => addEntry(f, { case: 'INC-1', phase, note, ts, data });
  mk('DETECT', 'Checkout 500s', '2026-11-29T14:03:00Z', { incident_at: '2026-11-29T14:02:00Z' });
  mk('SUSPECT', 'top is new_pricing', '2026-11-29T14:04:00Z');
  mk('SNAPSHOT', 'full state saved', '2026-11-29T14:05:00Z', { state: { enabled: true }, rollback_cmd: 'flagsmith flag enable new_pricing' });
  mk('CONTAIN', 'disabled new_pricing', '2026-11-29T14:07:00Z');
  const es = load(f);
  const head = es[3].hash; // what a checkpoint anchored
  const sh = (h) => h.slice(0, 8);
  const edited = es.map((e, i) => (i === 3 ? { ...e, note: 'did nothing' } : e));
  const recomputedBad = entryHash(edited[3]);
  let prev = GENESIS;
  const forged = es.map((e) => { const b = { ...e, note: e.phase === 'CONTAIN' ? 'did nothing' : e.note, prev }; delete b.hash; const n = { ...b, hash: entryHash(b) }; prev = n.hash; return n; });

  const W = 990, H = 640, bw = 200, bh = 92, gap = 40, x0 = 40;
  const block = (i, y, e, { bad = false, label = null, hashText = null, prevText = null } = {}) => {
    const x = x0 + i * (bw + gap);
    const stroke = bad ? '#dc2626' : '#16a34a';
    return `<rect x="${x}" y="${y}" width="${bw}" height="${bh}" rx="8" fill="${bad ? '#fef2f2' : '#f0fdf4'}" stroke="${stroke}" stroke-width="2"/>
<text x="${x + 10}" y="${y + 22}" font-size="13" font-weight="700" fill="#111" ${SANS}>#${e.seq} ${e.phase}</text>
<text x="${x + 10}" y="${y + 42}" font-size="11" fill="#333" ${FONT}>${esc(label ?? e.note).slice(0, 24)}</text>
<text x="${x + 10}" y="${y + 62}" font-size="11" fill="#555" ${FONT}>prev  ${esc(prevText ?? sh(e.prev))}…</text>
<text x="${x + 10}" y="${y + 80}" font-size="11" fill="${bad ? '#b91c1c' : '#166534'}" ${FONT}>hash  ${esc(hashText ?? sh(e.hash))}…</text>`;
  };
  const arrows = (y) => [0, 1, 2].map((i) => `<path d="M${x0 + (i + 1) * bw + i * gap + 2},${y + bh / 2} h${gap - 6}" stroke="#64748b" stroke-width="2" marker-end="url(#a)"/>`).join('');
  const panel = (y, title, sub, blocks, verdict, vcolor) => `<text x="${x0}" y="${y - 38}" font-size="15" font-weight="700" fill="#111" ${SANS}>${esc(title)}</text>
<text x="${x0}" y="${y - 20}" font-size="12" fill="#444" ${SANS}>${esc(sub)}</text>${blocks}${arrows(y)}
<text x="${x0}" y="${y + bh + 26}" font-size="13" font-weight="600" fill="${vcolor}" ${SANS}>${esc(verdict)}</text>`;
  const A = 90, B = 290, C = 490;
  const ck = `<text x="${x0 + 3 * (bw + gap)}" y="${C + bh + 26}" font-size="12" fill="#555" ${FONT} opacity="0">.</text>`;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Hash chain: honest, edited and recomputed forgery">
<defs><marker id="a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#64748b"/></marker></defs>
<rect width="${W}" height="${H}" rx="12" fill="#ffffff" stroke="#e5e7eb"/>
<text x="${W / 2}" y="30" text-anchor="middle" font-size="16" font-weight="600" fill="#111" ${SANS}>hᵢ = SHA-256( entryᵢ ‖ hᵢ₋₁ ),  h₀ = 0⁶⁴   (real hashes from a real 4-entry ledger)</text>
${panel(A, 'A. Honest ledger', 'every prev equals the hash before it', es.map((e, i) => block(i, A, e)).join(''), `verify → ok, head ${sh(head)}…`, '#166534')}
${panel(B, 'B. One entry edited ("disabled new_pricing" → "did nothing")', 'the stored hash no longer matches the entry', es.map((e, i) => (i === 3 ? block(i, B, edited[3], { bad: true, hashText: `${sh(recomputedBad)} ≠ ${sh(e.hash)}` }) : block(i, B, e))).join(''), 'verify → FAILS at entry 4 (firstBad: 4). The chain alone catches this.', '#b91c1c')}
${panel(C, 'C. Whole history rewritten and EVERY hash recomputed', 'internally consistent, so the chain check passes', forged.map((e, i) => block(i, C, e, { bad: i >= 0 && forged[i].hash !== es[i].hash })).join(''), `chain ok, but checkpoint says entry 4 = ${sh(head)}…, ledger now says ${sh(forged[3].hash)}…  → FAILS`, '#b91c1c')}
${ck}
</svg>`;
  out('hash-chain.svg', svg);
}

// ---------- 2b. sample size curve ----------
{
  const W = 860, H = 440, L = 80, R = 30, T = 50, B = 70;
  const lo = 2, hi = 5.5; // log10 of users per arm: 100 .. ~316k
  const X = (m) => L + ((m - 0.5) / 5) * (W - L - R); // absolute lift in percentage points, 0.5 .. 5.5
  const Y = (n) => T + (1 - (Math.log10(n) - lo) / (hi - lo)) * (H - T - B);
  const series = [[0.05, '#16a34a'], [0.10, '#2563eb'], [0.20, '#9333ea']];
  const path = (b) => Array.from({ length: 51 }, (_, i) => { const m = 0.5 + i * 0.1; return `${i ? 'L' : 'M'}${X(m).toFixed(1)},${Y(planSampleSize({ baseline: b, mde: m / 100 })).toFixed(1)}`; }).join(' ');
  const yt = [100, 1000, 10000, 100000].map((n) => `<line x1="${L}" x2="${W - R}" y1="${Y(n)}" y2="${Y(n)}" stroke="#e5e7eb"/><text x="${L - 10}" y="${Y(n) + 4}" text-anchor="end" font-size="12" fill="#444" ${SANS}>${n.toLocaleString('en-US')}</text>`).join('');
  const xt = [1, 2, 3, 4, 5].map((m) => `<text x="${X(m)}" y="${H - B + 22}" text-anchor="middle" font-size="12" fill="#444" ${SANS}>${m} pt</text>`).join('');
  const n10 = planSampleSize({ baseline: 0.10, mde: 0.02 });
  out('sample-size.svg', `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Users needed per arm versus the smallest lift worth detecting">
<rect width="${W}" height="${H}" rx="12" fill="#ffffff" stroke="#e5e7eb"/>
<text x="${W / 2}" y="28" text-anchor="middle" font-size="16" font-weight="600" fill="#111" ${SANS}>Users needed per arm (α = 0.05, power = 0.80) shrink with the square of the lift you accept</text>
${yt}${xt}<line x1="${L}" x2="${L}" y1="${T}" y2="${H - B}" stroke="#94a3b8"/><line x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}" stroke="#94a3b8"/>
<text x="${W / 2}" y="${H - 22}" text-anchor="middle" font-size="13" fill="#333" ${SANS}>smallest absolute lift worth detecting (δ, percentage points)</text>
<text transform="translate(20 ${(T + H - B) / 2}) rotate(-90)" text-anchor="middle" font-size="13" fill="#333" ${SANS}>users per arm (log scale)</text>
${series.map(([b, c]) => `<path d="${path(b)}" fill="none" stroke="${c}" stroke-width="3"/>`).join('')}
${series.map(([b, c], i) => `<line x1="${X(3.7)}" x2="${X(3.7) + 28}" y1="${T + 22 + i * 22}" y2="${T + 22 + i * 22}" stroke="${c}" stroke-width="3"/><text x="${X(3.7) + 36}" y="${T + 26 + i * 22}" font-size="13" fill="#111" ${SANS}>baseline conversion ${Math.round(b * 100)}%</text>`).join('')}
<circle cx="${X(2)}" cy="${Y(n10)}" r="6" fill="#2563eb" stroke="#fff" stroke-width="2"/>
<text x="${X(2) + 14}" y="${Y(n10) + 30}" font-size="13" fill="#111" ${SANS}>10% baseline, +2 pt → ${n10.toLocaleString('en-US')} per arm</text>
</svg>`);
}

// ---------- 3. captured replay terminal ----------
{
  const r = spawnSync('node', [join(root, 'demo/incident/replay.mjs')], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('replay failed: ' + r.stderr);
  let lines = r.stdout.split('\n');
  const a = lines.findIndex((l) => l.startsWith('# Incident'));
  const b = lines.findIndex((l) => l.startsWith('== 6 EXPORT'));
  lines = [...lines.slice(0, a), '   … the postmortem report is printed here by the command (shown below in the README) …', '', ...lines.slice(b)];
  lines = lines.map((l) => l.replace(/\/tmp\/blackbox-replay-[A-Za-z0-9]+/g, '/tmp/…').replace(/\s+$/, ''))
    .filter((l, i, arr) => !(l === '' && arr[i - 1] === ''))
    .map((l) => (l.length > 118 ? l.slice(0, 117) + '…' : l));
  const lh = 17, pad = 22, W = 980, H = pad * 2 + 30 + lines.length * lh;
  const color = (l) => (l.startsWith('==') ? '#7dd3fc' : /exit [1-9]|FAILS|"ok":false|refused|cannot be typed/.test(l) ? '#fca5a5' : /exit 0|"ok":true/.test(l) ? '#86efac' : /->/.test(l) && !/\[exit/.test(l) ? '#fde68a' : '#e5e7eb');
  const body = lines.map((l, i) => `<text x="${pad}" y="${pad + 34 + i * lh}" font-size="12.5" fill="${color(l)}" xml:space="preserve" ${FONT}>${esc(l) || ' '}</text>`).join('\n');
  out('replay-terminal.svg', `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Captured output of npm run demo:incident">
<rect width="${W}" height="${H}" rx="12" fill="#0b1220"/><circle cx="26" cy="20" r="6" fill="#ef4444"/><circle cx="46" cy="20" r="6" fill="#f59e0b"/><circle cx="66" cy="20" r="6" fill="#22c55e"/>
<text x="${W / 2}" y="25" text-anchor="middle" font-size="13" fill="#94a3b8" ${SANS}>$ npm run demo:incident   (captured; CLI and health check are test doubles)</text>
${body}
</svg>`);
}
