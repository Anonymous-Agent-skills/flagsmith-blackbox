// Flag Multiverse: find causes by running the application in counterfactual flag universes. It never writes to Flagsmith.
//
// A universe assigns a state to every flag. The oracle is a command that runs the app (or its smoke test) in one universe:
// it receives the path of a JSON file {"flags":{name:{enabled,value}}} in BLACKBOX_UNIVERSE and, as in git bisect, exits
// 0 = healthy, 125 = cannot tell, anything else = failing. Results are as good as that oracle, and every result says so.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { canon, defaultRun, sha, words } from '../blackbox.mjs';
import { conf } from './config.mjs';
import { evaluate } from './model.mjs';

export function commandOracle(command, { run = defaultRun, timeoutMs = conf().verify.timeoutMs, repeat = conf().multiverse.repeat } = {}) {
  const argv = words(command); if (!argv.length) throw new Error('the oracle needs a command');
  return (universe) => {
    const dir = mkdtempSync(join(tmpdir(), 'universe-')); const file = join(dir, 'universe.json');
    try {
      writeFileSync(file, JSON.stringify({ flags: universe })); let first;
      for (let i = 0; i < repeat; i++) { // a flaky answer is not an answer
        const r = run(argv, { timeout: timeoutMs, env: { ...process.env, BLACKBOX_UNIVERSE: file } });
        const v = !r.ran || r.status === 125 ? 'UNKNOWN' : r.status === 0 ? 'PASS' : 'FAIL';
        if (v === 'UNKNOWN') return v; if (i && v !== first) return 'UNKNOWN'; first = v;
      }
      return first;
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };
}

// What one user is served, per flag. Undecidable flags are reported instead of guessed.
export function served(model, who) {
  const flags = {}; const undecided = [];
  for (const f of Object.keys(model.features)) { const e = evaluate(model, f, who); if (e.enabled === undefined || e.unsupported.length) undecided.push(f); else flags[f] = { enabled: e.enabled, value: e.value ?? null }; }
  return { flags, undecided };
}
// Factors: the flags whose served state differs between the last known good configuration and now.
export function factorsBetween(good, bad) {
  return [...new Set([...Object.keys(good), ...Object.keys(bad)])].sort().filter((f) => canon(good[f] ?? null) !== canon(bad[f] ?? null)).map((flag) => ({ flag, good: good[flag] ?? null, bad: bad[flag] ?? null }));
}
const build = (base, fs) => { const u = structuredClone(base); for (const [f, s] of fs) if (s === null) delete u[f]; else u[f] = s; return u; };
const sorted = (xs) => [...xs].sort((a, b) => a.length - b.length || canon(a).localeCompare(canon(b)));
const subset = (a, b) => a.every((x) => b.includes(x));
const minimal = (xs) => sorted(xs).filter((x, i, all) => !all.slice(0, i).some((y) => subset(y, x)));

// Every subset of `items` with at most `max` members, smallest first.
function* subsets(items, max = items.length) { for (let k = 0; k <= max; k++) yield* combos(items, k); }
function* combos(items, k, at = 0, acc = []) { if (acc.length === k) { yield acc; return; } for (let i = at; i <= items.length - (k - acc.length); i++) yield* combos(items, k, i + 1, [...acc, items[i]]); }
export function minimalHittingSets(sets, max = 6) { const pool = [...new Set(sets.flat())].sort(); const out = []; for (const c of subsets(pool, max)) if (!out.some((h) => subset(h, c)) && sets.every((s) => s.some((x) => c.includes(x)))) out.push(c); return out; }

// Zeller's ddmin: a failing set from which nothing can be removed (1-minimal). `fails(set)` must be true for the input.
export function ddmin(set, fails) {
  let c = [...set]; let n = 2;
  while (c.length >= 2) {
    const size = Math.ceil(c.length / n); const parts = Array.from({ length: Math.ceil(c.length / size) }, (_, i) => c.slice(i * size, (i + 1) * size));
    const one = parts.find((p) => p.length < c.length && fails(p)); if (one) { c = one; n = 2; continue; }
    const rest = parts.length > 2 ? parts.map((p) => c.filter((x) => !p.includes(x))).find((r) => fails(r)) : undefined;
    if (rest) { c = rest; n = Math.max(n - 1, 2); continue; }
    if (n >= c.length) break; n = Math.min(c.length, n * 2);
  }
  return c;
}

// factors: [{flag, good, bad}], base: what is served now. Returns minimal causes, minimal fixes, responsibility and a certificate.
export function explain({ factors, base, oracle, budget = conf().multiverse.budget, exactMax = conf().multiverse.exactMax, maxMs = conf().multiverse.maxMs, oracleId = 'custom', now = new Date().toISOString() }) {
  const names = factors.map((f) => f.flag); const by = new Map(factors.map((f) => [f.flag, f])); const memo = new Map(); let exhausted = false; const t0 = Date.now();
  const universe = (badSet) => build(base, names.map((n) => [n, badSet.includes(n) ? by.get(n).bad : by.get(n).good]));
  const test = (badSet) => { const k = canon([...badSet].sort()); if (memo.has(k)) return memo.get(k); if (memo.size >= budget || Date.now() - t0 > maxMs) { exhausted = true; return 'UNKNOWN'; } const v = oracle(universe(badSet)); memo.set(k, v); return v; };
  const without = (xs) => names.filter((n) => !xs.includes(n));
  const done = (status, x = {}) => ({ schema: 'Multiverse/1', status, factors: names, universes_run: memo.size, universes_possible: 2 ** names.length, production_writes: 0, oracle: oracleId, ...x });
  if (!names.length) return done('NO_DIFFERENCE');
  const all = test(names); const none = test([]);
  if (all === 'UNKNOWN' || none === 'UNKNOWN') return done('ORACLE_UNKNOWN');
  if (all === 'PASS') return done('NOT_REPRODUCED', { hint: 'the app is healthy with the current flags: the cause is not a flag, or the oracle does not exercise it' });
  if (none === 'FAIL') return done('NOT_A_FLAG_CAUSE', { hint: 'the app fails even in the last known good universe: look at code, data or infrastructure' });

  let causes; let fixes; let mode; let monotone = null; const rho = {};
  if (names.length <= exactMax && 2 ** names.length <= budget) {
    mode = 'EXACT'; const V = new Map(); for (const s of subsets(names)) V.set(canon([...s].sort()), [s, test(s)]);
    const get = (s) => V.get(canon([...s].sort()))[1];
    causes = minimal([...V.values()].filter(([, v]) => v === 'FAIL').map(([s]) => s));
    fixes = minimal([...V.values()].filter(([, v]) => v === 'PASS').map(([s]) => without(s)));
    monotone = [...V.values()].every(([s, v]) => v !== 'FAIL' || without(s).every((x) => get([...s, x]) !== 'PASS'));
    for (const n of names) for (const w of subsets(without([n]))) if (get(without(w)) === 'FAIL' && get(without([...w, n])) === 'PASS') { rho[n] = 1 / (1 + w.length); break; }
  } else {
    // Reiter's duality: propose a smallest hitting set of the causes known so far; if reverting it does not heal, a new cause is hiding there.
    mode = 'BOUNDED'; causes = [ddmin(names, (s) => test(s) === 'FAIL')]; fixes = [];
    for (let i = 0; i < budget && !exhausted && !fixes.length; i++) { const open = minimalHittingSets(causes)[0]; if (!open) break; const rest = without(open); const v = test(rest); if (v === 'PASS') fixes.push(open); else if (v === 'FAIL') causes.push(ddmin(rest, (s) => test(s) === 'FAIL')); else break; }
    causes = minimal(causes); for (const f of fixes) for (const n of f) rho[n] = 1 / f.length;
  }
  for (const n of names) rho[n] ??= 0;
  const shape = causes.length > 1 ? (causes.some((c) => c.length > 1) ? 'MIXED' : 'REDUNDANT_CAUSES') : causes[0].length > 1 ? 'INTERACTION' : 'SINGLE_CAUSE';
  const alone = names.map((n) => [n, test(without([n]))]); const single = alone.filter(([, v]) => v === 'PASS').map(([n]) => n);
  const complete = !exhausted && ![...memo.values()].includes('UNKNOWN');
  const out = { mode, complete, monotone, shape, causes, fixes: sorted(fixes), smallest_fix: sorted(fixes)[0] ?? null, responsibility: rho, one_at_a_time: { can_heal: single, blind_spot: single.length ? false : alone.some(([, v]) => v === 'UNKNOWN') ? null : true } };
  return done(complete && fixes.length ? 'EXPLAINED' : 'PARTIALLY_EXPLAINED', { ...out, certificate: certify({ factors, base, causes, fixes, oracleId, now, test, without }) });
}

// The claims that make the explanation true, each one a universe with an expected outcome.
function certify({ factors, base, causes, fixes, oracleId, now, test, without }) {
  const claims = new Map(); const add = (why, bad, expect) => { const k = canon([...bad].sort()); if (!claims.has(k)) claims.set(k, { why, bad: [...bad].sort(), expect }); };
  add('last known good is healthy', [], 'PASS'); add('current state fails', factors.map((f) => f.flag), 'FAIL');
  for (const c of causes) { add('cause is sufficient', c, 'FAIL'); for (const x of c) { const s = c.filter((y) => y !== x); if (test(s) === 'PASS') add(`without ${x} it is not`, s, 'PASS'); } }
  for (const f of fixes) { add('fix heals', without(f), 'PASS'); for (const x of f) { const s = without(f.filter((y) => y !== x)); if (test(s) === 'FAIL') add(`the fix needs ${x}`, s, 'FAIL'); } }
  const body = { schema: 'CausalCertificate/1', at: now, oracle: oracleId, factors, base, causes, fixes, claims: [...claims.values()] };
  return { ...body, sha256: sha(canon(body)) };
}
// Re-runs every claim. Integrity (hash) and truth (replay) are reported separately.
export function verifyCertificate(cert, oracle) {
  if (!cert || typeof cert !== 'object' || !Array.isArray(cert.claims) || !Array.isArray(cert.factors)) return { ok: false, intact: false, status: 'NOT_A_CERTIFICATE' };
  const { sha256, ...body } = cert; const intact = cert.schema === 'CausalCertificate/1' && sha(canon(body)) === sha256;
  if (!intact) return { ok: false, intact, status: 'CERTIFICATE_TAMPERED' };
  if (!oracle) return { ok: false, intact, status: 'INTACT_NOT_REPLAYED' };
  const rows = body.claims.map((c) => ({ ...c, got: oracle(build(body.base, body.factors.map((f) => [f.flag, c.bad.includes(f.flag) ? f.bad : f.good]))) }));
  const wrong = rows.filter((r) => r.got !== r.expect);
  return { ok: !wrong.length, intact, status: wrong.length ? 'NOT_REPRODUCED' : 'REPRODUCED', replayed: rows.length, wrong };
}

// ---------- latent risk: every t-way combination of flag states, in as few runs as a greedy covering array needs ----------
export function coveringArray(levels, t = 2, seed = 1) {
  const names = Object.keys(levels).sort(); t = Math.min(t, names.length); const want = new Set(); const key = (ps) => canon(ps);
  for (const c of combos(names, t)) { let acc = [[]]; for (const n of c) acc = acc.flatMap((p) => levels[n].map((_, i) => [...p, [n, i]])); for (const p of acc) want.add(key(p)); }
  const total = want.size; const rows = []; let r = seed >>> 0; const rnd = () => { r = (Math.imul(r, 1664525) + 1013904223) >>> 0; return r / 4294967296; };
  while (want.size) {
    const row = Object.fromEntries(JSON.parse([...want][Math.floor(rnd() * want.size)]));
    for (const n of names) {
      if (row[n] !== undefined) continue; let best = [-1, 0];
      for (let i = 0; i < levels[n].length; i++) { const known = names.filter((x) => row[x] !== undefined); let g = 0; for (const c of combos(known, t - 1)) { const ps = [...c.map((x) => [x, row[x]]), [n, i]].sort((a, b) => a[0].localeCompare(b[0])); if (want.has(key(ps))) g++; } if (g > best[0]) best = [g, i]; }
      row[n] = best[1];
    }
    for (const c of combos(names, t)) want.delete(key(c.map((n) => [n, row[n]]))); rows.push(row);
  }
  return { rows, tuples: total, strength: t };
}
// levels: {flag: [{enabled,value}, ...]}; current: what is served now. Each failing row is shrunk to the smallest change that breaks.
export function explore({ levels, current, oracle, strength = conf().multiverse.strength, budget = conf().multiverse.budget, maxMs = conf().multiverse.maxMs, seed = conf().multiverse.seed }) {
  const ca = coveringArray(levels, strength, seed); const memo = new Map(); let exhausted = false; const t0 = Date.now();
  const test = (chg) => { const ks = [...chg].sort((a, b) => a[0].localeCompare(b[0])); const k = canon(ks); if (memo.has(k)) return memo.get(k); if (memo.size >= budget || Date.now() - t0 > maxMs) { exhausted = true; return 'UNKNOWN'; } const v = oracle(build(current, ks.map(([f, i]) => [f, levels[f][i]]))); memo.set(k, v); return v; };
  const total = Object.values(levels).reduce((a, l) => a * l.length, 1); const base = { schema: 'LatentRisk/1', strength: ca.strength, rows: ca.rows.length, combinations_possible: total, production_writes: 0 };
  const now = test([]); if (now !== 'PASS') return { ...base, status: now === 'FAIL' ? 'ALREADY_FAILING' : 'ORACLE_UNKNOWN', mines: [], universes_run: memo.size };
  const mines = []; let unknown = 0; const names = Object.keys(levels).sort(); const cleared = new Set();
  const tuples = (row) => [...combos(names, ca.strength)].map((c) => canon(c.map((n) => [n, row[n]])));
  const hasMine = (ps) => mines.some((m) => m.every(([n, i]) => ps.some(([x, y]) => x === n && y === i)));
  const run = (row) => {
    const chg = names.map((n) => [n, row[n]]).filter(([n, i]) => canon(levels[n][i]) !== canon(current[n] ?? null)); const v = test(chg);
    if (v === 'PASS') for (const t of tuples(row)) cleared.add(t);
    else if (v === 'FAIL') { const m = ddmin(chg, (s) => test(s) === 'FAIL').sort((a, b) => a[0].localeCompare(b[0])); if (!mines.some((x) => canon(x) === canon(m))) mines.push(m); } else if (!exhausted) unknown++;
  };
  for (const row of ca.rows) { if (exhausted) break; run(row); }
  // Masking: a row that fails says nothing about its OTHER combinations. They are re-run in rows built without the known failures,
  // and what is still open after that is run alone on top of the current configuration.
  const open = () => { const out = []; for (const c of combos(names, ca.strength)) { let acc = [[]]; for (const n of c) acc = acc.flatMap((p) => levels[n].map((_, i) => [...p, [n, i]])); for (const p of acc) if (!cleared.has(canon(p)) && !hasMine(p)) out.push(p); } return out; };
  const home = Object.fromEntries(names.map((n) => [n, Math.max(0, levels[n].findIndex((l) => canon(l) === canon(current[n] ?? null)))]));
  for (let left = open(); left.length && !exhausted;) {
    const row = {}; const compatible = (p) => p.every(([n, i]) => row[n] === undefined || row[n] === i);
    for (const p of left) { if (!compatible(p)) continue; const next = { ...home, ...row, ...Object.fromEntries(p) }; if (!hasMine(Object.entries(next))) Object.assign(row, Object.fromEntries(p)); }
    const before = cleared.size + mines.length; if (Object.keys(row).length) run({ ...home, ...row });
    if (cleared.size + mines.length === before) { for (const p of left) { if (exhausted) break; if (!hasMine(p) && !cleared.has(canon(p))) run({ ...home, ...Object.fromEntries(p) }); } break; }
    left = open();
  }
  const still = open().length; const list = minimal(mines).map((m) => ({ change: Object.fromEntries(m.map(([f, i]) => [f, levels[f][i]])), distance: m.length }));
  return { ...base, status: still || unknown || exhausted ? 'INCOMPLETE' : 'SWEPT', coverage: ca.tuples ? Number((1 - still / ca.tuples).toFixed(4)) : 1, unknown, mines: list, fuse: list.length ? Math.min(...list.map((x) => x.distance)) : null, universes_run: memo.size, guarantee: `every ${ca.strength}-way combination of the listed states ran in a healthy universe or contains a listed failure` + (still ? `, EXCEPT ${still} that could not be decided` : '') };
}
export const toggles = (current) => Object.fromEntries(Object.entries(current).map(([f, s]) => [f, [s, { ...s, enabled: !s.enabled }]]));

// The causal picture, as Mermaid, generated from the result.
export function diagram(r) {
  if (!r.causes) return `flowchart LR\n  x["${r.status}"]`;
  const id = (s) => `f${r.factors.indexOf(s)}`; const L = ['flowchart LR']; const used = [...new Set(r.causes.flat())];
  for (const n of used) L.push(`  ${id(n)}["${n.replace(/["<>]/g, '')}<br/>responsibility ${r.responsibility[n].toFixed(2)}"]`);
  r.causes.forEach((c, i) => { L.push(`  c${i}{{"${c.length > 1 ? 'all together' : 'alone'}"}}`); for (const n of c) L.push(`  ${id(n)} --> c${i}`); L.push(`  c${i} --> X(("failure"))`); });
  return L.join('\n');
}
