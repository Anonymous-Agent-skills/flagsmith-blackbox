// Engine 16 (flag debt and cleanup patches) and 17 (dependency graph). Text evidence, labelled as such.
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { defaultRun } from '../blackbox.mjs';
import { entity } from './core.mjs';
import { conf } from './config.mjs';
import { own } from './model.mjs';

const SKIP = new Set(['.git', 'node_modules', '.flagsmith', 'dist', 'build', 'coverage', 'vendor']);
const CODE = /\.(m?[jt]sx?|cjs|py|go|java|rb|php|cs|kt|swift|dart|rs|vue|svelte)$/;
const CALL = String.raw`(?:hasFeature|isEnabled|is_feature_enabled|isFeatureEnabled|getValue|get_feature_value|getFeatureValue|getExperimentFlag|get_experiment_flag|useExperiment|useFlags|IsFeatureEnabled|GetExperimentFlag|evaluate)`;
const DYNAMIC = new RegExp(`\\b${CALL}\\(\\s*(?!['"\`\\[)])([A-Za-z_$][\\w.$]*)`);
const ROUTE = /\b(?:app|router|server)\.(get|post|put|patch|delete|use)\(\s*['"`]([^'"`]+)/;
const FUNC = /(?:function\s+([\w$]+)|(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[\w$]+)\s*=>|^\s*(?:async\s+)?def\s+(\w+)|^func\s+(?:\([^)]*\)\s*)?(\w+))/;
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function scan(root, flags) {
  const refs = Object.fromEntries(flags.map((f) => [f, []])); const dynamic = []; const called = new Set(); const skipped = []; let files = 0;
  const res = flags.map((f) => [f, new RegExp(`(?<![\\w-])${esc(f)}(?![\\w-])`), new RegExp(`\\b${CALL}\\([^)]*['"\`]${esc(f)}['"\`]`)]);
  const lit = new RegExp(`\\b${CALL}\\(\\s*['"\`]([\\w.-]+)['"\`]`, 'g');
  const walk = (dir) => {
    for (const d of readdirSync(dir, { withFileTypes: true })) {
      if (SKIP.has(d.name)) continue;
      const full = join(dir, d.name);
      if (d.isDirectory()) { walk(full); continue; }
      const ci = /(^|[\\/])\.github[\\/]workflows[\\/]|\.ya?ml$/.test(full);
      if (!d.isFile() || (!CODE.test(d.name) && !ci)) continue;
      const rel = relative(root, full).replaceAll('\\', '/');
      if (statSync(full).size > 1e6) { skipped.push(rel); continue; }
      files++;
      let route = null; let fn = null;
      readFileSync(full, 'utf8').split('\n').forEach((line, i) => {
        const r = ROUTE.exec(line); if (r) route = `${r[1].toUpperCase()} ${r[2]}`;
        const m = FUNC.exec(line); if (m) fn = m.slice(1).find(Boolean);
        if (DYNAMIC.test(line)) dynamic.push({ file: rel, line: i + 1, text: line.trim().slice(0, 120) });
        for (const x of line.matchAll(lit)) called.add(x[1]);
        for (const [f, word, call] of res) if (word.test(line)) refs[f].push({ file: rel, line: i + 1, route, fn, ci, test: /(^|\/)(tests?|__tests__)\/|\.(test|spec)\./.test(rel), evidence: call.test(line) ? 'EVALUATION_CALL_PATTERN' : 'TEXT_MATCH_WEAK' });
      });
    }
  };
  walk(root);
  return { refs, dynamic, called: [...called].sort(), files, skipped, complete: !skipped.length && !dynamic.length, scope: 'THIS_REPOSITORY_ONLY' };
}

// models: every accessible environment. `reposScanned`/`reposTotal` make coverage explicit.
export function classifyDebt(models, sc, { lastChanged = {}, now = Date.now(), staleDays = conf().debt.staleDays, reposScanned = 1, reposTotal, experiments } = {}) {
  const names = [...new Set(models.flatMap((m) => Object.keys(m.features)))].sort(); const out = [];
  const full = sc.complete && reposTotal !== undefined && reposScanned >= reposTotal;
  for (const n of names) {
    const st = models.map((m) => own(m.features, n)).filter(Boolean); const tags = [...new Set(st.flatMap((f) => f.tags ?? []))].map((t) => String(t).toLowerCase());
    const c = new Set(); const why = []; const add = (k, w) => { c.add(k); why.push(w); };
    if (tags.some((t) => /permanent/.test(t))) add('PERMANENT', 'tagged permanent');
    if (tags.some((t) => /kill.?switch|safety/.test(t))) add('KILL_SWITCH', 'tagged as a safety control');
    const ex = experiments ?? (models.every((m) => m.experiments !== null) ? models.flatMap((m) => m.experiments) : null);
    if (ex === null) add('UNRESOLVED', 'experiment state unknown'); else if (ex.some((e) => e.feature === n && /run|start|paus/i.test(e.status))) add('EXPERIMENT_LOCKED', 'running or paused experiment');
    const real = (own(sc.refs, n) ?? []).filter((r) => !r.test);
    if (!real.length) add(full ? 'ORPHANED' : 'UNREFERENCED', full ? 'no references in any repository' : 'no references in the scanned code');
    if (new Set(st.map((f) => JSON.stringify([f.enabled, f.value]))).size > 1 || st.length < models.length) add('DRIFTED', 'environments differ');
    const t = own(lastChanged, n) ? Date.parse(own(lastChanged, n)) : NaN; const old = now - t > staleDays * 864e5;
    if (Number.isNaN(t)) why.push('change history unavailable');
    if (old && c.has('DRIFTED')) add('ROLLOUT_STALLED', `environments differ and nothing changed for ${staleDays}+ days`);
    const partial = st.some((f) => f.segment_overrides.length || Object.keys(f.identity_overrides).length || f.variants.length || f.enabled.state !== 'VALUE');
    if (old && !c.has('DRIFTED') && !partial) add('STALE', `same everywhere, unchanged for ${staleDays}+ days`);
    if (!full) add('INCOMPLETE_COVERAGE', 'other repositories or dynamic references were not resolved');
    if (![...c].some((k) => !['INCOMPLETE_COVERAGE', 'UNRESOLVED'].includes(k))) add('ACTIVE', 'in use');
    const locks = ['PERMANENT', 'KILL_SWITCH', 'EXPERIMENT_LOCKED', 'UNRESOLVED'].filter((k) => c.has(k));
    out.push({ flag: n, classes: [...c].sort(), why, references: real.length, test_references: (own(sc.refs, n) ?? []).length - real.length, locks, cleanup_candidate: !locks.length && (c.has('STALE') || c.has('UNREFERENCED') || c.has('ORPHANED')), remote_archive_allowed: false });
  }
  for (const k of sc.called) if (!names.includes(k)) out.push({ flag: k, classes: ['MISSING_IN_FLAGSMITH'], why: ['code evaluates it but no environment has it'], locks: [], cleanup_candidate: false, remote_archive_allowed: false });
  return out;
}

// A local unified diff replacing simple boolean evaluation calls with the settled value. Never edits files.
export function cleanupPatch(root, flag, keep, sc) {
  if (typeof keep !== 'boolean') throw new Error('keep must be true or false');
  const call = new RegExp(`(?:[A-Za-z_$][\\w$]*\\.)?(?:hasFeature|isEnabled|isFeatureEnabled|is_feature_enabled)\\(\\s*['"\`]${esc(flag)}['"\`]\\s*\\)`, 'g');
  const by = {}; for (const r of sc.refs[flag] ?? []) (by[r.file] ??= new Set()).add(r.line);
  let patch = ''; const remaining = []; const rollback = [];
  for (const [file, lines] of Object.entries(by)) {
    const txt = readFileSync(join(root, file), 'utf8'); const L = txt.split('\n'); const value = /\.py$/.test(file) ? (keep ? 'True' : 'False') : String(keep);
    let hunks = '';
    for (const n of [...lines].sort((a, b) => a - b)) {
      const was = L[n - 1]; const now = was.replace(call, value);
      if (now === was || new RegExp(`(?<![\\w-])${esc(flag)}(?![\\w-])`).test(now)) { remaining.push({ file, line: n }); if (now === was) continue; }
      hunks += `@@ -${n} +${n} @@\n-${was}\n${n === L.length ? '\\ No newline at end of file\n' : ''}+${now}\n${n === L.length ? '\\ No newline at end of file\n' : ''}`;
    }
    if (hunks) { patch += `--- a/${file}\n+++ b/${file}\n${hunks}`; rollback.push({ file, reverse: 'git apply -R' }); }
  }
  return entity('CleanupPlan', { flag, patch, remaining_references: remaining, rollback, apply: 'git apply --unidiff-zero', dead_branches: 'NOT_REMOVED: simplify the constant conditions by hand', complete: !remaining.length && sc.complete });
}
// Applies the patch to a throwaway COPY, rescans, runs the project's tests, proves the reverse patch, deletes the copy.
export function verifyCleanup(root, plan, testArgv, { run = defaultRun } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'cleanup-')); const out = { applied: false, tests: 'NOT_RUN', remaining: null, reverse: false };
  try {
    cpSync(root, dir, { recursive: true, filter: (s) => !SKIP.has(s.split(/[\\/]/).pop()) || s === root }); writeFileSync(join(dir, '.cleanup.diff'), plan.patch);
    const git = (...x) => { const r = run(['git', '-C', dir, 'apply', '--unidiff-zero', ...x, '.cleanup.diff']); return r.ran && r.status === 0; };
    out.applied = git();
    if (out.applied) { out.remaining = scan(dir, [plan.flag]).refs[plan.flag].length; if (testArgv?.length) { const r = run(testArgv.map((x) => x.replaceAll('{dir}', dir))); out.tests = !r.ran ? 'NOT_RUN' : r.status === 0 ? 'PASS' : 'FAIL'; } out.reverse = git('-R'); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
  return { ...out, ok: out.applied && out.tests === 'PASS' && out.remaining === 0 && out.reverse };
}
export function requestCleanup(plan, debt) { const why = [...(debt.locks ?? []), ...(debt.references ? ['STILL_REFERENCED'] : []), ...(debt.classes.includes('INCOMPLETE_COVERAGE') ? ['INCOMPLETE_COVERAGE'] : [])]; return { remote_archive: 'REFUSED', local_patch: debt.locks?.length ? 'REFUSED' : 'ALLOWED', why, remaining: plan?.remaining_references ?? [] }; }

// ---------- 17 ----------
export function buildGraph({ model, sc, experiments = [], deployments = [], incidents = [] }) {
  const nodes = new Map(); const edges = [];
  const N = (type, id) => { const k = `${type}:${id}`; nodes.set(k, { key: k, type, id }); return k; };
  const E = (from, kind, to, evidence) => { if (!edges.some((e) => e.from === from && e.kind === kind && e.to === to)) edges.push({ from, kind, to, evidence }); };
  const env = N('environment', model.environment.name);
  for (const f of Object.values(model.features)) {
    const k = N('flag', f.name); E(k, 'DEPENDS_ON', env, 'STATE');
    for (const o of f.segment_overrides) E(N('segment', o.segment), 'OVERRIDES', k, 'STATE');
    if (Object.keys(f.identity_overrides).length) E(N('identity_overrides', f.name), 'OVERRIDES', k, 'STATE'); // a count node: no identifiers in the graph
    for (const r of sc.refs[f.name] ?? []) {
      const file = N(r.ci ? 'ci' : r.test ? 'test' : 'file', r.file); E(file, r.evidence === 'EVALUATION_CALL_PATTERN' ? 'EVALUATES' : 'REFERENCES', k, r.evidence);
      if (r.fn) { const fn = N('function', `${r.file}#${r.fn}`); E(fn, 'DEPENDS_ON', file, 'TEXT_MATCH_WEAK'); E(fn, 'REFERENCES', k, 'TEXT_MATCH_WEAK'); }
      if (r.route) E(k, 'CAUSES_POSSIBLE_IMPACT', N('route', r.route), 'TEXT_MATCH_WEAK');
    }
  }
  for (const x of experiments) { const k = N('experiment', x.name); if (model.features[x.feature]) E(k, 'CHANGES', N('flag', x.feature), 'STATE'); for (const m of x.metrics ?? []) E(N('metric', m), 'MEASURES', k, 'STATE'); }
  for (const d of deployments) for (const f of d.files ?? []) if (nodes.has(`file:${f}`)) E(N('deployment', d.id), 'DEPLOYS', `file:${f}`, 'DECLARED');
  for (const i of incidents) for (const f of i.flags ?? []) if (model.features[f]) E(N('incident', i.id), 'CAUSES_POSSIBLE_IMPACT', N('flag', f), 'DECLARED');
  return { nodes: [...nodes.values()].sort((a, b) => a.key.localeCompare(b.key)), edges, unresolved_dynamic: sc.dynamic };
}
export function blastRadius(g, flag) {
  const k = `flag:${flag}`; const direct = g.edges.filter((e) => e.from === k || e.to === k); const one = new Set(direct.flatMap((e) => [e.from, e.to])); one.delete(k);
  // Walk only non-flag, non-environment nodes, so the shared environment does not connect everything.
  const seen = new Set([k, ...one]); let edge = [...one].filter((x) => !/^(flag|environment):/.test(x)); const ind = new Set();
  while (edge.length) { const next = []; for (const e of g.edges) for (const [a, b] of [[e.from, e.to], [e.to, e.from]]) if (edge.includes(a) && !seen.has(b)) { seen.add(b); ind.add(b); if (!/^(flag|environment):/.test(b)) next.push(b); } edge = next; }
  const of = (t, s = [...one]) => s.filter((x) => x.startsWith(`${t}:`)).sort();
  return { flag, direct: [...one].sort(), indirect: [...ind].sort(), routes: of('route'), tests: of('test'), ci: of('ci'), environments: of('environment'), segments: of('segment'), co_located_flags: of('flag', [...ind]), co_location_is_dependency: false, unresolved_dynamic: g.unresolved_dynamic.length };
}
