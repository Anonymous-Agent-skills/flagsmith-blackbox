// Engine 16 (flag debt and cleanup patches) and 17 (dependency graph). Parser evidence from ast.mjs, text evidence labelled as such.
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { defaultRun } from '../blackbox.mjs';
import { entity } from './core.mjs';
import { conf } from './config.mjs';
import { own } from './model.mjs';
import { analyse, HTML, JS, PARSER, simplify } from './ast.mjs';

const SKIP = new Set(['.git', 'node_modules', '.flagsmith', 'dist', 'build', 'coverage', 'vendor']);
const CODE = /\.(m?[jt]sx?|cjs|py|go|java|rb|php|cs|kt|swift|dart|rs|vue|svelte)$/;
const CALL = String.raw`(?:hasFeature|isEnabled|is_feature_enabled|isFeatureEnabled|getValue|get_feature_value|getFeatureValue|getExperimentFlag|get_experiment_flag|useExperiment|useFlags|IsFeatureEnabled|GetExperimentFlag|evaluate)`;
const DYNAMIC = new RegExp(`\\b${CALL}\\(\\s*(?!['"\`\\[)])([A-Za-z_$][\\w.$]*)`);
const ROUTE = /\b(?:app|router|server)\.(get|post|put|patch|delete|use)\(\s*['"`]([^'"`]+)/;
const FUNC = /(?:function\s+([\w$]+)|(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[\w$]+)\s*=>|^\s*(?:async\s+)?def\s+(\w+)|^func\s+(?:\([^)]*\)\s*)?(\w+))/;
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const LANG = { js: 'javascript', mjs: 'javascript', cjs: 'javascript', jsx: 'javascript', ts: 'typescript', tsx: 'typescript', mts: 'typescript', cts: 'typescript', html: 'html', htm: 'html', py: 'python', go: 'go', java: 'java', rb: 'ruby', php: 'php', cs: 'csharp', kt: 'kotlin', swift: 'swift', dart: 'dart', rs: 'rust', vue: 'vue', svelte: 'svelte', yml: 'yaml', yaml: 'yaml', json: 'json' };
// Parser evidence where a parser exists (ast.mjs), text evidence elsewhere, and never one called the other.
//   AST_CONFIRMED  a parser saw the evaluation      CONFIG_CONFIRMED  a parsed configuration value equals the flag name
//   INFERRED       a parsed string equals the name   EVALUATION_CALL_PATTERN / TEXT_MATCH_WEAK  text only
export function scan(root, flags, { ast = true } = {}) {
  const refs = Object.fromEntries(flags.map((f) => [f, []])); let dynamic = []; let called = new Set(); const skipped = []; const langs = {}; const sources = []; const texts = []; let files = 0;
  const res = flags.map((f) => [f, new RegExp(`(?<![\\w-])${esc(f)}(?![\\w-])`), new RegExp(`\\b${CALL}\\([^)]*['"\`]${esc(f)}['"\`]`)]);
  const lit = new RegExp(`\\b${CALL}\\(\\s*['"\`]([\\w.-]+)['"\`]`, 'g'); const useAst = ast && PARSER !== null;
  const walk = (dir) => {
    for (const d of readdirSync(dir, { withFileTypes: true })) {
      if (SKIP.has(d.name)) continue;
      const full = join(dir, d.name);
      if (d.isDirectory()) { walk(full); continue; }
      const ci = /(^|[\\/])\.github[\\/]workflows[\\/]|\.ya?ml$/.test(full); const cfg = /\.json$/.test(d.name) && !/^(package-lock|composer\.lock|tsconfig.*)\.json$/.test(d.name);
      if (!d.isFile() || (!CODE.test(d.name) && !ci && !cfg && !HTML.test(d.name))) continue;
      const rel = relative(root, full).replaceAll('\\', '/');
      if (statSync(full).size > 1e6) { skipped.push(rel); continue; }
      const text = readFileSync(full, 'utf8'); const lang = LANG[d.name.split('.').pop()] ?? 'other'; const parsed = useAst && (JS.test(d.name) || HTML.test(d.name));
      const l = (langs[lang] ??= { files: 0, parser: parsed ? PARSER : cfg ? 'JSON.parse' : null }); l.files++; files++;
      const meta = { ci, test: /(^|\/)(tests?|__tests__|spec)\/|\.(test|spec)\./.test(rel), generated: /(^|\/)(generated|__generated__)\/|\.generated\./.test(rel) || /@generated|DO NOT EDIT/.test(text.slice(0, 600)) };
      if (parsed) sources.push({ file: rel, text, meta }); else if (cfg) config(rel, text, meta); else texts.push({ file: rel, text, meta });
    }
  };
  const config = (file, text, meta) => { let j; try { j = JSON.parse(text.replace(/^\uFEFF/, '')); } catch { texts.push({ file, text, meta }); return; } const lines = text.split('\n'); const hit = (f, path) => { const i = lines.findIndex((x) => x.includes(JSON.stringify(f))); refs[f].push({ file, line: i + 1, column: i < 0 ? 1 : lines[i].indexOf(JSON.stringify(f)) + 1, route: null, fn: null, symbol: path, expression: path, kind: 'CONFIGURATION', evidence: 'CONFIG_CONFIRMED', confidence: 0.9, parser: 'JSON.parse', ...meta }); }; const go = (v, path) => { if (typeof v === 'string') { if (Object.hasOwn(refs, v)) hit(v, path); } else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { if (!Array.isArray(v) && Object.hasOwn(refs, k)) hit(k, `${path}.${k}`); go(x, `${path}.${k}`); } }; go(j, '$'); };
  walk(root);
  const base = new Map(sources.map((x) => [x.file, x])); const resolveImport = (from, spec) => { if (!spec.startsWith('.')) return null; const p = join(from, '..', spec).replaceAll('\\', '/'); return [p, `${p}.js`, `${p}.mjs`, `${p}.ts`, `${p}.tsx`, `${p}.jsx`, `${p}.cjs`, `${p}/index.js`, `${p}/index.ts`, p.replace(/\.js$/, '.ts')].find((x) => base.has(x)) ?? null; };
  const tree = useAst ? analyse(sources, flags, { resolveImport }) : null;
  if (tree) { for (const f of flags) for (const r of tree.refs[f]) refs[f].push({ ...r, ...base.get(r.file).meta }); dynamic.push(...tree.dynamic); called = new Set(tree.called.filter((x) => /^[\w.-]+$/.test(x))); for (const u of tree.unparsed) texts.push(base.get(u.file)); } else texts.push(...sources);
  const text = ({ file, text: t, meta }, leftover) => { let route = null; let fn = null; t.split('\n').forEach((line, i) => {
    const r = ROUTE.exec(line); if (r) route = `${r[1].toUpperCase()} ${r[2]}`; const m = FUNC.exec(line); if (m) fn = m.slice(1).find(Boolean);
    if (!leftover) { if (DYNAMIC.test(line)) dynamic.push({ file, line: i + 1, text: line.trim().slice(0, 120), parser: null }); for (const x of line.matchAll(lit)) called.add(x[1]); }
    for (const [f, word, call] of res) if (word.test(line) && !(leftover && refs[f].some((y) => y.file === file && y.line <= i + 1 && (y.end?.line ?? y.line) >= i + 1))) refs[f].push({ file, line: i + 1, column: line.search(word) + 1, route, fn, symbol: fn, expression: line.trim().slice(0, 120), kind: leftover ? 'COMMENT_OR_TEXT' : 'TEXT', evidence: call.test(line) && !leftover ? 'EVALUATION_CALL_PATTERN' : 'TEXT_MATCH_WEAK', confidence: leftover ? 0.1 : 0.3, parser: null, ...meta });
  }); };
  for (const x of texts) text(x, false); if (tree) for (const x of sources) if (tree.parsed.includes(x.file)) text(x, true); // what is left in parsed files is a comment or a longer string
  const weak = [...new Set(texts.map((x) => x.file))];
  return { refs, dynamic, called: [...called].sort(), files, skipped, complete: !skipped.length && !dynamic.length, scope: 'THIS_REPOSITORY_ONLY', parser: useAst ? PARSER : null, languages: langs, unparsed: tree?.unparsed ?? [], text_only_files: weak, nested: tree?.nested ?? [], identities: tree?.identities ?? [], analysed_at: new Date().toISOString() };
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

// A reviewable local diff. Parsed files: the evaluation is settled and branches that can no longer run are removed, with exact ranges and reasons.
// Text-only files: only the plain call is replaced by the value. It never edits files, and whatever it cannot prove stays in remaining_references.
export function cleanupPatch(root, flag, keep, sc) {
  if (typeof keep !== 'boolean') throw new Error('keep must be true or false');
  const call = new RegExp(`(?:[A-Za-z_$][\\w$]*\\.)?(?:hasFeature|isEnabled|isFeatureEnabled|is_feature_enabled)\\(\\s*['"\`]${esc(flag)}['"\`]\\s*\\)`, 'g'); const word = new RegExp(`(?<![\\w-])${esc(flag)}(?![\\w-])`);
  const by = {}; for (const r of sc.refs[flag] ?? []) (by[r.file] ??= []).push(r);
  let patch = ''; const remaining = []; const rollback = []; const proposals = []; const follow = [];
  for (const [file, rs] of Object.entries(by)) {
    const txt = readFileSync(join(root, file), 'utf8'); const nodes = new Set(rs.filter((r) => r.evidence === 'AST_CONFIRMED' && r.boolean && /^EVALUATION/.test(r.kind)).map((r) => r.range.join())); let now = txt;
    if (nodes.size && JS.test(file)) { const s = simplify(txt, file, (n) => nodes.has(`${n.start},${n.end}`), keep); now = s.text; follow.push(...s.follow_up.map((x) => ({ file, ...x }))); for (const e of s.edits) proposals.push({ file, range: e.loc, before: e.before.slice(0, 400), after: e.after.slice(0, 400), removed: e.removed?.slice(0, 400) ?? null, reasoning: e.why, evidence: 'AST_CONFIRMED', parser: sc.parser }); } else if (!JS.test(file) || !sc.parser) {
      const L = txt.split('\n'); const value = /\.py$/.test(file) ? (keep ? 'True' : 'False') : String(keep); for (const r of rs) { const was = L[r.line - 1]; const to = was.replace(call, value); if (to !== was) { proposals.push({ file, range: { start: { line: r.line, column: 1 }, end: { line: r.line, column: was.length + 1 } }, before: was.trim(), after: to.trim(), removed: null, reasoning: 'text replacement of the plain call; branches are left for a person', evidence: 'TEXT_ONLY', parser: null }); L[r.line - 1] = to; } } now = L.join('\n');
    }
    now.split('\n').forEach((l, i) => { if (word.test(l)) remaining.push({ file, line: i + 1, text: l.trim().slice(0, 100) }); });
    if (now !== txt) { patch += diffOf(file, txt, now); rollback.push({ file, reverse: 'git apply -R' }); }
  }
  const tests = [...new Set((sc.refs[flag] ?? []).filter((r) => r.test).map((r) => r.file))];
  return entity('CleanupPlan', { flag, patch, remaining_references: remaining, rollback, apply: 'git apply --unidiff-zero', proposals, follow_up: follow, tests_required: tests.length ? tests : ['the whole suite: no test names this flag'], dead_branches: sc.parser ? 'PROPOSED for parsed files; anything in follow_up is for a person' : 'NOT_REMOVED: no parser available', complete: !remaining.length && sc.complete && !follow.length });
}
// One hunk per changed block of lines, whole lines only, so `git apply --unidiff-zero` and its reverse are exact.
function diffOf(file, a, b) {
  const A = a.split('\n'); const B = b.split('\n'); let p = 0; while (p < A.length && p < B.length && A[p] === B[p]) p++; let q = 0; while (q < A.length - p && q < B.length - p && A[A.length - 1 - q] === B[B.length - 1 - q]) q++;
  const blocks = []; const x = A.slice(p, A.length - q); const y = B.slice(p, B.length - q); // a small LCS keeps separate edits in separate hunks
  if (x.length * y.length > 4e6) blocks.push([p, x, p, y]); else { const n = x.length; const m = y.length; const t = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1)); for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) t[i][j] = x[i] === y[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1]); let i = 0; let j = 0; let cur = null; const end = () => { if (cur) blocks.push(cur); cur = null; }; while (i < n || j < m) { if (i < n && j < m && x[i] === y[j]) { end(); i++; j++; } else { cur ??= [p + i, [], p + j, []]; if (j < m && (i >= n || t[i][j + 1] >= t[i + 1][j])) cur[3].push(y[j++]); else cur[1].push(x[i++]); } } end(); }
  const eofA = (k, len) => k + len === A.length && A.at(-1) !== ''; const eofB = (k, len) => k + len === B.length && B.at(-1) !== ''; const NO = '\\ No newline at end of file\n';
  return `--- a/${file}\n+++ b/${file}\n${blocks.map(([i, o, j, w]) => `@@ -${o.length ? i + 1 : i},${o.length} +${w.length ? j + 1 : j},${w.length} @@\n${o.map((l, k) => `-${l}\n${k === o.length - 1 && eofA(i, o.length) ? NO : ''}`).join('')}${w.map((l, k) => `+${l}\n${k === w.length - 1 && eofB(j, w.length) ? NO : ''}`).join('')}`).join('')}`;
}
// Applies the patch to a throwaway COPY, rescans, runs the project's tests, proves the reverse patch, deletes the copy.
export function verifyCleanup(root, plan, testArgv, { run = defaultRun } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'cleanup-')); const out = { applied: false, tests: 'NOT_RUN', remaining: null, reverse: false };
  try {
    cpSync(root, dir, { recursive: true, filter: (s) => !SKIP.has(s.split(/[\\/]/).pop()) || s === root }); writeFileSync(join(dir, '.cleanup.diff'), plan.patch);
    const git = (...x) => { const r = run(['git', '-C', dir, 'apply', '--unidiff-zero', ...x, '.cleanup.diff']); return r.ran && r.status === 0; };
    out.applied = git();
    if (out.applied) { out.remaining = scan(dir, [plan.flag]).refs[plan.flag].filter((r) => r.kind !== 'COMMENT_OR_TEXT').length; if (testArgv?.length) { const r = run(testArgv.map((x) => x.replaceAll('{dir}', dir))); out.tests = !r.ran ? 'NOT_RUN' : r.status === 0 ? 'PASS' : 'FAIL'; } out.reverse = git('-R'); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
  return { ...out, ok: out.applied && out.tests === 'PASS' && out.remaining === 0 && out.reverse };
}
// One of six answers, with the evidence for it. `usage` is recent evaluation counts per flag; not supplied means not known, never zero.
export const CLEANUP_STATES = ['SAFE_CANDIDATE', 'REQUIRES_INVESTIGATION', 'BLOCKED_BY_DEPENDENCY', 'BLOCKED_BY_ACTIVE_EXPERIMENT', 'UNSUPPORTED_ANALYSIS', 'APPROVED_FOR_CLEANUP'];
export function cleanupStatus(debt, sc, { models = [], usage, plan = null, approved = false, externalConsumersChecked = false } = {}) {
  const flag = debt.flag; const refs = own(sc.refs, flag) ?? []; const why = []; const real = refs.filter((r) => !r.test && r.kind !== 'COMMENT_OR_TEXT'); const by = (f) => refs.filter(f).length;
  const evidence = { ast_confirmed: by((r) => r.evidence === 'AST_CONFIRMED'), config_confirmed: by((r) => r.evidence === 'CONFIG_CONFIRMED'), inferred: by((r) => r.evidence === 'INFERRED'), text_only: by((r) => /TEXT|PATTERN/.test(r.evidence)), dynamic_calls: sc.dynamic.length, nested_inside: sc.nested.filter((n) => n.flag === flag).map((n) => n.inside), nested_flags: sc.nested.filter((n) => n.inside === flag).map((n) => n.flag), environments: models.map((m) => ({ name: m.environment.name, enabled: own(m.features, flag)?.enabled.value ?? null, segment_overrides: own(m.features, flag)?.segment_overrides.length ?? null, identity_overrides: Object.keys(own(m.features, flag)?.identity_overrides ?? {}).length })), recent_evaluations: usage?.[flag] ?? 'UNKNOWN' };
  const done = (status, confidence) => ({ flag, status, confidence, why, evidence, affected_environments: evidence.environments.map((e) => e.name), source_locations: real.map((r) => `${r.file}:${r.line}:${r.column ?? 1}`), required_approvals: ['review and merge of the patch', 'archive approval (ops.mjs approve)'], rollback: 'git apply -R for code; unarchive for the flag' });
  if (debt.locks.includes('EXPERIMENT_LOCKED')) { why.push('a running or paused experiment uses it'); return done('BLOCKED_BY_ACTIVE_EXPERIMENT', 'HIGH'); }
  if (debt.locks.some((l) => ['PERMANENT', 'KILL_SWITCH'].includes(l))) { why.push(`tagged ${debt.locks.join(', ')}`); return done('BLOCKED_BY_DEPENDENCY', 'HIGH'); }
  if (evidence.nested_flags.length) { why.push(`decides whether ${[...new Set(evidence.nested_flags)].join(', ')} is evaluated`); return done('BLOCKED_BY_DEPENDENCY', 'HIGH'); }
  const left = plan ? plan.remaining_references.filter((r) => real.some((x) => x.file === r.file)).length : real.length; if (plan && left && evidence.ast_confirmed) { why.push(`${left} references would remain after the patch`); return done('BLOCKED_BY_DEPENDENCY', 'HIGH'); }
  const unsupported = real.filter((r) => /TEXT|PATTERN/.test(r.evidence)); if (unsupported.length) { why.push(`${unsupported.length} references are in files without a parser: ${[...new Set(unsupported.map((r) => r.file))].slice(0, 3).join(', ')}`); return done('UNSUPPORTED_ANALYSIS', 'LOW'); }
  if (debt.locks.includes('UNRESOLVED')) why.push('experiment state unknown'); if (sc.dynamic.length) why.push(`${sc.dynamic.length} evaluations use a name that is only known at run time`); if (sc.unparsed.length) why.push(`${sc.unparsed.length} files did not parse`); if (debt.classes.includes('INCOMPLETE_COVERAGE')) why.push('other repositories were not scanned'); if (!externalConsumersChecked) why.push('external consumers (other SDK users, scripts, partners) were not confirmed');
  if (debt.classes.includes('DRIFTED')) why.push('environments differ, so there is no settled value'); if (!debt.classes.some((c) => ['STALE', 'ORPHANED', 'UNREFERENCED'].includes(c))) why.push('in use: not stale and still referenced'); if (evidence.recent_evaluations === 'UNKNOWN') why.push('recent evaluation activity is unknown'); else if (evidence.recent_evaluations > 0 && !real.length) why.push(`still evaluated ${evidence.recent_evaluations} times although no reference was found here`);
  if (evidence.environments.some((e) => e.segment_overrides || e.identity_overrides)) why.push('segment or identity overrides still target somebody');
  if (plan && left) why.push(`${left} references would remain after the patch`); if (why.length) return done('REQUIRES_INVESTIGATION', 'MEDIUM');
  why.push(real.length ? 'every reference is parser-confirmed and covered by the patch; nothing else depends on it' : 'no reference in any scanned repository and no recent evaluation'); return done(approved ? 'APPROVED_FOR_CLEANUP' : 'SAFE_CANDIDATE', 'HIGH');
}
export function requestCleanup(plan, debt) { const why = [...(debt.locks ?? []), ...(debt.references ? ['STILL_REFERENCED'] : []), ...(debt.classes.includes('INCOMPLETE_COVERAGE') ? ['INCOMPLETE_COVERAGE'] : [])]; return { remote_archive: 'REFUSED', local_patch: debt.locks?.length ? 'REFUSED' : 'ALLOWED', why, remaining: plan?.remaining_references ?? [] }; }

// ---------- 17 ----------
const CERTAINTY = { AST_CONFIRMED: 'AST_CONFIRMED', STATE: 'CONFIGURATION_CONFIRMED', CONFIG_CONFIRMED: 'CONFIGURATION_CONFIRMED', DECLARED: 'CONFIGURATION_CONFIRMED', INFERRED: 'INFERRED', EVALUATION_CALL_PATTERN: 'TEXT_ONLY', TEXT_MATCH_WEAK: 'TEXT_ONLY' };
export function buildGraph({ model, sc, experiments = [], deployments = [], incidents = [] }) {
  const nodes = new Map(); const edges = [];
  const N = (type, id) => { const k = `${type}:${id}`; nodes.set(k, { key: k, type, id }); return k; };
  const at = sc.analysed_at ?? null; const E = (from, kind, to, evidence, r) => { const old = edges.find((e) => e.from === from && e.kind === kind && e.to === to); const loc = r ? `${r.file}:${r.line}:${r.column ?? 1}` : null; if (old) { if (loc && !old.locations.includes(loc)) old.locations.push(loc); return; } edges.push({ from, kind, to, evidence, certainty: CERTAINTY[evidence] ?? 'UNKNOWN', confidence: r?.confidence ?? (['STATE', 'CONFIG_CONFIRMED'].includes(evidence) ? 1 : 0.3), parser: r?.parser ?? null, locations: loc ? [loc] : [], expression: r?.expression ?? null, analysed_at: at }); };
  const env = N('environment', model.environment.name);
  for (const f of Object.values(model.features)) {
    const k = N('flag', f.name); E(k, 'DEPENDS_ON', env, 'STATE');
    for (const o of f.segment_overrides) E(N('segment', o.segment), 'OVERRIDES', k, 'STATE');
    if (Object.keys(f.identity_overrides).length) E(N('identity_overrides', f.name), 'OVERRIDES', k, 'STATE'); // a count node: no identifiers in the graph
    for (const r of sc.refs[f.name] ?? []) {
      const file = N(r.ci ? 'ci' : r.test ? 'test' : 'file', r.file); E(file, r.evidence === 'EVALUATION_CALL_PATTERN' || /^EVALUATION|PROPERTY_READ|LISTED/.test(r.kind ?? '') ? 'EVALUATES' : 'REFERENCES', k, r.evidence, r);
      if (r.fn) { const fn = N('function', `${r.file}#${r.fn}`); E(fn, 'DEPENDS_ON', file, r.evidence, r); E(fn, 'REFERENCES', k, r.evidence, r); }
      if (r.route) E(k, 'CAUSES_POSSIBLE_IMPACT', N('route', r.route), r.evidence, r);
    }
  }
  for (const n of sc.nested ?? []) if (model.features[n.flag] && model.features[n.inside]) E(N('flag', n.inside), 'GUARDS', N('flag', n.flag), 'AST_CONFIRMED', { ...n, confidence: 1 });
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
  return { flag, direct: [...one].sort(), indirect: [...ind].sort(), routes: of('route'), tests: of('test'), ci: of('ci'), environments: of('environment'), segments: of('segment'), guarded_flags: g.edges.filter((e) => e.kind === 'GUARDS' && e.from === k).map((e) => e.to.slice(5)), guarded_by: g.edges.filter((e) => e.kind === 'GUARDS' && e.to === k).map((e) => e.from.slice(5)), by_certainty: direct.reduce((a, e) => ({ ...a, [e.certainty]: (a[e.certainty] ?? 0) + 1 }), {}), co_located_flags: of('flag', [...ind].filter((x) => !g.edges.some((e) => e.kind === 'GUARDS' && [e.from, e.to].includes(k) && [e.from, e.to].includes(x)))), co_location_is_dependency: false, unresolved_dynamic: g.unresolved_dynamic.length };
}
