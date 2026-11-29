// Engine 04 (reconstruction), 06 (cohorts), 07 (candidates), 19 (incident memory).
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { canon, sha, redact } from '../blackbox.mjs';
import { applyOp, evaluate, fingerprint, hashPct, inSegment, inverseOp, keyFor, own, simulate, snapshotCoverage } from './model.mjs';
import { conf } from './config.mjs';
import { entity } from './core.mjs';

// ---------- 04 ----------
export const mentions = (text, name) => new RegExp(`(?<![\\w-])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`).test(text ?? '');
const iso = (t) => { const d = new Date(t); if (Number.isNaN(d.getTime())) throw new Error(`not a timestamp: ${t}`); return d.toISOString(); };

export function timeline({ audit = [], deployments = [], commits = [], incidents = [], experiments = [], incidentAt, incidentEnd, flags = [], coincideMin = conf().ranking.coincideMin }) {
  const t0 = Date.parse(iso(incidentAt)); const t1 = incidentEnd ? Date.parse(iso(incidentEnd)) : null;
  const unparsed = []; const ev = [];
  const push = (at, type, detail, extra = {}) => { try { ev.push({ at: iso(at), type, detail, ...extra }); } catch { unparsed.push({ type, detail }); } };
  if (!Array.isArray(audit)) throw new Error('the audit log is not a list');
  for (const e of audit) if (!e || typeof e !== 'object') unparsed.push({ type: 'AUDIT', detail: 'not a record' }); else push(e.created_date, kindOf(e.log, e.related_object_type), String(e.log ?? ''), { flag: flags.find((f) => mentions(e.log, f)) ?? null });
  for (const d of deployments) push(d.at, 'DEPLOYMENT', d.id ?? '');
  for (const c of commits) push(c.at, 'COMMIT', c.message ?? c.id ?? '', { flag: flags.find((f) => mentions(c.message, f)) ?? null });
  for (const e of experiments) push(e.at, 'EXPERIMENT_CHANGE', e.name ?? '', { flag: e.flag ?? null });
  for (const i of incidents) push(i.at, 'PRIOR_INCIDENT', i.id ?? '');
  push(incidentAt, 'INCIDENT_START', '');
  if (incidentEnd) push(incidentEnd, 'INCIDENT_END', '');
  for (const e of ev) {
    const d = Date.parse(e.at) - t0;
    e.relation = /^INCIDENT_/.test(e.type) ? 'INCIDENT'
      : e.type === 'PRIOR_INCIDENT' || (['FLAG_STATE', 'FLAG_OTHER', 'SEGMENT', 'IDENTITY'].includes(e.type) && !e.flag && e.type !== 'SEGMENT') ? 'UNRELATED'
      : Math.abs(d) <= coincideMin * 60000 ? 'COINCIDING' : d < 0 ? 'PRECEDING'
      : /FLAG|SEGMENT|IDENTITY/.test(e.type) && (t1 === null || Date.parse(e.at) <= t1) ? 'REMEDIATION' : 'AFTER';
  }
  ev.sort((a, b) => a.at.localeCompare(b.at) || a.type.localeCompare(b.type) || a.detail.localeCompare(b.detail));
  return { events: ev, unparsed };
}
function kindOf(log = '', type) {
  if (/priorit/i.test(log)) return 'SEGMENT_PRIORITY';
  if (/segment/i.test(log) || type === 'SEGMENT') return 'SEGMENT';
  if (/identit/i.test(log)) return 'IDENTITY';
  return type === 'FEATURE_STATE' || type === 'CHANGE_REQUEST' ? 'FLAG_STATE' : 'FLAG_OTHER';
}

// A normalised heuristic, never a probability. Every component is exposed.
export function rankSuspects({ tl, incidentAt, flags, refs, routeRefs, priorFlags, refuted = [], evaluated, complete = true, halfLifeH = conf().ranking.halfLifeH, windowH = conf().ranking.windowH }) {
  const R = conf().ranking; const WEIGHTS = conf().weights;
  const t0 = Date.parse(iso(incidentAt));
  const deploys = tl.events.filter((e) => e.type === 'DEPLOYMENT' && e.relation !== 'AFTER');
  return flags.map((flag) => {
    const mine = tl.events.filter((e) => e.flag === flag);
    const pre = mine.filter((e) => ['PRECEDING', 'COINCIDING'].includes(e.relation) && t0 - Date.parse(e.at) <= windowH * 3.6e6 && Date.parse(e.at) <= t0 + R.coincideMin * 60000);
    const last = pre.at(-1);
    const c = {};
    if (last) c.temporal = 0.5 ** (Math.max(0, t0 - Date.parse(last.at)) / 3.6e6 / halfLifeH);
    if (pre.some((e) => e.type === 'FLAG_STATE')) c.transition = 1;
    if (pre.some((e) => /value|variation/i.test(e.detail))) c.value_change = 1;
    if (pre.some((e) => e.type === 'SEGMENT')) c.segment_change = 1;
    if (pre.some((e) => e.type === 'IDENTITY')) c.identity_change = 1;
    if (pre.some((e) => e.type === 'SEGMENT_PRIORITY')) c.priority_change = 1;
    if (pre.some((e) => e.type === 'EXPERIMENT_CHANGE')) c.experiment_change = 1;
    if (refs?.[flag]) c.code_refs = Math.min(1, Math.log2(1 + refs[flag]) / 4);
    if (routeRefs?.[flag]) c.route_overlap = 1;
    if (last && deploys.some((d) => Math.abs(Date.parse(d.at) - Date.parse(last.at)) < R.deployWindowMin * 60000)) c.deployment_overlap = 1;
    if (priorFlags?.[flag]) c.prior_incident = 1;
    const contradictions = [];
    if (refuted.includes(flag)) contradictions.push('disabling it did not restore the application');
    if (evaluated?.[flag] === false) contradictions.push('affected identity evaluates it as off');
    if (!pre.length && complete) contradictions.push('no change in the complete evidence window');
    const missing = [];
    if (!refs) missing.push('code_references');
    if (!routeRefs) missing.push('route_overlap');
    if (evaluated?.[flag] === undefined) missing.push('affected_identity_evaluation');
    if (!complete) missing.push('audit_pages');
    missing.push('application_health_correlation');
    const raw = Object.entries(c).reduce((s, [k, v]) => s + WEIGHTS[k] * v, 0);
    const score = Number((contradictions.length ? raw * R.contradictionFactor : raw).toFixed(3));
    const classification = refuted.includes(flag) || evaluated?.[flag] === false ? 'REFUTED'
      : !pre.length ? (complete ? 'WEAK' : 'UNDETERMINED') : score >= R.strong ? 'STRONG_CANDIDATE' : score >= R.possible ? 'POSSIBLE' : 'WEAK';
    return entity('Suspect', { flag, classification, score, score_type: 'NORMALIZED_HEURISTIC', components: c, evidence: Object.keys(c), contradictions, missing_evidence: missing, causality_established: false });
  }).sort((a, b) => b.score - a.score || a.flag.localeCompare(b.flag));
}
// cases: [{ input, cause }]. Measures ranking quality against known causes.
export function benchmarkRanking(cases) {
  const ranks = cases.map((c) => rankSuspects(c.input).findIndex((s) => s.flag === c.cause) + 1);
  return { cases: cases.length, top1: ranks.filter((r) => r === 1).length / cases.length, mrr: ranks.reduce((s, r) => s + (r ? 1 / r : 0), 0) / cases.length };
}

// ---------- 06 ----------
const leaf = (rules) => (rules ?? []).flatMap((r) => [...(r.conditions ?? []), ...leaf(r.rules)]);
function traitsFor(c) {
  const p = c.property_ ?? c.property; const v = c.value; const n = Number(v); const num = v !== '' && !Number.isNaN(n);
  const t = {};
  switch (c.operator) {
    case 'EQUAL': case 'CONTAINS': t[p] = v === 'true' ? true : v === 'false' ? false : num ? n : v; break;
    case 'IN': t[p] = String(v).split(',')[0]; break;
    case 'GREATER_THAN': t[p] = n + 1; break;
    case 'GREATER_THAN_INCLUSIVE': case 'LESS_THAN_INCLUSIVE': t[p] = n; break;
    case 'LESS_THAN': t[p] = n - 1; break;
    case 'NOT_EQUAL': case 'NOT_CONTAINS': t[p] = `not-${v}`; break;
    case 'MODULO': t[p] = Number(String(v).split('|')[1]); break;
    case 'IS_SET': t[p] = 'set'; break;
    default:
  }
  return t;
}
// Synthetic identities that exercise the flag's segments, overlaps, boundaries, overrides, splits and variants.
export function generateCohort(m, feature, { affected = [], healthy = [], keyOf = (id) => keyFor(m, id), search = conf().cohort.search } = {}) {
  const f = own(m.features, feature); if (!f) throw new Error(`no such feature ${feature}`);
  const rows = []; const uncovered = []; let n = 0;
  const add = (category, traits = {}, identifier = `synthetic-${++n}`) => { const w = { identifier, traits, category, key: keyOf(identifier), synthetic: identifier.startsWith('synthetic-') }; rows.push(w); return w; };
  for (const a of affected) rows.push({ traits: {}, key: keyOf(a.identifier), ...a, category: 'AFFECTED' });
  for (const h of healthy) rows.push({ traits: {}, key: keyOf(h.identifier), ...h, category: 'HEALTHY' });
  const segs = f.segment_overrides.map((o) => m.segments[o.segment]).filter(Boolean);
  const base = {};
  for (const s of segs) {
    const conds = leaf(s.rules); base[s.id] = Object.assign({}, ...conds.map(traitsFor));
    // Without the environment key nobody can be placed inside or outside a split, so that stays uncovered.
    let hit = add(`SEGMENT:${s.id}`, base[s.id]);
    if (inSegment(s, hit, undefined, m) !== true) {
      rows.pop();
      for (let i = 0; i < search; i++) { const id = `synthetic-s${s.id}-${i}`; const w = { identifier: id, traits: base[s.id], key: keyOf(id) }; if (inSegment(s, w, undefined, m) === true) { hit = add(`SEGMENT:${s.id}`, base[s.id], id); break; } hit = null; }
      if (!hit) uncovered.push(`segment ${s.id}: no synthetic member could be built`);
    }
    for (const c of conds) {
      const p = c.property_ ?? c.property;
      if (c.operator === 'PERCENTAGE_SPLIT' && keyOf('probe') === undefined) { uncovered.push(`split ${s.id}: the environment key is unknown`); continue; }
      if (c.operator === 'PERCENTAGE_SPLIT') {
        const lim = Number(c.value); let lo; let hi;
        for (let i = 0; i < search; i++) { const id = `synthetic-p${s.id}-${i}`; const x = hashPct([s.id, keyOf(id)]); if (x <= lim && (!lo || x > lo.x)) lo = { id, x }; if (x > lim && (!hi || x < hi.x)) hi = { id, x }; }
        if (lo) add(`SPLIT_INSIDE:${s.id}`, base[s.id], lo.id); else uncovered.push(`split ${s.id}: nobody inside`);
        if (hi) add(`SPLIT_OUTSIDE:${s.id}`, base[s.id], hi.id); else uncovered.push(`split ${s.id}: nobody outside`);
        continue;
      }
      const without = { ...base[s.id] }; delete without[p];
      add(`TRAIT_MISSING:${p}`, without); add(`TRAIT_NULL:${p}`, { ...without, [p]: null }); add(`TRAIT_FALSE:${p}`, { ...without, [p]: false });
      if (/GREATER|LESS/.test(c.operator)) for (const d of [-1, 0, 1]) add(`BOUNDARY:${p}`, { ...without, [p]: Number(c.value) + d });
    }
  }
  for (let i = 0; i < segs.length; i++) for (let j = i + 1; j < segs.length; j++) {
    const w = add(`OVERLAP:${segs[i].id}+${segs[j].id}`, { ...base[segs[i].id], ...base[segs[j].id] });
    if (inSegment(segs[i], w, undefined, m) !== true || inSegment(segs[j], w, undefined, m) !== true) { rows.pop(); uncovered.push(`overlap ${segs[i].id}+${segs[j].id}: not constructible`); }
  }
  for (const id of Object.keys(f.identity_overrides)) if (!rows.some((r) => r.identifier === id)) rows.push({ identifier: id, traits: {}, key: keyOf(id), category: 'IDENTITY_OVERRIDE', synthetic: false });
  for (const v of Array.isArray(f.variants) ? f.variants : []) {
    let found = false;
    for (let i = 0; i < search && !found; i++) { const id = `synthetic-v${v.id}-${i}`; if (evaluate(m, feature, { identifier: id, traits: {}, key: keyOf(id) }).variant?.id === v.id) { add(`VARIANT:${v.id}`, {}, id); found = true; } }
    if (!found) uncovered.push(`variant ${v.id}: nobody allocated`);
  }
  const by = add('BYSTANDER');
  if (segs.some((s) => inSegment(s, by, undefined, m) !== false)) uncovered.push('a bystander outside every segment could not be confirmed');
  if (!affected.length) uncovered.push('no affected identity supplied');
  if (!healthy.length) uncovered.push('no known healthy identity supplied');
  for (const r of rows) { const e = evaluate(m, feature, r); r.via = `${e.source}:${e.segment ?? ''}`; }
  return entity('Cohort', { feature, rows, uncovered, representative_of_all_customers: false });
}
// want = the state affected identities should see; everyone else must keep what they had.
// A synthetic identity served by the very rule being fixed changes as intended; the environment default
// counts as "the rule" only when a person explicitly allows environment scope. Known healthy users never do.
// `intended` names the rule the operation itself targets, when that is stated rather than inferred from the affected user.
export function cohortMatrix(rows, want, { allowDefaultScope = false, intended = [] } = {}) {
  const via = new Set(rows.filter((r) => r.category === 'AFFECTED').map((r) => r.via).filter((v) => v && (allowDefaultScope || !v.startsWith('ENVIRONMENT_DEFAULT'))));
  for (const v of intended) via.add(v);
  const ok = (r, w) => canon(Object.fromEntries(Object.keys(w).map((k) => [k, r[k] ?? null]))) === canon(w);
  const matrix = rows.map((r) => {
    let outcome;
    if (r.before?.enabled === undefined || r.after?.enabled === undefined) outcome = 'UNKNOWN';
    else if (r.category === 'AFFECTED') outcome = ok(r.after, want) ? (ok(r.before, want) ? 'ALREADY_CORRECT' : 'FIXED') : 'NOT_FIXED';
    else outcome = canon(r.before) === canon(r.after) ? 'PRESERVED' : ok(r.after, want) && r.synthetic && via.has(r.via) ? 'CHANGED_AS_INTENDED' : 'REGRESSION';
    if (r.unexpected_features?.length) outcome = 'REGRESSION';
    return { ...r, outcome };
  });
  const n = (o) => matrix.filter((r) => r.outcome === o).length;
  const s = { on_to_off: matrix.filter((r) => r.before?.enabled === true && r.after?.enabled === false).length, off_to_on: matrix.filter((r) => r.before?.enabled === false && r.after?.enabled === true).length, fixed: n('FIXED'), preserved: n('PRESERVED'), changed_as_intended: n('CHANGED_AS_INTENDED'), regressions: n('REGRESSION'), not_fixed: n('NOT_FIXED'), unknown: n('UNKNOWN') };
  return { matrix, summary: s, safe: s.regressions === 0 && s.not_fixed === 0 && s.unknown === 0 && s.fixed > 0 };
}

// ---------- 07 ----------
const COMPLEXITY = { NO_CHANGE: 0, REMOVE_IDENTITY_OVERRIDE: 1, SET_IDENTITY_OVERRIDE: 2, SET_SEGMENT_PRIORITIES: 2, SET_ENABLED: 1, SET_VALUE: 2, SET_VARIANT_WEIGHTS: 3, RESTORE_FEATURE: 4 };
export function candidates(m, feature, { affected, healthy = [], want = { enabled: false }, previous, keyOf, maxRegressions = 0, allowDefaultScope = false } = {}) {
  if (!affected?.length) return { refusal: 'AFFECTED_COHORT_UNKNOWN', candidates: [] };
  const f = own(m.features, feature);
  if (!f) return { refusal: 'INSUFFICIENT_EVIDENCE', candidates: [] };
  const e = evaluate(m, feature, { key: keyFor(m, affected[0].identifier), ...affected[0] });
  if (e.enabled === undefined || e.unsupported.length) return { refusal: 'INSUFFICIENT_EVIDENCE', candidates: [], why: e.unsupported };
  const cohort = generateCohort(m, feature, { affected, healthy, ...(keyOf ? { keyOf } : {}) });
  const ops = [];
  if (e.source === 'IDENTITY_OVERRIDE') ops.push({ type: 'REMOVE_IDENTITY_OVERRIDE', feature, identity: affected[0].identifier });
  if (e.source === 'IDENTITY_OVERRIDE' && want.enabled !== undefined) ops.push({ type: 'SET_IDENTITY_OVERRIDE', feature, identity: affected[0].identifier, enabled: want.enabled, value: own(f.identity_overrides, affected[0].identifier).value?.value ?? null });
  if (want.enabled !== undefined) {
    if (e.source === 'SEGMENT_OVERRIDE') ops.push({ type: 'SET_ENABLED', feature, segment: e.segment, enabled: want.enabled });
    ops.push({ type: 'SET_ENABLED', feature, enabled: want.enabled });
  }
  if ((e.matched?.length ?? 0) > 1) ops.push({ type: 'SET_SEGMENT_PRIORITIES', feature, order: [...e.matched.slice(1), e.segment, ...f.segment_overrides.map((o) => o.segment).filter((s) => !e.matched.includes(s))] });
  if (want.value !== undefined) ops.push({ type: 'SET_VALUE', feature, value: want.value, ...(e.source === 'SEGMENT_OVERRIDE' ? { segment: e.segment } : {}) });
  if (previous) ops.push({ type: 'RESTORE_FEATURE', feature, state: previous });
  ops.push({ type: 'NO_CHANGE', feature });
  const list = ops.map((op) => {
    const sim = simulate(m, op, cohort.rows); const cm = cohortMatrix(sim.rows, want, { allowDefaultScope });
    const scope = op.type === 'NO_CHANGE' ? 'NONE' : /IDENTITY_OVERRIDE$/.test(op.type) ? 'IDENTITY' : op.segment !== undefined || op.type === 'SET_SEGMENT_PRIORITIES' ? 'SEGMENT' : 'ENVIRONMENT';
    const changed = cm.summary.on_to_off + cm.summary.off_to_on;
    const rollback = inverseOp(m, op);
    const reversible = fingerprint(applyOp(applyOp(m, op), rollback)) === fingerprint(m);
    const refusals = [];
    if (op.type === 'NO_CHANGE') refusals.push('NO_CORRECTION: recommend a code repair');
    else if (!cm.summary.fixed || cm.summary.not_fixed) refusals.push('DOES_NOT_FIX_AFFECTED');
    if (cm.summary.regressions > maxRegressions) refusals.push('HIGH_BLAST_RADIUS');
    if (!reversible) refusals.push('ROLLBACK_UNAVAILABLE');
    if (cm.summary.unknown) refusals.push('INSUFFICIENT_EVIDENCE');
    if (!snapshotCoverage(m, feature).complete) refusals.push('SNAPSHOT_INCOMPLETE');
    return entity('CandidateFix', { id: `CAND-${sha(canon(op)).slice(0, 8)}`, op, scope, rollback, reversible, complexity: COMPLEXITY[op.type], tested_identities_changed: changed, summary: cm.summary, matrix: cm.matrix, label: 'SIMULATED_PREDICTION', rehearsal: 'NOT_RUN', refusals });
  });
  const order = ['IDENTITY', 'SEGMENT', 'ENVIRONMENT', 'NONE'];
  list.sort((a, b) => a.refusals.length - b.refusals.length || order.indexOf(a.scope) - order.indexOf(b.scope) || a.complexity - b.complexity || a.id.localeCompare(b.id));
  return { refusal: list[0].refusals.length ? list[0].refusals[0].split(':')[0] : null, candidates: list, cohort, uncovered: cohort.uncovered };
}

// ---------- 19 ----------
export function incidentFingerprint({ caseId, events = [], flags = [], changes = [], error, environment, route, codePaths = [], remediation, mode }) {
  const norm = (s) => String(s ?? '').toLowerCase().replace(/[0-9a-f]{8,}|\d+/g, '#').trim();
  const signals = [...new Set([...events.map((x) => `event:${x}`), ...flags.map((x) => `flag:${x}`), ...changes.map((x) => `change:${x}`), ...(error ? [`error:${norm(error)}`] : []), ...(environment ? [`env:${environment}`] : []), ...(route ? [`route:${norm(route)}`] : []), ...codePaths.map((x) => `code:${x}`)])].sort();
  if (!signals.length) throw new Error('a fingerprint needs at least one signal (events, flags, changes, error, environment, route or codePaths)');
  return redact({ case: caseId, id: sha(canon(signals)).slice(0, 16), signals, remediation: remediation ?? null, mode: mode === 'LIVE' ? 'LIVE' : 'SIMULATED' });
}
export function remember(file, fp) { mkdirSync(dirname(file), { recursive: true }); appendFileSync(file, JSON.stringify(fp) + '\n'); return fp; }
export function similar(file, fp, min = conf().memory.minSimilarity) {
  const past = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
  const matches = past.filter((p) => p.case !== fp.case).map((p) => {
    const shared = p.signals.filter((s) => fp.signals.includes(s));
    const union = new Set([...p.signals, ...fp.signals]).size;
    return { case: p.case, similarity: Number((shared.length / union).toFixed(3)), shared, differences: { only_past: p.signals.filter((s) => !shared.includes(s)), only_new: fp.signals.filter((s) => !shared.includes(s)) }, previous_remediation: p.remediation, previous_mode: p.mode, claim: 'SUGGESTION_ONLY' };
  }).filter((x) => x.similarity >= min).sort((a, b) => b.similarity - a.similarity);
  const counts = {};
  for (const x of matches) for (const s of x.shared) counts[s] = (counts[s] ?? 0) + 1;
  const regression_tests = Object.entries(counts).filter(([s, n]) => n >= 2 && /^(route|error|flag):/.test(s)).map(([s, n]) => `add a regression test covering ${s} (seen in ${n} earlier incidents)`);
  return { matches, regression_tests };
}
