// Shared contracts: versioned entities, evidence references, policy-as-code, telemetry adapters,
// learning pipeline, service tracing. Imported by every engine; imports none of them.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { conf } from './config.mjs';
import { canon, load, redact, sha } from '../blackbox.mjs';

// ---------- 4.1 entities. s string, n number, b boolean, o object, a array, t ISO-8601 UTC, * anything; "?" may be null/absent ----------
const KINDS = Object.fromEntries(Object.entries({
  ProjectContext: 'id:* name:s?', EnvironmentContext: 'id:* name:s class:s fingerprint:s', FeatureState: 'name:s enabled:o value:o segment_overrides:a identity_override_count:n',
  Segment: 'id:* rules:a?', IdentityContext: 'ref:s traits:o category:s?', EvaluationResult: 'feature:s result:s mutation_allowed:b explanation:o observed:o?', AuditEvent: 'at:t type:s detail:s relation:s?',
  IncidentCase: 'case:s state:s attempts:o', IncidentAttempt: 'attempt:s case:s state:s', Suspect: 'flag:s classification:s score:n evidence:a contradictions:a missing_evidence:a causality_established:b',
  Cohort: 'feature:s rows:a uncovered:a', CandidateFix: 'id:s op:o scope:s rollback:o reversible:b refusals:a label:s', Snapshot: 'feature:s state_hash:s coverage:o', Rehearsal: 'id:s mode:s decision:s cleanup:s rollback:s op_hash:s',
  ChangePlan: 'plan_id:s plan_hash:s project:s environment:s operation:s resource:s op:o before_state_hash:s after_state_hash:s rollback_plan:o expires_at:t nonce:s', Approval: 'plan_id:s plan_hash:s nonce:s approver:s at:t kind:s sig:s',
  ExecutionResult: 'plan_id:s status:s mode:s', VerificationResult: 'configuration:s identity:s cohort:s application_health:s telemetry:s overall:s', ExperimentPlan: 'plan:o hash:s registered_at:t', ExperimentVerdict: 'decision:s authorises_rollout:b reasons:a conflicts:a',
  PromotionPlan: 'source:s target:s items:a blocked:a manifest_hash:s', CleanupPlan: 'flag:s patch:s remaining_references:a complete:b', EvidenceEvent: 'seq:n ts:t case:s hash:s prev:s',
}).map(([k, v]) => [k, v.split(' ').map((f) => f.split(':'))]));
export const ENTITY_KINDS = Object.keys(KINDS);
export const VERSION = 1;
const is = { s: (v) => typeof v === 'string', n: (v) => typeof v === 'number' && Number.isFinite(v), b: (v) => typeof v === 'boolean', o: (v) => v && typeof v === 'object' && !Array.isArray(v), a: Array.isArray, t: (v) => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(v) && !Number.isNaN(Date.parse(v)), '*': () => true };
export function validate(o) {
  const m = /^(\w+)\/(\d+)$/.exec(o?.schema ?? '');
  if (!m || !Object.hasOwn(KINDS, m[1])) return ['unknown schema'];
  if (Number(m[2]) !== VERSION) return [`unsupported schema version ${m[2]}`];
  return KINDS[m[1]].filter(([k, t]) => (o[k] === undefined || o[k] === null ? !t.endsWith('?') && (t !== '*' || o[k] === undefined) : !is[t[0]](o[k]))).map(([k, t]) => `${m[1]}.${k} must be ${t}`);
}
export function entity(kind, o) {
  const e = { ...o, schema: `${kind}/${VERSION}` };
  const bad = validate(e);
  if (bad.length) throw new Error(`contract violation: ${bad.join('; ')}`);
  return e;
}
export const entitiesOf = (m, fingerprint) => [
  entity('ProjectContext', m.project), entity('EnvironmentContext', { ...m.environment, class: classifyEnvironment(m.environment.name), fingerprint }),
  ...Object.values(m.features).map((f) => entity('FeatureState', { name: f.name, enabled: f.enabled, value: f.value, segment_overrides: f.segment_overrides, identity_override_count: Object.keys(f.identity_overrides).length })),
  ...Object.values(m.segments).map((s) => entity('Segment', s)),
];

// ---------- 4.2 evidence references: content-addressed, verified on read ----------
export class EvidenceStore {
  constructor(dir) { this.dir = dir; }
  put(o) { const bad = validate(o); if (bad.length) throw new Error(bad.join('; ')); const c = redact(o); const id = sha(canon(JSON.parse(JSON.stringify(c)))); mkdirSync(this.dir, { recursive: true }); writeFileSync(join(this.dir, `${id}.json`), JSON.stringify(c)); return { kind: c.schema, sha256: id }; }
  get(ref) { if (!/^[0-9a-f]{64}$/.test(ref?.sha256 ?? '')) throw new Error('bad evidence reference'); const o = JSON.parse(readFileSync(join(this.dir, `${ref.sha256}.json`), 'utf8')); if (sha(canon(o)) !== ref.sha256 || o.schema !== ref.kind) throw new Error('evidence does not match its reference'); return o; }
}

// ---------- 4.3 / 7.4 policy-as-code. Local rules are ADDED; the built-in ones cannot be removed. ----------
// The only production classification. Anything not clearly non-production is production.
export const classifyEnvironment = (n) => (!/prod|live/i.test(String(n)) && !conf().environments.production.some((p) => new RegExp(p, 'i').test(String(n))) && /(^|[-_ ])(dev|development|test|testing|stag|staging|qa|rehearsal|sandbox)([-_ ]|$)/i.test(String(n)) ? 'NON_PRODUCTION' : 'PRODUCTION');
export const DEFAULT_RULES = [
  { id: 'production-needs-health', when: { class: 'PRODUCTION', action: 'CHANGE' }, require: ['health_check'] },
  { id: 'payment-needs-snapshot', when: { flag_match: 'pay|checkout|billing', action: 'CHANGE' }, require: ['rollback_snapshot'] },
  { id: 'segment-needs-cohort', when: { segment: true, action: 'CHANGE' }, require: ['cohort_checked'] },
  { id: 'running-experiment-locked', when: { action: 'CHANGE' }, forbid: ['experiment_running'] },
  { id: 'running-experiment-not-promoted', when: { action: 'PROMOTE' }, forbid: ['experiment_running'] },
  { id: 'permanent-not-archived', when: { tag_match: 'permanent|kill.?switch', action: 'ARCHIVE' }, deny: true },
  { id: 'unverified-not-closed', when: { action: 'CLOSE' }, require: ['verified'] },
];
const WHEN = ['class', 'action', 'flag_match', 'tag_match', 'operation', 'segment'];
export function checkRules(rules) {
  if (!Array.isArray(rules)) throw new Error('policy must be an array of rules');
  for (const r of rules) {
    if (!r.id || !r.when || Object.keys(r.when).some((k) => !WHEN.includes(k)) || !(r.deny === true || r.require?.length || r.forbid?.length)) throw new Error(`invalid policy rule ${r.id ?? '(no id)'}`);
    for (const k of ['flag_match', 'tag_match']) if (r.when[k] !== undefined) RegExp(r.when[k]);
  }
  return rules;
}
export const loadRules = (file) => (existsSync(file) ? [...DEFAULT_RULES, ...checkRules(JSON.parse(readFileSync(file, 'utf8')))] : DEFAULT_RULES);
export function evaluatePolicy(rules = DEFAULT_RULES, c) {
  const hit = (w) => (w.class === undefined || w.class === classifyEnvironment(c.environment)) && (w.action === undefined || w.action === c.action) && (w.operation === undefined || w.operation === c.operation) && (w.segment === undefined || w.segment === (c.segment !== undefined)) && (w.flag_match === undefined || new RegExp(w.flag_match, 'i').test(c.flag ?? '')) && (w.tag_match === undefined || (c.tags ?? []).some((t) => new RegExp(w.tag_match, 'i').test(t)));
  // Unknown never satisfies a requirement and never clears a prohibition.
  const violations = rules.filter((r) => hit(r.when) && (r.deny || r.require?.some((k) => c[k] !== true) || r.forbid?.some((k) => c[k] !== false))).map((r) => r.id);
  return { allowed: !violations.length, violations };
}

// ---------- 7.7 telemetry: provider payload -> one number, or UNKNOWN. Fixtures or an explicit URL. ----------
const num = (v) => (v !== null && v !== '' && Number.isFinite(Number(v)) ? Number(v) : undefined);
export const TELEMETRY = {
  prometheus: (j) => (j?.status === 'success' && j.data?.result?.length === 1 ? num(j.data.result[0].value?.[1]) : undefined),
  opentelemetry: (j) => { const p = j?.resourceMetrics?.flatMap((r) => r.scopeMetrics ?? []).flatMap((s) => s.metrics ?? []).flatMap((m) => (m.gauge ?? m.sum)?.dataPoints ?? []) ?? []; return p.length === 1 ? num(p[0].asDouble ?? p[0].asInt) : undefined; },
  grafana: (j) => num(Object.values(j?.results ?? {})[0]?.frames?.[0]?.data?.values?.at(-1)?.at(-1)),
  sentry: (j) => (Array.isArray(j?.data) && j.data.length ? num(j.data.reduce((s, [, x]) => s + (x?.[0]?.count ?? NaN), 0)) : undefined),
  http: (j) => num(j?.value),
};
export function readMetric(provider, payload) {
  if (!Object.hasOwn(TELEMETRY, provider)) throw new Error(`unknown telemetry provider ${provider}`);
  let v; try { v = TELEMETRY[provider](payload); } catch { /* malformed payload */ }
  return v === undefined || Number.isNaN(v) ? { status: 'UNKNOWN' } : { status: 'OK', value: v };
}
export async function fetchMetric(provider, url, { fetchImpl = fetch, timeoutMs = 10000 } = {}) {
  if (!/^https?:\/\//.test(url)) throw new Error('telemetry url must be http(s)');
  try { const r = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'error' }); return r.ok ? readMetric(provider, await r.json()) : { status: 'UNKNOWN', reason: `http ${r.status}` }; } catch (e) { return { status: 'UNKNOWN', reason: e.name }; }
}
export const telemetryOf = (window, xs) => ({ window, metrics: xs.map(({ name, baseline, current, ...lim }) => ({ name, baseline: baseline.value, current: current.value, ...lim })) });

// ---------- 7.3 declared links between layers; a missing layer is reported, never guessed ----------
export function serviceTrace(flag, links) {
  const layers = ['component', 'route', 'service', 'deployment']; const found = {}; let frontier = new Set([`flag:${flag}`]); const seen = new Set(frontier);
  while (frontier.size) { const next = new Set(); for (const l of links) if (frontier.has(l.from) && !seen.has(l.to)) { seen.add(l.to); next.add(l.to); } frontier = next; }
  for (const l of layers) found[l] = [...seen].filter((x) => x.startsWith(`${l}:`)).sort();
  return { flag, ...found, untraced: layers.filter((l) => !found[l].length), complete: layers.every((l) => found[l].length) };
}

// ---------- 7.2 / 7.6 ----------
// Runnable regression test for one evaluation, from a redacted fixture with synthetic identity only.
export function regressionTest({ enginePath, model, feature, who, expected }) {
  return `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { evaluate } from ${JSON.stringify(enginePath)};\nconst model = ${JSON.stringify({ ...model, raw: undefined })};\ntest(${JSON.stringify(`regression: ${feature}`)}, () => { assert.equal(evaluate(model, ${JSON.stringify(feature)}, ${JSON.stringify({ ...who, identifier: 'synthetic-regression' })}).enabled, ${JSON.stringify(expected)}); });\n`;
}
export function learning(ledger, id, similarCases = []) {
  const es = load(ledger).filter((e) => e.case === id); if (!es.length) throw new Error(`no such case: ${id}`);
  const ev = (t) => es.filter((e) => e.type === t).map((e) => e.data); const att = {};
  for (const d of ev('ATTEMPT_STATE')) (att[d.attempt] ??= { states: [], feature: d.feature, op: d.op }).states.push(d.to);
  const of = (s) => Object.entries(att).filter(([, a]) => a.states.includes(s)); const proven = of('HEALTH_VERIFIED').map(([k, a]) => ({ attempt: k, feature: a.feature, op: a.op }));
  const seg = ev('CANDIDATE_CREATED').some((c) => c.scope === 'SEGMENT'); const idv = ev('CANDIDATE_CREATED').some((c) => c.scope === 'IDENTITY');
  return { case: id, status: 'PENDING_VALIDATION', trusted: false, summary: es.find((e) => e.phase === 'DETECT')?.data.title ?? null, proven_recovery: proven, cause: proven.length ? 'RECOVERY_VERIFIED_AFTER_CHANGE' : 'NOT_ESTABLISHED', refuted: of('REFUTED').map(([, a]) => a.feature), verification: ev('HEALTH_VERIFIED'), similar: similarCases,
    policy_suggestions: of('REFUTED').length ? ['require an affected-identity trace before the first attempt'] : [],
    tests: [...proven.map((p) => `unit: evaluation of ${p.feature} for the affected case`), ...proven.map((p) => `integration: change and roll back ${p.feature}`), ...(seg ? ['segment boundary: traits just inside and outside the rule'] : []), ...(idv ? ['identity override: override removed and re-added'] : []), ...of('REFUTED').map(([, a]) => `regression: ${a.feature} off must not affect this route`)] };
}
export function acceptLearning(file, pkg, { validator, remember }) { if (!validator) throw new Error('a named person must validate this before it is trusted'); if (!pkg.proven_recovery.length) throw new Error('nothing proven to learn from'); return remember(file, validator); }
