// Engine 15, live half: registration with versions, a lifecycle whose every step needs evidence, official SDK instrumentation, versioned events,
// idempotent ingestion, warehouse reading, and an analysis anyone can recompute from the same rows. The calculations are experiment.mjs.
//
// Kept apart on purpose: an EVALUATION is not an EXPOSURE, an EXPOSURE is not an assignment, a local file is not a warehouse.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { addEvent, canon, defaultRun, load, pseudonym, sha } from '../blackbox.mjs';
import * as X from './experiment.mjs';

const plain = (x) => JSON.parse(JSON.stringify(x));
export const EVENT_SCHEMA = 'ExperimentEvent/1';
export const TYPES = ['EVALUATION', 'EXPOSURE', 'CONVERSION', 'GUARDRAIL'];
const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;

// ---------- registration: frozen, versioned, hash-chained ----------
const NEED = ['experiment_id', 'feature', 'environment', 'owner', 'eligibility', 'start', 'end', 'metrics', 'analysis'];
export class Registrations {
  constructor(dir) { this.dir = dir; }
  file(id) { if (!/^[\w.-]{1,64}$/.test(id ?? '')) throw new Error('experiment_id may contain letters, digits, dot, dash and underscore'); return join(this.dir, `${id}.json`); }
  load(id) { const f = this.file(id); if (!existsSync(f)) throw new Error(`experiment ${id} is not registered`); const r = JSON.parse(readFileSync(f, 'utf8')); let prev = null; for (const v of r.versions) { if (v.prev !== prev || v.version_hash !== sha(canon({ ...v, version_hash: undefined })) || X.checkPrereg(v.registration, {}).status === 'PREREGISTRATION_TAMPERED') throw new Error('PREREGISTRATION_TAMPERED'); prev = v.version_hash; } return r; }
  #save(r) { mkdirSync(this.dir, { recursive: true }); writeFileSync(this.file(r.id), JSON.stringify(r, null, 1)); return r; }
  #version(plan, prev, n, at, why) { const v = plain({ version: n, prev, reason: why, at, registration: X.preregister(plan, at) }); v.version_hash = sha(canon({ ...v, version_hash: undefined })); return v; }
  register(plan, at = new Date().toISOString()) { checkPlan(plan); if (existsSync(this.file(plan.experiment_id))) throw new Error('already registered; a change is an amendment, with a reason'); return this.#save({ id: plan.experiment_id, versions: [this.#version(plan, null, 1, at, 'initial registration')] }); }
  // A material change is never an edit. `dataSeen` stays visible for ever in the version and in every later decision.
  amend(id, changes, { reason, dataSeen, at = new Date().toISOString() }) { if (!reason) throw new Error('an amendment needs a reason'); if (typeof dataSeen !== 'boolean') throw new Error('say whether outcome data had been seen'); const r = this.load(id); const last = r.versions.at(-1); const { registered_at, ...old } = last.registration.plan; const plan = { ...old, ...changes, amended_after_data: dataSeen || old.amended_after_data === true }; checkPlan(plan); r.versions.push(this.#version(plan, last.version_hash, last.version + 1, at, reason)); return this.#save(r); }
  current(id) { return this.load(id).versions.at(-1); }
}
export function checkPlan(p) {
  const miss = NEED.filter((k) => p?.[k] === undefined); if (miss.length) throw new Error(`registration is missing: ${miss.join(', ')}`);
  if (!Array.isArray(p.treatments) || p.treatments.length !== 1) throw new Error('UNSUPPORTED: exactly one treatment is analysed; register one experiment per treatment');
  if (!Array.isArray(p.allocation) || p.allocation.length !== 2 || p.allocation.some((x) => !(x > 0))) throw new Error('allocation needs two positive shares, control first');
  if (!['fixed_horizon', 'sequential'].includes(p.stop_rule)) throw new Error('stop_rule must be fixed_horizon or sequential');
  const names = Object.keys(p.metrics); if (!names.includes(p.primary_metric)) throw new Error('the primary metric is not defined in metrics');
  for (const g of p.guardrails) if (!names.includes(g)) throw new Error(`guardrail ${g} is not defined in metrics`);
  for (const [n, m] of Object.entries(p.metrics)) { if (!m.event || !['occurrence', 'count', 'sum', 'mean'].includes(m.kind) || ![1, -1].includes(m.direction)) throw new Error(`metric ${n} needs event, kind and direction`); if (p.guardrails.includes(n) && !(m.max_harm >= 0)) throw new Error(`guardrail ${n} needs max_harm, decided before the experiment`); }
  return p;
}

// ---------- lifecycle ----------
export const STEPS = { REGISTERED: [[], ['registration_hash']], APPROVED: [['REGISTERED'], ['plan_id', 'approver']], ALLOCATED: [['APPROVED'], ['allocation_verified']], INSTRUMENTED: [['ALLOCATED'], ['sdk', 'exposure_seen']], INGESTED: [['INSTRUMENTED', 'GUARDRAIL_CHECKED', 'DECIDED'], ['source', 'rows']], VALIDATED: [['INGESTED'], ['completeness']], ANALYSED: [['VALIDATED'], ['report_sha256']], GUARDRAIL_CHECKED: [['ANALYSED'], ['breaches']], DECIDED: [['GUARDRAIL_CHECKED'], ['decision']], ROLLOUT_PLANNED: [['DECIDED'], ['decision', 'approval_required']], STOPPED: [['DECIDED', 'GUARDRAIL_CHECKED', 'INSTRUMENTED', 'INGESTED', 'VALIDATED', 'ANALYSED'], ['reason']], REPORTED: [['ROLLOUT_PLANNED', 'STOPPED', 'DECIDED'], ['report_sha256']] };
export function lifecycle(ledger, caseId, id) { return load(ledger).filter((e) => e.case === caseId && e.type === 'EXPERIMENT_STATE' && e.data.experiment_id === id).map((e) => e.data); }
export function step(ledger, caseId, id, to, evidence = {}) {
  return addEvent(ledger, { case: caseId, type: 'EXPERIMENT_STATE', data: { experiment_id: id, to, ...evidence }, check: (es) => {
    const past = es.filter((e) => e.type === 'EXPERIMENT_STATE' && e.data.experiment_id === id).map((e) => e.data); const from = past.at(-1)?.to ?? null; const s = STEPS[to]; if (!s) throw new Error(`unknown step ${to}`);
    if (from === null ? to !== 'REGISTERED' : !s[0].includes(from)) throw new Error(`illegal experiment transition ${from} -> ${to}`);
    const miss = s[1].filter((k) => evidence[k] === undefined || evidence[k] === null); if (miss.length) throw new Error(`${to} needs evidence: ${miss.join(', ')}`);
    if (to === 'ALLOCATED' && evidence.allocation_verified !== true) throw new Error('the allocation on the server is not the registered one'); if (to === 'INSTRUMENTED' && evidence.exposure_seen !== true) throw new Error('no real exposure event was seen');
    const breached = past.some((e) => e.to === 'GUARDRAIL_CHECKED' && e.breaches.length); // once a registered guardrail is broken, only stopping is possible
    if (breached && (to === 'ROLLOUT_PLANNED' || (to === 'DECIDED' && evidence.decision !== 'STOP') || to === 'INGESTED')) throw new Error('a registered guardrail was breached: stop, do not continue or roll out');
    if (to === 'ROLLOUT_PLANNED' && (evidence.decision !== 'ELIGIBLE_FOR_ROLLOUT_PLAN' || evidence.approval_required !== true || past.findLast((e) => e.to === 'DECIDED')?.decision !== 'ELIGIBLE_FOR_ROLLOUT_PLAN')) throw new Error('only an eligible decision can be planned, and the rollout itself needs its own approval');
  } });
}

// ---------- events ----------
export function validateEvent(e, { experimentId, environment, variants } = {}) {
  const bad = []; if (!e || typeof e !== 'object') return ['INVALID_SCHEMA'];
  if (e.schema !== EVENT_SCHEMA) bad.push('SCHEMA_MISMATCH'); if (typeof e.event_id !== 'string' || !e.event_id) bad.push('MISSING_EVENT_ID'); if (!TYPES.includes(e.type)) bad.push('UNKNOWN_TYPE'); if (typeof e.name !== 'string' || !e.name) bad.push('MISSING_NAME');
  if (typeof e.identity !== 'string' || !/^id_[0-9a-f]{10,64}$/.test(e.identity)) bad.push('INVALID_IDENTITY'); // pseudonyms only: a raw user id is refused, not stored
  if (!ISO.test(e.at ?? '') || Number.isNaN(Date.parse(e.at))) bad.push('INVALID_TIMESTAMP'); if (typeof e.source !== 'string' || !e.source) bad.push('MISSING_SOURCE');
  if (experimentId !== undefined && e.experiment_id !== experimentId) bad.push('WRONG_EXPERIMENT'); if (environment !== undefined && e.environment !== environment) bad.push('WRONG_ENVIRONMENT');
  if (e.type === 'EXPOSURE' && variants && !variants.includes(e.variant)) bad.push('UNKNOWN_VARIANT'); if (e.value !== undefined && e.value !== null && !Number.isFinite(e.value)) bad.push('INVALID_VALUE');
  if (Object.keys(e).some((k) => !['schema', 'event_id', 'experiment_id', 'identity', 'variant', 'type', 'name', 'value', 'at', 'received_at', 'source', 'environment'].includes(k))) bad.push('UNEXPECTED_FIELD');
  return bad;
}
// LOCAL_FILE: for development and tests. It is an event log, not a warehouse, and every report made from it says so.
export class LocalEventStore {
  constructor(file) { this.file = file; this.kind = 'LOCAL_FILE'; }
  rows() { return existsSync(this.file) ? readFileSync(this.file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []; }
  ingest(events, ctx = {}, now = new Date().toISOString()) {
    const have = new Map(this.rows().map((e) => [e.event_id, e])); const r = { accepted: 0, duplicates: 0, conflicting_duplicates: 0, rejected: {} }; const add = [];
    for (const e of events) { const bad = validateEvent(e, ctx); if (bad.length) { for (const b of bad) r.rejected[b] = (r.rejected[b] ?? 0) + 1; continue; } const k = have.get(e.event_id); if (k) { r.duplicates++; if (canon({ ...k, received_at: 0 }) !== canon({ ...e, received_at: 0 })) r.conflicting_duplicates++; continue; } const row = { ...e, received_at: e.received_at ?? now }; have.set(e.event_id, row); add.push(row); r.accepted++; }
    if (add.length) { mkdirSync(join(this.file, '..'), { recursive: true }); writeFileSync(this.file, `${add.map((e) => JSON.stringify(e)).join('\n')}\n`, { flag: 'a' }); } return r;
  }
  read() { const rows = this.rows(); return { rows, rejected: {}, provenance: { kind: this.kind, is_warehouse: false, read_at: new Date().toISOString(), rows: rows.length } }; }
}
// POSTGRES: Flagsmith's documented events table (your own warehouse), or the same columns inside the Flagsmith database (self-hosted evaluation mode).
// Read through psql, read-only, parameters passed as psql variables. `argv` is the psql command, for example ["psql","-X","-d","..."].
export class PostgresEvents {
  constructor({ argv, table = 'flagsmith_exp.events', environmentKey, run = defaultRun }) { if (!/^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?$/.test(table)) throw new Error('invalid table name'); Object.assign(this, { argv, table, environmentKey, run, kind: 'POSTGRES' }); }
  #sql(sql, vars) { const r = this.run([...this.argv, '-v', 'ON_ERROR_STOP=1', ...Object.entries(vars).flatMap(([k, v]) => ['-v', `${k}=${v}`]), '-A', '-t', '-q'], { input: `SET default_transaction_read_only = on;\n${sql}\n`, timeout: 60000 }); if (!r.ran || r.status !== 0) throw Object.assign(new Error(`warehouse query failed: ${String(r.out).slice(0, 200)}`), { code: 'WAREHOUSE_ERROR' }); return r.stdout; }
  columns() { const [schema, name] = this.table.includes('.') ? this.table.split('.') : ['public', this.table]; return this.#sql("SELECT column_name FROM information_schema.columns WHERE table_schema = :'schema' AND table_name = :'name' ORDER BY 1;", { schema, name }).split('\n').map((x) => x.trim()).filter(Boolean); }
  read({ experimentId, serverExperimentId, feature, environment, metrics, from, to, caseId = experimentId, limit = 1000000 }) {
    const cols = this.columns(); const need = ['environment_key', 'event', 'feature_name', 'identifier', 'metadata', 'timestamp', 'value', 'collected_at']; const miss = need.filter((c) => !cols.includes(c)); if (miss.length) throw Object.assign(new Error(`the events table has no ${miss.join(', ')}`), { code: 'WAREHOUSE_SCHEMA_MISMATCH' });
    const events = [...new Set(Object.values(metrics).map((m) => m.event))]; const names = ['$flag_exposure', ...events]; const sql = `SELECT row_to_json(t) FROM (SELECT ${cols.includes('id') ? 'id::text' : 'NULL'} AS id, event, feature_name, identifier, value, metadata, to_char(timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS at, to_char(collected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS received_at FROM ${this.table} WHERE environment_key = :'env' AND timestamp >= :'from'::timestamptz AND timestamp < :'to'::timestamptz AND event = ANY(string_to_array(:'names', E'\\x1f')) AND (event <> '$flag_exposure' OR feature_name = :'feature') ORDER BY timestamp, identifier LIMIT ${Number(limit)}) t;`;
    const vars = { env: this.environmentKey, from, to, feature, names: names.join('\x1f') }; const raw = this.#sql(sql, vars).split('\n').filter(Boolean).map((l) => JSON.parse(l)); const role = (ev) => (ev === '$flag_exposure' ? 'EXPOSURE' : Object.values(metrics).some((m) => m.event === ev && m.role === 'guardrail') ? 'GUARDRAIL' : 'CONVERSION'); const rejected = {};
    // The SDK records the server's own experiment id with an exposure, and 'control' in words. A NULL exposure is a variation without a key: never control.
    const ours = (id) => (id === undefined || id === null || String(id) === String(serverExperimentId) ? experimentId : String(id));
    const rows = raw.map((r) => { let md = {}; try { md = JSON.parse(r.metadata ?? '{}') ?? {}; } catch { /* kept without metadata */ } const v = unquote(r.value); return { schema: EVENT_SCHEMA, event_id: md.event_id ?? `row_${sha(canon([r.event, r.feature_name, r.identifier, r.at, r.value]))}`, experiment_id: ours(md.experiment_id), identity: pseudonym(caseId, r.identifier), variant: r.event === '$flag_exposure' ? (v === null || v === '' ? 'UNKEYED_VARIATION' : String(v)) : null, type: role(r.event), name: r.event, value: r.event === '$flag_exposure' || v === null || v === '' ? null : Number(v), at: r.at, received_at: r.received_at, source: 'POSTGRES', environment }; }).filter((e) => { const bad = validateEvent(e, { experimentId, environment }); for (const b of bad) rejected[b] = (rejected[b] ?? 0) + 1; return !bad.length; });
    return { rows, rejected, provenance: { kind: this.kind, is_warehouse: true, table: this.table, window: { from, to }, query_sha256: sha(sql), rows_read: raw.length, truncated: raw.length >= limit, rows: rows.length, read_at: new Date().toISOString() } };
  }
}
const unquote = (v) => { if (typeof v !== 'string') return v ?? null; try { const j = JSON.parse(v); return j === null || ['string', 'number', 'boolean'].includes(typeof j) ? j : v; } catch { return v; } };

// ---------- official SDK instrumentation (@flagsmith/nodejs >= 9.1.0, documented at docs.flagsmith.com/experimentation) ----------
export class SdkInstrument {
  static async create({ environmentKey, apiUrl, eventsApiUrl, experimentId, feature, loader = () => import('@flagsmith/nodejs'), ...more }) {
    const m = await loader(); const F = m.Flagsmith ?? m.default; const i = new SdkInstrument(); Object.assign(i, { experimentId, feature, seq: 0 });
    i.client = new F({ environmentKey, apiUrl, enableEvents: true, enableAnalytics: false, eventProcessorConfig: { eventsApiUrl, flushInterval: 600000 }, ...more }); return i;
  }
  // getExperimentFlag evaluates AND records the exposure. Use it exactly where the user really sees the variation.
  async expose(identifier, traits) { const f = await this.client.getExperimentFlag(this.feature, identifier, traits); return { enabled: f.enabled, value: f.value, variant: f.variant ?? null, default: f.isDefault === true }; }
  // Evaluates without an exposure: for code paths where nothing is shown.
  async evaluate(identifier, traits) { const f = (await this.client.getIdentityFlags(identifier, traits, true)).getFlag(this.feature); return { enabled: f.enabled, value: f.value }; }
  track(event, identifier, value, eventId) { const event_id = eventId ?? `ev_${sha(`${this.experimentId}|${event}|${identifier}|${this.seq++}|${value ?? ''}`).slice(0, 24)}`; this.client.trackEvent(event, { identifier, value, metadata: { event_id, experiment_id: this.experimentId, schema: EVENT_SCHEMA } }); return event_id; }
  flush() { return this.client.flushEvents(); }
  close() { return this.client.close(5000); }
}

// ---------- analysis: everything below is recomputable from the rows ----------
export function analyse({ version, read, now = new Date().toISOString(), looks = [], expectedAssignments, limits = {} }) {
  const reg = version.registration; const p = reg.plan; const L = { max_rejected: 0.01, max_quarantined: 0.01, max_missing_exposure: 0.02, late_minutes: 60, max_age_minutes: 1440, ...limits }; const arms = [p.control, ...p.treatments]; const c = { read: read.rows.length, duplicates: 0, conflicting_duplicates: 0, unknown_variant: 0, out_of_order: 0, late: 0, conversions_before_exposure: 0, conversions_without_exposure: 0, quarantined: 0, evaluations_ignored: 0 };
  const seen = new Map(); const rows = []; let lastAt = '';
  for (const e of read.rows) { const k = seen.get(e.event_id); if (k) { c.duplicates++; if (canon({ ...k, received_at: 0 }) !== canon({ ...e, received_at: 0 })) c.conflicting_duplicates++; continue; } seen.set(e.event_id, e); if (e.at < lastAt) c.out_of_order++; else lastAt = e.at; if (e.received_at && Date.parse(e.received_at) - Date.parse(e.at) > L.late_minutes * 60000) c.late++; rows.push(e); }
  rows.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.event_id < b.event_id ? -1 : 1)); // arrival order never changes a result
  const exp = new Map(); for (const e of rows) { if (e.type === 'EVALUATION') { c.evaluations_ignored++; continue; } if (e.type !== 'EXPOSURE') continue; if (!arms.includes(e.variant)) { c.unknown_variant++; continue; } const x = exp.get(e.identity); if (!x) exp.set(e.identity, { variant: e.variant, at: e.at, mixed: false }); else if (x.variant !== e.variant) x.mixed = true; }
  for (const [k, x] of exp) if (x.mixed) { exp.delete(k); c.quarantined++; } // somebody who saw both variations proves nothing about either
  const n = Object.fromEntries(arms.map((a) => [a, 0])); for (const x of exp.values()) n[x.variant]++;
  const unit = {}; for (const name of Object.keys(p.metrics)) unit[name] = new Map();
  for (const e of rows) { if (!['CONVERSION', 'GUARDRAIL'].includes(e.type)) continue; const x = exp.get(e.identity); if (!x) { c.conversions_without_exposure++; continue; } if (e.at < x.at) { c.conversions_before_exposure++; continue; } for (const [name, m] of Object.entries(p.metrics)) if (m.event === e.name) { const u = unit[name].get(e.identity) ?? { k: 0, s: 0 }; u.k++; u.s += e.value ?? 0; unit[name].set(e.identity, u); } }
  const stats = {}; for (const [name, m] of Object.entries(p.metrics)) stats[name] = Object.fromEntries(arms.map((a) => { let sum = 0; let sq = 0; for (const [id, u] of unit[name]) { if (exp.get(id).variant !== a) continue; const v = m.kind === 'occurrence' ? 1 : m.kind === 'count' ? u.k : m.kind === 'sum' ? u.s : u.s / u.k; sum += v; sq += v * v; } const N = n[a]; const mean = N ? sum / N : 0; return [a, { n: N, sum, sum_squares: sq, mean, sd: N > 1 ? Math.sqrt(Math.max(0, (sq - (sum * sum) / N) / (N - 1))) : 0 }]; }));
  const [A, B] = arms; const role = (name) => (name === p.primary_metric ? 'primary' : p.guardrails.includes(name) ? 'guardrail' : 'secondary');
  const metrics = Object.entries(p.metrics).map(([name, m]) => { const a = stats[name][A]; const b = stats[name][B]; const base = { name, role: role(name), direction: m.direction }; return m.kind === 'occurrence' ? { ...base, c1: a.sum, n1: a.n, c2: b.sum, n2: b.n } : { ...base, m1: a.mean, s1: a.sd, n1: a.n, m2: b.mean, s2: b.sd, n2: b.n }; });
  const rejected = Object.values(read.rejected ?? {}).reduce((x, y) => x + y, 0); const total = c.read + rejected; const people = exp.size + c.quarantined; const missing = expectedAssignments === undefined ? null : Math.max(0, (expectedAssignments - people) / expectedAssignments); const newest = rows.reduce((x, e) => ((e.received_at ?? e.at) > x ? e.received_at ?? e.at : x), ''); const age = newest ? (Date.parse(now) - Date.parse(newest)) / 60000 : null;
  const problems = []; if (!exp.size) problems.push('NO_EXPOSURES'); if (total && rejected / total > L.max_rejected) problems.push('TOO_MANY_REJECTED'); if (people && c.quarantined / people > L.max_quarantined) problems.push('TOO_MANY_MIXED_IDENTITIES'); if (c.conflicting_duplicates) problems.push('CONFLICTING_DUPLICATES'); if (c.unknown_variant) problems.push('UNKNOWN_VARIANTS'); if (missing !== null && missing > L.max_missing_exposure) problems.push('MISSING_EXPOSURES'); if (read.provenance.truncated) problems.push('TRUNCATED_READ'); if (age !== null && age > L.max_age_minutes && Date.parse(now) < Date.parse(p.end.at ?? now)) problems.push('STALE_DATA');
  const completeness = { status: problems.length ? 'INCOMPLETE' : 'COMPLETE', problems, rejected, rejected_by_reason: read.rejected ?? {}, missing_exposure_rate: missing, expected_assignments: expectedAssignments ?? 'NOT_SUPPLIED', newest_event: newest || null, age_minutes: age === null ? null : Math.round(age) };
  const sequential = p.stop_rule === 'sequential'; const verdict = X.decide({ reg, arms: arms.map((a) => n[a]), allocation: p.allocation, metrics, instrumentation: problems.length ? 'FAIL' : 'PASS', sequential });
  // Guardrail limits were registered before the data. Crossing one is a breach even where significance is not reached yet (after the registered minimum).
  const breaches = verdict.conflicts.filter((x) => /^GUARDRAIL/.test(x)); for (const m of metrics.filter((y) => y.role === 'guardrail')) { const d = (m.c1 !== undefined ? (m.n1 && m.n2 ? m.c2 / m.n2 - m.c1 / m.n1 : 0) : m.m2 - m.m1) * -m.direction; if (Math.min(m.n1, m.n2) >= (p.metrics[m.name].min_n ?? 100) && d > p.metrics[m.name].max_harm) breaches.push(`GUARDRAIL_LIMIT: ${m.name} ${d.toFixed(4)} > ${p.metrics[m.name].max_harm}`); }
  const reasons = [...verdict.reasons, ...problems]; const due = Date.parse(now) >= Date.parse(p.end.at ?? '9999-12-31T00:00:00Z'); const enough = Math.min(...arms.map((a) => n[a])) >= p.sample_size_per_arm;
  if (!sequential) { if (p.end.require_date !== false && p.end.at && !due) reasons.push('FIXED_HORIZON_NOT_REACHED'); if (looks.some((l) => l.final && l.data_sha256 !== dataHash(rows))) reasons.push('REPEATED_FIXED_HORIZON_ANALYSIS'); } if (p.amended_after_data === true) reasons.push('AMENDED_AFTER_DATA');
  const decision = breaches.length ? 'STOP' : reasons.length ? 'NOT_DECIDABLE' : verdict.decision; const prim = verdict.metrics.find((m) => m.role === 'primary');
  const practical = prim?.status !== 'OK' ? 'UNKNOWN' : Math.abs(prim.diff) < Math.abs(p.mde) ? 'BELOW_MINIMUM_EFFECT' : prim.diff * p.metrics[p.primary_metric].direction > 0 ? 'PRACTICALLY_IMPORTANT' : 'PRACTICALLY_HARMFUL';
  const body = plain({ schema: 'ExperimentReport/1', experiment_id: p.experiment_id, version: version.version, registration_hash: reg.hash, provenance: { ...read.provenance, read_at: undefined }, data_sha256: dataHash(rows), counts: c, arms: n, completeness, srm: verdict.srm, stats, metrics: verdict.metrics, breaches, conflicts: verdict.conflicts, reasons: [...new Set(reasons)], decision, authorises_rollout: false, statistical: { test: sequential ? 'ALWAYS_VALID_CONFIDENCE_SEQUENCE' : 'FIXED_HORIZON', alpha: p.alpha, power: p.power, mde: p.mde, multiplicity: 'Holm over primary and secondary; guardrails uncorrected', sample_per_arm: p.sample_size_per_arm, reached: enough, look: looks.length + 1 }, practical, assumptions: ['identities are independent', 'each identity counts once, in the variation it saw first; mixed identities are excluded', 'only events after the first exposure count', 'no event means zero, not missing', sequential ? 'asymptotic; not decided below the configured minimum per arm' : 'one planned analysis at the registered sample size and end; earlier looks decide nothing'] });
  return { ...body, report_sha256: sha(canon(body)) };
}
export const dataHash = (rows) => sha(canon(rows.map(({ received_at, ...e }) => e).sort((a, b) => (a.event_id < b.event_id ? -1 : 1))));
// Anybody with the rows gets the same report, byte for byte, or the report is not reproduced.
export function reproduce(report, input) { const r = analyse(input); return { reproduced: r.report_sha256 === report.report_sha256, same_data: r.data_sha256 === report.data_sha256, decision: r.decision }; }
// Against Flagsmith's own computation over the same events (experiments/<id>/results). Counts must agree exactly; inference methods differ and are not compared.
export function reconcile(report, server) { const diffs = []; for (const [arm, n] of Object.entries(server.exposures ?? {})) if (report.arms[arm] !== n) diffs.push({ what: `exposures ${arm}`, ours: report.arms[arm] ?? null, server: n }); for (const [metric, arms] of Object.entries(server.metrics ?? {})) for (const [arm, s] of Object.entries(arms)) { const o = report.stats[metric]?.[arm]; for (const k of ['n', 'sum']) if (o === undefined || Math.abs(o[k] - s[k]) > 1e-9) diffs.push({ what: `${metric} ${arm} ${k}`, ours: o?.[k] ?? null, server: s[k] }); } return { status: diffs.length ? 'DISAGREES' : 'AGREES', compared: Object.keys(server.exposures ?? {}).length + Object.keys(server.metrics ?? {}).length, differences: diffs }; }
