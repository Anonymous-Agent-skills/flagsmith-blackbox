// The integrated incident workflow (one code path for CLI, tests and benchmark) and the local incident simulator.
import { join } from 'node:path';
import { addEntry, addEvent, canon, load, pseudonym } from '../blackbox.mjs';
import * as A from './analysis.mjs';
import * as C from './change.mjs';
import * as M from './model.mjs';
import { entity, EvidenceStore, evaluatePolicy } from './core.mjs';

const PATH = ['OPEN', 'INVESTIGATING', 'CANDIDATES_READY', 'REHEARSING', 'AWAITING_APPROVAL', 'EXECUTING', 'VERIFYING', 'RECOVERY_CONFIRMED', 'FOLLOWUP_PENDING', 'CLOSED'];
// Steps forward through every state on the way. A backward or illegal move still goes through moveCase and is refused there.
export function advanceCase(ledger, id, to) {
  let at = PATH.indexOf(C.caseState(ledger, id).case); const end = PATH.indexOf(to);
  if (PATH[at] === to) return;
  if (at < 0 || end < at) { C.moveCase(ledger, id, to); return; }
  while (at < end) C.moveCase(ledger, id, PATH[++at]);
}
// A new plan may be prepared after an earlier one was abandoned, executed or restored: step back first, through the legal transitions.
export function rewindCase(ledger, id, to) { if (PATH.indexOf(C.caseState(ledger, id).case) > PATH.indexOf(to)) C.moveCase(ledger, id, 'CANDIDATES_READY'); advanceCase(ledger, id, to); }
export function recordApproval({ ledger, plan, result: r, approver }) {
  if (!plan.case) return;
  if (r.granted && plan.attempt) advanceAttempt(ledger, plan.case, plan.attempt, ['APPROVAL_GRANTED']);
  addEvent(ledger, { case: plan.case, type: r.granted ? 'APPROVAL_GRANTED' : 'APPROVAL_REFUSED', data: { plan_id: plan.plan_id, plan_hash: plan.plan_hash, kind_of_plan: plan.kind, snapshot_id: plan.snapshot?.snapshot_id ?? null, required_authorization: plan.required_authorization, approver: approver ?? null, reason: r.reason ?? null, kind: r.token?.kind ?? null } });
}
export const advanceAttempt = (ledger, id, att, states, data = {}) => states.forEach((s) => C.moveAttempt(ledger, id, att, s, data));
export const nextAttempt = (ledger, id) => `ATT-${Object.keys(C.caseState(ledger, id).attempts).length + 1}`;
export function caseEntities(ledger, id) {
  const s = C.caseState(ledger, id);
  return [entity('IncidentCase', { case: id, state: s.case, attempts: s.attempts }), ...Object.entries(s.attempts).map(([attempt, state]) => entity('IncidentAttempt', { attempt, case: id, state })), ...load(ledger).filter((e) => e.case === id).map((e) => entity('EvidenceEvent', e))];
}

export function assertCase(plan, id) { if (plan.case !== null && plan.case !== id) throw new Error(`plan ${plan.plan_id} belongs to case ${plan.case}, not ${id}`); }
// The only way a case-bound plan runs. The attempt is marked in flight BEFORE the write; if that is refused, nothing is sent.
export function executeTracked({ ledger, id, adapter, plan, token, opts }) {
  assertCase(plan, id);
  const mv = (...s) => { if (plan.attempt) advanceAttempt(ledger, id, plan.attempt, s); }; let started = false;
  const record = (t, d) => { if (t === 'APPLY_STARTED') { if (plan.attempt) advanceCase(ledger, id, 'EXECUTING'); mv('APPLY_STARTED'); started = true; } addEvent(ledger, { case: id, type: t, data: d }); opts.onRecord?.(t, d); };
  const { onRecord, ...rest } = opts; const r = C.execute(adapter, plan, token, { ...rest, record });
  if (!started) return r;
  try {
  if (r.status === 'WRITE_SUCCEEDED_VERIFIED') mv('FLAG_STATE_VERIFIED');
  else if (r.status === 'WRITE_NOT_SENT') { mv('RESTORE_STARTED', 'RESTORE_VERIFIED'); if (plan.attempt) C.moveCase(ledger, id, 'CANDIDATES_READY'); } else mv('UNKNOWN_OUTCOME');
  } catch (e) { r.evidence_error ??= `the result could not be recorded: ${e.message}`; }
  return r;
}

export class Workflow {
  constructor({ dir, caseId, adapter, environment = 'Production', rules, key, approvers = [] }) { Object.assign(this, { dir, id: caseId, adapter, env: environment, rules, key, approvers, ledger: join(dir, 'ledger.jsonl'), state: join(dir, 'exec'), store: new EvidenceStore(join(dir, 'evidence')), att: {} }); }
  ev(type, data) { return addEvent(this.ledger, { case: this.id, type, data }); }
  open({ title, incidentAt }) { addEntry(this.ledger, { case: this.id, phase: 'DETECT', note: title, data: { title, incident_at: incidentAt } }); }
  investigate(input) { advanceCase(this.ledger, this.id, 'INVESTIGATING'); const tl = A.timeline(input); const s = A.rankSuspects({ tl, ...input }); for (const x of tl.events) entity('AuditEvent', x); this.ev('SUSPECT_RANKED', { refs: s.slice(0, 5).map((x) => this.store.put(x)), top: s[0]?.flag ?? null }); return s; }
  diagnose(feature, who) { const m = this.adapter.readState(this.env); const t = M.trace(m, feature, who, this.adapter.evaluate(this.env, feature, who)); this.ev('EVALUATION_TRACE', { feature, identity: pseudonym(this.id, who.identifier), result: t.result, source: t.explanation.source, codes: M.diagnose(m, feature, who).map((d) => d.code) }); return t; }
  candidates(feature, o) {
    const t = this.diagnose(feature, o.affected[0]); if (!t.mutation_allowed) return { refusal: t.result, candidates: [] };
    const r = A.candidates(this.adapter.readState(this.env), feature, o); for (const c of r.candidates) this.ev('CANDIDATE_CREATED', { id: c.id, feature, operation: c.op.type, scope: c.scope, refusals: c.refusals });
    advanceCase(this.ledger, this.id, 'CANDIDATES_READY'); return r;
  }
  prepare(feature, cand, cohort, o) {
    const id = nextAttempt(this.ledger, this.id); const m = this.adapter.readState(this.env); const mv = (...s) => advanceAttempt(this.ledger, this.id, id, s, { feature, op: cand.op.type, state_hash: M.fingerprint(m) });
    rewindCase(this.ledger, this.id, 'REHEARSING'); mv('CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED');
    const snapshot = this.store.put(entity('Snapshot', { feature, state_hash: M.fingerprint(m), coverage: M.snapshotCoverage(m, feature) }));
    const reh = C.rehearse(o.rehearsalAdapter ?? this.adapter, { source: this.env, op: cand.op, cohort, want: o.want, uncovered: o.uncovered, allowDefaultScope: o.allowDefaultScope });
    this.ev('REHEARSAL_RESULT', { attempt: id, id: reh.id, mode: reh.mode, decision: reh.decision, rollback: reh.rollback, cleanup: reh.cleanup }); const ok = /^PASSED/.test(reh.decision); mv(ok ? 'REHEARSAL_PASSED' : 'REHEARSAL_FAILED');
    const a = { id, feature, rehearsal: reh, snapshot, want: o.want, affected: o.affected };
    if (!ok) { C.moveCase(this.ledger, this.id, 'CANDIDATES_READY'); return (this.att[id] = a); }
    a.before = (reh.matrix ?? []).flatMap((r, i) => Object.keys(m.features).filter((f) => f !== feature || r.outcome === 'PRESERVED').map((f) => ({ who: cohort[i], feature: f, result: this.adapter.evaluate(this.env, f, cohort[i]) })));
    a.plan = C.makePlan({ model: m, environment: this.env, op: cand.op, rehearsal: reh, caseId: this.id, attempt: id, verification: o.health ? { health: String(o.health.url ?? o.health.command ?? 'function') } : {}, healthWaiver: o.waiver ?? null });
    this.ev('APPROVAL_REQUESTED', { attempt: id, plan_id: a.plan.plan_id, plan_hash: a.plan.plan_hash }); advanceCase(this.ledger, this.id, 'AWAITING_APPROVAL'); return (this.att[id] = a);
  }
  approve(a, human) { const r = C.approve(a.plan, { ...human, key: this.key, approvers: this.approvers }); this.ev(r.granted ? 'APPROVAL_GRANTED' : 'APPROVAL_REFUSED', { attempt: a.id, plan_id: a.plan.plan_id, approver: human.approver ?? null, reason: r.reason ?? null }); if (r.granted) { a.token = r.token; advanceAttempt(this.ledger, this.id, a.id, ['APPROVAL_GRANTED']); } return r; }
  apply(a) {
    const r = executeTracked({ ledger: this.ledger, id: this.id, adapter: this.adapter, plan: a.plan, token: a.token, opts: { stateDir: this.state, key: this.key, approvers: this.approvers, rules: this.rules } });
    return (a.execution = r);
  }
  async verify(a, o = {}) {
    const v = await C.verifyLayers({ adapter: this.adapter, plan: a.plan, affected: a.affected, want: a.want, cohortBefore: a.before, retries: 0, ...o }); advanceCase(this.ledger, this.id, 'VERIFYING');
    const mv = (...s) => advanceAttempt(this.ledger, this.id, a.id, s, { feature: a.feature });
    this.ev('IDENTITY_VERIFIED', { attempt: a.id, result: v.identity }); this.ev('HEALTH_VERIFIED', { attempt: a.id, overall: v.overall, application_health: v.application_health, telemetry: v.telemetry });
    if (v.configuration === 'PASS' && v.identity === 'PASS') { mv('IDENTITY_VERIFIED'); if (/^RECOVERY_CONFIRMED/.test(v.overall)) { mv('HEALTH_VERIFIED'); advanceCase(this.ledger, this.id, 'RECOVERY_CONFIRMED'); } else if (v.overall === 'RECOVERY_NOT_CONFIRMED') mv('REFUTED'); } else if (v.identity === 'FAIL') mv('REFUTED');
    return (a.verification = v);
  }
  recover(a) { const r = C.rollback(this.adapter, a.plan, { stateDir: this.state, token: a.token, key: this.key, approvers: this.approvers, record: (t, d) => this.ev(t, d) }); const ok = r.status === 'ROLLBACK_SUCCEEDED_VERIFIED'; advanceAttempt(this.ledger, this.id, a.id, ['RESTORE_STARTED', ok ? 'RESTORE_VERIFIED' : 'UNKNOWN_OUTCOME'], { feature: a.feature }); C.moveCase(this.ledger, this.id, ok ? 'CANDIDATES_READY' : 'ESCALATED'); return r; }
  close() { const s = C.caseState(this.ledger, this.id); const p = evaluatePolicy(this.rules, { action: 'CLOSE', environment: this.env, verified: Object.values(s.attempts).includes('HEALTH_VERIFIED') }); if (!p.allowed) throw new Error(`policy: ${p.violations.join(', ')}`); advanceCase(this.ledger, this.id, 'CLOSED'); this.ev('CASE_CLOSED', {}); }
}

// ---------- 7.5 simulator. Everything is synthetic; the approver is a labelled stand-in. ----------
const fs = (id, name, enabled, x = {}) => ({ feature: { id, name, type: 'STANDARD' }, enabled, feature_state_value: x.value ?? null, django_id: id, multivariate_feature_state_values: [], ...(x.priority !== undefined ? { feature_segment: { priority: x.priority } } : {}) });
const rule = (p, v) => [{ type: 'ALL', conditions: [{ property_: p, operator: 'EQUAL', value: v }], rules: [] }];
export const SYSTEMS = { checkout: 'segment', payment: 'default', subscription: 'value', pricing: 'herring', rollout: 'overlap', authentication: 'identity' };
// Names, ids and times are generated per run; pass the same seed and `now` to repeat one.
export function buildSystem(name, { seed = Math.floor(Math.random() * 1e9), now = Date.now() } = {}) {
  const T0 = new Date(now).toISOString(); const at = (m) => new Date(now + m * 60000).toISOString(); let r = seed >>> 0; const pick = (xs) => { r = (Math.imul(r, 1664525) + 1013904223) >>> 0; return xs[Math.floor((r / 4294967296) * xs.length)]; };
  const envId = 100 + (seed % 9000); const kind = Object.hasOwn(SYSTEMS, name) ? SYSTEMS[name] : null; if (!kind) throw new Error(`unknown system ${name}`);
  const cul = `${name}_${pick(['flow', 'engine', 'service', 'handler'])}_v${2 + (seed % 7)}`; const red = `${pick(['banner', 'footer', 'theme', 'search'])}_${pick(['refresh', 'redesign', 'cleanup'])}`; const off = ['segment', 'overlap', 'identity'].includes(kind);
  const doc = { id: envId, name: 'Production', project: { id: 1, name: 'simulated-shop', segments: [
    { id: 9, name: 'legacy', rules: rule('group', 'legacy'), feature_states: [fs(1, red, false, { priority: 5 }), ...(off ? [] : [fs(2, cul, kind === 'value', { priority: 5, value: 'stable' })])] },
    ...(kind === 'segment' || kind === 'overlap' ? [{ id: 1, name: 'beta', rules: rule('plan', 'beta'), feature_states: [fs(2, cul, true, { priority: 0 })] }] : []),
    ...(kind === 'overlap' ? [{ id: 2, name: 'eu', rules: rule('region', 'eu'), feature_states: [fs(2, cul, true, { priority: 1 })] }] : [])] },
  feature_states: [fs(1, red, true), fs(2, cul, !off, kind === 'value' ? { value: 'broken' } : {})],
  identity_overrides: kind === 'identity' ? [{ identifier: 'synthetic-user', identity_features: [fs(2, cul, true)] }] : [] };
  const affected = { identifier: 'synthetic-user', key: `${envId}_synthetic-user`, traits: kind === 'segment' ? { plan: 'beta' } : kind === 'overlap' ? { plan: 'beta', region: 'eu' } : {} };
  const healthy = { identifier: 'synthetic-healthy', key: `${envId}_synthetic-healthy`, traits: { group: 'legacy' } };
  const want = kind === 'value' ? { value: 'stable' } : { enabled: false }; const herring = kind === 'herring';
  const audit = [{ created_date: at(herring ? -2 : -600), log: `Flag state updated for feature: ${red}`, related_object_type: 'FEATURE_STATE' }, { created_date: at(-6), log: `Flag state updated for feature: ${cul}`, related_object_type: 'FEATURE_STATE' }];
  return { name, kind, seed, incidentAt: T0, doc, model: M.normalize(doc, { experiments: [] }), affected, healthy, want, culprit: cul, herring: red, input: { audit, incidentAt: T0, flags: [red, cul] } };
}
export const SIMULATED_HUMAN = (p) => ({ approver: 'SIMULATED_APPROVER', interactive: true, answers: { environment: p.environment, operation: p.operation, hash: p.plan_hash.slice(0, 12) } });
export async function runSystem(name, dir, { telemetry, human = SIMULATED_HUMAN, seed, now } = {}) {
  const s = buildSystem(name, { seed, now }); const ad = new C.OfflineAdapter({ Production: s.model }, { production: ['Production'] }); const w = new Workflow({ dir, caseId: `SIM-${name}`, adapter: ad });
  const healthy = () => { const r = ad.evaluate('Production', s.culprit, s.affected); return Object.entries(s.want).every(([k, v]) => canon(r[k] ?? null) === canon(v)); };
  w.open({ title: `${name} is failing`, incidentAt: s.incidentAt }); const suspects = w.investigate(s.input); const steps = [];
  for (const x of suspects) {
    const want = x.flag === s.culprit ? s.want : { enabled: false };
    const r = w.candidates(x.flag, { affected: [s.affected], healthy: [s.healthy], want, allowDefaultScope: true }); const c = r.candidates.find((y) => !y.refusals.length);
    if (!c) { steps.push({ flag: x.flag, result: r.refusal }); continue; }
    const a = w.prepare(x.flag, c, r.cohort.rows, { want, affected: [s.affected], uncovered: r.uncovered, allowDefaultScope: true, health: { check: healthy } });
    if (!a.plan) { steps.push({ flag: x.flag, result: a.rehearsal.decision }); continue; }
    const g = w.approve(a, human(a.plan)); if (!g.granted) { steps.push({ flag: x.flag, result: 'APPROVAL_REFUSED' }); break; }
    const e = w.apply(a); if (e.status !== 'WRITE_SUCCEEDED_VERIFIED') { steps.push({ flag: x.flag, result: e.status, blocks: e.blocks }); break; }
    const v = await w.verify(a, { health: { check: healthy }, telemetry });
    if (/^RECOVERY_CONFIRMED/.test(v.overall)) { steps.push({ flag: x.flag, op: c.op, result: v.overall }); w.close(); break; }
    const rb = w.recover(a); steps.push({ flag: x.flag, op: c.op, result: v.overall, restored: rb.status });
  }
  return { label: 'SIMULATED', system: s, workflow: w, adapter: ad, suspects, steps, recovered: healthy(), state: C.caseState(w.ledger, w.id) };
}
