// Engines 08 (rehearsal), 09 (plan + approval), 10 (executor), 11 (state machine), 12 (verification),
// 14 (promotion), 20 (readiness).
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { addEvent, canon, defaultRun, load, mutationLock, pseudonym, sha, signedBy, withLock, words } from '../blackbox.mjs';
import { compileAll, GatewayError } from './gateway.mjs';
import { applyOp, captureSnapshot, configFingerprint, diff, evaluate, featureFingerprint, featuresOf, fingerprint, inverseOp, normalize, opsOf, own, snapshotCoverage, snapshotIntact } from './model.mjs';
import { classifyEnvironment, entity, evaluatePolicy } from './core.mjs';
import { conf } from './config.mjs';
import { cohortMatrix } from './analysis.mjs';

const plain = (x) => JSON.parse(JSON.stringify(x));

// ---------- Adapters ----------
// Deterministic double. Everything it produces is OFFLINE_SIMULATED. `faults` names methods that throw.
export class OfflineAdapter {
  constructor(models, { faults = [], production = [] } = {}) { this.mode = 'OFFLINE_SIMULATED'; this.envs = new Map(Object.entries(models).map(([k, v]) => [k, structuredClone(v)])); this.faults = new Set(faults); this.production = new Set(production); this.writes = 0; }
  #f(n) { if (this.faults.has(n)) throw new GatewayError('NETWORK_ERROR', `injected fault in ${n}`); }
  discover() { return [...this.envs.keys()]; }
  isProduction(e) { return this.production.has(e); }
  readState(e) { this.#f('readState'); if (!this.envs.has(e)) throw new GatewayError('RESOURCE_NOT_FOUND', e); return structuredClone(this.envs.get(e)); }
  clone(src, name) { this.#f('clone'); if (this.envs.has(name)) throw new Error('clone name already exists'); const m = this.readState(src); m.environment = { id: `clone-of-${m.environment.id}`, name }; this.envs.set(name, m); }
  apply(e, op) { this.#f('apply'); this.writes++; if (op.type === 'ALL_OF' && this.faults.has('partialWrite')) { this.envs.set(e, applyOp(this.envs.get(e), op.ops[0])); return { sent: true, ok: false, code: 'NETWORK_ERROR', completed: [op.ops[0].feature], failed: op.ops[1].feature }; } if (this.faults.has('dropWrite')) return { sent: false, ok: false, code: 'NETWORK_ERROR' }; this.envs.set(e, applyOp(this.envs.get(e), op)); return this.faults.has('ambiguousWrite') ? { sent: true, ok: false, code: 'NETWORK_ERROR' } : { sent: true, ok: true, code: null }; }
  evaluate(e, feature, who) { this.#f('evaluate'); const r = evaluate(this.readState(e), feature, who); return { enabled: r.enabled, value: r.value ?? null, variant: r.variant?.id ?? null }; }
  remove(e) { this.#f('remove'); this.envs.delete(e); }
}
// Live adapter. Reads and typed writes go through the gateway. Cloning needs the disposable-project adapter (engine/disposable.mjs).
export class CliAdapter {
  constructor(gateway, { experiments, archive = [] } = {}) { this.mode = 'LIVE'; this.g = gateway; this.experiments = experiments; this.archive = archive; } // archive: flags whose project-level archive state is read too
  isProduction(e) { return classifyEnvironment(e) === 'PRODUCTION'; }
  readState(e) { const doc = this.g.environmentDocument(); if (!this.g.pinned) this.g.pin(doc.api_key); const m = normalize(doc, { experiments: this.experiments === undefined ? this.g.liveExperiments(doc) : this.experiments }); if (e !== undefined && m.environment.name !== e) throw new GatewayError('VALIDATION_ERROR', `CLI is bound to ${m.environment.name}, not ${e}`); for (const n of this.archive) if (m.features[n]) m.features[n].archived = { state: 'VALUE', value: this.g.isArchived(m.project.id, m.features[n].id) }; return m; }
  // One attempt per command. A composite stops at the first command that is not confirmed, and says how far it got.
  apply(_e, op) {
    let sent = false; const done = [];
    for (const x of opsOf(op)) { const r = this.g.write(x); sent ||= r.sent !== false; if (!r.ok) return { ...r, sent, completed: done, failed: x.feature }; done.push(x.feature); }
    return { sent: true, ok: true, code: null, completed: done };
  }
  tool() { return this.g.identify(); }
  evaluate(_e, feature, who) { return { ...this.g.evaluate(feature, who.identifier, who.traits ?? {}), variant: null }; }
  clone() { throw new GatewayError('AUTHORIZATION_ERROR', 'BLOCKED_BY_MISSING_CREDENTIALS: cloning needs an explicitly allowlisted disposable project (engine/disposable.mjs)'); }
  remove() { this.clone(); }
  discover() { this.clone(); }
}

// ---------- 08 ----------
export const CLONE_PREFIX = 'rehearsal-';
export function orphans(adapter) { return adapter.discover().filter((e) => String(e).startsWith(CLONE_PREFIX)); }
// Runs one operation on an existing clone: before, apply, after, unrelated changes, rollback. The clone is compared with itself, because hash
// buckets depend on environment ids. Live evaluations lag behind writes, so they get `settle` more looks before they are judged.
const pause = (ms) => { if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
export function rehearseOn(adapter, name, c0, { op, cohort, want, allowDefaultScope = false, intended = [], settle = adapter.settle ?? { tries: 0, ms: 0 } }, out) {
  const feats = Object.keys(c0.features); const hidden = { enabled: false, value: null, variant: null };
  const evalAll = () => cohort.map((w) => { const all = adapter.evaluateAll?.(name, w); return Object.fromEntries(feats.map((f) => [f, all ? all[f] ?? hidden : adapter.evaluate(name, f, w)])); });
  const b = evalAll(); const wr = adapter.apply(name, op); if (!wr.ok) throw new Error(`apply failed: ${wr.code}`);
  const c1 = adapter.readState(name); const unrelated = diff(c0.features, c1.features).filter((d) => d.path.split('.')[0] !== op.feature); let cm;
  for (let i = 0; ; i++) {
    const a = evalAll();
    const rows = cohort.map((w, k) => ({ identifier: w.synthetic ? w.identifier : pseudonym('rehearsal', w.identifier), category: w.category, via: w.via, synthetic: w.synthetic, before: b[k][op.feature], after: a[k][op.feature], unexpected_features: feats.filter((f) => f !== op.feature && canon(b[k][f]) !== canon(a[k][f])) }));
    cm = cohortMatrix(rows, want, { allowDefaultScope, intended }); if (cm.safe || i >= settle.tries) break; pause(settle.ms);
  }
  out.matrix = cm.matrix; out.summary = cm.summary; out.unrelated_changes = unrelated.map((d) => d.path);
  const verdict = (pred) => { const x = cm.matrix.filter(pred); return !x.length ? 'NOT_COVERED' : x.every((r) => ['FIXED', 'PRESERVED', 'ALREADY_CORRECT', 'CHANGED_AS_INTENDED'].includes(r.outcome)) ? 'PASSED' : 'FAILED'; };
  // Nothing got worse and nothing was shown to fail: some people simply cannot be decided offline (SDK-dependent rules). Never counted as a pass.
  const undecided = cm.summary.unknown > 0 && !cm.summary.regressions && !cm.summary.not_fixed && !unrelated.length;
  out.affected = verdict((r) => r.category === 'AFFECTED'); out.healthy = verdict((r) => r.category === 'HEALTHY'); out.bystanders = verdict((r) => !['AFFECTED', 'HEALTHY'].includes(r.category));
  adapter.apply(name, inverseOp(c0, op));
  out.rollback = 'FAILED'; for (let i = 0; i <= settle.tries; i++) { if (configFingerprint(adapter.readState(name)) === configFingerprint(c0) && canon(evalAll()) === canon(b)) { out.rollback = 'PASSED'; break; } if (i < settle.tries) pause(settle.ms); }
  out.undecided_only = undecided && out.rollback === 'PASSED';
  if (cm.safe && !unrelated.length && out.rollback === 'PASSED') out.decision = [out.affected, out.healthy, out.bystanders].includes('NOT_COVERED') ? 'PASSED_WITH_COVERAGE_GAPS' : 'PASSED';
  return out;
}
export function rehearse(adapter, { source, op, cohort, want, uncovered = [], allowDefaultScope = false, intended = [] }) {
  const out = { mode: adapter.mode, source, op, op_hash: sha(canon(plain(op))), affected: 'NOT_RUN', healthy: 'NOT_RUN', bystanders: 'NOT_RUN', rollback: 'NOT_RUN', cleanup: 'NOT_RUN', decision: 'REHEARSAL_FAILED', uncovered, error: null };
  const name = `${CLONE_PREFIX}${Date.now().toString(36)}-${randomBytes(4).toString('hex')}`;
  let created = false;
  try {
    const src = adapter.readState(source);
    out.source_fingerprint = fingerprint(src);
    out.feature_before = featureFingerprint(src.features[op.feature]);
    created = true; // set before the call: a clone that half-succeeds must still be cleaned up
    adapter.clone(source, name);
    if (name === source || adapter.isProduction(name)) throw new Error('clone target looks like production');
    const c0 = adapter.readState(name);
    if (c0.environment.name !== name || canon(c0.project) !== canon(src.project)) throw new Error('clone identity does not match');
    if (configFingerprint(c0) !== configFingerprint(src)) throw new Error('clone does not match the captured source state');
    rehearseOn(adapter, name, c0, { op, cohort, want, allowDefaultScope, intended }, out);
  } catch (e) { out.error = e.message; } finally {
    if (created) {
      try { if (adapter.discover().includes(name)) adapter.remove(name); } catch { /* verified below */ }
      try { out.cleanup = adapter.discover().includes(name) ? 'FAILED' : 'PASSED'; } catch { out.cleanup = adapter.mode === 'LIVE' ? 'NOT_RUN' : 'UNKNOWN'; }
    }
    if (out.cleanup !== 'PASSED') { out.decision = 'REHEARSAL_FAILED'; out.orphan = out.cleanup === 'FAILED' ? name : undefined; }
  }
  return entity('Rehearsal', { ...out, id: `REH-${sha(canon(plain(out))).slice(0, 10)}` });
}

// Promotion rehearsal: the clone must end exactly where the operation says, touch nothing else, and roll back.
export function rehearsePromotion(adapter, target, op) {
  const name = `${CLONE_PREFIX}${randomBytes(6).toString('hex')}`; const out = { decision: 'REHEARSAL_FAILED', rollback: 'NOT_RUN', cleanup: 'NOT_RUN', mode: adapter.mode, error: null };
  try {
    const src = adapter.readState(target); adapter.clone(target, name); const c0 = adapter.readState(name); if (configFingerprint(c0) !== configFingerprint(src)) throw new Error('clone does not match the target');
    const w = adapter.apply(name, op); if (!w.ok) throw new Error(`apply failed: ${w.code}`);
    const exact = configFingerprint(adapter.readState(name)) === configFingerprint(applyOp(c0, op)); adapter.apply(name, inverseOp(c0, op));
    out.rollback = configFingerprint(adapter.readState(name)) === configFingerprint(c0) ? 'PASSED' : 'FAILED'; if (exact && out.rollback === 'PASSED') out.decision = 'PASSED';
  } catch (e) { out.error = e.message; } finally { try { if (adapter.discover().includes(name)) adapter.remove(name); out.cleanup = adapter.discover().includes(name) ? 'FAILED' : 'PASSED'; } catch { out.cleanup = 'UNKNOWN'; } if (out.cleanup !== 'PASSED') out.decision = 'REHEARSAL_FAILED'; }
  return out;
}

// ---------- 09 ----------
const hashes = (m, op) => Object.fromEntries(featuresOf(op).map((n) => [n, featureFingerprint(own(m.features, n))]));
const actionHash = (p) => sha(canon(plain({ op: p.op, commands: p.commands, rollback: p.rollback_plan })));
// Production needs an approval that can be authenticated; elsewhere a person at a terminal is enough. Decided by code from the environment.
export const requiredAuthorization = (environment) => (classifyEnvironment(environment) === 'PRODUCTION' ? 'AUTHENTICATED_PERSON' : 'INTERACTIVE_PERSON');
export function classifyRisk(op, environment, rehearsal) {
  const reasons = []; if (classifyEnvironment(environment) === 'PRODUCTION') reasons.push('production environment');
  if (opsOf(op).some((x) => x.segment === undefined && x.identity === undefined && !/ARCHIVE|NO_CHANGE/.test(x.type))) reasons.push('changes the environment default for everybody');
  if (opsOf(op).length > 1) reasons.push(`${opsOf(op).length} flags in one step`); if (rehearsal && !/^PASSED$/.test(rehearsal.decision)) reasons.push(`rehearsal: ${rehearsal.decision}`);
  return { level: reasons.length >= 3 ? 'HIGH' : reasons.length === 2 ? 'ELEVATED' : 'NORMAL', reasons };
}
// A short-lived, one-use permission for something that is not a flag change (a disposable environment, its deletion, an experiment start).
// Same approve(), same checkApproval(), same nonce rules as a change plan.
export function makeAuthorization({ kind, environment, operation, op, project = null, caseId = null, ttlMin = conf().plan.ttlMin, now = Date.now(), details = {} }) {
  const p = plain({ schema: 'Authorization/1', kind, case: caseId, attempt: null, project, environment, operation, op, details, required_authorization: requiredAuthorization(environment), commands: [], expected_impact: {}, rehearsal_reference: null, snapshot: null, rollback_plan: { op: null, commands: [] }, expires_at: new Date(now + ttlMin * 60000).toISOString(), nonce: randomBytes(16).toString('hex') });
  p.plan_id = `PLAN-${sha(canon(p)).slice(0, 12)}`; p.plan_hash = planHash(p); return p;
}
// Consumes an authorization: checks it and marks it used, in one step. Returns a reason, or null when it may be acted on.
export function useAuthorization(plan, token, { stateDir, key, approvers = [], now = Date.now(), live = true, kind }) {
  if (plan?.kind !== kind) return `this is not a ${kind}`;
  const bad = checkApproval(plan, token, { key, approvers, now, live }); if (bad) return bad;
  mkdirSync(stateDir, { recursive: true }); try { writeFileSync(join(stateDir, `nonce-${sha(plan.nonce).slice(0, 24)}`), new Date(now).toISOString(), { flag: 'wx' }); } catch { return 'approval already used'; }
  return null;
}
export const planHash = (p) => { const { plan_hash, ...rest } = p; return sha(canon(plain(rest))); };
export function makePlan({ model, environment, op, rehearsal, verification, ttlMin = conf().plan.ttlMin, now = Date.now(), caseId = null, healthWaiver = null, experimentWaiver = null, attempt = null, kind = 'CHANGE', scope = null, rehearsalWaiver = null, gapsAccepted = [], rollbackTtlMin = conf().plan.rollbackTtlMin, snapshot = captureSnapshot(model, featuresOf(op)), tags = model.features[op.feature]?.tags ?? [] }) {
  const after = applyOp(model, op); const rb = inverseOp(model, op);
  const p = plain({
    schema: 'ChangePlan/1', kind, attempt, tags, snapshot, case: caseId, project: model.project.name, environment, environment_id: model.environment.id, required_authorization: requiredAuthorization(environment), risk: classifyRisk(op, environment, rehearsal), operation: op.type, resource: op.feature, op,
    before_state_hash: fingerprint(model), after_state_hash: fingerprint(after),
    before_feature_hash: featureFingerprint(model.features[op.feature]), after_feature_hash: featureFingerprint(after.features[op.feature]),
    before_feature_hashes: hashes(model, op), after_feature_hashes: hashes(after, op),
    commands: compileAll(op) ?? [], expected_impact: rehearsal?.summary ?? {},
    rehearsal_reference: rehearsal ? { id: rehearsal.id, decision: rehearsal.decision, mode: rehearsal.mode, op_hash: rehearsal.op_hash, source_fingerprint: rehearsal.source_fingerprint, uncovered: rehearsal.uncovered, affected: rehearsal.affected, healthy: rehearsal.healthy, undecided_only: rehearsal.undecided_only === true } : null,
    verification_plan: verification ?? {}, health_waiver: healthWaiver, experiment_waiver: experimentWaiver, rehearsal_waiver: rehearsalWaiver, gaps_accepted: gapsAccepted, rollback_plan: { op: rb, commands: compileAll(rb) ?? [], until: new Date(now + Math.max(ttlMin, rollbackTtlMin) * 60000).toISOString() },
    expires_at: new Date(now + ttlMin * 60000).toISOString(), nonce: randomBytes(16).toString('hex'),
  });
  // What an approval is for, in one place. All of it is inside the plan hash, so changing any of it invalidates the approval.
  p.binding = plain({ operation: op.type, kind, features: featuresOf(op), environment: { id: model.environment.id, name: environment }, requested: opsOf(op).map(({ identity, ...x }) => x), scope: scope ?? { segment: op.segment ?? null, identity: op.identity ? pseudonym(caseId ?? 'plan', op.identity) : null }, snapshot_id: snapshot.snapshot_id, action_hash: actionHash(p), expires_at: p.expires_at, required_authorization: p.required_authorization });
  p.plan_id = `PLAN-${sha(canon(p)).slice(0, 12)}`;
  p.plan_hash = planHash(p);
  return entity('ChangePlan', p);
}
const tokenBody = (p, approver, at) => `${p.plan_id}|${p.plan_hash}|${p.environment}|${p.operation}|${p.nonce}|${approver}|${at}`;
const tokenSign = (body, key) => (key ? createHmac('sha256', key).update(body).digest('hex') : sha(body));
// `answers` is what the human typed. `interactive` must come from a real terminal; piped input is refused.
// `signer(body)` uses the approver's own passphrase-protected key and is required once approvers are enrolled.
export function approve(plan, { approver, answers, interactive, key, signer, approvers = [], now = Date.now() }) {
  const no = (reason) => ({ granted: false, reason });
  if (interactive !== true) return no('approval must be typed by a person in an interactive terminal');
  if (!approver) return no('approver label missing');
  if (planHash(plan) !== plan.plan_hash) return no('plan content does not match its hash');
  if (now > Date.parse(plan.expires_at)) return no('plan expired');
  if (answers?.environment !== plan.environment) return no('environment confirmation does not match');
  if (answers?.operation !== plan.operation) return no('operation confirmation does not match');
  if (answers?.hash !== plan.plan_hash.slice(0, 12)) return no('plan hash confirmation does not match');
  const at = new Date(now).toISOString();
  if (approvers.length) {
    if (!approvers.some((a) => a.name === approver)) return no('this person is not an enrolled approver');
    if (!signer) return no('an enrolled approver signs with their own key');
    const sig = signer(tokenBody(plan, approver, at)); if (!signedBy(approvers, approver, tokenBody(plan, approver, at), sig)) return no('the signature does not match the enrolled key');
    return { granted: true, token: { schema: 'Approval/1', plan_id: plan.plan_id, plan_hash: plan.plan_hash, nonce: plan.nonce, approver, at, kind: 'ED25519', sig } };
  }
  return { granted: true, token: { schema: 'Approval/1', plan_id: plan.plan_id, plan_hash: plan.plan_hash, nonce: plan.nonce, approver, at, kind: key ? 'HMAC_AUTHENTICATED' : 'INTEGRITY_TOKEN_ONLY', sig: tokenSign(tokenBody(plan, approver, at), key) } };
}
// `live` is true for real systems: there, production also needs an approval that can be authenticated.
export function checkApproval(plan, t, { key, approvers = [], now = Date.now(), live = false, forRollback = false } = {}) {
  if (!t) return 'no approval';
  if (live && requiredAuthorization(plan.environment) === 'AUTHENTICATED_PERSON' && !['ED25519', 'HMAC_AUTHENTICATED'].includes(t.kind)) return 'production needs an authenticated approval: enrol an approver (ops.mjs approver enroll) and approve again';
  const b = plan.binding; if (b && (b.snapshot_id !== plan.snapshot?.snapshot_id || b.operation !== plan.op?.type || canon(b.features) !== canon(featuresOf(plan.op)) || b.environment?.name !== plan.environment || b.action_hash !== actionHash(plan))) return 'the plan does not match what the approval is bound to';
  if (planHash(plan) !== plan.plan_hash || t.plan_hash !== plan.plan_hash || t.plan_id !== plan.plan_id || t.nonce !== plan.nonce) return 'approval is for a different plan';
  if (!(now <= Date.parse(forRollback ? plan.rollback_plan?.until : plan.expires_at))) return 'plan expired';
  if (approvers.length) return t.kind === 'ED25519' && signedBy(approvers, t.approver, tokenBody(plan, t.approver, t.at), t.sig) ? null : 'this workspace requires a signature by an enrolled approver';
  if (t.kind === 'ED25519') return 'the signer is not an enrolled approver';
  if (t.kind === 'HMAC_AUTHENTICATED' && !key) return 'signed approval cannot be authenticated without the key';
  if (key && t.kind !== 'HMAC_AUTHENTICATED') return 'this workspace requires a signed approval';
  const want = Buffer.from(tokenSign(tokenBody(plan, t.approver, t.at), key)); const got = Buffer.from(String(t.sig));
  if (want.length !== got.length || !timingSafeEqual(want, got)) return 'approval signature invalid';
  return null;
}
// Restorations put back a verified snapshot; archiving changes nobody's evaluation (archived flags keep being served).
const NO_COHORT = ['RESTORATION', 'ARCHIVE'];
export function policy(plan, live, { adapterMode, allowGaps = false, rules } = {}) {
  const b = []; const r = plan.rehearsal_reference;
  if (live.project.name !== plan.project) b.push('WRONG_PROJECT');
  if (live.environment.name !== plan.environment || (plan.environment_id !== undefined && live.environment.id !== plan.environment_id)) b.push('WRONG_ENVIRONMENT');
  // Every plan is checked here, emergency or not. There is no second set of rules.
  if (!snapshotIntact(plan.snapshot)) b.push('SNAPSHOT_CORRUPT'); else if (featuresOf(plan.op).some((n) => plan.snapshot.features[n]?.state_hash !== featureFingerprint(own(live.features, n)))) b.push('SNAPSHOT_STATE_MISMATCH');
  if (fingerprint(live) !== plan.before_state_hash) b.push('STATE_DRIFT');
  if (!plan.rollback_plan?.op) b.push('ROLLBACK_UNAVAILABLE');
  else { let ok = false; try { const back = applyOp(applyOp(live, plan.op), plan.rollback_plan.op); ok = featuresOf(plan.op).every((n) => featureFingerprint(own(back.features, n)) === featureFingerprint(own(live.features, n))); } catch { /* not possible here */ } if (!ok) b.push('ROLLBACK_INCOMPLETE'); }
  // A waiver covers only people who cannot be decided offline. It never covers a rehearsal that showed harm. Restorations put back a verified snapshot.
  const waived = !!plan.rehearsal_waiver && r?.undecided_only === true;
  if (!r) b.push('REHEARSAL_MISSING');
  else {
    if (!/^PASSED/.test(r.decision) && !waived) b.push('REHEARSAL_FAILED');
    if (r.op_hash !== sha(canon(plain(plan.op)))) b.push('REHEARSAL_FOR_DIFFERENT_OPERATION');
    if (r.source_fingerprint !== plan.before_state_hash) b.push('REHEARSAL_STATE_MISMATCH');
    if (!NO_COHORT.includes(plan.kind) && !waived && (r.affected !== 'PASSED' || (!allowGaps && r.healthy !== 'PASSED' && !(r.healthy === 'NOT_COVERED' && plan.gaps_accepted?.includes('healthy'))))) b.push('REQUIRED_COHORT_NOT_TESTED');
  }
  if (live.experiments === null) { if (!plan.experiment_waiver) b.push('EXPERIMENT_STATE_UNKNOWN'); }
  else if (live.experiments.some((e) => featuresOf(plan.op).includes(e.feature) && /run|start|paus/i.test(e.status))) b.push('RUNNING_EXPERIMENT_AFFECTED');
  if (!plan.verification_plan?.health && !plan.health_waiver) b.push('HEALTH_CHECK_UNAVAILABLE');
  if (featuresOf(plan.op).some((n) => !snapshotCoverage(live, n).complete)) b.push('SNAPSHOT_INCOMPLETE');
  for (const x of opsOf(plan.op)) b.push(...evaluatePolicy(rules, { environment: plan.environment, flag: x.feature, tags: own(live.features, x.feature)?.tags ?? [], operation: plan.operation, segment: x.segment, action: /ARCHIVE_FEATURE$/.test(x.type) ? 'ARCHIVE' : 'CHANGE', health_check: !!plan.verification_plan?.health || !!plan.health_waiver, rollback_snapshot: snapshotCoverage(live, x.feature).complete && !!plan.rollback_plan?.op, cohort_checked: NO_COHORT.includes(plan.kind) || waived || (r?.affected === 'PASSED' && (r?.healthy === 'PASSED' || (r?.healthy === 'NOT_COVERED' && plan.gaps_accepted?.includes('healthy')))), experiment_running: live.experiments === null ? (plan.experiment_waiver ? false : undefined) : live.experiments.some((e) => e.feature === x.feature && /run|start|paus/i.test(e.status)) }).violations.map((v) => `POLICY:${v}`));
  if (adapterMode === 'LIVE' && (!compileAll(plan.op) || !compileAll(plan.rollback_plan.op))) b.push('UNSUPPORTED_LIVE_MUTATION');
  return [...new Set(b)];
}

// ---------- 10 ----------
export function execute(adapter, plan, token, { stateDir, key, approvers = [], now = () => Date.now(), record = () => {}, allowGaps = false, rules } = {}) {
  const done = (status, extra = {}) => { const r = entity('ExecutionResult', { plan_id: plan.plan_id, status, mode: adapter.mode, ...extra }); try { record('APPLY_RESULT', r); } catch (e) { r.evidence_error = `the result could not be recorded: ${e.message}`; } return r; };
  const bad = checkApproval(plan, token, { key, approvers, now: now(), live: adapter.mode === 'LIVE' });
  if (bad) return done(bad === 'plan expired' ? 'REFUSED_STALE_PLAN' : 'REFUSED_APPROVAL_INVALID', { reason: bad });
  mkdirSync(stateDir, { recursive: true });
  // One mutation at a time per workspace, shared with `blackbox.mjs contain`.
  return withLock(mutationLock(stateDir), () => {
    const nonceFile = join(stateDir, `nonce-${sha(plan.nonce).slice(0, 24)}`);
    if (existsSync(nonceFile)) return done('REFUSED_APPROVAL_INVALID', { reason: 'approval already used' });
    let live;
    try { live = adapter.readState(plan.environment); } catch (e) { return done('NOT_STARTED', { reason: e.message }); }
    const blocks = policy(plan, live, { adapterMode: adapter.mode, allowGaps, rules });
    if (blocks.length) return done(blocks.some((x) => /DRIFT|MISMATCH/.test(x)) ? 'REFUSED_STALE_PLAN' : 'NOT_STARTED', { blocks });
    writeFileSync(nonceFile, new Date(now()).toISOString(), { flag: 'wx' }); // consumed before the write, never after
    record('SNAPSHOT_CAPTURED', { plan_id: plan.plan_id, feature: plan.resource, features: featuresOf(plan.op), snapshot_id: plan.snapshot.snapshot_id, state_hash: plan.before_feature_hash });
    record('APPLY_STARTED', { plan_id: plan.plan_id, adapter: adapter.mode, tool: adapter.tool?.() ?? null, operation: plan.operation, commands: shownCommands(plan) });
    let wr;
    try { wr = adapter.apply(plan.environment, plan.op); } catch (e) { wr = { sent: null, ok: false, code: e.code ?? 'UNKNOWN', message: e.message }; }
    if (wr.sent === false) return done('WRITE_NOT_SENT', { code: wr.code });
    let after;
    try { after = adapter.readState(plan.environment); } catch (e) { return done(wr.ok ? 'WRITE_SUCCEEDED_VERIFICATION_PENDING' : 'WRITE_OUTCOME_UNKNOWN', { reason: e.message }); }
    const h = fingerprint(after);
    if (h === plan.after_state_hash) return done('WRITE_SUCCEEDED_VERIFIED', { reconciled_after_error: !wr.ok });
    if (!wr.ok && h === plan.before_state_hash) return done('WRITE_NOT_SENT', { code: wr.code, reason: 're-read shows no change' });
    return done(wr.ok ? 'WRITE_FAILED_RECOVERY_REQUIRED' : 'WRITE_OUTCOME_UNKNOWN', { code: wr.code ?? null, completed: wr.completed ?? null, failed: wr.failed ?? null, per_feature: featureStates(plan, after), unexpected: diff(applyOp(live, plan.op).features, after.features).map((d) => d.path) });
  });
}
export const shownCommands = (plan) => plan.commands.map((c) => c.map((x, i, all) => (all[i - 1] === '--identifier' ? pseudonym(plan.case ?? 'plan', x) : x)));
// Where each flag of a plan really is: as saved, as requested, or somewhere else.
export const featureStates = (plan, m) => Object.fromEntries(featuresOf(plan.op).map((n) => { const h = featureFingerprint(own(m.features, n)); return [n, h === plan.before_feature_hashes[n] ? 'ORIGINAL' : h === plan.after_feature_hashes[n] ? 'CHANGED' : 'DIFFERENT']; }));
// Only undoes this plan's own effect, including a partial one: a flag that moved on since (a hotfix) is never overwritten.
// The approval of the plan covers its rollback, for this plan only and until rollback_plan.until.
export function rollback(adapter, plan, { record = () => {}, stateDir, token, key, approvers = [], now = Date.now() } = {}) {
  const done = (status, extra = {}) => { const r = { plan_id: plan.plan_id, status, ...extra }; try { record('ROLLBACK_RESULT', r); } catch (e) { r.evidence_error = `the result could not be recorded: ${e.message}`; } return r; };
  try { record('ROLLBACK_STARTED', { plan_id: plan.plan_id }); } catch { /* restoring production matters more than the note; the result says so */ }
  mkdirSync(stateDir, { recursive: true });
  return withLock(mutationLock(stateDir), () => {
    try {
      if (!snapshotIntact(plan.snapshot)) return done('ROLLBACK_FAILED_ESCALATION_REQUIRED', { reason: 'SNAPSHOT_CORRUPT: the saved state is incomplete or altered, so nothing was written' });
      const live = adapter.readState(plan.environment);
      if (plan.environment_id !== undefined && live.environment.id !== plan.environment_id) return done('ROLLBACK_FAILED_ESCALATION_REQUIRED', { reason: 'WRONG_ENVIRONMENT: nothing was written' });
      const at = featureStates(plan, live);
      if (Object.values(at).every((s) => s === 'ORIGINAL')) return done('ROLLBACK_SUCCEEDED_VERIFIED', { note: 'already in the original state' });
      if (Object.values(at).includes('DIFFERENT')) return done('ROLLBACK_FAILED_ESCALATION_REQUIRED', { reason: 'CONFLICT: the feature changed after this plan ran', per_feature: at });
      const bad = checkApproval(plan, token, { key, approvers, now, live: adapter.mode === 'LIVE', forRollback: true });
      if (bad) return done('ROLLBACK_APPROVAL_REQUIRED', { reason: bad });
      if (!existsSync(join(stateDir, `nonce-${sha(plan.nonce).slice(0, 24)}`))) return done('ROLLBACK_APPROVAL_REQUIRED', { reason: 'this plan was never executed here, so there is nothing of its own to undo' });
      for (const x of opsOf(plan.rollback_plan.op)) if (at[x.feature] === 'CHANGED') adapter.apply(plan.environment, x);
      const after = featureStates(plan, adapter.readState(plan.environment));
      return done(Object.values(after).every((s) => s === 'ORIGINAL') ? 'ROLLBACK_SUCCEEDED_VERIFIED' : 'ROLLBACK_FAILED_ESCALATION_REQUIRED', { per_feature: after });
    } catch (e) { return done('ROLLBACK_FAILED_ESCALATION_REQUIRED', { reason: e.message }); }
  });
}

// ---------- 11 ----------
const CASE = { OPEN: ['INVESTIGATING', 'ESCALATED'], INVESTIGATING: ['CANDIDATES_READY', 'ESCALATED'], CANDIDATES_READY: ['REHEARSING', 'INVESTIGATING', 'ESCALATED'], REHEARSING: ['AWAITING_APPROVAL', 'CANDIDATES_READY', 'ESCALATED'], AWAITING_APPROVAL: ['EXECUTING', 'CANDIDATES_READY', 'ESCALATED'], EXECUTING: ['VERIFYING', 'CANDIDATES_READY', 'ESCALATED'], VERIFYING: ['RECOVERY_CONFIRMED', 'CANDIDATES_READY', 'ESCALATED'], RECOVERY_CONFIRMED: ['FOLLOWUP_PENDING', 'CANDIDATES_READY', 'ESCALATED'], FOLLOWUP_PENDING: ['CLOSED', 'CANDIDATES_READY', 'ESCALATED'], ESCALATED: ['INVESTIGATING', 'CLOSED'], CLOSED: [] };
const ATT = { CANDIDATE_CREATED: ['SNAPSHOT_CAPTURED'], SNAPSHOT_CAPTURED: ['REHEARSAL_STARTED'], REHEARSAL_STARTED: ['REHEARSAL_PASSED', 'REHEARSAL_FAILED'], REHEARSAL_PASSED: ['APPROVAL_GRANTED'], REHEARSAL_FAILED: [], APPROVAL_GRANTED: ['APPLY_STARTED'], APPLY_STARTED: ['FLAG_STATE_VERIFIED', 'UNKNOWN_OUTCOME', 'RESTORE_STARTED'], FLAG_STATE_VERIFIED: ['IDENTITY_VERIFIED', 'REFUTED', 'RESTORE_STARTED'], IDENTITY_VERIFIED: ['HEALTH_VERIFIED', 'REFUTED', 'RESTORE_STARTED'], HEALTH_VERIFIED: ['RESTORE_STARTED'], REFUTED: ['RESTORE_STARTED'], RESTORE_STARTED: ['RESTORE_VERIFIED', 'UNKNOWN_OUTCOME'], RESTORE_VERIFIED: [], UNKNOWN_OUTCOME: ['RESTORE_STARTED', 'RESTORE_VERIFIED'] };
// Safe to start another attempt: nothing was changed, or what was changed is verified restored.
const SAFE = new Set(['CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', 'REHEARSAL_PASSED', 'REHEARSAL_FAILED', 'APPROVAL_GRANTED', 'RESTORE_VERIFIED']);
const derive = (es) => {
  const s = { case: 'OPEN', attempts: {} };
  for (const e of es) {
    if (e.type === 'CASE_STATE') s.case = e.data.to;
    if (e.type === 'ATTEMPT_STATE') s.attempts[e.data.attempt] = e.data.to;
  }
  return s;
};
export const caseState = (ledger, id) => derive(load(ledger).filter((e) => e.case === id));
export function moveCase(ledger, id, to, note = '') {
  let from;
  return addEvent(ledger, { case: id, type: 'CASE_STATE', note, data: { to }, check: (es) => {
    if (!es.length) throw new Error(`case ${id} is not open; run open first`);
    const s = derive(es); from = s.case;
    if (!CASE[from].includes(to)) throw new Error(`illegal case transition ${from} -> ${to}`);
    if (to === 'RECOVERY_CONFIRMED' && !Object.values(s.attempts).includes('HEALTH_VERIFIED')) throw new Error('RECOVERY_CONFIRMED needs an attempt with verified health');
    if (to === 'CLOSED' && Object.values(s.attempts).some((x) => !SAFE.has(x) && x !== 'HEALTH_VERIFIED')) throw new Error('an attempt is not in a known safe state');
  } });
}
export function moveAttempt(ledger, id, attempt, to, data = {}) {
  return addEvent(ledger, { case: id, type: 'ATTEMPT_STATE', data: { ...data, attempt, to }, check: (es) => {
    if (!es.length) throw new Error(`case ${id} is not open; run open first`);
    const s = derive(es); const from = s.attempts[attempt];
    if (!from) {
      if (to !== 'CANDIDATE_CREATED') throw new Error('an attempt starts at CANDIDATE_CREATED');
      const open = Object.entries(s.attempts).find(([, x]) => !SAFE.has(x));
      if (open) throw new Error(`attempt ${open[0]} is ${open[1]}; it must be safely resolved before a new attempt`);
    } else if (!ATT[from]?.includes(to)) throw new Error(`illegal attempt transition ${from} -> ${to}`);
    if (to === 'APPLY_STARTED') { // several attempts may be prepared, only one may be in flight
      const busy = Object.entries(s.attempts).find(([k, x]) => k !== attempt && !SAFE.has(x));
      if (busy) throw new Error(`attempt ${busy[0]} is ${busy[1]}; only one change may be in flight`);
    }
    if (to === 'SNAPSHOT_CAPTURED' && !data.state_hash) throw new Error('a snapshot needs state_hash');
  } });
}

// ---------- 12 ----------
export async function verifyLayers({ adapter, plan, affected = [], want = {}, cohortBefore = [], health, waiver = null, telemetry, run = defaultRun, retries = conf().verify.retries, intervalMs = conf().verify.intervalMs, timeoutMs = conf().verify.timeoutMs, required = ['configuration', 'identity', 'cohort', 'application_health'] }) {
  const out = { configuration: 'UNKNOWN', identity: 'UNKNOWN', cohort: 'UNKNOWN', application_health: 'NOT_CONFIGURED', telemetry: 'NOT_CONFIGURED', details: {} };
  try { out.configuration = fingerprint(adapter.readState(plan.environment)) === plan.after_state_hash ? 'PASS' : 'FAIL'; } catch (e) { out.details.configuration = e.message; }
  const match = (r) => Object.entries(want).every(([k, v]) => canon(r[k] ?? null) === canon(v));
  try { if (affected.length) out.identity = affected.every((w) => match(adapter.evaluate(plan.environment, plan.resource, w))) ? 'PASS' : 'FAIL'; } catch (e) { out.details.identity = e.message; }
  // cohortBefore: [{ who, feature, result }] captured before the change; must be unchanged.
  try { if (cohortBefore.length) out.cohort = cohortBefore.every((c) => canon(adapter.evaluate(plan.environment, c.feature, c.who)) === canon(c.result)) ? 'PASS' : 'FAIL'; } catch (e) { out.details.cohort = e.message; }
  if (health) {
    for (let i = 0; i <= retries; i++) {
      if (i) await new Promise((r) => setTimeout(r, intervalMs));
      if (typeof health.check === 'function') { try { out.application_health = (await health.check()) === true ? 'PASS' : 'FAIL'; } catch (e) { out.application_health = 'UNKNOWN'; out.details.application_health = e.message; } } else if (health.url) {
        if (!/^https?:\/\//.test(health.url)) throw new Error('health url must be http(s)');
        try { const r = await fetch(health.url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'error' }); out.application_health = r.status === (health.status ?? 200) ? 'PASS' : 'FAIL'; } catch (e) { out.application_health = 'UNKNOWN'; out.details.application_health = `unreachable: ${e.name}`; }
      } else { const r = run(words(health.command), { timeout: timeoutMs }); out.application_health = !r.ran ? 'UNKNOWN' : r.status === 0 ? 'PASS' : 'FAIL'; }
      if (out.application_health === 'PASS') break;
    }
  }
  // telemetry: { window, metrics: [{ name, baseline, current, max_increase | max_decrease }] }
  if (telemetry) {
    const ms = telemetry.metrics ?? [];
    const res = ms.map((x) => (![x.baseline, x.current].every(Number.isFinite) || (x.max_increase === undefined && x.max_decrease === undefined) ? 'UNKNOWN' : (x.max_increase !== undefined && x.current - x.baseline > x.max_increase) || (x.max_decrease !== undefined && x.baseline - x.current > x.max_decrease) ? 'FAIL' : 'PASS'));
    out.telemetry = !telemetry.window || !ms.length || res.includes('UNKNOWN') ? (res.includes('FAIL') ? 'FAIL' : 'UNKNOWN') : res.includes('FAIL') ? 'FAIL' : 'PASS';
  }
  const layers = ['configuration', 'identity', 'cohort', 'application_health', 'telemetry'];
  if (!health && waiver) required = required.filter((l) => l !== 'application_health');
  out.overall = layers.some((l) => out[l] === 'FAIL') ? 'RECOVERY_NOT_CONFIRMED'
    : required.some((l) => out[l] !== 'PASS') || out.telemetry === 'UNKNOWN' ? 'RECOVERY_UNKNOWN'
    : !health && waiver ? 'RECOVERY_CONFIRMED_HEALTH_WAIVED' : out.telemetry === 'PASS' ? 'RECOVERY_CONFIRMED' : 'RECOVERY_CONFIRMED_WITH_TELEMETRY_LIMITATION';
  return entity('VerificationResult', { plan_id: plan.plan_id, ...out });
}

// ---------- 20: gates decide; the score is only for reporting. ----------
export function readiness(i) {
  const g = { snapshot_complete: i.snapshotComplete, rollback_available: i.rollbackAvailable, rehearsal_passed: i.rehearsal === undefined ? undefined : /^PASSED/.test(i.rehearsal), affected_covered: i.affectedCovered, state_fresh: i.stateFresh, environment_certain: i.environmentCertain, approval_valid: i.approvalValid, verification_available: i.verificationAvailable, no_active_experiment: i.activeExperiment === undefined ? undefined : !i.activeExperiment };
  const soft = { healthy_covered: i.healthyCovered, bystanders_covered: i.bystandersCovered, dependencies_complete: i.dependenciesComplete };
  const s = (v) => (v === true ? 'PASS' : v === false ? 'FAIL' : 'UNKNOWN');
  const req = Object.fromEntries(Object.entries(g).map(([k, v]) => [k, s(v)])); const lim = Object.fromEntries(Object.entries(soft).map(([k, v]) => [k, s(v)]));
  const vals = [...Object.values(req), ...Object.values(lim)];
  return { status: Object.values(req).includes('FAIL') ? 'BLOCKED' : Object.values(req).includes('UNKNOWN') ? 'UNKNOWN' : Object.values(lim).every((x) => x === 'PASS') ? 'READY' : 'READY_WITH_DECLARED_LIMITATIONS', required: req, declared_limitations: lim, score_reporting_only: Number((vals.filter((x) => x === 'PASS').length / vals.length).toFixed(2)) };
}

// ---------- 14 ----------
// Project-level: feature name/type/default, variant definitions, segment definitions, tags.
// Environment-level: enabled, value, weights, segment overrides + priorities, identity overrides, experiments.
export function promotionManifest(src, dst, { flags, tags, include = ['enabled', 'value'] } = {}) {
  const ALLOWED = ['enabled', 'value', 'weights', 'segment_overrides'];
  if (include.some((x) => !ALLOWED.includes(x))) throw new Error(`include must be from ${ALLOWED.join(', ')}`);
  const pick = Object.keys(src.features).filter((n) => (flags ? flags.includes(n) : tags ? (src.features[n].tags ?? []).some((t) => tags.includes(t)) : true)).sort();
  const items = []; const blocked = [];
  for (const n of flags?.filter((x) => !src.features[x]) ?? []) blocked.push({ flag: n, reason: 'MISSING_IN_SOURCE' });
  for (const n of pick) {
    const a = src.features[n]; const b = dst.features[n];
    if (!b) { blocked.push({ flag: n, reason: 'MISSING_IN_TARGET' }); continue; }
    if (src.experiments === null || dst.experiments === null) { blocked.push({ flag: n, reason: 'EXPERIMENT_STATE_UNKNOWN' }); continue; }
    if ([...src.experiments, ...dst.experiments].some((e) => e.feature === n && /run|start|paus/i.test(e.status))) { blocked.push({ flag: n, reason: 'EXPERIMENT_LOCKED' }); continue; }
    const state = structuredClone(b); const included = []; const excluded = [];
    const eq = (x, y) => canon(plain(x)) === canon(plain(y));
    for (const k of ['enabled', 'value']) if (!eq(a[k], b[k])) (include.includes(k) ? included : excluded).push({ field: k, source: a[k], target: b[k] });
    for (const c of included) state[c.field] = structuredClone(a[c.field]);
    const w = (f) => (Array.isArray(f.variants) ? f.variants.map((v) => [v.id, v.weight]) : 'UNSUPPORTED');
    if (!eq(w(a), w(b))) {
      const usable = include.includes('weights') && Array.isArray(a.variants) && Array.isArray(b.variants) && eq(a.variants.map((v) => v.id), b.variants.map((v) => v.id));
      (usable ? included : excluded).push({ field: 'weights', source: w(a), target: w(b) });
      if (usable) state.variants.forEach((v, i) => { v.weight = structuredClone(a.variants[i].weight); });
    }
    const so = (f) => f.segment_overrides.map(({ hash_id, ...o }) => o);
    if (!eq(so(a), so(b))) {
      // Segments only the target knows about, or overrides only it has, are target settings and are kept.
      const only = b.segment_overrides.filter((o) => !a.segment_overrides.some((x) => x.segment === o.segment));
      (include.includes('segment_overrides') ? included : excluded).push({ field: 'segment_overrides', source: so(a), target: so(b), target_only_preserved: only.map((o) => o.segment) });
      if (include.includes('segment_overrides')) state.segment_overrides = [...a.segment_overrides.map((o) => ({ ...structuredClone(o), hash_id: b.segment_overrides.find((x) => x.segment === o.segment)?.hash_id ?? null })), ...structuredClone(only)];
    }
    if (Object.keys(a.identity_overrides).length) excluded.push({ field: 'identity_overrides', reason: 'personal overrides are never copied', count: Object.keys(a.identity_overrides).length });
    if (included.length || excluded.length) items.push({ flag: n, included, excluded, op: included.length === 1 && included[0].field === 'enabled' && a.enabled.state === 'VALUE' ? { type: 'SET_ENABLED', feature: n, enabled: a.enabled.value } : included.length ? { type: 'RESTORE_FEATURE', feature: n, state } : { type: 'NO_CHANGE', feature: n } });
  }
  const man = { source: src.environment.name, target: dst.environment.name, source_hash: fingerprint(src), target_hash: fingerprint(dst), include, items, blocked };
  return entity('PromotionPlan', { ...man, manifest_hash: sha(canon(plain(man))) });
}
// One plan per flag; each goes through rehearse -> approve -> execute, which re-checks drift.
export const promotionReceipt = (man, results) => { const r = { manifest_hash: man.manifest_hash, source: man.source, target: man.target, results: results.map((x) => ({ plan_id: x.plan_id, status: x.status })), complete: results.length > 0 && results.every((x) => x.status === 'WRITE_SUCCEEDED_VERIFIED') }; return { ...r, receipt_hash: sha(canon(r)) }; };

export const savePlan = (dir, plan, token) => { mkdirSync(dir, { recursive: true }); writeFileSync(join(dir, '.gitignore'), '*\n'); const f = join(dir, `${plan.plan_id}.json`); writeFileSync(f, JSON.stringify({ plan, token: token ?? null }, null, 2)); return f; };
export const loadPlan = (dir, id) => { if (!/^PLAN-[0-9a-f]{12}$/.test(id ?? '')) throw new Error('bad plan id'); if (!existsSync(join(dir, `${id}.json`))) throw new Error(`no such plan: ${id}`); return JSON.parse(readFileSync(join(dir, `${id}.json`), 'utf8')); };
