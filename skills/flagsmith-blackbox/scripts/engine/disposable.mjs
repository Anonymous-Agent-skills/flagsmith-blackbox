// Engine 08, real rehearsal: a disposable clone made by the official CLI (`environment clone`), used, rolled back, compared, and deleted only
// with its own approval. It extends change.mjs rehearseOn; it does not replace the offline twin, and its results are labelled LIVE_DISPOSABLE.
//
// Nothing here runs unless the project id is listed in rehearsal.projects. Every write names the clone by its own key, and the clone must be
// one this workspace created (a manifest written BEFORE the clone call), still have the same id and key, and not be expired.
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canon, pseudonym, sha } from '../blackbox.mjs';
import * as A from './analysis.mjs';
import * as C from './change.mjs';
import * as M from './model.mjs';
import { classifyEnvironment } from './core.mjs';
import { conf } from './config.mjs';
import { Gateway, GatewayError } from './gateway.mjs';

const NAME = /^rehearsal-[0-9a-f]{12}$/;
const plain = (x) => JSON.parse(JSON.stringify(x));
export class Registry {
  constructor(dir) { this.dir = dir; }
  file(n) { if (!NAME.test(n)) throw new Error('not a disposable environment name'); return join(this.dir, `${n}.json`); }
  get(n) { const f = this.file(n); return existsSync(f) ? JSON.parse(readFileSync(f, 'utf8')) : null; }
  put(m) { mkdirSync(this.dir, { recursive: true }); writeFileSync(join(this.dir, '.gitignore'), '*\n'); writeFileSync(this.file(m.name), JSON.stringify(m, null, 1)); return m; }
  all() { return existsSync(this.dir) ? readdirSync(this.dir).filter((f) => /^rehearsal-[0-9a-f]{12}\.json$/.test(f)).map((f) => this.get(f.slice(0, -5))) : []; }
}

export class DisposableAdapter {
  constructor(gateway, registry, { settle = { tries: 10, ms: 1000 }, now = () => Date.now() } = {}) { Object.assign(this, { g: gateway, registry, settle, now }); this.mode = 'LIVE_DISPOSABLE'; this.gates = new Map(); this.writes = 0; }
  tool() { return this.g.identify(); }
  list() { const j = this.g.read(['environment', 'list', '--json']); if (!Array.isArray(j) || j.some((e) => typeof e?.name !== 'string' || typeof e.api_key !== 'string' || !Number.isInteger(e.id))) throw new GatewayError('MALFORMED_RESPONSE', 'environment list has an unexpected shape'); return j; }
  discover() { return this.list().map((e) => e.name); }
  isProduction(e) { return classifyEnvironment(e) === 'PRODUCTION'; }
  // Positively identified as this workspace's own disposable environment, or stop.
  owned(name, { forDelete = false } = {}) {
    const m = this.registry.get(name); if (!m) throw new GatewayError('AUTHORIZATION_ERROR', `${name} was not created by this workspace`);
    if (!conf().rehearsal.projects.includes(m.project_id)) throw new GatewayError('AUTHORIZATION_ERROR', `project ${m.project_id} is not allowlisted for disposable environments`);
    if (this.isProduction(name) || name === m.source.name) throw new GatewayError('AUTHORIZATION_ERROR', `${name} looks like production`);
    if (!forDelete && this.now() > Date.parse(m.expires_at)) throw new GatewayError('AUTHORIZATION_ERROR', `${name} expired at ${m.expires_at}`);
    const hits = this.list().filter((e) => e.name === name); if (hits.length !== 1) throw new GatewayError('RESOURCE_NOT_FOUND', `${hits.length} environments are named ${name}`);
    const e = hits[0]; if (e.id === m.source.id || (m.id !== null && e.id !== m.id) || (m.key_sha256 !== null && sha(e.api_key) !== m.key_sha256) || (e.project !== undefined && e.project !== m.project_id)) throw new GatewayError('AUTHORIZATION_ERROR', `${name} is not the environment that was created`);
    return e;
  }
  gate(name) { const e = this.owned(name); if (!this.gates.has(e.api_key)) this.gates.set(e.api_key, new Gateway({ bin: this.g.bin, run: this.g.run, retries: this.g.retries, backoffMs: this.g.backoffMs }).pin(e.api_key)); const g = this.gates.get(e.api_key); if (g.pinned !== e.api_key) throw new GatewayError('AUTHORIZATION_ERROR', 'the clone cannot be addressed by its own key'); return g; }
  clone(source, name) { this.g.read(['environment', 'clone', source, name, '--json']); return this.list().find((e) => e.name === name); } // one attempt; the listing decides what really exists
  readState(name) { const m = M.normalize(NAME.test(name) ? this.gate(name).environmentDocument() : this.g.read(['environment', 'document', name, '--json']), { experiments: [] }); if (m.environment.name !== name) throw new GatewayError('VALIDATION_ERROR', `asked for ${name}, got ${m.environment.name}`); return m; }
  apply(name, op) { if (!NAME.test(name)) throw new GatewayError('AUTHORIZATION_ERROR', 'only a disposable clone can be written here'); const g = this.gate(name); this.writes++; let last = { sent: false, ok: true, code: null }; for (const x of M.opsOf(op)) { last = g.write(x); if (!last.ok) return last; } return last; }
  evaluateAll(name, who) { const all = this.gate(name).evaluateAll(who.identifier, clean(who.traits)); return Object.fromEntries(Object.entries(all).map(([k, v]) => [k, { enabled: v.enabled, value: v.value, variant: null }])); }
  evaluate(name, feature, who) { return this.evaluateAll(name, who)[feature] ?? { enabled: false, value: null, variant: null }; }
  remove(name) { this.owned(name, { forDelete: true }); const r = this.g.exec(['environment', 'delete', name, '--yes']); return r.ran && r.status === 0; }
}
// A trait that is null or missing is the same thing on the command line; a null cannot be sent as a typed null everywhere.
const clean = (t = {}) => Object.fromEntries(Object.entries(t).filter(([, v]) => v !== null && v !== undefined));
const context = (x) => ({ registry: new Registry(join(x.base, 'rehearsals')), plans: join(x.base, 'plans'), stateDir: join(x.base, 'exec'), ...x });

// ---------- fidelity: what was really reproduced, counted object by object ----------
export function fidelity(src, clone) {
  const rows = []; const eq = (a, b) => canon(plain(a ?? null)) === canon(plain(b ?? null)); const bare = (s) => JSON.parse(JSON.stringify(s ?? null, (k, v) => (['hash_id', 'order', 'segment_overrides', 'identity_overrides'].includes(k) ? undefined : v)));
  for (const [n, f] of Object.entries(src.features)) {
    const c = M.own(clone.features, n); rows.push({ object: `flag:${n}`, kind: 'flag default, value, variants, weights', verified: !!c && eq(bare(f), bare(c)) });
    for (const o of f.segment_overrides) { const d = c?.segment_overrides.find((y) => y.segment === o.segment); rows.push({ object: `segment:${o.segment}/${n}`, kind: 'segment override and priority', verified: !!d && eq(bare(o), bare(d)) }); }
    for (const [who, o] of Object.entries(f.identity_overrides)) { const d = c && M.own(c.identity_overrides, who); rows.push({ object: `identity:${sha(who).slice(0, 8)}/${n}`, kind: 'identity override', verified: !!d && eq(bare(o), bare(d)) }); }
  }
  for (const id of Object.keys(src.segments)) rows.push({ object: `segment:${id}`, kind: 'segment definition (project level, shared)', verified: eq(src.segments[id], clone.segments[id]) });
  for (const n of Object.keys(clone.features)) if (!M.own(src.features, n)) rows.push({ object: `flag:${n}`, kind: 'not in the source', verified: false });
  const ok = rows.filter((r) => r.verified).length; const missing = rows.filter((r) => !r.verified);
  return { verified: ok, supported: rows.length, score: rows.length ? Number((ok / rows.length).toFixed(4)) : 0, complete: !missing.length, differences: missing.map((r) => ({ object: r.object, kind: r.kind })), only_identity_overrides_missing: missing.length > 0 && missing.every((r) => r.kind === 'identity override'), not_cloneable: ['stored identity traits', 'integrations and webhooks', 'change requests', 'server-side keys (deliberately)', 'hash buckets (they depend on the environment key)'] };
}

// ---------- 1. ask ----------
export function planRehearsal(input) {
  const x = context(input); const { flag, affected, healthy = [], want = { enabled: false }, caseId = null } = x; const doc = x.g.environmentDocument(); const src = M.normalize(doc, { experiments: [] }); const pid = src.project.id;
  if (!conf().rehearsal.projects.includes(pid)) throw new GatewayError('AUTHORIZATION_ERROR', `project ${pid} is not in rehearsal.projects; add it to .flagsmith/config.json only if disposable environments may be created there`);
  const keyed = (w) => ({ ...w, key: M.keyFor(src, w.identifier) });
  const r = A.candidates(src, flag, { affected: affected.map(keyed), healthy: healthy.map(keyed), want, allowDefaultScope: true }); if (!r.candidates.length) throw new Error(`no candidate: ${r.refusal}`);
  const ops = x.ops ?? r.candidates.filter((c) => c.op.type !== 'NO_CHANGE').slice(0, x.max ?? 4).map((c) => c.op); const name = `${C.CLONE_PREFIX}${randomBytes(6).toString('hex')}`; const people = plain({ affected, healthy, want, flag });
  const plan = C.makeAuthorization({ kind: 'DISPOSABLE_REHEARSAL', environment: src.environment.name, operation: 'CREATE_DISPOSABLE_ENVIRONMENT', project: src.project.name, caseId, ttlMin: x.ttlMin, op: { type: 'CREATE_DISPOSABLE_ENVIRONMENT', name, project_id: pid, source: { id: src.environment.id, name: src.environment.name }, source_fingerprint: M.fingerprint(src), operations_sha256: sha(canon(plain(ops))), people_sha256: sha(canon(people)) }, details: { creates: name, in_project: pid, then: ops.map(({ identity, ...o }) => ({ ...o, ...(identity ? { identity: pseudonym(caseId ?? 'rehearsal', identity) } : {}) })), writes_to: 'the clone only', deletion: 'needs its own approval', expires_after_minutes: conf().rehearsal.ttlMin } });
  C.savePlan(x.plans, plan); writeFileSync(join(x.plans, `${plan.plan_id}.rehearsal.json`), JSON.stringify({ ops, people })); return plan;
}
export function planCleanup(x0, name) {
  const x = context(x0); const m = x.registry.get(name); if (!m) throw new Error(`${name} was not created by this workspace`);
  const plan = C.makeAuthorization({ kind: 'DISPOSABLE_CLEANUP', environment: name, operation: 'DELETE_DISPOSABLE_ENVIRONMENT', caseId: m.case, op: { type: 'DELETE_DISPOSABLE_ENVIRONMENT', name, id: m.id, key_sha256: m.key_sha256, project_id: m.project_id }, details: { deletes: name, environment_id: m.id, cloned_from: m.source.name, reversible: false } }); C.savePlan(x.plans, plan); return plan;
}

// ---------- 2. rehearse ----------
export function runRehearsal(input, planId) {
  const x = context(input); const { plan, token } = C.loadPlan(x.plans, planId); const bad = C.useAuthorization(plan, token, { stateDir: x.stateDir, key: x.key, approvers: x.approvers, now: x.now?.(), kind: 'DISPOSABLE_REHEARSAL' });
  const out = { plan_id: planId, mode: 'LIVE_DISPOSABLE', tool: null, name: plan.op?.name ?? null, created: false, clone_fidelity: null, twin_agreement: null, candidates: [], chosen: null, source_unchanged: null, rollback: 'NOT_RUN', cleanup: 'NOT_RUN', decision: 'REHEARSAL_FAILED', error: null, unsupported_assumptions: [] };
  if (bad) return { ...out, decision: 'REFUSED', error: bad };
  const side = JSON.parse(readFileSync(join(x.plans, `${planId}.rehearsal.json`), 'utf8')); if (sha(canon(side.ops)) !== plan.op.operations_sha256 || sha(canon(side.people)) !== plan.op.people_sha256) return { ...out, decision: 'REFUSED', error: 'the operations or people are not the ones that were approved' };
  const ad = x.adapter ?? new DisposableAdapter(x.g, x.registry, { settle: x.settle, now: x.now }); const { name, source, project_id: pid } = plan.op; out.tool = ad.tool(); const now = () => x.now?.() ?? Date.now(); let m = null; const put = (o) => { m = x.registry.put({ ...m, ...o, updated_at: new Date(now()).toISOString() }); };
  try {
    if (!conf().rehearsal.projects.includes(pid)) throw new GatewayError('AUTHORIZATION_ERROR', 'the project is no longer allowlisted');
    const src = ad.readState(source.name); if (src.environment.id !== source.id || src.project.id !== pid) throw new GatewayError('AUTHORIZATION_ERROR', 'the source environment is not the approved one'); if (M.fingerprint(src) !== plan.op.source_fingerprint) throw new Error('STATE_DRIFT: the source changed after the approval');
    if (ad.discover().includes(name)) throw new Error('an environment with this name already exists');
    // The manifest exists before the clone, so even a clone that half-succeeds is known and can be cleaned up.
    put({ name, rehearsal_plan: planId, case: plan.case, project_id: pid, id: null, key_sha256: null, source: { id: source.id, name: source.name, fingerprint: plan.op.source_fingerprint }, created_at: new Date(now()).toISOString(), expires_at: new Date(now() + conf().rehearsal.ttlMin * 60000).toISOString(), status: 'CREATING' });
    let e; try { e = ad.clone(source.name, name); } catch (err) { let there = null; try { there = ad.list().find((y) => y.name === name) ?? null; } catch { there = undefined; } put({ status: there ? 'CLONE_UNCERTAIN' : there === null ? 'NOT_CREATED' : 'STATE_UNKNOWN', ...(there ? { id: there.id, key_sha256: sha(there.api_key) } : {}) }); throw err; }
    if (!e) { put({ status: 'NOT_CREATED' }); throw new Error('the clone was reported but is not listed'); }
    put({ status: 'CREATED', id: e.id, key_sha256: sha(e.api_key) }); out.created = true;
    let c0 = ad.readState(name); let fid = fidelity(src, c0);
    // Overrides are not part of a server-side clone. Those of the people being rehearsed are rebuilt, for the flag under test only.
    if (!fid.complete) for (const w of [...side.people.affected, ...side.people.healthy]) { const o = M.own(src.features[side.people.flag]?.identity_overrides ?? {}, w.identifier); if (o?.enabled.state === 'VALUE' && Array.isArray(o.variants) && !o.variants.length) ad.apply(name, { type: 'SET_IDENTITY_OVERRIDE', feature: side.people.flag, identity: w.identifier, enabled: o.enabled.value, value: o.value?.value ?? null }); }
    c0 = ad.readState(name); fid = fidelity(src, c0); out.clone_fidelity = fid; put({ fidelity: fid, status: fid.complete ? 'VERIFIED' : 'PARTIAL' });
    if (!fid.complete && !fid.only_identity_overrides_missing) throw new Error(`PARTIAL_CLONE: ${fid.differences.slice(0, 5).map((d) => d.object).join(', ')} not reproduced`);
    if (!fid.complete) out.unsupported_assumptions.push(`${fid.differences.length} identity overrides are not in the clone (the server does not clone them)`);
    const keyed = (w) => ({ ...w, key: M.keyFor(c0, w.identifier) }); const cohort = A.generateCohort(c0, side.people.flag, { affected: side.people.affected.map(keyed), healthy: side.people.healthy.map(keyed) });
    const wrong = []; let undecided = 0; for (const w of cohort.rows) { const p = M.evaluate(c0, side.people.flag, w); const live = ad.evaluate(name, side.people.flag, w); if (p.enabled === undefined || p.unsupported.length) undecided++; else if (p.enabled !== live.enabled) wrong.push(w.category); } out.twin_agreement = { compared: cohort.rows.length, disagreed: wrong, undecided };
    for (const op of side.ops) {
      const base = { op: { ...op, ...(op.identity ? { identity: pseudonym(plan.case ?? 'rehearsal', op.identity) } : {}) }, scope: /IDENTITY/.test(op.type) ? 'IDENTITY' : op.segment !== undefined || op.type === 'SET_SEGMENT_PRIORITIES' ? 'SEGMENT' : 'ENVIRONMENT', affected: 'NOT_RUN', healthy: 'NOT_RUN', bystanders: 'NOT_RUN', rollback: 'NOT_RUN', decision: 'REHEARSAL_FAILED', error: null };
      try { C.rehearseOn(ad, name, c0, { op, cohort: cohort.rows, want: side.people.want, allowDefaultScope: true, settle: ad.settle }, base); } catch (err) { base.error = `${err.code ?? 'ERROR'}: ${err.message}`; }
      if (!fid.complete && base.decision === 'PASSED') base.decision = 'PASSED_WITH_COVERAGE_GAPS'; const { matrix, ...row } = base; row.identities = matrix?.length ?? 0; row.regressions = base.summary?.regressions ?? null; row.changed = base.summary ? base.summary.on_to_off + base.summary.off_to_on : null; out.candidates.push(row);
      if (base.rollback !== 'PASSED') { out.error = `rollback of candidate ${out.candidates.length} could not be verified, so no further candidate was tried on this clone`; break; }
    }
    const order = ['IDENTITY', 'SEGMENT', 'ENVIRONMENT']; const good = out.candidates.map((c, i) => ({ ...c, i })).filter((c) => /^PASSED/.test(c.decision)).sort((p, q) => (p.decision === q.decision ? 0 : p.decision === 'PASSED' ? -1 : 1) || order.indexOf(p.scope) - order.indexOf(q.scope) || p.changed - q.changed || p.i - q.i); out.chosen = good[0] ? good[0].i : null; out.scoring = 'passed before passed-with-gaps, then narrower scope, then fewer identities changed; nothing that regressed anyone is eligible';
    const back = fidelity(c0, ad.readState(name)); out.rollback = back.complete ? 'PASSED' : 'FAILED';
    out.source_unchanged = M.fingerprint(ad.readState(source.name)) === plan.op.source_fingerprint;
    if (!out.error) out.decision = !out.source_unchanged ? 'STALE_SOURCE_CHANGED_DURING_REHEARSAL' : out.rollback !== 'PASSED' ? 'REHEARSAL_FAILED' : out.chosen === null ? 'NO_SAFE_CANDIDATE' : out.candidates[out.chosen].decision;
  } catch (e) { out.error = `${e.code ?? 'ERROR'}: ${e.message}`; }
  if (m && !['NOT_CREATED'].includes(m.status)) { put({ status: 'AWAITING_CLEANUP_APPROVAL', last_status: m.status, decision: out.decision }); out.cleanup = 'AWAITING_APPROVAL'; out.cleanup_plan = planCleanup(x, name).plan_id; }
  writeFileSync(join(x.plans, `${planId}.result.json`), JSON.stringify(out)); return out;
}

// ---------- 3. clean up ----------
export function cleanup(input, planId) {
  const x = context(input); const { plan, token } = C.loadPlan(x.plans, planId); const bad = C.useAuthorization(plan, token, { stateDir: x.stateDir, key: x.key, approvers: x.approvers, now: x.now?.(), kind: 'DISPOSABLE_CLEANUP' }); if (bad) return { status: 'REFUSED', reason: bad, name: plan.op?.name ?? null };
  const ad = x.adapter ?? new DisposableAdapter(x.g, x.registry, { now: x.now }); const { name } = plan.op; const m = x.registry.get(name); const done = (status, extra = {}) => { if (m) x.registry.put({ ...m, status, cleaned_at: status === 'CLEANED_VERIFIED' ? new Date().toISOString() : null }); return { status, name, ...extra }; };
  if (!m || m.id !== plan.op.id || m.key_sha256 !== plan.op.key_sha256) return { status: 'REFUSED', reason: 'the approval is for a different environment', name };
  try { if (!ad.discover().includes(name)) return done('CLEANED_VERIFIED', { note: 'already gone' }); ad.remove(name); } catch (e) { return done('CLEANUP_FAILED', { reason: `${e.code ?? 'ERROR'}: ${e.message}`, orphan: name }); }
  try { return ad.discover().includes(name) ? done('CLEANUP_FAILED', { reason: 'the environment is still listed after the delete', orphan: name }) : done('CLEANED_VERIFIED'); } catch (e) { return done('CLEANUP_UNKNOWN', { reason: e.message, orphan: name }); }
}
// What exists, what is overdue, and what merely looks like ours (never touched).
export function inventory(input) {
  const x = context(input); const ad = x.adapter ?? new DisposableAdapter(x.g, x.registry, {}); const live = ad.list(); const now = x.now?.() ?? Date.now();
  return { mine: x.registry.all().map((m) => ({ name: m.name, status: m.status, expired: now > Date.parse(m.expires_at), listed: live.some((e) => e.name === m.name) })), unowned: live.filter((e) => e.name.startsWith(C.CLONE_PREFIX) && !(NAME.test(e.name) && x.registry.get(e.name))).map((e) => e.name) };
}
