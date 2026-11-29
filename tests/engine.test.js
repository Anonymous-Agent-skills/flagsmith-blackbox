// Engine tests. Offline only: the CLI and the environments are test doubles, never Flagsmith.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, appendFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { addEntry, load, verifyChain, sha, canon, addEvent } from '../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import { Gateway, GatewayError, Meter, ReadCache, classify, compileOp, envelope } from '../skills/flagsmith-blackbox/scripts/engine/gateway.mjs';
import * as M from '../skills/flagsmith-blackbox/scripts/engine/model.mjs';
import * as A from '../skills/flagsmith-blackbox/scripts/engine/analysis.mjs';
import * as C from '../skills/flagsmith-blackbox/scripts/engine/change.mjs';
import * as X from '../skills/flagsmith-blackbox/scripts/engine/experiment.mjs';
import * as D from '../skills/flagsmith-blackbox/scripts/engine/debt.mjs';
import { exportPackage, route, verifyExport } from '../skills/flagsmith-blackbox/scripts/ops.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const tmp = () => mkdtempSync(join(tmpdir(), 'eng-'));
const st = (name, enabled, o = {}) => ({ feature: { id: o.id ?? 1, name, type: 'STANDARD', tags: o.tags }, enabled, feature_state_value: o.value ?? null, django_id: o.hid ?? 1, multivariate_feature_state_values: o.mv ?? [], ...(o.priority !== undefined ? { feature_segment: { priority: o.priority } } : {}) });
const cond = (property_, operator, value) => [{ type: 'ALL', rules: [{ type: 'ANY', conditions: [{ property_, operator, value }], rules: [] }] }];
const doc = (o = {}) => ({
  id: 10, name: 'Production', api_key: 'ser.SECRETSECRET1',
  project: { id: 1, name: 'shop', segments: o.segments ?? [
    { id: 1, name: 'beta', rules: cond('plan', 'EQUAL', 'beta'), feature_states: [st('new_checkout', true, { priority: 0 })] },
    { id: 2, name: 'adults', rules: cond('age', 'GREATER_THAN_INCLUSIVE', '18'), feature_states: [st('new_checkout', false, { priority: 1 })] }] },
  feature_states: o.states ?? [st('new_checkout', false), st('dark_mode', true, { id: 2, hid: 2 })],
  identity_overrides: o.overrides ?? [],
});
const model = (o = {}) => M.normalize(doc(o), { experiments: [] });
const U = { identifier: 'user-a', traits: { plan: 'beta' }, key: '10_user-a' };
const H = { identifier: 'user-b', traits: {}, key: '10_user-b' };
const prep = (m = model(), opt = {}) => {
  const c = A.candidates(m, 'new_checkout', { affected: [U], healthy: [H], want: { enabled: false } });
  const ad = new C.OfflineAdapter({ Production: m }, { production: ['Production'], ...opt });
  const reh = C.rehearse(new C.OfflineAdapter({ Production: m }, { production: ['Production'] }), { source: 'Production', op: c.candidates[0].op, cohort: c.cohort.rows, want: { enabled: false }, uncovered: c.uncovered });
  const plan = C.makePlan({ model: m, environment: 'Production', op: c.candidates[0].op, rehearsal: reh, verification: { health: 'x' } });
  return { m, c, ad, reh, plan, dir: tmp() };
};
const yes = (p, o = {}) => C.approve(p, { approver: 'ana', interactive: true, answers: { environment: p.environment, operation: p.operation, hash: p.plan_hash.slice(0, 12) }, ...o });

test('01 router loads one workflow only and asks for what is missing', () => {
  for (const [t, w] of [['Checkout is failing', 'incident_response'], ['Why is user A not seeing the feature?', 'evaluation_diagnosis'], ['Promote staging to production', 'environment_promotion'], ['Test whether the new checkout layout is better', 'experimentation'], ['Clean up stale flags', 'flag_cleanup'], ['hello', 'UNKNOWN']]) assert.equal(route(t).workflow, w, t);
  const r = route('Checkout is failing'); assert.equal(r.status, 'NEEDS_INPUT'); assert.ok(r.load.length <= 2);
});

test('02 gateway: classification, bounded read retries, writes tried once, allowlists', () => {
  for (const [t, c] of [['error 401', 'AUTHENTICATION_ERROR'], ['403 forbidden', 'AUTHORIZATION_ERROR'], ['429', 'RATE_LIMITED'], ['404', 'RESOURCE_NOT_FOUND'], ['ECONNRESET', 'NETWORK_ERROR'], ['huh', 'UNKNOWN_CLI_ERROR']]) assert.equal(classify({ out: t }), c);
  let n = 0; const meter = new Meter();
  const g = new Gateway({ meter, backoffMs: 1, run: () => (++n < 3 ? { ran: true, status: 1, out: '503' } : { ran: true, status: 0, stdout: '[{"name":"a"}]', out: '' }) });
  assert.equal(g.listFlags()[0].name, 'a'); assert.equal(n, 3); assert.equal(meter.report().retries, 2); assert.equal(meter.report().model_input_tokens, 'UNAVAILABLE');
  n = 0; const w = new Gateway({ run: () => { n++; return { ran: true, status: 1, out: 'connection reset' }; } });
  assert.deepEqual(w.write({ type: 'SET_ENABLED', feature: 'a', enabled: false }), { sent: true, ok: false, code: 'NETWORK_ERROR' }); assert.equal(n, 1);
  assert.throws(() => w.write({ type: 'DELETE_FLAG', feature: 'a' }), /UNSUPPORTED_LIVE_MUTATION/);
  assert.throws(() => compileOp({ type: 'SET_ENABLED', feature: '--help', enabled: true }), GatewayError);
  assert.throws(() => w.api('api/v1/users/'), /allowlist/); assert.throws(() => w.api('api/v1/audit/../users/'), /allowlist/);
  assert.throws(() => new Gateway({ run: () => ({ ran: true, status: 0, stdout: 'x', out: 'x' }) }).listFlags(), (e) => e.code === 'MALFORMED_RESPONSE');
  assert.ok(!new GatewayError('X', 'Token abcdefghijkl').message.includes('abcdefghijkl'));
});

test('02 audit pagination: follows next, deduplicates, declares truncation and unavailable pages', () => {
  const page = (p) => ({ results: [{ id: p, created_date: '2026-01-01T00:00:00Z' }, { id: 0, created_date: '2026-01-01T00:00:00Z' }], next: p < 4 ? `https://evil.test/api/v1/audit/?page=${p + 1}` : null });
  const calls = []; const run = (bad) => (argv) => { calls.push(argv[2]); const p = Number(/page=(\d+)/.exec(argv[2])?.[1] ?? 1); return p === bad ? { ran: true, status: 1, out: '403' } : { ran: true, status: 0, stdout: JSON.stringify(page(p)), out: '' }; };
  const r = new Gateway({ run: run() }).auditPages(); assert.equal(r.entries.length, 5); assert.equal(r.duplicates, 3); assert.equal(r.complete, true); assert.ok(calls.every((c) => c.startsWith('api/v1/audit/')));
  assert.equal(new Gateway({ run: run() }).auditPages({ maxPages: 2 }).complete, false);
  const b = new Gateway({ run: run(3) }).auditPages(); assert.equal(b.complete, false); assert.equal(b.error.code, 'AUTHORIZATION_ERROR'); assert.equal(b.pages, 2);
});

test('03 model keeps missing, null, false, zero and unsupported apart; raw evidence has no key', () => {
  const s = (o) => M.normalize({ ...doc(), feature_states: [{ feature: { name: 'x' }, ...o }], project: { segments: [] } }).features.x;
  assert.equal(s({}).enabled.state, 'MISSING'); assert.equal(s({ enabled: null }).enabled.state, 'NULL'); assert.deepEqual(s({ enabled: false }).enabled, { state: 'VALUE', value: false }); assert.equal(s({ enabled: 'no' }).enabled.state, 'UNSUPPORTED'); assert.deepEqual(s({ feature_state_value: 0 }).value, { state: 'VALUE', value: 0 });
  assert.ok(!JSON.stringify(model()).includes('SECRETSECRET')); assert.equal(M.fingerprint(model()), M.fingerprint(model()));
  assert.throws(() => M.normalize({}), /unsupported/); assert.ok(M.diff({ a: 1 }, { a: 1, b: null }).some((d) => d.path === 'b'));
});

test('04 timeline separates cause from remediation; the score is never causality; benchmark on known causes', () => {
  const at = (m) => new Date(Date.parse('2026-11-29T14:00:00Z') + m * 60000).toISOString(); const flags = ['a', 'b'];
  const audit = [{ created_date: at(-5), log: 'Flag state updated for feature: a', related_object_type: 'FEATURE_STATE' }, { created_date: at(10), log: 'Flag state updated for feature: b', related_object_type: 'FEATURE_STATE' }, { created_date: 'bad', log: 'x' }];
  const tl = A.timeline({ audit, deployments: [{ at: at(-3), id: 'd1' }], incidentAt: at(0), flags });
  assert.equal(tl.unparsed.length, 1); assert.equal(tl.events.find((e) => e.flag === 'b').relation, 'REMEDIATION'); assert.equal(tl.events.find((e) => e.flag === 'a').relation, 'PRECEDING');
  const input = { tl, incidentAt: at(0), flags, refs: { a: 2 }, routeRefs: { a: true } }; const r = A.rankSuspects(input);
  assert.equal(r[0].flag, 'a'); assert.equal(r[0].classification, 'STRONG_CANDIDATE'); assert.equal(r[0].causality_established, false); assert.ok(r[0].missing_evidence.includes('affected_identity_evaluation'));
  assert.equal(A.rankSuspects({ ...input, refuted: ['a'] }).find((x) => x.flag === 'a').classification, 'REFUTED');
  assert.equal(A.rankSuspects({ ...input, complete: false }).find((x) => x.flag === 'b').classification, 'UNDETERMINED');
  assert.equal(A.benchmarkRanking([{ input, cause: 'a' }]).top1, 1);
});

test('05 evaluation precedence, trace results, and disagreement blocks mutation', () => {
  const m = model();
  assert.equal(M.evaluate(m, 'new_checkout', U).source, 'SEGMENT_OVERRIDE'); assert.equal(M.evaluate(m, 'new_checkout', { ...U, traits: { plan: 'beta', age: 30 } }).enabled, true); assert.equal(M.evaluate(m, 'new_checkout', H).source, 'ENVIRONMENT_DEFAULT');
  const o = model({ overrides: [{ identifier: 'user-a', identity_features: [st('new_checkout', false)] }] }); assert.equal(M.evaluate(o, 'new_checkout', U).source, 'IDENTITY_OVERRIDE');
  assert.equal(M.trace(m, 'new_checkout', U, { enabled: true }).result, 'TRACE_MATCHES_OBSERVED_RESULT');
  const d = M.trace(m, 'new_checkout', U, { enabled: false }); assert.equal(d.result, 'TRACE_DISAGREES_WITH_OBSERVED_RESULT'); assert.equal(d.mutation_allowed, false);
  assert.equal(M.trace(m, 'new_checkout', U).result, 'TRACE_INCOMPLETE');
  const rx = model({ segments: [{ id: 1, rules: cond('plan', 'REGEX', 'b.*'), feature_states: [st('new_checkout', true, { priority: 0 })] }] }); assert.equal(M.trace(rx, 'new_checkout', U, { enabled: true }).result, 'TRACE_UNSUPPORTED');
  const mv = model({ states: [st('new_checkout', true, { hid: 7, mv: [{ id: 1, percentage_allocation: 50, multivariate_feature_option: { key: 'v', value: 'B' } }] })], segments: [] }); let n = 0;
  for (let i = 0; i < 2000; i++) if (M.evaluate(mv, 'new_checkout', { identifier: `${i}`, traits: {}, key: `${i}` }).variant) n++;
  assert.ok(n > 900 && n < 1100, String(n));
});

test('05 every taxonomy code is documented and has a firing and a non-firing case', () => {
  const codes = (m, w, o, f = 'new_checkout') => M.diagnose(m, f, w, o).map((x) => x.code);
  const seg = (rules, extra = {}) => model({ segments: [{ id: 1, rules, feature_states: [st('new_checkout', true, { priority: 0, ...extra })] }], ...extra });
  const mv = (x) => model({ states: [st('new_checkout', true, { mv: x })], segments: [] });
  const v = (w, key) => [{ id: 1, percentage_allocation: w, multivariate_feature_option: { key, value: 'B' } }];
  const other = model({ states: [st('new_checkout', true)] }); const both = { ...U, traits: { plan: 'beta', age: 30 } };
  const hit = {
    PROJECT_MISMATCH: codes(model(), U, { want: { project: 'x' } }), ENVIRONMENT_MISMATCH: codes(model(), U, { want: { environment: 'x' } }), FLAG_MISSING: codes(model(), U, {}, 'nope'), DEFAULT_DISABLED: codes(model(), H, { want: { enabled: true } }), DEFAULT_ENABLED: codes(model(), H, { want: { enabled: false } }, 'dark_mode'), VALUE_UNEXPECTED: codes(model(), H, { want: { value: 'z' } }),
    IDENTITY_OVERRIDE: codes(model({ overrides: [{ identifier: 'user-a', identity_features: [st('new_checkout', true)] }] }), U), SEGMENT_OVERRIDE: codes(model(), U), SEGMENT_PRIORITY: codes(model(), both),
    SEGMENT_PRIORITY_TIE: codes(model({ segments: [1, 2].map((id) => ({ id, rules: cond('plan', 'EQUAL', 'beta'), feature_states: [st('new_checkout', id === 1, { priority: 0 })] })) }), U), SEGMENT_NOT_MATCHED: codes(model(), H), TRAIT_MISSING: codes(model(), H), TRAIT_NULL: codes(model(), { ...H, traits: { plan: null } }), TRAIT_TYPE_MISMATCH: codes(model(), { ...H, traits: { age: '30' } }),
    PERCENTAGE_EXCLUDED: codes(seg(cond('', 'PERCENTAGE_SPLIT', '0')), U), VARIANT_ALLOCATION: codes(mv(v(0, 'b')), U, { want: { variant: 'b' } }), VARIANT_KEY_MISSING: codes(mv(v(10)), U), VARIANT_WEIGHTS_INVALID: codes(mv(v(150, 'b')), U), ENVIRONMENT_DRIFT: codes(model(), U, { other }), STALE_STATE: codes(model(), U, { client: { state_age_s: 999 } }), SDK_MISMATCH: codes(model(), U, { client: { sdk_version: '1.9.0', min_sdk_version: '1.10.0' } }), EVENT_INSTRUMENTATION: codes(model(), U, { client: { events_enabled: false } }),
    OPERATOR_UNSUPPORTED: codes(seg(cond('plan', 'REGEX', 'x')), U), EVIDENCE_INCOMPLETE: M.diagnose(M.normalize(doc()), 'new_checkout', U).map((x) => x.code),
  };
  assert.ok(Object.keys(M.TAXONOMY).length >= 20); assert.deepEqual(Object.keys(hit).sort(), Object.keys(M.TAXONOMY).sort());
  const clean = codes(M.normalize(doc({ segments: [] }), { experiments: [] }), H, {}, 'dark_mode');
  for (const [k, got] of Object.entries(hit)) { assert.ok(got.includes(k), k); assert.ok(!clean.includes(k), `${k} fired on a clean case`); assert.ok(M.TAXONOMY[k].slice(0, 4).every(Boolean)); }
});

test('06 cohort covers segments, overlaps, boundaries, bad traits, splits and overrides, and admits gaps', () => {
  const c = A.generateCohort(model({ overrides: [{ identifier: 'vip', identity_features: [st('new_checkout', true)] }] }), 'new_checkout', { affected: [U] }); const cats = c.rows.map((r) => r.category);
  for (const k of ['AFFECTED', 'SEGMENT:1', 'OVERLAP:1+2', 'BOUNDARY:age', 'TRAIT_MISSING:plan', 'TRAIT_NULL:plan', 'TRAIT_FALSE:plan', 'IDENTITY_OVERRIDE', 'BYSTANDER']) assert.ok(cats.includes(k), k);
  assert.ok(c.uncovered.some((x) => /healthy/.test(x))); assert.equal(c.representative_of_all_customers, false);
  const p = A.generateCohort(model({ segments: [{ id: 5, rules: cond('', 'PERCENTAGE_SPLIT', '50'), feature_states: [st('new_checkout', true, { priority: 0 })] }] }), 'new_checkout'); assert.ok(p.rows.some((r) => r.category === 'SPLIT_INSIDE:5') && p.rows.some((r) => r.category === 'SPLIT_OUTSIDE:5'));
});

test('07 planner picks the narrow segment fix; disabling the default does not fix the user; refuses without a cohort', () => {
  const { c } = prep(); assert.equal(c.candidates[0].op.segment, 1); assert.equal(c.candidates[0].refusals.length, 0);
  assert.ok(c.candidates.find((x) => x.scope === 'ENVIRONMENT').refusals.includes('DOES_NOT_FIX_AFFECTED'));
  assert.equal(A.candidates(model(), 'new_checkout', {}).refusal, 'AFFECTED_COHORT_UNKNOWN');
  const on = model({ states: [st('new_checkout', true)], segments: [] }); const u = { ...U, traits: {} };
  assert.equal(A.candidates(on, 'new_checkout', { affected: [u], healthy: [H] }).refusal, 'HIGH_BLAST_RADIUS');
  const ok = A.candidates(on, 'new_checkout', { affected: [u], allowDefaultScope: true }); assert.equal(ok.refusal, null); assert.equal(ok.candidates[0].scope, 'ENVIRONMENT');
});

test('08 rehearsal passes, rolls back, cleans up; injected faults never leave a pass or a hidden orphan', () => {
  const { reh, c, m } = prep(); assert.equal(reh.decision, 'PASSED'); assert.deepEqual([reh.affected, reh.healthy, reh.bystanders, reh.rollback, reh.cleanup], Array(5).fill('PASSED')); assert.equal(reh.mode, 'OFFLINE_SIMULATED');
  for (const f of ['apply', 'evaluate', 'clone', 'readState', 'remove', 'dropWrite']) {
    const ad = new C.OfflineAdapter({ Production: m }, { faults: [f], production: ['Production'] }); const r = C.rehearse(ad, { source: 'Production', op: c.candidates[0].op, cohort: c.cohort.rows, want: { enabled: false } });
    assert.equal(r.decision, 'REHEARSAL_FAILED', f); assert.equal(C.orphans(ad).length, f === 'remove' ? 1 : 0, f); if (f === 'remove') assert.ok(r.orphan);
    assert.equal(M.fingerprint(ad.envs.get('Production')), M.fingerprint(m));
  }
  assert.throws(() => new C.CliAdapter(new Gateway()).clone(), /BLOCKED_BY_MISSING_CREDENTIALS/);
});

test('09 approval is bound to the exact plan, needs a person, expires, and cannot be forged or altered', () => {
  const { plan } = prep(); assert.equal(yes(plan, { interactive: false }).granted, false, 'correct answers without a terminal'); assert.equal(yes(plan, { answers: { environment: 'Staging', operation: plan.operation, hash: plan.plan_hash.slice(0, 12) } }).granted, false);
  const { token } = yes(plan); assert.equal(token.kind, 'INTEGRITY_TOKEN_ONLY'); assert.equal(C.checkApproval(plan, token), null);
  for (const k of ['environment', 'op', 'rollback_plan', 'expected_impact', 'before_state_hash', 'commands', 'nonce']) assert.ok(C.checkApproval({ ...plan, [k]: 'x' }, token), k);
  const re = { ...plan, environment: 'Staging' }; re.plan_hash = C.planHash(re); assert.ok(C.checkApproval(re, token));
  assert.match(C.checkApproval(plan, token, { now: Date.parse(plan.expires_at) + 1 }), /expired/);
  const s = yes(plan, { key: 'k' }).token; assert.equal(s.kind, 'HMAC_AUTHENTICATED'); assert.equal(C.checkApproval(plan, s, { key: 'k' }), null); assert.ok(C.checkApproval(plan, s, { key: 'z' })); assert.ok(C.checkApproval(plan, s)); assert.ok(C.checkApproval(plan, token, { key: 'k' }));
});

test('10 executor: verified write, replay refused, drift refused, ambiguous and dropped writes reconciled', () => {
  const a = prep(); const { token } = yes(a.plan); assert.equal(C.execute(a.ad, a.plan, token, { stateDir: a.dir }).status, 'WRITE_SUCCEEDED_VERIFIED');
  assert.match(C.execute(a.ad, a.plan, token, { stateDir: a.dir }).reason, /already used/); assert.equal(a.ad.writes, 1);
  assert.equal(C.rollback(a.ad, a.plan, { stateDir: a.dir }).status, 'ROLLBACK_SUCCEEDED_VERIFIED');
  assert.equal(C.execute(a.ad, a.plan, null, { stateDir: a.dir }).status, 'REFUSED_APPROVAL_INVALID');
  const d = prep(); d.ad.envs.set('Production', M.applyOp(d.m, { type: 'SET_ENABLED', feature: 'dark_mode', enabled: false })); const r = C.execute(d.ad, d.plan, yes(d.plan).token, { stateDir: d.dir }); assert.equal(r.status, 'REFUSED_STALE_PLAN'); assert.equal(d.ad.writes, 0);
  const b = prep(undefined, { faults: ['ambiguousWrite'] }); const rb = C.execute(b.ad, b.plan, yes(b.plan).token, { stateDir: b.dir }); assert.equal(rb.status, 'WRITE_SUCCEEDED_VERIFIED'); assert.equal(rb.reconciled_after_error, true); assert.equal(b.ad.writes, 1);
  const n = prep(undefined, { faults: ['dropWrite'] }); assert.equal(C.execute(n.ad, n.plan, yes(n.plan).token, { stateDir: n.dir }).status, 'WRITE_NOT_SENT');
  const h = prep(); C.execute(h.ad, h.plan, yes(h.plan).token, { stateDir: h.dir }); h.ad.envs.set('Production', M.applyOp(h.ad.envs.get('Production'), { type: 'SET_VALUE', feature: 'new_checkout', value: 'hotfix' })); assert.match(C.rollback(h.ad, h.plan, { stateDir: h.dir }).reason, /CONFLICT/);
});

test('10 policy gates: failed rehearsal, other op, running or unknown experiment, missing health', () => {
  const { m, plan } = prep(); assert.deepEqual(C.policy(plan, m), []); const has = (p, l, k) => assert.ok(C.policy(p, l).includes(k), k);
  has({ ...plan, rehearsal_reference: null }, m, 'REHEARSAL_MISSING'); has({ ...plan, rehearsal_reference: { ...plan.rehearsal_reference, decision: 'REHEARSAL_FAILED' } }, m, 'REHEARSAL_FAILED'); has({ ...plan, op: { ...plan.op, enabled: true } }, m, 'REHEARSAL_FOR_DIFFERENT_OPERATION'); has({ ...plan, verification_plan: {} }, m, 'HEALTH_CHECK_UNAVAILABLE');
  has(plan, { ...m, experiments: [{ feature: 'new_checkout', status: 'RUNNING' }] }, 'RUNNING_EXPERIMENT_AFFECTED'); has(plan, { ...m, experiments: null }, 'EXPERIMENT_STATE_UNKNOWN'); has({ ...plan, rehearsal_reference: { ...plan.rehearsal_reference, healthy: 'NOT_COVERED' } }, m, 'REQUIRED_COHORT_NOT_TESTED');
});

test('11 override regression end to end: default attempt restored, then a new segment attempt with new snapshot and approval', () => {
  const dir = tmp(); const L = join(dir, 'l.jsonl'); addEntry(L, { case: 'I', phase: 'DETECT', note: 'x', data: { title: 't' } });
  const m = model({ states: [st('new_checkout', true), st('dark_mode', true, { id: 2 })] }); const ad = new C.OfflineAdapter({ Production: m }); const mv = (a, ...s) => s.forEach((x) => C.moveAttempt(L, 'I', a, x, x === 'SNAPSHOT_CAPTURED' ? { state_hash: M.fingerprint(ad.readState('Production')) } : {}));
  C.moveCase(L, 'I', 'INVESTIGATING'); C.moveCase(L, 'I', 'CANDIDATES_READY'); mv('A1', 'CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', 'REHEARSAL_PASSED', 'APPROVAL_GRANTED', 'APPLY_STARTED');
  const A1 = { type: 'SET_ENABLED', feature: 'new_checkout', enabled: false }; ad.apply('Production', A1); mv('A1', 'FLAG_STATE_VERIFIED'); assert.equal(ad.evaluate('Production', 'new_checkout', U).enabled, true, 'override still serves it');
  assert.throws(() => mv('A2', 'CANDIDATE_CREATED'), /safely resolved/); mv('A1', 'RESTORE_STARTED'); ad.apply('Production', M.inverseOp(m, A1)); assert.equal(M.fingerprint(ad.readState('Production')), M.fingerprint(m)); mv('A1', 'RESTORE_VERIFIED');
  const p = prep(m); assert.equal(p.plan.op.segment, 1); mv('A2', 'CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', 'REHEARSAL_PASSED');
  const old = yes(C.makePlan({ model: m, environment: 'Production', op: A1 })).token; assert.equal(C.execute(p.ad, p.plan, old, { stateDir: dir }).status, 'REFUSED_APPROVAL_INVALID', 'old approval cannot be reused');
  mv('A2', 'APPROVAL_GRANTED', 'APPLY_STARTED'); assert.equal(C.execute(p.ad, p.plan, yes(p.plan).token, { stateDir: dir }).status, 'WRITE_SUCCEEDED_VERIFIED'); assert.equal(p.ad.evaluate('Production', 'new_checkout', U).enabled, false);
  mv('A2', 'FLAG_STATE_VERIFIED', 'IDENTITY_VERIFIED', 'HEALTH_VERIFIED'); for (const s of ['REHEARSING', 'AWAITING_APPROVAL', 'EXECUTING', 'VERIFYING', 'RECOVERY_CONFIRMED', 'FOLLOWUP_PENDING', 'CLOSED']) C.moveCase(L, 'I', s);
  assert.deepEqual(C.caseState(L, 'I').attempts, { A1: 'RESTORE_VERIFIED', A2: 'HEALTH_VERIFIED' }); assert.equal(verifyChain(load(L)).ok, true); assert.throws(() => C.moveCase(L, 'I', 'OPEN'), /illegal/);
});

test('11 the shipped contain command restores the default on NOT_CONTAINED, then a segment attempt works (real processes)', () => {
  const dir = tmp(); const sf = join(dir, 's.json'); const set = (f) => { const s = JSON.parse(readFileSync(sf)); f(s); writeFileSync(sf, JSON.stringify(s)); };
  writeFileSync(sf, JSON.stringify({ loggedIn: true, culprit: 'f', flags: { f: { enabled: true } }, overrides: {}, segments: [{ id: 7, name: 's', overrides: { f: { enabled: true, priority: 0 } } }], members: { u: [7] }, audit: [] }));
  const env = { ...process.env, FLAGSMITH_BIN: join(ROOT, 'tests/fixtures/fake-flagsmith.mjs'), FAKE_FLAGSMITH_STATE: sf, BLACKBOX_FILE: join(dir, 'l.jsonl') };
  const bb = (...x) => spawnSync(process.execPath, [join(ROOT, 'skills/flagsmith-blackbox/scripts/blackbox.mjs'), ...x], { env, encoding: 'utf8' }); const con = (...x) => bb('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'none', '--yes', ...x);
  bb('open', '--case', 'I', '--title', 't'); assert.equal(con().status, 3); assert.equal(JSON.parse(readFileSync(sf)).flags.f.enabled, true, 'default restored');
  const r = con('--segment', '7'); assert.equal(r.status, 0, r.stderr); assert.equal(load(env.BLACKBOX_FILE).filter((e) => e.phase === 'SNAPSHOT').length, 2); assert.equal(JSON.parse(readFileSync(sf)).segments[0].overrides.f.enabled, false);
  set((s) => { s.failWrites = true; s.flags.f.enabled = true; s.segments[0].overrides.f.enabled = true; }); bb('open', '--case', 'J', '--title', 't'); const x = bb('contain', '--case', 'J', '--flag', 'f', '--identity', 'u', '--waive-health', 'n', '--yes'); assert.match(x.stderr, /Re-read confirms nothing changed/);
});

test('12 layered verification: unreachable is not healthy, unknown is not success', async () => {
  const p = prep(); const before = [{ who: H, feature: 'new_checkout' }, { who: H, feature: 'dark_mode' }].map((c) => ({ ...c, result: p.ad.evaluate('Production', c.feature, c.who) })); C.execute(p.ad, p.plan, yes(p.plan).token, { stateDir: p.dir });
  let code = 200; const srv = createServer((_q, s) => { s.statusCode = code; s.end(); }); await new Promise((r) => srv.listen(0, '127.0.0.1', r)); const url = `http://127.0.0.1:${srv.address().port}/`;
  const go = (o) => C.verifyLayers({ adapter: p.ad, plan: p.plan, affected: [U], want: { enabled: false }, cohortBefore: before, retries: 0, health: { url }, ...o });
  assert.equal((await go()).overall, 'RECOVERY_CONFIRMED_WITH_TELEMETRY_LIMITATION'); assert.equal((await go({ telemetry: { window: '10m', metrics: [{ baseline: 0.01, current: 0.011, max_increase: 0.01 }] } })).overall, 'RECOVERY_CONFIRMED'); assert.equal((await go({ telemetry: { window: '10m', metrics: [{ baseline: 0.01, current: 0.2, max_increase: 0.01 }] } })).overall, 'RECOVERY_NOT_CONFIRMED'); assert.equal((await go({ telemetry: {} })).overall, 'RECOVERY_UNKNOWN');
  code = 500; assert.equal((await go()).overall, 'RECOVERY_NOT_CONFIRMED'); await new Promise((r) => srv.close(r)); const d = await go(); assert.equal(d.application_health, 'UNKNOWN'); assert.equal(d.overall, 'RECOVERY_UNKNOWN'); assert.equal((await go({ health: undefined })).overall, 'RECOVERY_UNKNOWN');
});

test('13 export verifies offline, public signature needs an outside key, any change is detected', () => {
  const dir = tmp(); const L = join(dir, 'l.jsonl'); addEntry(L, { case: 'I', phase: 'DETECT', note: 'x', data: { title: 't' } }); addEvent(L, { case: 'I', type: 'REHEARSAL_RESULT', data: { decision: 'PASSED', k: 'Token abcdefghijkl' } });
  assert.ok(!readFileSync(L, 'utf8').includes('abcdefghijkl')); assert.throws(() => addEvent(L, { case: 'I', type: 'NOPE' }), /unknown event/);
  const k = generateKeyPairSync('ed25519'); const pem = k.privateKey.export({ type: 'pkcs8', format: 'pem' }); const pub = k.publicKey.export({ type: 'spki', format: 'pem' }); const out = join(dir, 'x'); exportPackage(L, join(dir, 'none'), 'I', out, { privateKeyPem: pem });
  assert.ok(verifyExport(out).findings.includes('SIGNATURE_PRESENT_NOT_AUTHENTICATED')); assert.ok(verifyExport(out, { trustedKeyPem: pub }).findings.includes('PUBLIC_SIGNATURE_VERIFIED')); assert.equal(verifyExport(out, { trustedKeyPem: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }) }).ok, false);
  const r = spawnSync(process.execPath, ['verifier/blackbox.mjs', 'verify'], { cwd: out, env: { ...process.env, BLACKBOX_FILE: 'ledger.jsonl', BLACKBOX_CHECKPOINTS: 'checkpoints.jsonl' }, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr);
  appendFileSync(join(out, 'postmortem.md'), 'x'); assert.equal(verifyExport(out).ok, false);
});

test('14 promotion: includes only what was asked, never identity overrides, blocks experiments and missing flags', () => {
  const src = model({ states: [st('new_checkout', true, { value: 'v2' }), st('only_src', true)], overrides: [{ identifier: 'x', identity_features: [st('new_checkout', true)] }], segments: [] }); const dst = { ...model(), environment: { id: 2, name: 'Target' } };
  const p = C.promotionManifest(src, dst, { include: ['enabled'] }); const i = p.items.find((x) => x.flag === 'new_checkout'); assert.deepEqual(i.included.map((x) => x.field), ['enabled']); assert.deepEqual(i.excluded.map((x) => x.field).sort(), ['identity_overrides', 'segment_overrides', 'value']); assert.equal(i.op.type, 'SET_ENABLED'); assert.ok(p.blocked.some((b) => b.flag === 'only_src' && b.reason === 'MISSING_IN_TARGET'));
  const all = C.promotionManifest(src, dst, { flags: ['new_checkout'], include: ['enabled', 'value', 'segment_overrides'] }); const after = M.applyOp(dst, all.items[0].op); assert.deepEqual(after.features.new_checkout.identity_overrides, {}); assert.equal(after.features.new_checkout.segment_overrides.length, 2, 'target-only overrides kept'); assert.equal(after.features.new_checkout.value.value, 'v2');
  assert.equal(C.promotionManifest({ ...src, experiments: [{ feature: 'new_checkout', status: 'paused' }] }, dst, { flags: ['new_checkout'] }).blocked[0].reason, 'EXPERIMENT_LOCKED'); assert.equal(C.promotionReceipt(p, []).complete, false);
});

test('15 statistics against reference values', () => {
  const near = (a, b, e) => assert.ok(Math.abs(a - b) < e, `${a} vs ${b}`);
  near(X.chi2sf(3.841459, 1), 0.05, 1e-6); near(X.chi2sf(5.991465, 2), 0.05, 1e-6); near(X.normInv(0.975), 1.959964, 1e-5); near(X.fisher(1, 10, 11, 14), 0.0027594562, 1e-8); near(X.wilson(0, 10)[1], 0.2775, 1e-3);
  assert.equal(X.sampleSize({ baseline: 0.1, mde: 0.02 }), 3843); near(X.detectableEffect({ baseline: 0.1, perArm: 3843 }), 0.02, 1e-4); assert.deepEqual(X.holm([0.01, 0.04, 0.03]).map((x) => +x.toFixed(2)), [0.03, 0.06, 0.06]);
  assert.equal(X.proportion({ c1: 0, n1: 20, c2: 0, n2: 20 }).p, 1); assert.equal(X.proportion({ c1: 0, n1: 20, c2: 3, n2: 20 }).method, 'FISHER_EXACT'); assert.equal(X.srm([500, 700], [1, 1]).status, 'SRM_DETECTED'); assert.equal(X.srm([100, 101, 99], [1, 1, 1]).status, 'OK'); assert.equal(X.meanDiff({ m1: 1, s1: 1, n1: 5, m2: 2, s2: 1, n2: 5 }).status, 'INSUFFICIENT_SAMPLE');
});

test('15 sequential method: simulated false positives under continuous peeking stay below alpha, naive peeking does not', () => {
  let s = 12345; const rnd = () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; }; let seq = 0; let naive = 0; let power = 0; const R = 400;
  for (let k = 0; k < R; k++) { let a = 0; let b = 0; let c = 0; let f1 = false; let f2 = false; let f3 = false; for (let n = 1; n <= 4000; n++) { if (rnd() < 0.1) a++; if (rnd() < 0.1) b++; if (rnd() < 0.15) c++; if (n % 100 === 0) { if (X.confidenceSequence({ c1: a, n1: n, c2: b, n2: n }).decided) f1 = true; if (X.proportion({ c1: a, n1: n, c2: b, n2: n }).p < 0.05) f2 = true; if (X.confidenceSequence({ c1: a, n1: n, c2: c, n2: n }).decided) f3 = true; } } seq += f1; naive += f2; power += f3; }
  assert.ok(seq / R <= 0.05, `sequential ${seq / R}`); assert.ok(naive / R > 0.15, `naive ${naive / R}`); assert.ok(power / R > 0.9, `power ${power / R}`);
});

test('15 lifecycle: pre-registration lock, preflight, conflicts, stages, completion', () => {
  const reg = X.preregister({ hypothesis: 'h', control: 'a', treatments: ['b'], primary_metric: 'subs', secondary_metrics: [], guardrails: ['payfail'], baseline: 0.1, mde: 0.02, alpha: 0.05, power: 0.8, allocation: [50, 50], sample_size_per_arm: 4000, duration_days: 14, stop_rule: 'fixed', segment_analysis: [] });
  assert.throws(() => X.preregister({}), /missing/); assert.equal(X.checkPrereg(reg, { primary_metric: 'clicks' }).status, 'POST_HOC_DEVIATION'); assert.equal(X.checkPrereg({ ...reg, plan: { ...reg.plan, alpha: 0.2 } }, {}).status, 'PREREGISTRATION_TAMPERED');
  const win = { name: 'subs', role: 'primary', direction: 1, c1: 400, n1: 4000, c2: 520, n2: 4000 }; const go = (o = {}) => X.decide({ reg, arms: [4000, 4000], allocation: [1, 1], metrics: [win], instrumentation: 'PASS', ...o });
  assert.equal(go().decision, 'ELIGIBLE_FOR_ROLLOUT_PLAN'); assert.equal(go().authorises_rollout, false); assert.equal(go({ instrumentation: 'UNKNOWN' }).decision, 'NOT_DECIDABLE'); assert.equal(go({ arms: [4000, 5000] }).decision, 'NOT_DECIDABLE'); assert.equal(go({ arms: [100, 100] }).decision, 'NOT_DECIDABLE');
  assert.equal(go({ metrics: [win, { name: 'payfail', role: 'guardrail', direction: -1, c1: 40, n1: 4000, c2: 90, n2: 4000 }] }).decision, 'STOP'); assert.equal(go({ metrics: [win, { name: 'rev', role: 'revenue', direction: 1, m1: 10, s1: 5, n1: 4000, m2: 9, s2: 5, n2: 4000 }] }).decision, 'HUMAN_REVIEW_REQUIRED'); assert.equal(go({ segments: [{ name: 'mobile', direction: 1, c1: 200, n1: 1000, c2: 120, n2: 1000 }] }).decision, 'HUMAN_REVIEW_REQUIRED');
  const src = "import flagsmith from 'flagsmith';\nflagsmith.init({enableEvents: true}).catch(e);\nflagsmith.getExperimentFlag('f');\nflagsmith.trackEvent('Buy');\nflagsmith.flushEvents();"; const o = { flag: 'f', event: 'Buy', metricEvent: 'Buy', variants: [{ key: 'b' }], warehouse: true, sdkVersion: '1' }; assert.equal(X.preflight({ 'a.js': src }, o).status, 'PASS'); assert.ok(X.preflight({ 'a.js': src }, { ...o, event: 'buy', metricEvent: 'buy' }).findings.some((f) => f.code === 'EVENT_CASE_MISMATCH')); assert.equal(X.preflight({ 'a.js': src }, { ...o, warehouse: undefined }).pass, false);
  const mv = model({ states: [st('f', true, { mv: [{ id: 1, percentage_allocation: 50, multivariate_feature_option: { key: 'b', value: 'b' } }] })], segments: [] }); const t = X.rehearseTraffic(mv, 'f'); assert.equal(t.pass, true); assert.equal(t.label, 'SYNTHETIC'); assert.equal(t.arms.b.exposures + t.arms.control.exposures, 200); assert.equal(X.rehearseTraffic(mv, 'f', { dropExposures: 0.2 }).pass, false);
  const P = { measurement: 'PASS', health: 'PASS', guardrails: 'PASS', cohort: 'PASS' }; assert.equal(X.nextStage({ current: 10, ...P }).action, 'AWAIT_APPROVAL'); assert.equal(X.nextStage({ current: 10, ...P, approval: { stage: 25, approver: 'a' } }).action, 'ADVANCE'); assert.equal(X.nextStage({ current: 10, ...P, approval: { stage: 100, approver: 'a' } }).action, 'AWAIT_APPROVAL'); assert.equal(X.nextStage({ current: 10, ...P, health: 'UNKNOWN' }).action, 'HOLD'); assert.equal(X.nextStage({ current: 10, ...P, guardrails: 'FAIL' }).action, 'STOP_AND_REQUEST_ROLLBACK_APPROVAL');
  assert.equal(X.completionPlan({ decision: 'STOP' }).status, 'REFUSED'); assert.equal(X.completionPlan({ decision: 'ELIGIBLE_FOR_ROLLOUT_PLAN', remainingReferences: 1, deployed: true, patchTested: true }).archive_allowed, false);
});

test('16/17 debt classes, honest coverage, an applicable local patch, graph impact', () => {
  const dir = tmp(); mkdirSync(join(dir, 'src')); const F = join(dir, 'src/app.js');
  writeFileSync(F, "app.get('/checkout', checkout);\nfunction checkout() {\n  if (flags.hasFeature('new_checkout')) return 1;\n  return flags.hasFeature('ghost') || flags.hasFeature(name);\n}\n");
  const m = model({ states: [st('new_checkout', true), st('dead', false, { id: 2 }), st('kill', true, { id: 3, tags: ['kill-switch'] })], segments: [] }); const sc = D.scan(dir, Object.keys(m.features)); assert.equal(sc.dynamic.length, 1); assert.equal(sc.complete, false);
  const deb = D.classifyDebt([m], sc, { reposTotal: 1, lastChanged: { dead: '2020-01-01' } }); const of = (f) => deb.find((x) => x.flag === f);
  assert.ok(of('dead').classes.includes('UNREFERENCED') && !of('dead').classes.includes('ORPHANED') && of('dead').classes.includes('STALE')); assert.ok(of('dead').cleanup_candidate); assert.ok(!of('kill').cleanup_candidate); assert.deepEqual(of('ghost').classes, ['MISSING_IN_FLAGSMITH']); assert.ok(of('new_checkout').classes.includes('ACTIVE')); assert.ok(D.classifyDebt([M.normalize(doc())], sc)[0].classes.includes('UNRESOLVED'));
  const p = D.cleanupPatch(dir, 'new_checkout', true, sc); assert.equal(p.remaining_references.length, 0); const pf = join(dir, 'p.diff'); writeFileSync(pf, p.patch); const r = spawnSync('git', ['apply', '--unidiff-zero', 'p.diff'], { cwd: dir, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); assert.match(readFileSync(F, 'utf8'), /if \(true\)/); assert.equal(D.scan(dir, ['new_checkout']).refs.new_checkout.length, 0);
  const g = D.blastRadius(D.buildGraph({ model: m, sc, experiments: [{ name: 'e', feature: 'new_checkout', metrics: ['subs'] }], incidents: [{ id: 'i', flags: ['new_checkout'] }] }), 'new_checkout'); assert.deepEqual(g.routes, ['route:GET /checkout']); assert.ok(g.indirect.includes('metric:subs')); assert.equal(g.co_location_is_dependency, false); assert.equal(g.unresolved_dynamic, 1);
});

test('18 twin never mutates its input; every operation round-trips through its inverse', () => {
  const m = model({ overrides: [{ identifier: 'v', identity_features: [st('new_checkout', true)] }] }); const h = sha(canon(JSON.parse(JSON.stringify(m)))); const f = 'new_checkout';
  for (const op of [{ type: 'SET_ENABLED', feature: f, enabled: true }, { type: 'SET_ENABLED', feature: f, segment: 1, enabled: false }, { type: 'SET_VALUE', feature: f, value: 0 }, { type: 'SET_SEGMENT_PRIORITIES', feature: f, order: [2, 1] }, { type: 'REMOVE_IDENTITY_OVERRIDE', feature: f, identity: 'v' }]) { const a = M.applyOp(m, op); assert.notEqual(M.fingerprint(a), M.fingerprint(m), op.type); assert.equal(M.fingerprint(M.applyOp(a, M.inverseOp(m, op))), M.fingerprint(m), op.type); }
  assert.equal(sha(canon(JSON.parse(JSON.stringify(m)))), h); assert.equal(M.simulate(m, { type: 'NO_CHANGE', feature: f }, [U]).label, 'SIMULATED_PREDICTION'); assert.throws(() => M.applyOp(m, { type: 'DELETE' }), /unsupported/);
});

test('19 memory suggests, never asserts; 20 score cannot bypass a gate; 21 no silent truncation, writes bypass cache', () => {
  const f = join(tmp(), 'm.jsonl'); for (const c of ['A', 'B']) A.remember(f, A.incidentFingerprint({ caseId: c, flags: ['x'], route: '/pay/123', error: 'E 500', remediation: 'seg off' })); const s = A.similar(f, A.incidentFingerprint({ caseId: 'C', flags: ['x'], route: '/pay/456' })); assert.equal(s.matches.length, 2); assert.equal(s.matches[0].claim, 'SUGGESTION_ONLY'); assert.equal(s.matches[0].previous_mode, 'SIMULATED'); assert.ok(s.regression_tests.some((t) => /route:\/pay\/#/.test(t)));
  const all = { snapshotComplete: true, rollbackAvailable: true, rehearsal: 'PASSED', affectedCovered: true, stateFresh: true, environmentCertain: true, approvalValid: true, verificationAvailable: true, activeExperiment: false, healthyCovered: true, bystandersCovered: true, dependenciesComplete: true }; assert.equal(C.readiness(all).status, 'READY'); assert.equal(C.readiness({ ...all, dependenciesComplete: undefined }).status, 'READY_WITH_DECLARED_LIMITATIONS'); const b = C.readiness({ ...all, approvalValid: false }); assert.equal(b.status, 'BLOCKED'); assert.ok(b.score_reporting_only > 0.9); assert.equal(C.readiness({ ...all, rehearsal: undefined }).status, 'UNKNOWN');
  const e = envelope({ summary: { l: Array.from({ length: 3000 }, (_, i) => i) } }); assert.deepEqual(e.truncated['summary.l'], { shown: 5, total: 3000 });
  let n = 0; const c = new ReadCache(); const k = { project: 1, environment: 1, resource: 'f', operation: 'get' }; c.get(k, () => ++n); c.get(k, () => ++n); assert.equal(n, 1); c.get(k, () => ++n, { forWrite: true }); assert.equal(n, 2); c.invalidate(); c.get(k, () => ++n); assert.equal(n, 3);
});

test('CLI end to end (processes): trace agrees with the independent CLI double, plan is made, unattended approval and execution are refused', () => {
  const dir = tmp(); const sf = join(dir, 's.json'); const base = { loggedIn: true, flags: { new_checkout: { enabled: false } }, overrides: {}, segments: [{ id: 1, name: 'b', rules: cond('plan', 'EQUAL', 'beta'), overrides: { new_checkout: { enabled: true, priority: 0 } } }], members: { u: [1] }, audit: [], pageSize: 2 }; writeFileSync(sf, JSON.stringify(base));
  const L = join(dir, 'l.jsonl'); const env = { ...process.env, FLAGSMITH_BIN: join(ROOT, 'tests/fixtures/fake-flagsmith.mjs'), FAKE_FLAGSMITH_STATE: sf, BLACKBOX_FILE: L }; addEntry(L, { case: 'I', phase: 'DETECT', note: 'x', data: { title: 't' } });
  const ops = (...x) => JSON.parse(spawnSync(process.execPath, [join(ROOT, 'skills/flagsmith-blackbox/scripts/ops.mjs'), ...x, '--case', 'I'], { env, encoding: 'utf8', input: 'Production\n' }).stdout);
  assert.equal(ops('trace', '--flag', 'new_checkout', '--identity', 'u', '--traits', '{"plan":"beta"}').status, 'TRACE_MATCHES_OBSERVED_RESULT'); assert.equal(ops('trace', '--flag', 'new_checkout', '--identity', 'u').status, 'TRACE_DISAGREES_WITH_OBSERVED_RESULT');
  assert.match(ops('plan', '--flag', 'new_checkout', '--affected', 'u', '--healthy', 'h').summary.error, /INSUFFICIENT|no acceptable|blocked/);
  const p = ops('plan', '--flag', 'new_checkout', '--affected', 'u', '--traits', '{"plan":"beta"}', '--health', 'true', '--metrics'); assert.equal(p.status, 'AWAITING_APPROVAL', JSON.stringify(p)); assert.deepEqual(p.summary.commands, ['flagsmith', 'flag', 'update', 'new_checkout', '--segment', '1', '--disable', '--yes']); assert.ok(p.metrics.cli_calls > 0);
  assert.equal(ops('approve', '--plan', p.summary.plan_id, '--approver', 'agent').status, 'REFUSED'); assert.equal(ops('execute', '--plan', p.summary.plan_id).status, 'REFUSED_APPROVAL_INVALID'); assert.equal(JSON.parse(readFileSync(sf)).segments[0].overrides.new_checkout.enabled, true);
  // With a human-typed approval the real CLI adapter runs the one approved command and verifies it.
  const prev = { b: process.env.FLAGSMITH_BIN, s: process.env.FAKE_FLAGSMITH_STATE }; process.env.FAKE_FLAGSMITH_STATE = sf;
  try { const g = new Gateway({ bin: env.FLAGSMITH_BIN }); const ad = new C.CliAdapter(g); const rd = ad.readState.bind(ad); ad.readState = (e) => ({ ...rd(e), experiments: [] }); const m = ad.readState('Production'); const u = { identifier: 'u', traits: { plan: 'beta' } }; const q = A.candidates(m, 'new_checkout', { affected: [u], healthy: [{ identifier: 'h', traits: {} }] }); const op = q.candidates[0].op; const reh = C.rehearse(new C.OfflineAdapter({ Production: m }, { production: ['Production'] }), { source: 'Production', op, cohort: q.cohort.rows, want: { enabled: false } }); const plan = C.makePlan({ model: m, environment: 'Production', op, rehearsal: reh, healthWaiver: 'test' }); const set = JSON.parse(readFileSync(sf)); set.writeThenTimeout = true; writeFileSync(sf, JSON.stringify(set)); const r = C.execute(ad, plan, yes(plan).token, { stateDir: dir }); assert.equal(r.status, 'WRITE_SUCCEEDED_VERIFIED', JSON.stringify(r)); assert.equal(r.reconciled_after_error, true); assert.equal(g.evaluate('new_checkout', 'u').enabled, false); } finally { if (prev.s === undefined) delete process.env.FAKE_FLAGSMITH_STATE; else process.env.FAKE_FLAGSMITH_STATE = prev.s; }
  assert.equal(verifyChain(load(L)).ok, true); assert.ok(existsSync(join(dir, 'plans'))); assert.ok(!readFileSync(L, 'utf8').includes('ser.FAKE'));
});
