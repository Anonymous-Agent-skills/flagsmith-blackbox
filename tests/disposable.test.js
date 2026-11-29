// Disposable rehearsal: lifecycle, isolation, fidelity and failure injection against the CLI double. Real clones: scripts/verify-live.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as bb from '../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import * as C from '../skills/flagsmith-blackbox/scripts/engine/change.mjs';
import * as D from '../skills/flagsmith-blackbox/scripts/engine/disposable.mjs';
import { Gateway } from '../skills/flagsmith-blackbox/scripts/engine/gateway.mjs';
import { approveTest, enrollTest } from './fixtures/test-approver.mjs';

const BIN = join(fileURLToPath(new URL('..', import.meta.url)), 'tests/fixtures/fake-flagsmith.mjs');
const SEG = [{ id: 7, name: 'beta', rules: [{ type: 'ALL', rules: [], conditions: [{ operator: 'EQUAL', property_: '$.identity.identifier', value: 'u' }] }], overrides: { f: { enabled: true, priority: 0 } } }];
function world(o = {}, { allow = true, now } = {}) {
  const d = mkdtempSync(join(tmpdir(), 'dis-')); const sf = join(d, 's.json'); const set = (f) => { const s = JSON.parse(readFileSync(sf)); f(s); writeFileSync(sf, JSON.stringify(s)); }; const st = () => JSON.parse(readFileSync(sf));
  writeFileSync(sf, JSON.stringify({ loggedIn: true, flags: { f: { enabled: false }, g: { enabled: true } }, segments: SEG, members: { u: [7] }, overrides: {}, audit: [], ...o })); writeFileSync(join(d, 'config.json'), JSON.stringify({ rehearsal: { projects: allow ? [1] : [] } })); enrollTest(d);
  const env = { ...process.env, FAKE_FLAGSMITH_STATE: sf }; const g = new Gateway({ bin: BIN, retries: 0, run: (a, x = {}) => bb.defaultRun(a, { env: { ...(x.env ?? process.env), FAKE_FLAGSMITH_STATE: sf, ...(env.KEY ? { FLAGSMITH_ENVIRONMENT_KEY: env.KEY } : {}) } }) });
  const x = { base: d, g, approvers: bb.loadApprovers(d), flag: 'f', affected: [{ identifier: 'u', traits: {} }], healthy: [{ identifier: 'h', traits: {} }], settle: { tries: 1, ms: 1 }, ...(now ? { now } : {}) };
  const using = (fn) => { const old = process.env.BLACKBOX_CONFIG; process.env.BLACKBOX_CONFIG = join(d, 'config.json'); try { return fn(); } finally { if (old === undefined) delete process.env.BLACKBOX_CONFIG; else process.env.BLACKBOX_CONFIG = old; } };
  const L = join(d, 'l'); const ok = (id) => approveTest(L, id); return { d, st, set, x, env, using, ok, plan: () => using(() => D.planRehearsal(x)), run: (id) => using(() => D.runRehearsal(x, id)), clean: (id) => using(() => D.cleanup(x, id)), inv: () => using(() => D.inventory(x)), prod: () => JSON.stringify([st().flags, st().segments, st().overrides]) };
}

test('lifecycle: approved clone, verified, candidates compared, rolled back, deleted only with its own approval, verified gone', () => {
  const w = world(); const before = w.prod(); const p = w.plan(); assert.equal(p.required_authorization, 'AUTHENTICATED_PERSON'); assert.equal(Object.keys(w.st().envs ?? {}).length, 0, 'planning creates nothing'); assert.equal(w.run(p.plan_id).decision, 'REFUSED', 'no approval'); assert.equal(Object.keys(w.st().envs ?? {}).length, 0);
  w.ok(p.plan_id); const r = w.run(p.plan_id); assert.equal(r.error, null, JSON.stringify(r)); assert.match(r.decision, /^PASSED/); assert.equal(r.mode, 'LIVE_DISPOSABLE'); assert.equal(r.tool.kind, 'TEST_DOUBLE', 'a double is never reported as the official tool'); assert.equal(r.clone_fidelity.complete, true); assert.equal(r.clone_fidelity.verified, r.clone_fidelity.supported); assert.deepEqual(r.twin_agreement.disagreed, []); assert.equal(r.source_unchanged, true); assert.equal(r.rollback, 'PASSED');
  assert.ok(r.candidates.length >= 2); assert.equal(r.candidates[r.chosen].scope, 'SEGMENT', 'the narrow fix beats the wide one'); assert.ok(r.candidates.some((c) => !/^PASSED/.test(c.decision)), 'candidates that do not fix it are shown, not hidden'); assert.equal(w.prod(), before, 'the source was never written'); assert.equal(r.cleanup, 'AWAITING_APPROVAL');
  assert.equal(w.run(p.plan_id).decision, 'REFUSED', 'one use'); assert.equal(w.clean(r.cleanup_plan).status, 'REFUSED', 'deletion needs its own approval'); assert.equal(Object.keys(w.st().envs).length, 1); w.ok(r.cleanup_plan); assert.equal(w.clean(r.cleanup_plan).status, 'CLEANED_VERIFIED'); assert.equal(Object.keys(w.st().envs).length, 0); assert.equal(w.clean(r.cleanup_plan).status, 'REFUSED', 'one use'); assert.deepEqual(w.inv().mine.map((m) => m.status), ['CLEANED_VERIFIED']);
});

test('isolation: allowlist, ownership, identity, expiry, approval scope, and the environment key that would redirect evaluations', () => {
  assert.throws(() => world({}, { allow: false }).plan(), /rehearsal\.projects/);
  { const w = world(); const p = w.plan(); w.ok(p.plan_id); writeFileSync(join(w.d, 'config.json'), '{}'); assert.match(w.run(p.plan_id).error, /no longer allowlisted/); assert.equal(Object.keys(w.st().envs ?? {}).length, 0); }
  { const w = world(); const p = w.plan(); w.ok(p.plan_id); const f = join(w.d, 'plans', `${p.plan_id}.rehearsal.json`); writeFileSync(f, readFileSync(f, 'utf8').replace('"enabled":false', '"enabled":true')); assert.equal(w.run(p.plan_id).decision, 'REFUSED'); }
  { const w = world(); const p = w.plan(); w.ok(p.plan_id); w.env.KEY = 'ClientKeyProduction'; const before = w.prod(); const r = w.run(p.plan_id); assert.notEqual(r.decision, 'PASSED', 'evaluations that silently come from production are noticed'); assert.equal(w.prod(), before); }
  const w = world(); const reg = new D.Registry(join(w.d, 'rehearsals')); const ad = new D.DisposableAdapter(w.x.g, reg); for (const n of ['Production', 'rehearsal-zz', 'rehearsal-0123456789ab']) w.using(() => { assert.throws(() => ad.apply(n, { type: 'SET_ENABLED', feature: 'f', enabled: true }), n); assert.throws(() => ad.remove(n), n); });
  w.set((s) => { s.envs = { 'rehearsal-0123456789ab': { id: 9, api_key: 'ClientKey9other', flags: { f: { enabled: true } }, segments: [], overrides: {} } }; }); reg.put({ name: 'rehearsal-0123456789ab', project_id: 1, id: 8, key_sha256: 'x', source: { id: 1, name: 'Production' }, expires_at: new Date(Date.now() + 1e6).toISOString(), status: 'CREATED' }); w.using(() => { assert.throws(() => ad.remove('rehearsal-0123456789ab'), /not the environment that was created/); }); assert.ok(w.st().envs['rehearsal-0123456789ab'], 'a look-alike is not touched');
  reg.put({ name: 'rehearsal-0123456789ab', project_id: 1, id: 9, key_sha256: bb.sha('ClientKey9other'), source: { id: 1, name: 'Production' }, expires_at: new Date(Date.now() - 1000).toISOString(), status: 'CREATED' }); w.using(() => { assert.throws(() => ad.apply('rehearsal-0123456789ab', { type: 'SET_ENABLED', feature: 'f', enabled: false }), /expired/); assert.equal(ad.remove('rehearsal-0123456789ab'), true, 'an expired one can still be deleted'); });
  const u = world({ envs: { 'rehearsal-bbbbbbbbbbbb': { id: 5, api_key: 'ClientKey5b', flags: {}, segments: [], overrides: {} } } }); assert.deepEqual(u.inv().unowned, ['rehearsal-bbbbbbbbbbbb'], 'reported, never claimed');
});

test('fidelity: overrides are not cloned; those under test are rebuilt, the rest make the clone partial and never a full pass', () => {
  const w = world({ overrides: { u: { f: true }, stranger: { g: false } }, members: {}, segments: [] }); const p = w.plan(); w.ok(p.plan_id); const r = w.run(p.plan_id); assert.equal(r.error, null, JSON.stringify(r)); assert.equal(r.clone_fidelity.complete, false); assert.equal(r.clone_fidelity.only_identity_overrides_missing, true); assert.equal(r.clone_fidelity.differences.length, 1, 'only the stranger is missing'); assert.ok(r.clone_fidelity.score < 1); assert.notEqual(r.decision, 'PASSED'); assert.match(r.decision, /PASSED_WITH_COVERAGE_GAPS/); assert.ok(r.unsupported_assumptions.length); assert.equal(r.candidates[r.chosen].scope, 'IDENTITY'); assert.ok(!JSON.stringify(r).includes('"u"') && !JSON.stringify(r).includes('stranger'), 'no raw identities in the result');
});

test('failure injection: clone refused, partial clone, missing configuration, evaluation and rollback failures, cleanup failures, source changed', () => {
  const go = (o, between) => { const w = world(o); const p = w.plan(); w.ok(p.plan_id); if (between) w.set(between); return { w, r: w.run(p.plan_id) }; };
  { const { w, r } = go({}, (s) => { s.cloneFails = true; }); assert.equal(r.decision, 'REHEARSAL_FAILED'); assert.match(r.error, /AUTHORIZATION_ERROR|403/); assert.equal(r.created, false); assert.equal(w.inv().mine[0].status, 'NOT_CREATED'); assert.equal(r.cleanup, 'NOT_RUN'); }
  { const { w, r } = go({}, (s) => { s.partialClone = true; }); assert.equal(r.decision, 'REHEARSAL_FAILED'); assert.match(r.error, /PARTIAL_CLONE/); assert.equal(r.cleanup, 'AWAITING_APPROVAL', 'what was created is still cleaned up'); w.ok(r.cleanup_plan); assert.equal(w.clean(r.cleanup_plan).status, 'CLEANED_VERIFIED'); }
  { const { r } = go({}, (s) => { s.flags.g.enabled = false; }); assert.match(r.error, /STATE_DRIFT/); assert.equal(r.created, false); }
  { const { r } = go({}, (s) => { s.die = "a[0]==='eval'?'503':''"; }); assert.equal(r.decision, 'REHEARSAL_FAILED'); assert.match(r.error, /NETWORK_ERROR/); }
  { const { r } = go({}, (s) => { s.die = "(a[0]==='flag'&&a[1]==='update'&&a.includes('--enable')&&st.envs)?'503':''"; }); assert.equal(r.decision, 'REHEARSAL_FAILED', JSON.stringify(r)); assert.match(r.error, /rollback of candidate/); assert.notEqual(r.rollback, 'PASSED'); }
  { const w = world(); const p = w.plan(); w.ok(p.plan_id); w.set((s) => { s.die = "(a[0]==='environment'&&a[1]==='document'&&a[2]==='Production'&&(st.docs=(st.docs??0)+1)>1&&(st.flags.g.enabled=false),'')"; }); const r = w.run(p.plan_id); assert.equal(r.decision, 'STALE_SOURCE_CHANGED_DURING_REHEARSAL', JSON.stringify(r)); assert.equal(r.source_unchanged, false); }
  for (const [k, status] of [['deleteFails', 'CLEANUP_FAILED'], ['deleteLies', 'CLEANUP_FAILED']]) { const { w, r } = go({}); w.set((s) => { s[k] = true; }); w.ok(r.cleanup_plan); const c = w.clean(r.cleanup_plan); assert.equal(c.status, status, k); assert.equal(c.orphan, r.name, 'the orphan is named'); assert.equal(w.inv().mine[0].listed, true); }
  { const { w, r } = go({}); const f = join(w.d, 'plans', `${r.cleanup_plan}.json`); const j = JSON.parse(readFileSync(f)); j.plan.op.name = 'Production'; j.plan.plan_hash = C.planHash(j.plan); writeFileSync(f, JSON.stringify(j)); w.ok(r.cleanup_plan); assert.throws(() => { const c = w.clean(r.cleanup_plan); if (c.status === 'REFUSED') throw new Error('refused'); }); assert.ok(w.st().flags.f, 'production still there'); }
});
