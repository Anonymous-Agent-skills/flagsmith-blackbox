// P0: emergency containment goes through the same snapshot, policy, approval, execution, verification and rollback as a planned change.
// Real processes against the CLI test double, with fault injection. The person who approves is the labelled stand-in in fixtures/.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as bb from '../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import * as C from '../skills/flagsmith-blackbox/scripts/engine/change.mjs';
import * as M from '../skills/flagsmith-blackbox/scripts/engine/model.mjs';
import { buildSystem } from '../skills/flagsmith-blackbox/scripts/engine/workflow.mjs';
import { enroll } from '../skills/flagsmith-blackbox/scripts/ops.mjs';
import { approveTest, enrollTest, withApproval } from './fixtures/test-approver.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)); const S = join(ROOT, 'skills/flagsmith-blackbox/scripts');
const HEALTH = `node "${join(ROOT, 'tests/fixtures/fake-health.mjs')}"`;
const IDENT = (who) => [{ type: 'ALL', rules: [], conditions: [{ operator: 'EQUAL', property_: '$.identity.identifier', value: who }] }];
function world(o = {}, extraEnv = {}) {
  const d = mkdtempSync(join(tmpdir(), 'ct-')); const sf = join(d, 's.json'); const st = () => JSON.parse(readFileSync(sf)); const set = (f) => { const s = st(); f(s); writeFileSync(sf, JSON.stringify(s)); };
  writeFileSync(sf, JSON.stringify({ loggedIn: true, culprit: 'f', flags: { f: { enabled: true }, g: { enabled: true }, other: { enabled: true } }, overrides: {}, segments: [], members: {}, audit: [], ...o }));
  const env = { ...process.env, FLAGSMITH_BIN: join(ROOT, 'tests/fixtures/fake-flagsmith.mjs'), FAKE_FLAGSMITH_STATE: sf, BLACKBOX_FILE: join(d, 'l.jsonl'), ...extraEnv }; delete env.BLACKBOX_APPROVAL_KEY;
  const go = (...x) => { const r = spawnSync(process.execPath, [join(S, 'blackbox.mjs'), ...x], { env, encoding: 'utf8' }); let j = null; try { j = JSON.parse(r.stdout.trim().split('\n').pop()); } catch { /* text */ } return { code: r.status, out: r.stdout + r.stderr, j }; };
  const L = env.BLACKBOX_FILE; go('open', '--case', 'I', '--title', 't'); enrollTest(d);
  const ask = (...x) => go('contain', '--case', 'I', '--identity', 'u', '--retries', '0', '--interval-ms', '5', ...(x.includes('--flag') ? [] : ['--flag', 'f']), ...(x.some((y) => /^--(waive-)?health$/.test(y)) ? [] : ['--waive-health', 'x']), ...x);
  const flags = () => Object.entries(st().flags).map(([k, v]) => k + Number(v.enabled)).join();
  return { d, env, go, st, set, L, ask, flags, con: (...x) => withApproval(L, () => ask(...x)), plan: (id) => C.loadPlan(join(d, 'plans'), id), entries: () => bb.load(L), approve: (id, over) => approveTest(L, id, over) };
}
const ON = 'f1,g1,other1';

test('P0 no bypass: without any environment variable, nothing changes before a person approves exactly this step', () => {
  for (const flag of ['f', 'f,g']) for (const legacy of [[], ['--yes']]) for (const v of [undefined, '0', '1', 'false']) {
    const w = world({}, v === undefined ? {} : { BLACKBOX_REQUIRE_APPROVAL: v }); if (v === undefined) delete w.env.BLACKBOX_REQUIRE_APPROVAL; const r = w.ask('--flag', flag, ...legacy);
    assert.equal(w.flags(), ON, `${flag} ${legacy} ${v}`); if (v === '1') { assert.equal(r.code, 1); assert.match(r.out, /planned changes only/); continue; }
    assert.equal(r.code, 8, r.out); assert.equal(r.j.outcome, 'APPROVAL_REQUIRED'); assert.ok(r.j.plan_id && r.j.snapshot_id && r.j.commands.length && r.j.rollback.length && r.j.risk.level); assert.equal(r.j.required_authorization, 'AUTHENTICATED_PERSON');
    assert.ok(!w.entries().some((e) => ['SNAPSHOT', 'CONTAIN', 'PROVE'].includes(e.phase)), 'no claim before an approval');
  }
});

test('P0 one safety path: containment uses the shared executor, policy and rollback, and has none of its own', () => {
  const src = readFileSync(join(S, 'engine/containment.mjs'), 'utf8'); assert.ok(!/g\.write\(|'disable'|'enable'|compileOp/.test(src), 'containment never writes by itself'); for (const x of ['C.policy(', 'executeTracked(', 'C.rollback(', 'M.captureSnapshot(', 'C.rehearse(']) assert.ok(src.includes(x), x);
  const front = readFileSync(join(S, 'blackbox.mjs'), 'utf8'); assert.ok(!/'disable'|flag', 'update'/.test(front), 'the front door has no write of its own');
  const w = world(); const r = w.con(); assert.equal(r.code, 0, r.out); assert.equal(w.flags(), 'f0,g1,other1');
  const types = w.entries().map((e) => e.type).filter(Boolean); for (const t of ['APPROVAL_REQUESTED', 'APPROVAL_GRANTED', 'SNAPSHOT_CAPTURED', 'APPLY_STARTED', 'APPLY_RESULT', 'IDENTITY_VERIFIED']) assert.ok(types.includes(t), t);
  const order = w.entries(); const at = (f) => order.findIndex(f); assert.ok(at((e) => e.type === 'APPROVAL_GRANTED') < at((e) => e.phase === 'SNAPSHOT') && at((e) => e.phase === 'SNAPSHOT') < at((e) => e.type === 'APPLY_STARTED') && at((e) => e.type === 'APPLY_STARTED') < at((e) => e.phase === 'CONTAIN'), 'approval, snapshot, write, in that order');
  const c = order.find((e) => e.phase === 'CONTAIN').data; assert.equal(c.consent_kind, 'ED25519'); assert.equal(c.approver, 'TEST_APPROVER'); const snap = order.find((e) => e.phase === 'SNAPSHOT').data; assert.equal(snap.coverage.scope, 'FULL_CONFIGURATION'); assert.equal(snap.coverage.complete, true); assert.ok(snap.coverage.unsupported.length >= 4, 'what is not covered is listed'); assert.ok(bb.verifyChain(order).ok);
  assert.equal(r.j.rollback_command, `ops.mjs rollback --plan ${r.j.rollback_plan_id} --case I`); const rb = spawnSync(process.execPath, [join(S, 'ops.mjs'), 'rollback', '--plan', r.j.rollback_plan_id, '--case', 'I'], { env: w.env, encoding: 'utf8' }); assert.equal(JSON.parse(rb.stdout).status, 'ROLLBACK_SUCCEEDED_VERIFIED', rb.stdout); assert.equal(w.flags(), ON, 'the printed rollback really works');
});

test('P0 approval is exact: missing, unsigned, expired, replayed, altered, other environment, other request', () => {
  const setup = () => { const w = world(); const r = w.ask(); return { w, id: r.j.plan_id, f: join(w.d, 'plans', `${r.j.plan_id}.json`) }; }; const blocked = (w, id, why, ...x) => { const r = w.ask('--plan', id, ...x); assert.equal(r.code, 9, r.out); assert.match(r.out, why); assert.match(r.out, /Nothing was changed/); assert.equal(w.flags(), ON); };
  { const { w, id } = setup(); assert.equal(w.ask('--plan', id).code, 8, 'asked again, never assumed'); assert.equal(w.flags(), ON); }
  { const { w, id, f } = setup(); const { plan } = w.plan(id); const weak = C.approve(plan, { approver: 'x', interactive: true, answers: { environment: plan.environment, operation: plan.operation, hash: plan.plan_hash.slice(0, 12) } }).token; assert.equal(weak.kind, 'INTEGRITY_TOKEN_ONLY'); writeFileSync(f, JSON.stringify({ plan, token: weak })); blocked(w, id, /authenticated approval/); }
  { const { w, id } = setup(); assert.equal(w.approve(id, { interactive: false }).granted, false, 'not a person at a terminal'); assert.equal(w.approve(id, { signer: (b) => edSign(null, Buffer.from(b), generateKeyPairSync('ed25519').privateKey).toString('base64') }).granted, false, 'forged signature'); assert.equal(w.ask('--plan', id).code, 8); assert.equal(w.flags(), ON); }
  { const { w, id } = setup(); w.approve(id); const { plan, token } = w.plan(id); assert.match(C.checkApproval(plan, token, { approvers: bb.loadApprovers(w.d), live: true, now: Date.parse(plan.expires_at) + 1 }), /expired/); const old = { ...plan, expires_at: new Date(Date.now() - 1000).toISOString() }; old.plan_hash = C.planHash(old); writeFileSync(join(w.d, 'plans', `${id}.json`), JSON.stringify({ plan: old, token })); blocked(w, id, /different plan|expired/); }
  for (const change of [(p) => { p.op.feature = 'g'; }, (p) => { p.op.segment = 7; }, (p) => { p.environment = 'Staging'; }, (p) => { p.binding.environment.name = 'Staging'; }, (p) => { p.snapshot.snapshot_id = 'SNAP-0000000000000000'; }, (p) => { p.rollback_plan.op.enabled = false; }, (p) => { p.verification_plan.health = 'node --version'; }, (p) => { p.required_authorization = 'INTERACTIVE_PERSON'; }, (p) => { p.gaps_accepted = []; }]) for (const rehash of [false, true]) {
    const { w, id, f } = setup(); w.approve(id); const { plan, token } = w.plan(id); change(plan); if (rehash) plan.plan_hash = C.planHash(plan); writeFileSync(f, JSON.stringify({ plan, token })); const r = w.ask('--plan', id, '--waive-health', 'x'); assert.ok([1, 9].includes(r.code), `${change} ${r.out}`); assert.equal(w.flags(), ON, String(change));
  }
  { const { w, id } = setup(); w.approve(id); for (const [x, why] of [[['--flag', 'g'], /different flag/], [['--identity', 'eve'], /different identity/], [['--segment', '7'], /different scope/], [['--health', 'node --version'], /different health/]]) blocked(w, id, why, ...x); }
  { const { w, id } = setup(); w.approve(id); w.set((s) => { s.envName = 'Staging'; }); blocked(w, id, /Staging|WRONG_ENVIRONMENT/); }
  { const { w, id } = setup(); w.approve(id); assert.equal(w.ask('--plan', id).code, 0); w.set((s) => { s.flags.f.enabled = true; }); const again = w.ask('--plan', id); assert.notEqual(again.code, 0); assert.equal(w.flags(), ON, 'one use'); assert.notEqual(w.ask().code, 0, 'an approval already used is not found again'); assert.equal(w.flags(), ON); }
});

test('P0 enrolment: passphrase-protected keys, malformed and pinned lists, nobody enrolled means no live production change', () => {
  const base = mkdtempSync(join(tmpdir(), 'ct-')); const kf = join(base, 'k.pem'); assert.throws(() => enroll(base, 'ana', 'short', kf), /12 characters/); const en = enroll(base, 'ana', 'a long passphrase', kf); assert.match(readFileSync(kf, 'utf8'), /ENCRYPTED PRIVATE KEY/); assert.throws(() => enroll(base, 'ana', 'a long passphrase', join(base, 'k2.pem')), /already enrolled/);
  process.env.BLACKBOX_APPROVERS_SHA256 = en.pin; try { assert.equal(bb.loadApprovers(base).length, 1); writeFileSync(join(base, 'approvers.json'), readFileSync(join(base, 'approvers.json'), 'utf8').replace('ana', 'eve')); assert.throws(() => bb.loadApprovers(base), /does not match/); } finally { delete process.env.BLACKBOX_APPROVERS_SHA256; }
  const w = world(); writeFileSync(join(w.d, 'approvers.json'), '{"approvers":[]}'); assert.match(w.ask().out, /malformed/, 'never read as nobody enrolled'); assert.equal(w.flags(), ON);
  const n = world(); (readdirSync(n.d).includes('approvers.json')) && spawnSync(process.execPath, ['-e', `require('fs').rmSync(${JSON.stringify(join(n.d, 'approvers.json'))})`]); const r = n.ask(); assert.equal(r.code, 8); assert.match(r.j.needs, /no approver is enrolled/); const { plan } = n.plan(r.j.plan_id); writeFileSync(join(n.d, 'plans', `${r.j.plan_id}.json`), JSON.stringify({ plan, token: C.approve(plan, { approver: 'x', interactive: true, answers: { environment: plan.environment, operation: plan.operation, hash: plan.plan_hash.slice(0, 12) } }).token })); assert.equal(n.ask('--plan', r.j.plan_id).code, 9); assert.equal(n.flags(), ON);
  for (const a of [['approver', 'enroll', '--name', 'x'], ['incident', 'consent', '--case', 'I', '--flag', 'f', '--identity', 'u', '--approver', 'ana']]) assert.equal(JSON.parse(spawnSync(process.execPath, [join(S, 'ops.mjs'), ...a], { env: n.env, encoding: 'utf8' }).stdout).status, 'REFUSED', 'not at a terminal');
  const s = world({ envName: 'staging' }); const q = s.ask(); assert.equal(q.j.required_authorization, 'INTERACTIVE_PERSON', 'outside production a person at a terminal is enough');
});

test('P0 policy applies to emergencies: local rules, running experiment, unknown experiment state, incomplete snapshot', () => {
  const p = world(); writeFileSync(join(p.d, 'policy.json'), JSON.stringify([{ id: 'never-touch-f', when: { flag_match: '^f$', action: 'CHANGE' }, deny: true }])); const r = p.ask(); assert.equal(r.code, 9); assert.ok(r.j.blocks.includes('POLICY:never-touch-f')); assert.equal(p.ask('--flag', 'f,g').code, 9, 'a set is checked flag by flag'); assert.equal(p.flags(), ON);
  const u = world({ version: null }); const q = u.ask(); assert.equal(q.code, 9); assert.ok(q.j.blocks.includes('EXPERIMENT_STATE_UNKNOWN')); const w = u.con('--experiment-waiver', 'not enabled on this plan'); assert.equal(w.code, 0, w.out); assert.equal(u.plan(w.first.j.plan_id).plan.experiment_waiver, 'not enabled on this plan');
  const s = buildSystem('payment', { seed: 1 }); const op = { type: 'SET_ENABLED', feature: s.culprit, enabled: false }; const doc = structuredClone(s.doc); delete doc.identity_overrides; const m = M.normalize(doc, { experiments: [] }); assert.ok(C.policy(C.makePlan({ model: m, environment: 'Production', op, kind: 'EMERGENCY_CONTAINMENT', verification: { health: 'x' } }), m).includes('SNAPSHOT_INCOMPLETE'), 'same gate whatever the kind');
  const ex = { ...s.model, experiments: [{ feature: s.culprit, status: 'running' }] }; assert.ok(C.policy(C.makePlan({ model: ex, environment: 'Production', op, kind: 'EMERGENCY_CONTAINMENT', verification: { health: 'x' }, experimentWaiver: 'x' }), ex).includes('RUNNING_EXPERIMENT_AFFECTED'));
});

test('P0 identity overrides and segments: found before anything changes, explained, smallest fix proposed, separately approved, bystanders checked', () => {
  const w = world({ overrides: { u: { f: true } } }); const r = w.ask(); assert.equal(r.code, 3, r.out); assert.equal(r.j.outcome, 'NOT_CONTAINED'); assert.equal(w.flags(), ON); assert.equal(r.j.overrides.identity.enabled, true); assert.equal(r.j.proposal.operation, 'SET_IDENTITY_OVERRIDE'); assert.match(r.j.proposal.next, /--scope identity.*its own approval/); assert.ok(!w.entries().some((e) => e.phase === 'CONTAIN'));
  const fix = w.con('--scope', 'identity'); assert.equal(fix.code, 0, fix.out); assert.equal(w.st().overrides.u.f, false); assert.equal(w.flags(), ON, 'the default of everybody else is untouched'); assert.ok(!readFileSync(w.L, 'utf8').includes('"u"'), 'no raw identity in the ledger');
  const s = world({ segments: [{ id: 7, name: 'beta', rules: IDENT('u'), overrides: { f: { enabled: true, priority: 0 } } }], members: { u: [7] } }); const q = s.ask(); assert.equal(q.code, 3, q.out); assert.equal(q.j.overrides.identity, 'none'); assert.deepEqual(q.j.proposal.segment, 7); const ok = s.con('--segment', '7'); assert.equal(ok.code, 0, ok.out); assert.equal(s.st().segments[0].overrides.f.enabled, false); assert.equal(s.flags(), ON);
  const h = world({ segments: [{ id: 7, name: 'beta', rules: IDENT('u'), overrides: { f: { enabled: true, priority: 0 } } }], members: { u: [7] } }); const wide = h.ask('--healthy', 'u2', '--flag', 'f'); assert.equal(wide.code, 3, wide.out);
  const b = world(); const harm = b.ask('--healthy', 'someone-healthy'); assert.equal(harm.code, 9, harm.out); assert.match(harm.out, /rehearsal shows harm/); assert.equal(b.flags(), ON, 'a default change that a known healthy user would feel is refused');
  // The configuration does not say so (rules unknown to the twin), only the real evaluation does: found after the write, restored, never claimed.
  const l = world({ segments: [{ id: 7, name: 'beta', rules: [{ type: 'ALL', rules: [], conditions: [{ operator: 'EQUAL', property_: 'plan', value: 'never' }] }], overrides: { f: { enabled: true, priority: 0 } } }], members: { u: [7] } }); const z = l.con(); assert.equal(z.j.outcome, 'NOT_CONTAINED', z.out); assert.equal(l.flags(), ON); assert.ok(!l.entries().some((e) => e.data.kind === 'flag' && e.data.verified)); assert.equal(l.entries().filter((e) => e.data.kind === 'rollback').length, 1);
});

test('P0 other people must not change: an unexpected side effect is noticed and everything is restored', () => {
  const w = world({ onDisable: {} }); const id = w.ask().j.plan_id; w.approve(id); w.set((s) => { s.onDisable = { other: false }; }); const r = w.ask('--plan', id); assert.notEqual(r.code, 0); assert.ok(['ROLLBACK_FAILED', 'WRITE_NOT_APPLIED', 'COHORT_HARMED_RESTORED'].includes(r.j.outcome), r.out); assert.equal(w.st().flags.f.enabled, true, 'our own change is undone'); assert.ok(!w.entries().some((e) => e.data.kind === 'health' && e.data.verified));
  const lie = world({}); const p = lie.ask().j.plan_id; lie.approve(p); lie.set((s) => { s.die = "a[0]==='eval'&&a[1].startsWith('-')&&!st.flags.f.enabled?'503':''"; }); const q = lie.ask('--plan', p); assert.equal(q.j.outcome, 'EVALUATION_INCONCLUSIVE', q.out); assert.equal(lie.flags(), ON);
});

test('P0 failures are told truthfully: refused, partial, ambiguous and dishonest writes, unreadable state, unhealthy app', () => {
  const dies = (o, die, ...x) => { const w = world(o); const r0 = w.ask(...x); assert.equal(r0.code, 8, r0.out); w.approve(r0.j.plan_id); w.set((s) => { s.die = die; }); return { w, r: w.ask('--plan', r0.j.plan_id, ...x) }; };
  { const { w, r } = dies({}, "a[1]==='disable'?'connection reset':''"); assert.equal(r.j.outcome, 'WRITE_NOT_APPLIED', r.out); assert.match(r.out, /nothing was changed/i); assert.equal(w.flags(), ON); assert.ok(!w.entries().some((e) => e.phase === 'CONTAIN' && e.data.completed)); }
  { const { w, r } = dies({}, "a[1]==='disable'&&a[2]==='g'?'connection reset':''", '--flag', 'f,g'); assert.equal(r.j.outcome, 'SET_NOT_APPLIED', r.out); assert.deepEqual(r.j.per_feature, { f: 'CHANGED', g: 'ORIGINAL' }, 'partial execution is represented as it was'); assert.equal(w.flags(), ON, 'the part that was written is undone'); w.set((y) => { delete y.die; }); assert.equal(w.con('--flag', 'f,g').code, 0, 'a refusal does not block the next attempt'); }
  { const w = world({ writeThenTimeout: true }); const r = w.con(); assert.equal(r.code, 0, `the error is reconciled by reading again: ${r.out}`); assert.equal(w.flags(), 'f0,g1,other1'); assert.equal(w.entries().find((e) => e.type === 'APPLY_RESULT').data.reconciled_after_error, true); }
  { const w = world({ lie: ['disable'] }); const r = w.con(); assert.notEqual(r.code, 0); assert.ok(!/CONTAINED/.test(r.j.outcome.replace('NOT_CONTAINED', '')), r.out); assert.equal(w.flags(), ON); }
  { const w = world({ lie: ['enable'], culprit: 'g' }); const r = w.con('--health', HEALTH); assert.equal(r.j.outcome, 'ROLLBACK_FAILED', r.out); assert.equal(r.code, 5); assert.match(r.j.reason, /BY HAND NOW: flagsmith flag enable f --yes/); assert.equal(w.go('status', '--case', 'I').j.open, true); }
  for (const flag of ['f', 'f,g']) { const { w, r } = dies({}, "a[0]==='eval'&&!st.flags.f.enabled?'503':''", '--flag', flag); assert.equal(r.j.outcome, 'EVALUATION_INCONCLUSIVE', r.out); assert.equal(w.flags(), ON, 'a CLI that dies after the write never leaves the flag off silently'); assert.ok(!w.entries().some((e) => e.data.kind === 'flag' && e.data.verified)); }
  { const { w, r } = dies({}, "a[0]==='environment'&&!st.flags.f.enabled?'503':''"); assert.equal(r.j.outcome, 'ROLLBACK_FAILED', r.out); assert.match(r.j.reason, /BY HAND NOW/); assert.ok(w.go('status', '--case', 'I').j.unresolved, 'and it stays visible'); }
  { const w = world({ culprit: 'g' }); const r = w.con('--health', HEALTH); assert.equal(r.code, 4); assert.equal(r.j.outcome, 'REFUTED_RESTORED'); assert.equal(w.flags(), ON); assert.equal(w.con('--flag', 'g', '--health', HEALTH).code, 0, 'the next attempt takes its own plan and approval'); }
  { const w = world(); const r0 = w.ask(); w.approve(r0.j.plan_id); w.set((s) => { s.loggedIn = false; }); const r = w.ask('--plan', r0.j.plan_id); assert.notEqual(r.code, 0); assert.match(r.out, /Nothing was changed/); assert.equal(w.flags(), ON); }
});

test('P0 concurrent changes: drift before the write is refused, a later change is never overwritten by a restore', () => {
  const a = world(); const id = a.ask().j.plan_id; a.approve(id); a.set((s) => { s.flags.f.feature_state_value = 'hotfix'; }); const r = a.ask('--plan', id); assert.equal(r.code, 9, r.out); assert.match(r.out, /STATE_DRIFT|SNAPSHOT_STATE_MISMATCH/); assert.equal(a.st().flags.f.enabled, true);
  const b = world({ culprit: 'g' }); const p = b.ask('--health', HEALTH).j.plan_id; b.approve(p); b.set((s) => { s.die = "(a[0]==='eval'&&!st.flags.f.enabled&&st.flags.f.feature_state_value!=='hotfix'&&(st.flags.f.feature_state_value='hotfix'),'')"; }); const z = b.ask('--plan', p, '--health', HEALTH); assert.equal(z.j.outcome, 'ROLLBACK_FAILED', z.out); assert.equal(b.st().flags.f.feature_state_value, 'hotfix', 'somebody else\'s hotfix survives'); assert.ok(b.entries().some((e) => /CONFLICT/.test(e.note) && e.data.kind === 'rollback_failed'));
  const two = world(); const x = two.ask().j.plan_id; const y = two.ask('--flag', 'g').j.plan_id; two.approve(x); two.approve(y); assert.equal(two.ask('--plan', x).code, 0); const second = two.ask('--plan', y, '--flag', 'g'); assert.notEqual(second.code, 0); assert.equal(two.flags(), 'f0,g1,other1', 'the second plan was made for a state that no longer exists');
});

test('P0 snapshots: one canonical format, integrity checked, unsupported parts listed, identities hashed, damage blocks a restore', () => {
  const s = buildSystem('authentication', { seed: 2 }); const snap = M.captureSnapshot(s.model, [s.culprit]); assert.ok(M.snapshotIntact(snap) && snap.complete); assert.ok(!JSON.stringify(snap).includes('synthetic-user')); assert.ok(snap.unsupported.some((x) => /trait/.test(x)) && snap.unsupported.some((x) => /change request/.test(x))); for (const f of [(x) => { x.features[s.culprit].state.enabled.value = true; }, (x) => { x.environment.name = 'Other'; }, (x) => { x.complete = false; }, (x) => { x.unsupported = []; }]) { const y = structuredClone(snap); f(y); assert.equal(M.snapshotIntact(y), false); } assert.equal(M.snapshotIntact(null), false);
  for (const k of ['EMERGENCY_CONTAINMENT', 'CHANGE']) assert.equal(C.makePlan({ model: s.model, environment: 'Production', op: { type: 'SET_ENABLED', feature: s.culprit, enabled: true }, kind: k }).snapshot.schema, 'ConfigurationSnapshot/1', 'planned and emergency changes save the same thing');
  const op = { type: 'SET_VALUE', feature: s.culprit, value: 'z' }; const p = C.makePlan({ model: s.model, environment: 'Production', op }); const ad = new C.OfflineAdapter({ Production: M.applyOp(s.model, op) }); const bad = structuredClone(p); bad.snapshot.features[s.culprit].state.value = { state: 'VALUE', value: 'x' }; assert.match(C.rollback(ad, bad, { stateDir: mkdtempSync(join(tmpdir(), 'ct-')) }).reason, /SNAPSHOT_CORRUPT/); assert.equal(ad.writes, 0); assert.ok(C.policy(bad, s.model).includes('SNAPSHOT_CORRUPT'));
});

test('P0 composite operations: exact inverse, partial writes reported and undone part by part, never two changes to one flag', () => {
  const s = buildSystem('payment', { seed: 3 }); const op = { type: 'ALL_OF', feature: s.culprit, ops: [{ type: 'SET_ENABLED', feature: s.culprit, enabled: false }, { type: 'SET_ENABLED', feature: s.herring, enabled: false }] }; const inv = M.inverseOp(s.model, op); assert.equal(M.fingerprint(M.applyOp(M.applyOp(s.model, op), inv)), M.fingerprint(s.model)); for (const bad of [{ ...op, ops: [op.ops[0]] }, { ...op, ops: [op.ops[0], op.ops[0]] }, { ...op, ops: [op, op.ops[1]] }]) assert.throws(() => M.applyOp(s.model, bad));
  const d = mkdtempSync(join(tmpdir(), 'ct-')); const reh = { id: 'R', decision: 'PASSED', mode: 'OFFLINE_SIMULATED', op_hash: bb.sha(bb.canon(op)), source_fingerprint: M.fingerprint(s.model), affected: 'PASSED', healthy: 'PASSED', uncovered: [], rollback: 'PASSED' }; const p = C.makePlan({ model: s.model, environment: 'Production', op, rehearsal: reh, verification: { health: 'x' } }); const t = C.approve(p, { approver: 'a', interactive: true, answers: { environment: 'Production', operation: 'ALL_OF', hash: p.plan_hash.slice(0, 12) } }).token; assert.equal(p.commands.length, 2);
  const ad = new C.OfflineAdapter({ Production: s.model }, { faults: ['partialWrite'] }); const r = C.execute(ad, p, t, { stateDir: d }); assert.equal(r.status, 'WRITE_OUTCOME_UNKNOWN', JSON.stringify(r)); assert.deepEqual(r.completed, [s.culprit]); assert.equal(r.failed, s.herring); assert.deepEqual(r.per_feature, { [s.culprit]: 'CHANGED', [s.herring]: 'ORIGINAL' }); assert.equal(C.rollback(ad, p, { stateDir: d, token: t }).status, 'ROLLBACK_SUCCEEDED_VERIFIED'); assert.equal(M.fingerprint(ad.readState('Production')), M.fingerprint(s.model));
});

test('P0 evaluation lag and hidden flags: waited for, proven, never assumed', () => {
  const lag = (n, ...x) => { const w = world(); const id = w.ask(...x).j.plan_id; w.approve(id); w.set((s) => { s.die = "(a[1]==='disable'&&(st.evalLag=" + n + "),'')"; }); return w.ask('--plan', id, ...x); }; assert.equal(lag(3, '--retries', '5').code, 0); assert.equal(lag(3).code, 3, 'no patience');
  for (const flag of ['f', 'f,g']) { const w = world({ hideDisabled: true }); const r = w.con('--flag', flag); assert.equal(r.code, 0, r.out); assert.ok(w.entries().some((e) => e.data.evaluation === 'NOT_SERVED')); }
});

test('P0 traits: they reach every evaluation, decide the rehearsal, and their values stay out of the ledger', () => {
  const seg = [{ id: 7, name: 'beta', rules: [{ type: 'ALL', rules: [], conditions: [{ operator: 'EQUAL', property_: 'plan', value: 'secretplan' }] }], overrides: { f: { enabled: true, priority: 0 } } }]; const w = world({ segments: seg, members: { u: [7] } }); const r = w.ask('--traits', '{"plan":"secretplan"}'); assert.equal(r.code, 3, r.out); const ok = w.con('--segment', '7', '--traits', '{"plan":"secretplan"}'); assert.equal(ok.code, 0, ok.out); assert.ok(!w.entries().some((e) => /secretplan/.test(e.cmd ?? '') || (e.phase === 'PROVE' && /secretplan/.test(JSON.stringify(e.data)))));
});

test('P0 undecidable people: refused unless a person accepts exactly that, and a waiver never covers shown harm', () => {
  const seg = [{ id: 7, name: 'x', rules: [{ type: 'ALL', rules: [], conditions: [{ operator: 'REGEX', property_: 'plan', value: '^b' }] }], overrides: { f: { enabled: true, priority: 0 } } }]; const w = world({ segments: seg }); const r = w.ask('--traits', '{"plan":"abc"}'); assert.equal(r.code, 6, r.out); assert.match(r.out, /waive-rehearsal/); const q = w.ask('--traits', '{"plan":"abc"}', '--waive-rehearsal', 'regex rule, checked by hand'); assert.equal(q.code, 8, q.out); assert.equal(w.plan(q.j.plan_id).plan.rehearsal_waiver, 'regex rule, checked by hand'); w.approve(q.j.plan_id); assert.equal(w.ask('--traits', '{"plan":"abc"}', '--waive-rehearsal', 'regex rule, checked by hand', '--plan', q.j.plan_id).code, 0);
  const h = world(); assert.equal(h.ask('--healthy', 'h', '--waive-rehearsal', 'trust me').code, 9); assert.equal(h.flags(), ON); const o = world({ overrides: { u: { f: true } } }); assert.equal(o.ask('--waive-rehearsal', 'trust me').code, 3);
});

test('P0 arguments are refused before anything happens', () => {
  for (const [x, why] of [[['--rollback-cmd', 'rm x'], /no longer accepted/], [['--flag', 'f,f'], /different flags/], [['--flag', 'nope'], /no flag nope/], [['--segment', '99'], /no override for segment/], [['--scope', 'identity'], /no override for this user/], [['--scope', 'world'], /--scope must be/], [['--flag', 'f,g', '--segment', '7'], /environment default only/]]) { const w = world(); const r = w.ask(...x); assert.notEqual(r.code, 0); assert.match(r.out, why); assert.match(r.out, /Nothing was changed/); assert.equal(w.flags(), ON); }
  const w = world(); assert.match(w.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u').out, /decide the recovery check first/); assert.match(world({ flags: { f: { enabled: false }, g: { enabled: true } } }).ask().out, /already disabled/);
});

test('P0 recovery after interruption: killing contain at any point leaves the flag proven, or visibly unresolved and recoverable', async () => {
  const tally = { off: 0, recovered: 0 };
  for (let i = 0; i < 16; i++) {
    const flag = i % 2 ? 'f,g' : 'f'; const w = world(); const args = ['--flag', flag, '--health', HEALTH]; const id = w.ask(...args).j.plan_id; w.approve(id); const base = w.entries().length; w.set((s) => { s.die = "(Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,a[0]==='eval'?120:20),'')"; });
    const p = spawn(process.execPath, [join(S, 'blackbox.mjs'), 'contain', '--case', 'I', '--plan', id, '--retries', '0'], { env: w.env, stdio: 'ignore' });
    const stop = base + 1 + (i % 8); for (let t = 0; t < 1200 && p.exitCode === null; t++) { let n = 0; try { n = readFileSync(w.L, 'utf8').split('\n').filter(Boolean).length; } catch { /* not yet */ } if (n >= stop) break; await new Promise((r) => setTimeout(r, 5)); }
    p.kill('SIGKILL'); await new Promise((r) => setTimeout(r, 400)); w.set((s) => { delete s.die; }); try { bb.load(w.L); } catch (e) { assert.match(e.message, /INCOMPLETE/); bb.repair(w.L); }
    const es = w.entries(); assert.ok(bb.verifyChain(es).ok); const off = w.flags() !== ON; if (!off || es.some((e) => e.data.kind === 'health' && e.data.verified)) continue; tally.off++;
    assert.ok(w.go('status', '--case', 'I').j.unresolved, es.map((e) => e.type ?? e.phase).join(' ')); const again = w.ask('--flag', flag === 'f' ? 'g' : 'other'); assert.notEqual(again.code, 0); assert.match(again.out, /recover --case I/);
    const r = w.go('recover', '--case', 'I'); assert.equal(r.j.outcome, 'RECOVERED', r.out); assert.equal(w.flags(), ON); assert.equal(w.go('status', '--case', 'I').j.unresolved, undefined); assert.equal(w.con('--flag', 'f').code, 0, 'a new attempt is possible'); tally.recovered++;
  }
  assert.ok(tally.off > 0 && tally.recovered === tally.off, JSON.stringify(tally));
});

test('P0 recover never guesses and never writes without an approval that covers the restore', () => {
  const w = world(); assert.equal(w.go('recover', '--case', 'I').j.outcome, 'NOTHING_TO_RECOVER'); bb.addEntry(w.L, { case: 'I', phase: 'SNAPSHOT', note: 's', data: { state: { enabled: true }, rollback_cmd: 'custom' } }); assert.equal(w.go('recover', '--case', 'I').j.outcome, 'MANUAL_RECOVERY_REQUIRED');
  const legacy = (o, state) => { const v = world(o); bb.addEntry(v.L, { case: 'I', phase: 'SNAPSHOT', note: 's', data: { state, restore: { flag: 'f', segment: null }, rollback_cmd: 'flagsmith flag enable f' } }); return v; };
  const l = legacy({ flags: { f: { enabled: false }, g: { enabled: true }, other: { enabled: true } } }, { feature: 'f', enabled: true, value: null }); const a = l.go('recover', '--case', 'I', '--yes'); assert.equal(a.j.outcome, 'APPROVAL_REQUIRED', 'an old --yes is not an approval'); assert.equal(l.st().flags.f.enabled, false); assert.equal(l.go('recover', '--case', 'I', '--plan', a.j.plan_id).code, 8); l.approve(a.j.plan_id); const done = l.go('recover', '--case', 'I', '--plan', a.j.plan_id); assert.equal(done.j.outcome, 'RECOVERED', done.out); assert.equal(l.st().flags.f.enabled, true);
  const changed = legacy({ flags: { f: { enabled: false, feature_state_value: 'new' }, g: { enabled: true } } }, { feature: 'f', enabled: true, value: 'old' }); assert.equal(changed.go('recover', '--case', 'I').j.outcome, 'ROLLBACK_FAILED', 'changed by someone else since'); const blind = legacy({ loggedIn: false }, { enabled: true }); assert.equal(blind.go('recover', '--case', 'I').j.outcome, 'STATE_UNKNOWN');
  // The original approval covers the restore only until it runs out; then the restore needs its own.
  const e = world(); const id = e.ask().j.plan_id; e.approve(id); const { plan, token } = e.plan(id); assert.equal(C.checkApproval(plan, token, { approvers: bb.loadApprovers(e.d), live: true, forRollback: true, now: Date.parse(plan.expires_at) + 1000 }), null); assert.match(C.checkApproval(plan, token, { approvers: bb.loadApprovers(e.d), live: true, forRollback: true, now: Date.parse(plan.rollback_plan.until) + 1 }), /expired/);
});

test('P0 an unwritable ledger stops the change before it is sent', () => {
  const s = buildSystem('payment', { seed: 4 }); const op = { type: 'SET_ENABLED', feature: s.culprit, enabled: false }; const reh = { id: 'R', decision: 'PASSED', mode: 'OFFLINE_SIMULATED', op_hash: bb.sha(bb.canon(op)), source_fingerprint: M.fingerprint(s.model), affected: 'PASSED', healthy: 'PASSED', uncovered: [], rollback: 'PASSED' }; const p = C.makePlan({ model: s.model, environment: 'Production', op, rehearsal: reh, verification: { health: 'x' } }); const t = C.approve(p, { approver: 'a', interactive: true, answers: { environment: 'Production', operation: op.type, hash: p.plan_hash.slice(0, 12) } }).token; const ad = new C.OfflineAdapter({ Production: s.model });
  assert.throws(() => C.execute(ad, p, t, { stateDir: mkdtempSync(join(tmpdir(), 'ct-')), record: (ty) => { if (ty === 'SNAPSHOT_CAPTURED') throw new Error('disk full'); } }), /disk full/); assert.equal(ad.writes, 0); assert.ok(existsSync(S));
});
