// Cross-module workflows, known-defect regressions, security and concurrency. Offline doubles only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as bb from '../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import * as A from '../skills/flagsmith-blackbox/scripts/engine/analysis.mjs';
import * as C from '../skills/flagsmith-blackbox/scripts/engine/change.mjs';
import * as D from '../skills/flagsmith-blackbox/scripts/engine/debt.mjs';
import * as K from '../skills/flagsmith-blackbox/scripts/engine/core.mjs';
import * as M from '../skills/flagsmith-blackbox/scripts/engine/model.mjs';
import * as X from '../skills/flagsmith-blackbox/scripts/engine/experiment.mjs';
import { conf } from '../skills/flagsmith-blackbox/scripts/engine/config.mjs';
import { Gateway, compileOp } from '../skills/flagsmith-blackbox/scripts/engine/gateway.mjs';
import { buildSystem, caseEntities, executeTracked, runSystem, SYSTEMS } from '../skills/flagsmith-blackbox/scripts/engine/workflow.mjs';
import { enroll, exportPackage, giveConsent, verifyExport } from '../skills/flagsmith-blackbox/scripts/ops.mjs';
import { runScenario, SCENARIOS } from '../bench/benchmark.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)); const S = join(ROOT, 'skills/flagsmith-blackbox/scripts');
const tmp = () => mkdtempSync(join(tmpdir(), 'int-')); const OPS = join(S, 'ops.mjs');
const run = (args, env = {}) => { const r = spawnSync(process.execPath, [OPS, ...args], { encoding: 'utf8', env: { ...process.env, ...env } }); let j; try { j = JSON.parse(r.stdout); } catch { /* help text */ } return { code: r.status, j, out: r.stdout, err: r.stderr }; };

for (const id of SCENARIOS) test(`${id} passes end to end`, async () => { const r = await runScenario(id, 'UPGRADED'); assert.deepEqual(r.checks.filter((c) => !c.ok), []); assert.ok(r.checks.length >= 4); });

test('workflow 1: every simulated system goes incident -> diagnosis -> rehearsal -> approval -> execution -> verification -> postmortem', async () => {
  for (const s of Object.keys(SYSTEMS)) {
    const r = await runSystem(s, tmp()); assert.equal(r.state.case, 'CLOSED', `${s} ${JSON.stringify(r.steps)}`); assert.ok(r.recovered, s); assert.equal(C.orphans(r.adapter).length, 0);
    const w = r.workflow; const es = bb.load(w.ledger); assert.ok(bb.verifyChain(es).ok); for (const e of caseEntities(w.ledger, w.id)) assert.deepEqual(K.validate(e), []);
    const ref = es.find((e) => e.type === 'SUSPECT_RANKED').data.refs[0]; assert.equal(w.store.get(ref).schema, 'Suspect/1'); assert.match(bb.report(w.ledger, w.id), /Incident/); const out = join(w.dir, 'x'); exportPackage(w.ledger, join(w.dir, 'c'), w.id, out); assert.ok(verifyExport(out).ok); assert.ok(readdirSync(join(out, 'rehearsal-results')).length);
  }
  const no = await runSystem('checkout', tmp(), { human: (p) => ({ approver: 'agent', interactive: false, answers: {} }) }); assert.equal(no.recovered, false); assert.equal(no.adapter.writes, 2, 'only the rehearsal clone was written (apply + rollback)'); assert.equal(no.state.case, 'AWAITING_APPROVAL');
});

test('workflow 2: incident -> recovery experiment -> staged rollout -> guardrail -> cleanup patch, built and tested on a copy', async () => {
  const r = await runSystem('subscription', tmp()); const L = K.learning(r.workflow.ledger, r.workflow.id); assert.equal(L.status, 'PENDING_VALIDATION'); assert.equal(L.proven_recovery[0].feature, r.system.culprit); assert.throws(() => K.acceptLearning('x', L, { remember: () => 1 }), /named person/);
  assert.equal(X.nextStage({ current: 10, measurement: 'PASS', health: 'PASS', cohort: 'PASS', guardrails: 'FAIL' }).action, 'STOP_AND_REQUEST_ROLLBACK_APPROVAL');
  const d = tmp(); mkdirSync(join(d, 'src')); writeFileSync(join(d, 'src/a.mjs'), "const f = { hasFeature: () => true };\nexport const go = () => (f.hasFeature('subscription_v2') ? 1 : 2);\n"); writeFileSync(join(d, 't.test.mjs'), "import test from 'node:test'; import a from 'node:assert'; import { go } from './src/a.mjs'; test('go', () => a.equal(go(), 1));\n");
  const p = D.cleanupPatch(d, 'subscription_v2', true, D.scan(d, ['subscription_v2'])); const before = readFileSync(join(d, 'src/a.mjs'), 'utf8'); const env = process.env.NODE_TEST_CONTEXT; delete process.env.NODE_TEST_CONTEXT;
  try { const v = D.verifyCleanup(d, p, [process.execPath, '--test', '{dir}/t.test.mjs']); assert.deepEqual(v, { applied: true, tests: 'PASS', remaining: 0, reverse: true, ok: true }); const bad = D.verifyCleanup(d, D.cleanupPatch(d, 'subscription_v2', false, D.scan(d, ['subscription_v2'])), [process.execPath, '--test', '{dir}/t.test.mjs']); assert.equal(bad.tests, 'FAIL'); assert.equal(bad.ok, false); } finally { if (env !== undefined) process.env.NODE_TEST_CONTEXT = env; }
  assert.equal(readFileSync(join(d, 'src/a.mjs'), 'utf8'), before, 'the real tree is untouched');
});

test('workflow 3: Development -> Staging -> Production promotion, rehearsed, approved, executed, verified, rolled back', async () => {
  const s = buildSystem('payment'); const prod = s.model; const mk = (n, id) => ({ ...structuredClone(prod), environment: { id, name: n } }); const dev = M.applyOp(mk('Development', 3), { type: 'SET_ENABLED', feature: s.culprit, enabled: false }); let src = dev; const dir = tmp();
  for (const dst of [mk('Staging', 2), prod]) {
    const man = C.promotionManifest(src, dst, { flags: [s.culprit], include: ['enabled'] }); const n = dst.environment.name; const ad = new C.OfflineAdapter({ [n]: dst }); const c = A.generateCohort(dst, s.culprit, { affected: [s.affected], healthy: [s.healthy] }); const op = man.items[0].op;
    assert.equal(C.rehearsePromotion(new C.OfflineAdapter({ [n]: dst }), n, op).decision, 'PASSED'); const reh = C.rehearse(ad, { source: n, op, cohort: c.rows, want: { enabled: false }, allowDefaultScope: true }); assert.equal(reh.decision, 'PASSED');
    const p = C.makePlan({ model: dst, environment: n, op, rehearsal: reh, verification: { health: 'x' } }); const t = C.approve(p, { approver: 'p', interactive: true, answers: { environment: n, operation: p.operation, hash: p.plan_hash.slice(0, 12) } }).token; const r = C.execute(ad, p, t, { stateDir: join(dir, n) }); assert.equal(r.status, 'WRITE_SUCCEEDED_VERIFIED', JSON.stringify(r)); assert.ok(C.promotionReceipt(man, [r]).complete);
    const v = await C.verifyLayers({ adapter: ad, plan: p, affected: [s.affected], want: { enabled: false }, cohortBefore: [{ who: s.healthy, feature: s.culprit, result: { enabled: false, value: null, variant: null } }], health: { check: () => true }, retries: 0 }); if (n === 'Staging') src = ad.readState(n); else assert.equal(C.rollback(ad, p, { stateDir: join(dir, n) }).status, 'ROLLBACK_SUCCEEDED_VERIFIED'); assert.ok(['RECOVERY_CONFIRMED_WITH_TELEMETRY_LIMITATION', 'RECOVERY_NOT_CONFIRMED'].includes(v.overall)); assert.equal(v.configuration, 'PASS');
  }
});

test('workflow 4: CLI offline incident, plan to report, with help, validation, human output and exit codes', () => {
  const d = tmp(); const sys = buildSystem('checkout'); const st = join(d, 'env.json'); writeFileSync(st, JSON.stringify({ ...sys.doc, experiments: [] })); const env = { BLACKBOX_FILE: join(d, 'l.jsonl') }; const go = (...x) => run([...x, '--case', 'I'], env); const f = ['--flag', sys.culprit, '--affected', 'synthetic-user', '--healthy', 'h', '--traits', '{"plan":"beta"}', '--state', st];
  assert.equal(run(['incident', 'plan', '--help']).code, 0); assert.equal(run(['help']).code, 0); assert.equal(run(['nope']).code, 2); assert.equal(run(['incident', 'plan']).code, 2); assert.equal(run(['doctor', '--bogus', '1']).code, 2); assert.equal(run(['case', '--case', '../../x']).code, 2);
  assert.equal(go('incident', 'open', '--title', 't').code, 0); assert.equal(run(['why', '--flag', sys.culprit, '--identity', 'synthetic-user', '--traits', '{"plan":"beta"}', '--observed', '{"enabled":true}', '--state', st], env).j.status, 'TRACE_MATCHES_OBSERVED_RESULT');
  const p = go('incident', 'plan', ...f.filter((x, i) => !['--healthy', 'h'].includes(x)), '--health', 'node --version'); assert.equal(p.j.status, 'AWAITING_APPROVAL', p.out); const id = p.j.summary.plan_id; assert.match(readFileSync(join(d, 'plans/.gitignore'), 'utf8'), /\*/);
  assert.equal(go('incident', 'apply', '--plan', id, '--offline').j.status, 'REFUSED_APPROVAL_INVALID'); assert.equal(go('incident', 'apply', '--plan', '../../etc').j.ok, false);
  const pf = join(d, 'plans', `${id}.json`); const { plan } = JSON.parse(readFileSync(pf)); const tok = C.approve(plan, { approver: 'p', interactive: true, answers: { environment: plan.environment, operation: plan.operation, hash: plan.plan_hash.slice(0, 12) } }).token; writeFileSync(pf, JSON.stringify({ plan, token: tok })); bb.load(env.BLACKBOX_FILE); C.moveAttempt(env.BLACKBOX_FILE, 'I', plan.attempt, 'APPROVAL_GRANTED');
  assert.ok(go('incident', 'apply', '--plan', id, '--offline').j.summary.blocks.includes('REQUIRED_COHORT_NOT_TESTED'), 'no healthy user was supplied');
  assert.equal(run(['self-test']).j.ok, true); assert.match(run(['policy', '--human']).out, /rules:/); const doc = run(['doctor'], { FLAGSMITH_BIN: join(d, 'missing') }); assert.equal(doc.code, 0); assert.match(doc.j.summary.cli, /UNAVAILABLE/); assert.equal(go('evidence', 'verify').j.status, 'HASH_CHAIN_VALID'); assert.match(go('incident', 'report').j.summary.markdown, /Incident I/);
});

test('defect 2: a CLI that fails during evaluation is inconclusive, never proof of "off"', () => {
  const d = tmp(); const sf = join(d, 's.json'); const bin = join(d, 'cli.mjs'); writeFileSync(sf, '{"n":0,"on":true}');
  writeFileSync(bin, `import fs from 'node:fs'; const f=${JSON.stringify(sf)}; const s=JSON.parse(fs.readFileSync(f)); const a=process.argv.slice(2); if(a[0]==='eval'){console.error('error 503');process.exit(1)} if(a[1]==='disable')s.on=false; if(a[1]==='enable')s.on=true; fs.writeFileSync(f,JSON.stringify(s)); console.log(JSON.stringify({enabled:s.on}));`);
  const L = join(d, 'l'); bb.addEntry(L, { case: 'I', phase: 'DETECT', note: 't' }); const old = process.env.FLAGSMITH_BIN; process.env.FLAGSMITH_BIN = bin;
  try { const r = bb.contain(L, { case: 'I', flag: 'f', identity: 'u', waive: 'x' }); assert.equal(r.outcome, 'EVALUATION_INCONCLUSIVE'); assert.equal(JSON.parse(readFileSync(sf)).on, true); assert.ok(!bb.load(L).some((e) => e.data.kind === 'flag' && e.data.verified)); } finally { if (old === undefined) delete process.env.FLAGSMITH_BIN; else process.env.FLAGSMITH_BIN = old; }
});

test('defect 3: checkpoint signatures, every combination', () => {
  const L = join(tmp(), 'l'); bb.addEntry(L, { case: 'x', phase: 'DETECT', note: 'n' }); const k = generateKeyPairSync('ed25519'); const pem = (x, t) => x.export({ type: t, format: 'pem' }); const pub = pem(k.publicKey, 'spki'); const es = bb.load(L); const cp = bb.checkpoint(L, `${L}.cp`, { key: 'k', privateKeyPem: pem(k.privateKey, 'pkcs8'), git: null }); const v = (c, key, p) => bb.verifyCheckpoints(es, [c], key, p);
  assert.deepEqual(v(cp, 'k', pub), { ok: true, checkpoints: 1, signedVerified: 1, publicVerified: 1 }); assert.equal(v(cp, 'bad').ok, false); assert.equal(v(cp).signedVerified, 0); assert.equal(v({ ...cp, ts: '2020-01-01T00:00:00Z' }, 'k').ok, false); assert.equal(v({ ...cp, ts: '2020-01-01T00:00:00Z' }, undefined, pub).ok, false); assert.equal(v(cp, undefined, pem(generateKeyPairSync('ed25519').publicKey, 'spki')).ok, false); assert.equal(v({ ...cp, v: 1 }, 'k').ok, false, 'no downgrade');
  const env = { ...process.env, BLACKBOX_FILE: L, BLACKBOX_CHECKPOINTS: `${L}.cp` }; const cli = () => JSON.parse(spawnSync(process.execPath, [join(S, 'blackbox.mjs'), 'verify'], { env, encoding: 'utf8' }).stdout).findings; assert.ok(cli().includes('SIGNATURE_PRESENT_NOT_AUTHENTICATED') && cli().includes('EXTERNAL_ANCHOR_UNAVAILABLE') && !cli().includes('HMAC_AUTHENTICATED')); const { sig, pubsig, ...bare } = cp; writeFileSync(`${L}.cp`, JSON.stringify(bare)); env.BLACKBOX_SIGNING_KEY = 'k'; assert.ok(cli().includes('UNSIGNED_CHECKPOINT_PRESENT'), 'a stripped signature is reported');
});

test('defect 4: date window and time limit are enforced and declared', () => {
  const page = (p) => ({ results: [{ id: p, created_date: `2026-01-0${6 - p}T00:00:00Z` }], next: p < 5 ? `https://x/api/v1/audit/?page=${p + 1}` : null }); let n = 0; const g = new Gateway({ run: (a) => { n++; return { ran: true, status: 0, stdout: JSON.stringify(page(Number(/page=(\d)/.exec(a[2])?.[1] ?? 1))), out: '' }; } });
  const r = g.auditPages({ since: '2026-01-03T12:00:00Z' }); assert.equal(r.entries.length, 2); assert.equal(r.outside_window, 1); assert.equal(n, 3); assert.equal(r.complete, true); const t = g.auditPages({ maxMs: -1 }); assert.equal(t.complete, false); assert.match(t.truncated_reason, /time limit/);
});

test('defect 5: unsupported or missing fields make a snapshot incomplete, and that blocks planning and policy', () => {
  const s = buildSystem('checkout'); assert.ok(M.snapshotCoverage(s.model, s.culprit).complete);
  for (const f of [(d) => { delete d.identity_overrides; }, (d) => { delete d.project.segments[1].feature_states[0].feature_segment; }, (d) => { d.feature_states[1].multivariate_feature_state_values = 'x'; }, (d) => { d.feature_states[1].feature_state_value = { a: 1 }; }]) { const d = structuredClone(s.doc); f(d); const m = M.normalize(d, { experiments: [] }); assert.equal(M.snapshotCoverage(m, s.culprit).complete, false); const r = A.candidates(m, s.culprit, { affected: [s.affected], healthy: [s.healthy], want: s.want }); assert.ok(r.refusal); }
});

test('defect 6: crashed owner is recovered, a live owner is never robbed, concurrent processes keep one chain', async () => {
  const d = tmp(); const f = join(d, 'l'); const lock = `${f}.lock`; mkdirSync(lock); const dead = spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout.trim(); writeFileSync(join(lock, 'owner'), `${dead}:x`); assert.equal(bb.withLock(f, () => 1), 1, 'dead owner');
  mkdirSync(lock); utimesSync(lock, new Date(0), new Date(0)); assert.equal(bb.withLock(f, () => 2), 2, 'crash before owner was written');
  const url = pathToFileURL(join(S, 'blackbox.mjs')).href; mkdirSync(lock); writeFileSync(join(lock, 'owner'), `${process.pid}:live`); utimesSync(lock, new Date(0), new Date(0)); const w = spawn(process.execPath, ['--input-type=module', '-e', `import {withLock} from ${JSON.stringify(url)}; withLock(${JSON.stringify(f)}, () => console.log('got'));`]); let got = false; w.stdout.on('data', () => { got = true; }); await new Promise((r) => setTimeout(r, 700)); assert.equal(got, false, 'old but alive'); w.kill();
  const g = join(d, 'm'); bb.addEntry(g, { case: 'x', phase: 'DETECT', note: 'n' }); const ch = pathToFileURL(join(S, 'engine/change.mjs')).href; const res = await Promise.all(Array.from({ length: 6 }, (_, i) => new Promise((r) => { const p = spawn(process.execPath, ['--input-type=module', '-e', `import * as C from ${JSON.stringify(ch)}; for (const s of ['CANDIDATE_CREATED','SNAPSHOT_CAPTURED','REHEARSAL_STARTED','REHEARSAL_PASSED','APPROVAL_GRANTED','APPLY_STARTED']) C.moveAttempt(${JSON.stringify(g)}, 'x', 'A${i}', s, { state_hash: 'h' });`], { stdio: 'ignore' }); p.on('exit', r); })));
  assert.ok(bb.verifyChain(bb.load(g)).ok); assert.equal(Object.values(C.caseState(g, 'x').attempts).filter((x) => x === 'APPLY_STARTED').length, 1, `only one attempt may reach APPLY: ${res}`);
});

test('defect 7: statistical edge cases', () => {
  assert.equal(X.proportion({ c1: 0, n1: 1000, c2: 0, n2: 1000 }).p, 1); assert.equal(X.proportion({ c1: 1000, n1: 1000, c2: 1000, n2: 1000 }).p, 1); assert.equal(X.proportion({ c1: 0, n1: 0, c2: 0, n2: 5 }).status, 'INSUFFICIENT_SAMPLE');
  const u = X.proportion({ c1: 1, n1: 50000, c2: 3, n2: 1000 }); assert.equal(u.method, 'FISHER_EXACT'); assert.ok(u.p > 0 && u.p < 0.01); for (const b of [NaN, -1, Infinity]) assert.throws(() => X.proportion({ c1: b, n1: 10, c2: 1, n2: 10 })); assert.throws(() => X.proportion({ c1: 11, n1: 10, c2: 1, n2: 10 }));
  assert.equal(X.srm([900, 100], [9, 1]).status, 'OK'); assert.equal(X.srm([0, 0], [1, 1]).status, 'INSUFFICIENT_SAMPLE'); assert.ok(Number.isFinite(X.confidenceSequence({ c1: 0, n1: 500, c2: 0, n2: 500 }).cs[0])); assert.ok(X.chi2sf(5000, 1) >= 0);
  let s = 99; const rnd = () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; }; let hit = 0; for (let k = 0; k < 2000; k++) { let a = 0; let b = 0; for (let i = 0; i < 60; i++) { if (rnd() < 0.05) a++; if (rnd() < 0.05) b++; } if (X.proportion({ c1: a, n1: 60, c2: b, n2: 60 }).p < 0.05) hit++; } assert.ok(hit / 2000 <= 0.05, `small-sample false positives ${hit / 2000}`);
});

test('contracts: every entity kind validates, bad versions and timestamps are refused, references detect change', () => {
  assert.equal(K.ENTITY_KINDS.length, 23); for (const k of K.ENTITY_KINDS) assert.throws(() => K.entity(k, k === 'ProjectContext' ? { name: 1 } : {}), /contract violation/, k); assert.deepEqual(K.validate({ schema: 'Cohort/2' }), ['unsupported schema version 2']); assert.throws(() => K.entity('AuditEvent', { at: '2026-01-01 10:00', type: 'x', detail: '' }), /at must be t/);
  const s = buildSystem('checkout'); for (const e of K.entitiesOf(s.model, 'f')) assert.deepEqual(K.validate(e), []); assert.deepEqual(K.validate(K.entity('IdentityContext', { ref: 'id_1', traits: {} })), []); const st = new K.EvidenceStore(tmp()); const ref = st.put(K.entity('Snapshot', { feature: 'f', state_hash: 'h', coverage: {} })); assert.equal(st.get(ref).feature, 'f'); writeFileSync(join(st.dir, `${ref.sha256}.json`), '{"schema":"Snapshot/1"}'); assert.throws(() => st.get(ref), /does not match/); assert.throws(() => st.get({ sha256: '../x' }), /bad evidence/);
});

test('policy: defaults cannot be removed, unknown never passes, one production classification', () => {
  for (const n of ['Production', 'prod-test', 'Live', 'EU', 'contest', 'latest']) assert.equal(K.classifyEnvironment(n), 'PRODUCTION', n); for (const n of ['Staging', 'dev', 'rehearsal-x1', 'qa']) assert.equal(K.classifyEnvironment(n), 'NON_PRODUCTION', n);
  const f = join(tmp(), 'p.json'); writeFileSync(f, JSON.stringify([{ id: 'no-fri', when: { flag_match: '^auth' }, deny: true }])); const r = K.loadRules(f); assert.ok(r.length > K.DEFAULT_RULES.length); assert.ok(K.evaluatePolicy(r, { flag: 'auth_v2', action: 'X' }).violations.includes('no-fri')); writeFileSync(f, '[{"id":"x","when":{"bogus":1},"deny":true}]'); assert.throws(() => K.loadRules(f), /invalid policy/);
  const v = (o) => K.evaluatePolicy(undefined, { environment: 'Production', action: 'CHANGE', flag: 'x', ...o }).violations; assert.ok(v({}).includes('production-needs-health') && v({}).includes('running-experiment-locked')); assert.deepEqual(v({ health_check: true, experiment_running: false }), []); assert.ok(K.evaluatePolicy(undefined, { action: 'ARCHIVE', tags: ['Permanent'] }).violations.length); assert.ok(K.evaluatePolicy(undefined, { action: 'CLOSE' }).violations.length);
});

test('telemetry adapters: fixtures parse, anything malformed or unreachable is UNKNOWN', async () => {
  const fx = { prometheus: { status: 'success', data: { result: [{ value: [1, '0.02'] }] } }, opentelemetry: { resourceMetrics: [{ scopeMetrics: [{ metrics: [{ gauge: { dataPoints: [{ asDouble: 0.02 }] } }] }] }] }, grafana: { results: { A: { frames: [{ data: { values: [[1], [0.02]] } }] } } }, sentry: { data: [[1, [{ count: 0.01 }]], [2, [{ count: 0.01 }]]] }, http: { value: 0.02 } };
  for (const [p, j] of Object.entries(fx)) { assert.deepEqual(K.readMetric(p, j), { status: 'OK', value: 0.02 }, p); for (const b of [null, {}, { data: 1 }, []]) assert.equal(K.readMetric(p, b).status, 'UNKNOWN', p); } assert.throws(() => K.readMetric('constructor', {}), /unknown/); assert.equal((await K.fetchMetric('http', 'http://127.0.0.1:1/')).status, 'UNKNOWN'); await assert.rejects(K.fetchMetric('http', 'file:///etc/passwd'));
  assert.deepEqual(K.serviceTrace('f', [{ from: 'flag:f', to: 'component:Cart' }, { from: 'component:Cart', to: 'route:POST /pay' }]).untraced, ['service', 'deployment']);
});

test('a generated regression test runs and really detects the defect', () => {
  const s = buildSystem('checkout'); const d = tmp(); const enginePath = pathToFileURL(join(S, 'engine/model.mjs')).href; const env = { ...process.env }; delete env.NODE_TEST_CONTEXT; const go = (model) => { const f = join(d, 'r.test.mjs'); writeFileSync(f, K.regressionTest({ enginePath, model, feature: s.culprit, who: s.affected, expected: false }));  return spawnSync(process.execPath, ['--test', f], { env, encoding: 'utf8' }).status; };
  assert.notEqual(go(s.model), 0, 'fails on the broken state'); assert.equal(go(M.applyOp(s.model, { type: 'SET_ENABLED', feature: s.culprit, segment: 1, enabled: false })), 0);
});

test('security: no shell, no path escape, no raw identity or secret in any ledger or export', async () => {
  const r = await runSystem('authentication', tmp()); const w = r.workflow; const out = join(w.dir, 'x'); exportPackage(w.ledger, join(w.dir, 'c'), w.id, out); const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)])); for (const f of [...walk(out), w.ledger, ...walk(join(w.dir, 'evidence'))]) if (!/verifier/.test(f)) assert.ok(!readFileSync(f, 'utf8').includes('synthetic-user'), f);
  const seen = []; const g = new Gateway({ run: (a) => { seen.push(a); return { ran: true, status: 0, stdout: '{"enabled":true}', out: '' }; } }); g.evaluate('f; rm -rf /', 'u$(x)'); assert.equal(seen[0][2], 'f; rm -rf /', 'one literal argument'); for (const bad of ['-x', '', 'a\nb']) assert.throws(() => g.evaluate(bad, 'u')); assert.throws(() => C.loadPlan('.', '../x')); for (const f of readdirSync(join(S, 'engine')).map((x) => join(S, 'engine', x))) assert.ok(!/shell:\s*true|\bexecSync\b/.test(readFileSync(f, 'utf8')), f); assert.ok(existsSync(out));
});

test('in flight: a second attempt cannot write while another is unresolved, and nothing is sent', () => {
  const d = tmp(); const L = join(d, 'l'); bb.addEntry(L, { case: 'I', phase: 'DETECT', note: 't' }); const s = buildSystem('checkout'); const ad = new C.OfflineAdapter({ Production: s.model }); const r = A.candidates(s.model, s.culprit, { affected: [s.affected], healthy: [s.healthy], want: s.want }); const op = r.candidates[0].op; const reh = C.rehearse(new C.OfflineAdapter({ Production: s.model }), { source: 'Production', op, cohort: r.cohort.rows, want: s.want });
  const prep = ['CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', 'REHEARSAL_PASSED', 'APPROVAL_GRANTED']; for (const a of ['A1', 'A2']) for (const x of prep) C.moveAttempt(L, 'I', a, x, { state_hash: 'h' }); C.moveAttempt(L, 'I', 'A1', 'APPLY_STARTED'); C.moveCase(L, 'I', 'INVESTIGATING');
  const go = (attempt, adapter) => { const p = C.makePlan({ attempt, model: s.model, environment: 'Production', op, rehearsal: reh, verification: { health: 'x' } }); return executeTracked({ ledger: L, id: 'I', adapter, plan: p, token: C.approve(p, { approver: 'p', interactive: true, answers: { environment: 'Production', operation: p.operation, hash: p.plan_hash.slice(0, 12) } }).token, opts: { stateDir: d } }); };
  assert.throws(() => go('A2', ad), /only one change may be in flight/); assert.equal(ad.writes, 0);
  C.moveAttempt(L, 'I', 'A1', 'RESTORE_STARTED'); C.moveAttempt(L, 'I', 'A1', 'RESTORE_VERIFIED'); assert.equal(go('A2', new C.OfflineAdapter({ Production: s.model }, { faults: ['dropWrite'] })).status, 'WRITE_NOT_SENT'); assert.equal(C.caseState(L, 'I').attempts.A2, 'RESTORE_VERIFIED');
});

test('lying systems: each verification layer fails on its own evidence', async () => {
  const s = buildSystem('checkout'); const op = { type: 'SET_ENABLED', feature: s.culprit, segment: 1, enabled: false }; const p = C.makePlan({ model: s.model, environment: 'Production', op }); const after = M.applyOp(s.model, op);
  const v = (ev, before) => { const ad = new C.OfflineAdapter({ Production: after }); if (ev) ad.evaluate = ev; return C.verifyLayers({ adapter: ad, plan: p, affected: [s.affected], want: { enabled: false }, cohortBefore: before, health: { check: () => true }, retries: 0 }); };
  const ok = [{ who: s.healthy, feature: s.culprit, result: { enabled: false, value: null, variant: null } }];
  const bad = await v((_e, _f, w) => ({ enabled: w === s.affected, value: null, variant: null }), ok); assert.equal(bad.configuration, 'PASS'); assert.equal(bad.identity, 'FAIL'); assert.equal(bad.cohort, 'PASS'); assert.equal(bad.overall, 'RECOVERY_NOT_CONFIRMED');
  const co = await v(null, [{ ...ok[0], result: { enabled: true, value: null, variant: null } }]); assert.equal(co.identity, 'PASS'); assert.equal(co.cohort, 'FAIL'); assert.equal(co.overall, 'RECOVERY_NOT_CONFIRMED');
  const ad = new C.OfflineAdapter({ Production: after }); ad.apply = () => ({ sent: true, ok: true, code: null }); assert.equal(C.rollback(ad, p, { stateDir: tmp() }).status, 'ROLLBACK_FAILED_ESCALATION_REQUIRED', 'exit 0 but nothing restored');
});

test('lying CLI: enable exits 0 without restoring, so contain reports ROLLBACK_FAILED', () => {
  const d = tmp(); const sf = join(d, 's.json'); const bin = join(d, 'cli.mjs'); writeFileSync(sf, '{"on":true}');
  writeFileSync(bin, `import fs from 'node:fs'; const f=${JSON.stringify(sf)}; const s=JSON.parse(fs.readFileSync(f)); const a=process.argv.slice(2); if(a[1]==='disable')s.on=false; fs.writeFileSync(f,JSON.stringify(s)); console.log(JSON.stringify({enabled:s.on})); if(a[0]==='eval'&&a.includes('--test')&&!s.on)process.exit(1);`);
  const L = join(d, 'l'); bb.addEntry(L, { case: 'I', phase: 'DETECT', note: 't' }); const old = process.env.FLAGSMITH_BIN; process.env.FLAGSMITH_BIN = bin; const h = join(d, 'h.mjs'); writeFileSync(h, 'process.exit(1)');
  try { assert.equal(bb.contain(L, { case: 'I', flag: 'f', identity: 'u', health: `node "${h}"`, retries: 0 }).outcome, 'ROLLBACK_FAILED'); } finally { if (old === undefined) delete process.env.FLAGSMITH_BIN; else process.env.FLAGSMITH_BIN = old; }
});

test('names that collide with object prototypes are data', () => {
  const s = buildSystem('checkout'); for (const n of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) { assert.equal(M.evaluate(s.model, n, s.affected).found, false, n); assert.equal(M.evaluate(s.model, s.culprit, { ...s.healthy, identifier: n }).source === 'IDENTITY_OVERRIDE', false, n); assert.throws(() => M.applyOp(s.model, { type: 'SET_ENABLED', feature: n, enabled: true }), /no such feature/); assert.deepEqual(K.validate({ schema: `${n}/1` }), ['unknown schema']); assert.equal(A.candidates(s.model, n, { affected: [s.affected] }).refusal, 'INSUFFICIENT_EVIDENCE'); }
});

test('evaluation: identity overrides use their own variants, IN accepts JSON lists, weights are validated', () => {
  const mv = [{ id: 1, percentage_allocation: 100, multivariate_feature_option: { key: 'b', value: 'B' } }]; const f = (en, v) => ({ feature: { id: 1, name: 'f' }, enabled: en, feature_state_value: 'A', django_id: 1, multivariate_feature_state_values: v });
  const m = M.normalize({ id: 1, name: 'E', project: { segments: [{ id: 3, rules: [{ type: 'ALL', conditions: [{ property_: 'c', operator: 'IN', value: '["x,y","z"]' }] }], feature_states: [{ ...f(false, []), feature_segment: { priority: 0 } }] }] }, feature_states: [f(true, [])], identity_overrides: [{ identifier: 'u', identity_features: [f(true, mv)] }] }, { experiments: [] });
  assert.equal(M.evaluate(m, 'f', { identifier: 'u', traits: {}, key: 'k' }).value, 'B'); assert.equal(M.evaluate(m, 'f', { identifier: 'v', traits: { c: 'x,y' }, key: 'k' }).source, 'SEGMENT_OVERRIDE');
  const w = M.normalize({ id: 1, name: 'E', project: { segments: [] }, feature_states: [f(true, mv)], identity_overrides: [] }, { experiments: [] }); for (const bad of [{ 1: 101 }, { 1: -1 }, { 1: 'x' }, { 9: 1 }]) assert.throws(() => M.applyOp(w, { type: 'SET_VARIANT_WEIGHTS', feature: 'f', weights: bad }));
});

test('configuration is live, bounded and cannot switch a safety gate off', () => {
  const f = join(tmp(), 'c.json'); const old = { ...process.env }; process.env.BLACKBOX_CONFIG = f;
  try {
    assert.equal(conf().ranking.halfLifeH, 3); writeFileSync(f, '\uFEFF{"ranking":{"halfLifeH":6}}'); assert.equal(conf().ranking.halfLifeH, 6); process.env.BLACKBOX_RANKING_HALFLIFEH = '9'; assert.equal(conf().ranking.halfLifeH, 9); process.env.BLACKBOX_RANKING_HALFLIFEH = 'abc'; assert.throws(() => conf(), /must be a number/); delete process.env.BLACKBOX_RANKING_HALFLIFEH;
    for (const bad of ['{"ranking":{"nope":1}}', '{"approval":{"off":true}}', '{"experiment":{"alpha":0.9}}', '{"rollout":{"stages":[50,10]}}', '[]', '{', '{"environments":{"production":["("]}}']) { writeFileSync(f, bad); assert.throws(() => conf(), /configuration/, bad); }
    writeFileSync(f, '{"environments":{"production":["^staging$"]},"rollout":{"stages":[5,100]},"router":{"routes":[{"workflow":"custom","match":"zebra","command":"inspect"}]}}'); assert.equal(K.classifyEnvironment('staging'), 'PRODUCTION'); assert.equal(X.nextStage({ current: 5, measurement: 'PASS', health: 'PASS', cohort: 'PASS', guardrails: 'PASS' }).to, 100); assert.equal(run(['route', '--text', 'zebra'], { BLACKBOX_CONFIG: f }).j.summary.workflow, 'custom'); assert.equal(run(['config'], { BLACKBOX_CONFIG: f }).j.ok, true);
  } finally { for (const k of Object.keys(process.env)) if (!(k in old)) delete process.env[k]; Object.assign(process.env, old); }
});

test('simulated systems are generated per run and repeatable by seed', async () => {
  const a = buildSystem('payment', { seed: 1, now: 1e12 }); assert.deepEqual(a, buildSystem('payment', { seed: 1, now: 1e12 })); assert.notEqual(new Set(Array.from({ length: 8 }, (_, i) => buildSystem('payment', { seed: i }).culprit)).size, 1); for (let seed = 0; seed < 12; seed++) for (const s of Object.keys(SYSTEMS)) { const r = await runSystem(s, tmp(), { seed }); assert.equal(r.state.case, 'CLOSED', `${s} seed ${seed} ${JSON.stringify(r.steps)}`); }
});

test('CLI errors name the problem: bad JSON, missing inputs, missing CLI, --key=value', () => {
  const e = (...a) => run(a, { FLAGSMITH_BIN: 'no-such-flagsmith-binary' }); assert.match(e('readiness', '--input', 'x').j.summary.error, /not valid JSON/); assert.match(e('experiment', 'decide', '--input', '{}').j.summary.error, /needs: arms, allocation, metrics/); assert.match(e('experiment', '--fn=srm', '--input={}').j.summary.error, /needs: observed/); assert.match(e('remember', '--input', '{}').j.summary.error, /at least one signal/); const i = e('inspect'); assert.equal(i.j.status, 'CLI_NOT_FOUND'); assert.match(i.j.summary.error, /--state/); assert.equal(i.code, 1);
});

test('an npm .cmd shim is resolved to its script without a shell', () => {
  const d = tmp(); mkdirSync(join(d, 'node_modules')); writeFileSync(join(d, 'node_modules/cli.js'), ''); writeFileSync(join(d, 'flagx.cmd'), '@ECHO off\r\n"%_prog%"  "%dp0%\\node_modules\\cli.js" %*\r\n'); const r = bb.resolveBin('flagx', { PATH: d }, 'win32'); assert.equal(r[0], process.execPath); assert.match(r[1], /cli\.js$/); assert.deepEqual(bb.resolveBin('flagx', { PATH: d }, 'linux'), ['flagx']); assert.deepEqual(bb.resolveBin('none', { PATH: d }, 'win32'), ['none']);
});

test('demos: the server survives bad requests and configures itself from the environment; the replay checks itself', async () => {
  const port = 20000 + Math.floor(Math.random() * 20000); const go = (env) => new Promise((ok) => { const p = spawn(process.execPath, [join(ROOT, 'demo/serve.mjs')], { env: { ...process.env, PORT: String(port), ...env } }); p.stdout.once('data', () => ok(p)); }); const u = `http://127.0.0.1:${port}`; const stop = (p) => new Promise((r) => { p.on('exit', r); p.kill(); });
  let p = await go({ FLAGSMITH_CLIENT_ENVIRONMENT_KEY: 'clientkey', FLAG: 'f1', EVENT: 'buy', DEMO_PRICE: '12' }); try { for (const [x, c] of [['/nope', 404], ['/%E0', 400], ['/..%2f..%2fpackage.json', 404], ['/..%5c..%5cpackage.json', 404], ['/', 200]]) assert.equal((await fetch(u + x)).status, c, x); assert.equal((await fetch(u, { method: 'POST' })).status, 405); if (!existsSync(join(ROOT, 'demo/config.js'))) assert.match(await (await fetch(`${u}/config.js`)).text(), /"flag":"f1"/); } finally { await stop(p); }
  if (!existsSync(join(ROOT, 'demo/config.js'))) { p = await go({ FLAGSMITH_CLIENT_ENVIRONMENT_KEY: 'ser.secretsecret' }); try { const t = await (await fetch(`${u}/config.js`)).text(); assert.equal(t, 'export default null;\n', 'server key never reaches the browser'); } finally { await stop(p); } }
  const r = spawnSync(process.execPath, [join(ROOT, 'demo/incident/replay.mjs'), '--budget'], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /CONTAINED_AND_HEALTHY/); assert.match(r.stdout, /ESTIMATED/);
});

// ---------- audit regressions ----------
const fakeCli = (body) => { const d = tmp(); const sf = join(d, 's.json'); const bin = join(d, 'cli.mjs'); writeFileSync(sf, JSON.stringify({ on: { f: true, g: true }, n: 0 })); writeFileSync(bin, `import fs from 'node:fs'; const F=${JSON.stringify(sf)}; const s=JSON.parse(fs.readFileSync(F)); const a=process.argv.slice(2); s.n++; const save=()=>fs.writeFileSync(F,JSON.stringify(s)); const die=(m)=>{save();console.error(m);process.exit(1)}; ${body}; if(a[1]==='disable')s.on[a[2]]=false; if(a[1]==='enable')s.on[a[2]]=true; save(); const name=a[0]==='eval'?a[1]:a[2]; console.log(JSON.stringify({name,enabled:s.on[name],updated_at:new Date().toISOString()+s.n,version:s.n,id:s.n})); if(a[0]==='eval'&&a.includes('--test')&&!s.on[name])process.exit(1);`); const L = join(d, 'l.jsonl'); bb.addEntry(L, { case: 'I', phase: 'DETECT', note: 't' }); return { d, sf, L, on: () => JSON.parse(readFileSync(sf)).on, contain: (o) => { const old = process.env.FLAGSMITH_BIN; process.env.FLAGSMITH_BIN = bin; try { return bb.contain(L, { case: 'I', identity: 'u', yes: true, waive: 'x', ...o }); } finally { if (old === undefined) delete process.env.FLAGSMITH_BIN; else process.env.FLAGSMITH_BIN = old; } } }; };

test('audit: a CLI that dies right after the disable never leaves the flag off silently (single and set)', () => {
  // Fails every read between the disable and the first enable.
  const dead = "if(!Object.values(s.on).every(Boolean)&&a[0]!=='flag'||(!s.on.f&&a[1]==='get'&&!s.back)){die('503')} if(a[1]==='enable')s.back=true";
  const c = fakeCli(dead); const r = c.contain({ flag: 'f' }); assert.equal(r.exit, 6, JSON.stringify(r)); assert.deepEqual(c.on(), { f: true, g: true }); const e = fakeCli(dead); const q = e.contain({ flag: 'f,g' }); assert.ok([6, 7].includes(q.exit), JSON.stringify(q)); assert.deepEqual(e.on(), { f: true, g: true });
  const x = fakeCli("if(a[1]==='enable'||a[0]==='eval'||(!s.on.f&&a[1]==='get'))die('503')"); const z = x.contain({ flag: 'f' }); assert.equal(z.exit, 5); assert.match(z.reason, /RESTORE.*BY HAND.*flag enable f/);
});

test('audit: server-managed fields that change on every read do not turn a good restore into a failure', () => {
  const c = fakeCli(''); const h = join(c.d, 'h.mjs'); writeFileSync(h, 'process.exit(1)'); const r = c.contain({ flag: 'f', waive: undefined, health: `node "${h}"`, retries: 0 }); assert.equal(r.outcome, 'REFUTED_RESTORED', r.reason); assert.equal(bb.stateHash({ enabled: true, id: 1, updated_at: 'a' }), bb.stateHash({ enabled: true, id: 2, updated_at: 'b' })); assert.notEqual(bb.stateHash({ enabled: true }), bb.stateHash({ enabled: false }));
  const d = structuredClone(buildSystem('payment', { seed: 3 }).doc); const m = M.normalize(d, { experiments: [] }); d.feature_states[1].django_id = 999; assert.equal(M.fingerprint(M.normalize(d, { experiments: [] })), M.fingerprint(m)); d.feature_states[1].multivariate_feature_state_values = [{ id: 1, percentage_allocation: 10, multivariate_feature_option: { value: 'x' } }]; const v = M.fingerprint(M.normalize(d, { experiments: [] })); d.feature_states[1].django_id = 1000; assert.notEqual(M.fingerprint(M.normalize(d, { experiments: [] })), v, 'with variants the id decides buckets');
});

test('audit: no credential format reaches the ledger, and redaction never corrupts a record', () => {
  const bad = ['Authorization: Basic dXNlcjpwYXNz', 'https://user:hunter2@host/x', 'https://h/?a=1&token=abcdef123456', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl', 'ghp_abcdefghijklmnopqrstuvwxyz0123456789', 'password=hunter2secret', 'X-API-Key: abcdef123456', 'curl -u me:hunter2pass https://h', '-----BEGIN PRIVATE KEY-----\nMIIsecretmaterial\n-----END PRIVATE KEY-----', '-----BEGIN PRIVATE KEY-----MIIunterminated "quoted" \\ back', 'FLAGSMITH_ENVIRONMENT_KEY=abcdefgh123'];
  for (const s of bad) { const o = bb.redact({ a: [s], b: `x "${s}" y\\`, n: 1 }); assert.ok(!/hunter2|abcdef123456|MII|c2lnbmF0dXJl|dXNlcjpwYXNz|abcdefgh123|ghp_a/.test(JSON.stringify(o)), s); assert.equal(o.n, 1); }
  for (const keep of ['new_pricing', 'token_bucket_v2', 'flagsmith eval f --identity id_3258fdf5ad --test', 'https://h/health', 'SHA 3a78c1314d4e']) assert.equal(bb.redact({ a: keep }).a, keep); assert.equal(bb.redact({ password: 'x' }).password, '[REDACTED]');
  let q = 7; const rnd = (n) => { q = (Math.imul(q, 1664525) + 1013904223) >>> 0; return q % n; }; const bits = ['"', '\\', '\n', '-', 'token=', 'password: ', 'Basic ', '://', ':', '@', 'abcdefgh', 'é', '{', '}', ',', ' ', '-----BEGIN RSA PRIVATE KEY-----', 'eyJabcdefghij.', '\u2028']; for (let i = 0; i < 3000; i++) { const t = Array.from({ length: 1 + rnd(12) }, () => bits[rnd(bits.length)]).join(''); const o = bb.redact({ [`k${rnd(3)}`]: t, z: [1, null, true] }); assert.deepEqual(o.z, [1, null, true], JSON.stringify(t)); }
});

test('audit: plans stay with their case, failed rehearsals are not offered for approval, missing ledgers are not "valid"', () => {
  const s = buildSystem('checkout', { seed: 1 }); const p = C.makePlan({ model: s.model, environment: 'Production', op: { type: 'SET_ENABLED', feature: s.culprit, segment: 1, enabled: false }, caseId: 'A' }); const L = join(tmp(), 'l'); bb.addEntry(L, { case: 'B', phase: 'DETECT', note: 'n' }); assert.throws(() => executeTracked({ ledger: L, id: 'B', adapter: new C.OfflineAdapter({ Production: s.model }), plan: p, token: null, opts: { stateDir: tmp() } }), /belongs to case A/);
  const d = tmp(); const env = { BLACKBOX_FILE: join(d, 'l.jsonl') }; assert.equal(run(['evidence', 'verify'], env).j.status, 'NO_LEDGER'); const v = spawnSync(process.execPath, [join(S, 'blackbox.mjs'), 'verify'], { env: { ...process.env, ...env }, encoding: 'utf8' }); assert.equal(v.status, 1); assert.match(v.stdout, /NO_LEDGER/); bb.addEntry(env.BLACKBOX_FILE, { case: 'A', phase: 'DETECT', note: 'n' }); assert.match(spawnSync(process.execPath, [join(S, 'blackbox.mjs'), 'verify'], { env: { ...process.env, ...env }, encoding: 'utf8' }).stdout, /NO_CHECKPOINT/);
  bb.addEntry(env.BLACKBOX_FILE, { case: 'A', phase: 'SNAPSHOT', note: 's', data: { state: { enabled: true }, rollback_cmd: 'flagsmith flag enable f' } }); assert.equal(bb.status(env.BLACKBOX_FILE, 'A').unresolved.rollback_cmd, 'flagsmith flag enable f'); writeFileSync(join(d, 'cp'), '{bad'); assert.throws(() => bb.loadCheckpoints(join(d, 'cp')), /checkpoint line 1/);
});

test('audit: a ledger edited by another process between two appends is noticed despite the verified-prefix cache', () => {
  const L = join(tmp(), 'l'); bb.addEntry(L, { case: 'x', phase: 'DETECT', note: 'n' }); bb.addEvent(L, { case: 'x', type: 'TIMELINE_EVENT', data: { i: 1 } }); writeFileSync(L, readFileSync(L, 'utf8').replace('"i":1', '"i":2')); assert.throws(() => bb.addEvent(L, { case: 'x', type: 'TIMELINE_EVENT', data: {} }), /tampered/);
});

test('audit: malformed environment documents are refused or undecidable, never crash and never guess', () => {
  const s = buildSystem('checkout', { seed: 2 }); for (const f of [(d) => { d.project = 'x'; }, (d) => { d.project.segments = {}; }, (d) => { d.feature_states = [null]; }, (d) => { d.identity_overrides = 0; }, (d) => { d.identity_overrides = [null]; }]) { const d = structuredClone(s.doc); f(d); assert.throws(() => M.normalize(d), /unsupported environment document/); }
  for (const r of ['x', [null], [{ type: 'ALL', conditions: [null] }], [{ type: 'WAT', conditions: [] }], 5, null]) { const d = structuredClone(s.doc); d.project.segments[1].rules = r; const m = M.normalize(d, { experiments: [] }); const e = M.evaluate(m, s.culprit, s.affected); assert.equal(e.enabled, undefined, JSON.stringify(r)); assert.ok(m.unknowns.some((u) => /rules/.test(u))); assert.ok(A.candidates(m, s.culprit, { affected: [s.affected], healthy: [s.healthy] }).refusal); }
});

test('audit: pseudonyms can be keyed; the same key gives the same pseudonym', () => { const plainId = bb.pseudonym('c', 'a@b.c'); process.env.BLACKBOX_PSEUDONYM_KEY = 'k'; try { const k = bb.pseudonym('c', 'a@b.c'); assert.notEqual(k, plainId); assert.equal(k, bb.pseudonym('c', 'a@b.c')); } finally { delete process.env.BLACKBOX_PSEUDONYM_KEY; } });

test('audit: healthy users keep their own traits, so an offline CLI incident can run from plan to rollback', () => {
  const d = tmp(); const sys = buildSystem('checkout', { seed: 4 }); const st = join(d, 'env.json'); writeFileSync(st, JSON.stringify({ ...sys.doc, experiments: [] })); const env = { BLACKBOX_FILE: join(d, 'l.jsonl') }; const go = (...x) => run([...x, '--case', 'I'], env); go('incident', 'open', '--title', 't');
  const f = ['--flag', sys.culprit, '--affected', 'synthetic-user', '--healthy', 'synthetic-healthy', '--traits', '{"plan":"beta"}', '--healthy-traits', '{"group":"legacy"}', '--state', st, '--health', `node -e process.exit(0)`]; const p = go('incident', 'plan', ...f); assert.equal(p.j.summary.healthy, 'PASSED', p.out);
  const id = p.j.summary.plan_id; const pf = join(d, 'plans', `${id}.json`); const { plan } = JSON.parse(readFileSync(pf)); const tok = C.approve(plan, { approver: 'p', interactive: true, answers: { environment: plan.environment, operation: plan.operation, hash: plan.plan_hash.slice(0, 12) } }).token; writeFileSync(pf, JSON.stringify({ plan, token: tok })); C.moveAttempt(env.BLACKBOX_FILE, 'I', plan.attempt, 'APPROVAL_GRANTED');
  assert.match(run(['incident', 'apply', '--plan', id, '--offline', '--case', 'J'], env).j.summary.error, /belongs to case I/); assert.equal(go('incident', 'apply', '--plan', id, '--offline').j.status, 'WRITE_SUCCEEDED_VERIFIED'); assert.match(go('incident', 'verify', '--plan', id, '--offline', '--health', 'node --version').j.summary.error, /approved plan verifies health with/); const cf = join(d, 'plans', `${id}.cohort.json`); const good = readFileSync(cf, 'utf8'); writeFileSync(cf, good.replace('"enabled":false', '"enabled":true')); assert.match(go('incident', 'verify', '--plan', id, '--offline').j.summary.error, /not the one in the approved plan/); writeFileSync(cf, good); const v = go('incident', 'verify', '--plan', id, '--offline'); assert.equal(v.j.status, 'RECOVERY_CONFIRMED_WITH_TELEMETRY_LIMITATION', v.out); assert.equal(C.caseState(env.BLACKBOX_FILE, 'I').case, 'RECOVERY_CONFIRMED'); assert.equal(go('incident', 'apply', '--plan', id, '--offline').j.status, 'REFUSED_APPROVAL_INVALID', 'no replay');
});

test('audit: bad settings, null audit rows and null ledger lines give a clean error or an honest result', () => {
  for (const env of [{ BLACKBOX_RANKING_TOP: 'abc' }, { BLACKBOX_OUTPUT_MAXCHARS: '1' }]) { const r = run(['doctor'], env); assert.equal(r.code, 1); assert.equal(r.err, ''); assert.match(r.j.summary.error, /configuration/); }
  const tl = A.timeline({ audit: [null, 5, { created_date: '2026-01-01T00:00:00Z', log: { x: 1 } }], incidentAt: '2026-01-01T00:00:00Z', flags: ['a'] }); assert.equal(tl.unparsed.length, 2); assert.throws(() => A.timeline({ audit: 'x', incidentAt: '2026-01-01T00:00:00Z' }), /not a list/);
  const g = new Gateway({ run: () => ({ ran: true, status: 0, stdout: '{"results":[null,{"id":1,"created_date":"2026-01-01T00:00:00Z"}]}', out: '' }) }).auditPages(); assert.equal(g.entries.length, 1); assert.equal(g.complete, false); const f = join(tmp(), 'l'); for (const x of ['null', '5', '[]', '"x"']) { writeFileSync(f, `${x}\n`); assert.throws(() => bb.load(f), /ledger line 1/); }
});

// ---------- contract: Flagsmith CLI v2.0.0 (source) ----------
const cliWorld = (o = {}) => { const d = tmp(); const sf = join(d, 's.json'); writeFileSync(sf, JSON.stringify({ loggedIn: true, culprit: 'f', flags: { f: { enabled: true }, g: { enabled: true } }, overrides: {}, segments: [], members: {}, audit: [], ...o })); const env = { ...process.env, FLAGSMITH_BIN: join(ROOT, 'tests/fixtures/fake-flagsmith.mjs'), FAKE_FLAGSMITH_STATE: sf, BLACKBOX_FILE: join(d, 'l.jsonl') }; const go = (...x) => { const r = spawnSync(process.execPath, [join(S, 'blackbox.mjs'), ...x], { env, encoding: 'utf8' }); return { code: r.status, out: r.stdout + r.stderr, j: (() => { try { return JSON.parse(r.stdout.trim().split('\n').pop()); } catch { return null; } })() }; }; go('open', '--case', 'I', '--title', 't'); return { d, env, go, st: () => JSON.parse(readFileSync(sf)), gw: () => { const g = new Gateway({ bin: env.FLAGSMITH_BIN, retries: 0, run: (a) => bb.defaultRun(a, { env }) }); return g; } }; };

test('contract: without consent the CLI refuses and nothing changes; with consent it is recorded', () => {
  for (const flag of ['f', 'f,g']) { const w = cliWorld(); const r = w.go('contain', '--case', 'I', '--flag', flag, '--identity', 'u', '--waive-health', 'x'); assert.notEqual(r.code, 0); assert.match(r.out, /--yes once the person has agreed|RESTORE|could not be disabled/); assert.equal(w.st().flags.f.enabled, true); assert.equal(w.st().flags.g.enabled, true); }
  const w = cliWorld(); assert.equal(w.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'x', '--yes').code, 0); assert.equal(bb.load(w.env.BLACKBOX_FILE).find((e) => e.phase === 'CONTAIN').data.consent, true);
});

test('contract: a set refused for lack of consent reports the true state', () => { const w = cliWorld(); const r = w.go('contain', '--case', 'I', '--flag', 'f,g', '--identity', 'u', '--waive-health', 'x'); assert.deepEqual(Object.values(w.st().flags).map((x) => x.enabled), [true, true]); assert.equal(r.code, 7, r.out); assert.match(r.out, /nothing was changed/); assert.equal(w.go('contain', '--case', 'I', '--flag', 'f,g', '--identity', 'u', '--waive-health', 'x', '--yes').code, 0, 'a refusal does not block the next attempt'); });

test('contract: NOT_CONTAINED names the overrides that serve the flag', () => {
  const w = cliWorld({ overrides: { u: { f: true } }, segments: [{ id: 7, name: 'beta', overrides: { f: { enabled: true, priority: 0 } } }] }); const r = w.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'x', '--yes'); assert.equal(r.code, 3); assert.deepEqual(r.j.overrides, { identity: { enabled: true }, segments: [{ id: 7, name: 'beta', priority: 0, enabled: true }] });
  const s = cliWorld({ segments: [{ id: 7, name: 'beta', overrides: { f: { enabled: true, priority: 0 } } }], members: { u: [7] } }); const q = s.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'x', '--yes'); assert.equal(q.j.overrides.identity, 'none');
});

test('contract: traits reach the evaluation, and text the CLI would retype is refused', () => {
  const seen = []; const g = new Gateway({ run: (a) => { seen.push(a); return { ran: true, status: 0, stdout: '{"name":"f","enabled":true,"value":null}', out: '' }; } }); g.evaluate('f', 'u', { plan: 'beta', age: 42, vip: true, x: null }); assert.deepEqual(seen[0].slice(5, 13), ['--trait', 'plan=beta', '--trait', 'age=42', '--trait', 'vip=true', '--trait', 'x=null']);
  for (const t of [{ a: 'true' }, { a: '42' }, { a: 'null' }, { a: '1e3' }, { a: 'Infinity' }, { 'a=b': 1 }, { a: {} }, { a: 'x\ny' }]) assert.throws(() => g.evaluate('f', 'u', t), (e) => e.code === 'VALIDATION_ERROR', JSON.stringify(t));
});

test('contract: environment document uses the CLI command; usage errors and 401s are classified; audit is limited to one environment', () => {
  const w = cliWorld(); assert.equal(M.normalize(w.gw().environmentDocument()).environment.name, 'Production'); assert.throws(() => w.gw().api('api/v1/environment-document/'), (e) => e.code === 'AUTHENTICATION_ERROR'); assert.equal(w.gw().write({ type: 'SET_ENABLED', feature: 'f', enabled: false }).ok, true);
  const rows = [{ id: 1, created_date: '2026-01-01T00:00:00Z', environment: { id: 9, name: 'Staging' } }, { id: 2, created_date: '2026-01-01T00:00:00Z', environment: { id: 1, name: 'Production' } }, { id: 3, created_date: '2026-01-01T00:00:00Z', environment: null }]; const a = new Gateway({ run: () => ({ ran: true, status: 0, stdout: JSON.stringify({ results: rows }), out: '' }) }).auditPages({ environment: 'Production' }); assert.deepEqual(a.entries.map((e) => e.id), [2, 3]); assert.equal(a.other_environment, 1);
});

test('contract: every live operation compiles to the documented command, restores exactly, and refuses what the CLI cannot express', () => {
  const s = buildSystem('rollout', { seed: 5 }); const doc = structuredClone(s.doc); doc.identity_overrides = [{ identifier: 'u9', identity_features: [{ ...doc.feature_states[1], enabled: true, feature_state_value: 'v' }] }]; doc.feature_states[1].feature_state_value = 'old'; doc.project.segments.forEach((x) => x.feature_states.forEach((f) => { f.feature_segment.priority = x.id === 1 ? 0 : 1; })); const m = M.normalize(doc, { experiments: [] }); const f = s.culprit;
  const ops = [[{ type: 'SET_VALUE', feature: f, value: 'new' }, ['flag', 'update', f, '--value', 'new', '--type', 'string', '--yes']], [{ type: 'SET_VALUE', feature: f, value: 3 }, ['flag', 'update', f, '--value', '3', '--type', 'integer', '--yes']], [{ type: 'REMOVE_IDENTITY_OVERRIDE', feature: f, identity: 'u9' }, ['flag', 'delete', f, '--identifier', 'u9', '--yes']], [{ type: 'SET_SEGMENT_PRIORITIES', feature: f, order: [2, 1] }, ['flag', 'reorder', f, '2', '1', '--yes']]];
  for (const [op, argv] of ops) { assert.deepEqual(compileOp(op).slice(1), argv); const inv = M.inverseOp(m, op); assert.ok(compileOp(inv), JSON.stringify(inv)); assert.equal(M.fingerprint(M.applyOp(M.applyOp(m, op), inv)), M.fingerprint(m)); }
  for (const bad of [{ type: 'SET_VALUE', feature: f, value: 1.5 }, { type: 'SET_VALUE', feature: f, value: null }, { type: 'SET_VALUE', feature: f, value: '--x' }, { type: 'SET_VARIANT_WEIGHTS', feature: f, weights: { 1: 5 } }, { type: 'RESTORE_FEATURE', feature: f }]) assert.equal(compileOp(bad), null, JSON.stringify(bad));
  doc.project.segments.forEach((x) => x.feature_states.forEach((y) => { y.feature_segment.priority = x.id * 10; })); assert.equal(M.inverseOp(M.normalize(doc), { type: 'SET_SEGMENT_PRIORITIES', feature: f, order: [2, 1] }).type, 'RESTORE_FEATURE', 'sparse priorities cannot be restored by the CLI');
});

// ---------- Part 2 ----------
test('part 2: the environment key decides buckets, stays in memory only, and without it nothing is guessed', () => {
  const doc = (key) => ({ id: 77, name: 'E', ...(key ? { api_key: key } : {}), project: { id: 88, name: 'p', segments: [{ id: 3, rules: [{ type: 'ALL', conditions: [{ operator: 'PERCENTAGE_SPLIT', property_: '', value: '50' }] }], feature_states: [{ feature: { id: 1, name: 'f' }, enabled: true, feature_state_value: null, django_id: 2, feature_segment: { priority: 0 }, multivariate_feature_state_values: [] }] }] }, feature_states: [{ feature: { id: 1, name: 'f' }, enabled: false, feature_state_value: null, django_id: 1, multivariate_feature_state_values: [] }], identity_overrides: [] });
  const none = M.normalize({ ...doc(), id: 78 }, { experiments: [] }); assert.equal(M.keyFor(none, 'u'), undefined); assert.equal(A.generateCohort(none, 'f').uncovered.some((u) => /environment key is unknown/.test(u)), true); assert.throws(() => X.rehearseTraffic(none, 'f'), /environment key is unknown/);
  const m = M.normalize(doc('EnvKeyAbc123'), { experiments: [] }); assert.equal(M.keyFor(m, 'u'), 'EnvKeyAbc123_u'); assert.ok(!JSON.stringify(m).includes('EnvKeyAbc123')); const ids = Array.from({ length: 200 }, (_, i) => `u${i}`); assert.ok(ids.some((i) => M.evaluate(m, 'f', { identifier: i, traits: {}, key: M.keyFor(m, i) }).enabled !== M.evaluate(m, 'f', { identifier: i, traits: {}, key: `77_${i}` }).enabled), 'the old key gives different answers');
});

test('part 2: an interrupted write is recognised, repaired without losing a record, and never hides tampering', () => {
  const L = join(tmp(), 'l.jsonl'); bb.addEntry(L, { case: 'x', phase: 'DETECT', note: 'n' }); bb.addEvent(L, { case: 'x', type: 'TIMELINE_EVENT', data: { i: 1 } }); const whole = readFileSync(L, 'utf8');
  for (const cut of [5, 60, 200]) { writeFileSync(L, whole + whole.split('\n')[1].slice(0, cut)); assert.throws(() => bb.load(L), /INCOMPLETE_LAST_RECORD/); assert.throws(() => bb.addEvent(L, { case: 'x', type: 'TIMELINE_EVENT', data: {} }), /INCOMPLETE/); const r = bb.repair(L); assert.equal(r.records, 2); assert.ok(existsSync(r.fragment)); assert.equal(readFileSync(L, 'utf8'), whole); }
  writeFileSync(L, whole.trimEnd()); bb.addEvent(L, { case: 'x', type: 'TIMELINE_EVENT', data: { i: 2 } }); assert.equal(bb.load(L).length, 3, 'a lost newline does not glue two records'); assert.ok(bb.verifyChain(bb.load(L)).ok); assert.equal(bb.repair(L).repaired, false);
  writeFileSync(L, readFileSync(L, 'utf8').replace('"i":1', '"i":9') + '{"frag'); assert.throws(() => bb.repair(L), /tampered/); writeFileSync(L, whole.replace('"seq":1', '"seq" 1')); assert.throws(() => bb.load(L), /ledger line 1/);
});

test('part 2: a ledger and an export survive a CRLF checkout', async () => {
  const L = join(tmp(), 'l.jsonl'); bb.addEntry(L, { case: 'x', phase: 'DETECT', note: 'n' }); writeFileSync(L, readFileSync(L, 'utf8').replaceAll('\n', '\r\n')); assert.ok(bb.verifyChain(bb.load(L)).ok); bb.addEvent(L, { case: 'x', type: 'TIMELINE_EVENT', data: {} }); assert.ok(bb.verifyChain(bb.load(L)).ok);
  const d = tmp(); const git = (...a) => spawnSync('git', ['-C', d, '-c', 'core.autocrlf=true', '-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...a], { encoding: 'utf8' }); git('init', '-q'); const r = await runSystem('checkout', tmp(), { seed: 9 }); exportPackage(r.workflow.ledger, 'none', r.workflow.id, join(d, 'pkg')); git('add', '-A'); git('commit', '-qm', 'x'); const c = join(tmp(), 'clone'); spawnSync('git', ['-c', 'core.autocrlf=true', 'clone', '-q', d, c]); assert.equal(verifyExport(join(c, 'pkg')).ok, true, JSON.stringify(verifyExport(join(c, 'pkg')).problems));
});

test('part 2: when the result cannot be recorded after a write, the true result is still reported', () => {
  const s = buildSystem('checkout', { seed: 6 }); const r = A.candidates(s.model, s.culprit, { affected: [s.affected], healthy: [s.healthy], want: s.want }); const op = r.candidates[0].op; const reh = C.rehearse(new C.OfflineAdapter({ Production: s.model }), { source: 'Production', op, cohort: r.cohort.rows, want: s.want }); const p = C.makePlan({ model: s.model, environment: 'Production', op, rehearsal: reh, verification: { health: 'x' } }); const t = C.approve(p, { approver: 'p', interactive: true, answers: { environment: 'Production', operation: p.operation, hash: p.plan_hash.slice(0, 12) } }).token;
  const ad = new C.OfflineAdapter({ Production: s.model }); const x = C.execute(ad, p, t, { stateDir: tmp(), record: (ty) => { if (ty === 'APPLY_RESULT') throw new Error('disk full'); } }); assert.equal(x.status, 'WRITE_SUCCEEDED_VERIFIED'); assert.match(x.evidence_error, /disk full/); const b = C.rollback(ad, p, { stateDir: tmp(), record: () => { throw new Error('disk full'); } }); assert.equal(b.status, 'ROLLBACK_SUCCEEDED_VERIFIED'); assert.match(b.evidence_error, /disk full/);
  const pre = new C.OfflineAdapter({ Production: s.model }); assert.throws(() => C.execute(pre, p, t, { stateDir: tmp(), record: (ty) => { if (ty === 'APPLY_STARTED') throw new Error('disk full'); } })); assert.equal(pre.writes, 0, 'no evidence, no write');
});

test('part 2: waived health can be confirmed but says so; unwaived missing health cannot; different projects are not compared', async () => {
  const s = buildSystem('checkout', { seed: 7 }); const op = { type: 'SET_ENABLED', feature: s.culprit, segment: 1, enabled: false }; const p = C.makePlan({ model: s.model, environment: 'Production', op }); const ad = new C.OfflineAdapter({ Production: M.applyOp(s.model, op) }); const o = { adapter: ad, plan: p, affected: [s.affected], want: { enabled: false }, cohortBefore: [{ who: s.healthy, feature: s.culprit, result: { enabled: false, value: null, variant: null } }] }; assert.equal((await C.verifyLayers({ ...o, waiver: 'no check exists' })).overall, 'RECOVERY_CONFIRMED_HEALTH_WAIVED'); assert.equal((await C.verifyLayers(o)).overall, 'RECOVERY_UNKNOWN');
  const d = tmp(); const a = join(d, 'a.json'); const b = join(d, 'b.json'); writeFileSync(a, JSON.stringify(s.doc)); writeFileSync(b, JSON.stringify({ ...s.doc, project: { ...s.doc.project, id: 99 } })); assert.match(run(['multiverse', 'explain', '--good', a, '--state', b, '--identity', 'u', '--oracle', 'node --version'], { BLACKBOX_FILE: join(d, 'l') }).j.summary.error, /different projects/);
});

test('part 2: killing contain at any point leaves the flag proven, or visibly unresolved and recoverable', async () => {
  const tally = { off: 0, recovered: 0 };
  for (let i = 0; i < 14; i++) {
    const set = i % 2; const w = cliWorld({ culprit: 'f' }); const p = spawn(process.execPath, [join(S, 'blackbox.mjs'), 'contain', '--case', 'I', '--flag', set ? 'f,g' : 'f', '--identity', 'u', '--health', `node "${join(ROOT, 'tests/fixtures/fake-health.mjs')}"`, '--retries', '0', '--yes'], { env: w.env, stdio: 'ignore' });
    // Kill when the ledger reaches a chosen number of records, so every stage is hit on slow and fast machines alike.
    const stop = 2 + (i % 5); for (let t = 0; t < 400 && p.exitCode === null; t++) { let n = 0; try { n = readFileSync(w.env.BLACKBOX_FILE, 'utf8').split('\n').filter(Boolean).length; } catch { /* not yet */ } if (n >= stop) break; await new Promise((r) => setTimeout(r, 10)); }
    p.kill('SIGKILL'); await new Promise((r) => setTimeout(r, 400)); try { bb.load(w.env.BLACKBOX_FILE); } catch (e) { assert.match(e.message, /INCOMPLETE/); bb.repair(w.env.BLACKBOX_FILE); }
    const es = bb.load(w.env.BLACKBOX_FILE); assert.ok(bb.verifyChain(es).ok); const fl = w.st().flags; const off = !fl.f.enabled || !fl.g.enabled; const proven = es.some((e) => e.phase === 'PROVE' && e.data.kind === 'health' && e.data.verified); if (!off || proven) continue; tally.off++;
    assert.ok(bb.status(w.env.BLACKBOX_FILE, 'I').unresolved, es.map((e) => e.phase + (e.data.kind ?? '')).join(' ')); const again = w.go('contain', '--case', 'I', '--flag', fl.g.enabled ? 'g' : 'f', '--identity', 'u', '--waive-health', 'x', '--yes'); assert.notEqual(again.code, 0); assert.match(again.out, /recover --case I/); const no = w.go('recover', '--case', 'I'); assert.equal(no.j.outcome, 'CONSENT_REQUIRED'); assert.deepEqual(w.st().flags, fl); const r = w.go('recover', '--case', 'I', '--yes'); assert.equal(r.j.outcome, 'RECOVERED', r.out); assert.deepEqual(Object.values(w.st().flags).map((x) => x.enabled), [true, true]); assert.equal(bb.status(w.env.BLACKBOX_FILE, 'I').unresolved, undefined); assert.equal(w.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'x', '--yes').code, 0, 'a new attempt is possible'); tally.recovered++;
  }
  assert.ok(tally.off > 0 && tally.recovered === tally.off, JSON.stringify(tally));
});

test('part 2: recover refuses to guess', () => { const w = cliWorld(); assert.equal(w.go('recover', '--case', 'I', '--yes').j.outcome, 'NOTHING_TO_RECOVER'); bb.addEntry(w.env.BLACKBOX_FILE, { case: 'I', phase: 'SNAPSHOT', note: 's', data: { state: { enabled: true }, rollback_cmd: 'custom' } }); assert.equal(w.go('recover', '--case', 'I', '--yes').j.outcome, 'MANUAL_RECOVERY_REQUIRED'); const v = cliWorld(); bb.addEntry(v.env.BLACKBOX_FILE, { case: 'I', phase: 'SNAPSHOT', note: 's', data: { state: { feature: 'f', enabled: true, value: 'other' }, restore: { flag: 'f', segment: null }, rollback_cmd: 'x' } }); assert.equal(v.go('recover', '--case', 'I', '--yes').j.outcome, 'ROLLBACK_FAILED', 'changed by someone else since'); const u = cliWorld({ loggedIn: false }); bb.addEntry(u.env.BLACKBOX_FILE, { case: 'I', phase: 'SNAPSHOT', note: 's', data: { state: { enabled: true }, restore: { flag: 'f', segment: null }, rollback_cmd: 'x' } }); assert.equal(u.go('recover', '--case', 'I', '--yes').j.outcome, 'STATE_UNKNOWN'); });

// ---------- found on a real server ----------
test('live finding: evaluations that lag behind a write are waited for; a real override is still reported', () => {
  const go = (o, ...x) => { const w = cliWorld(o); return w.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'x', '--yes', '--interval-ms', '5', ...x); }; assert.equal(go({ evalLag: 3 }).code, 0); assert.equal(go({ evalLag: 3 }, '--retries', '0').code, 3, 'no patience'); assert.equal(go({ overrides: { u: { f: true } } }).code, 3);
});

test('live finding: hidden disabled flags are proven not served, and a broken CLI is still inconclusive', () => {
  const h = cliWorld({ hideDisabled: true, flags: { f: { enabled: false }, g: { enabled: true } } }).gw(); assert.deepEqual(h.evaluate('f', 'u'), { enabled: false, value: null, hidden: true }); assert.throws(() => h.evaluate('missing', 'u'), (e) => e.code === 'RESOURCE_NOT_FOUND');
  for (const flag of ['f', 'f,g']) { const w = cliWorld({ hideDisabled: true }); const r = w.go('contain', '--case', 'I', '--flag', flag, '--identity', 'u', '--waive-health', 'x', '--yes'); assert.equal(r.code, 0, r.out); assert.ok(bb.load(w.env.BLACKBOX_FILE).some((e) => e.data.evaluation === 'NOT_SERVED')); }
});

test('live finding: an audit log that shows nothing is never proof; last-update times are used and labelled', () => {
  const t = (m) => new Date(Date.now() - m * 60000).toISOString(); const w = cliWorld({ masterKey: true, stateTimes: [['f', t(5)], ['g', t(900)]] }); const r = w.go('investigate', '--case', 'I', '--incident-at', t(0), '--root', w.d); assert.equal(r.code, 0, r.out); assert.equal(r.j.evidence_source, 'FEATURE_STATE_TIMESTAMPS'); assert.equal(r.j.audit_complete, false); assert.equal(r.j.suspects[0].flag, 'f');
  const short = new Gateway({ run: () => ({ ran: true, status: 0, stdout: JSON.stringify({ results: [{ id: 1, created_date: t(10) }] }), out: '' }) }).auditPages({ since: t(600) }); assert.equal(short.complete, false); assert.match(short.truncated_reason, /does not reach back/); const full = new Gateway({ run: () => ({ ran: true, status: 0, stdout: JSON.stringify({ results: [{ id: 1, created_date: t(10) }, { id: 2, created_date: t(700) }] }), out: '' }) }).auditPages({ since: t(600) }); assert.equal(full.complete, true);
});

test('full configuration: a restore is only claimed when value, variants, segments and identity overrides are back too', () => {
  const doc = (o = {}) => ({ feature_states: [{ feature: { name: 'f' }, enabled: true, feature_state_value: o.v ?? 1, django_id: o.id ?? 1, multivariate_feature_state_values: [] }], project: { segments: [{ id: 3, feature_states: [{ feature: { name: 'f' }, enabled: o.seg ?? true, feature_segment: { priority: o.p ?? 0 } }] }] }, identity_overrides: [{ identifier: o.who ?? 'a@b.c', identity_features: [{ feature: { name: 'f' }, enabled: false }] }] }); const h = (o) => bb.configOf(doc(o), 'f').hash; assert.equal(h({ id: 9 }), h({})); for (const o of [{ v: 2 }, { seg: false }, { p: 1 }, { who: 'x' }]) assert.notEqual(h(o), h({}), JSON.stringify(o)); assert.ok(!JSON.stringify(bb.configOf(doc(), 'f')).includes('a@b.c')); assert.equal(bb.configOf({}, 'f'), null);
  // Somebody else changes a segment override while the flag is off: enabled is restored, the flag as a whole is not.
  const d = tmp(); const sf = join(d, 's.json'); const bin = join(d, 'cli.mjs'); writeFileSync(sf, '{"on":true,"seg":true}'); writeFileSync(bin, `import fs from 'node:fs'; const F=${JSON.stringify(sf)}; const s=JSON.parse(fs.readFileSync(F)); const a=process.argv.slice(2); if(a[1]==='disable'){s.on=false;s.seg=false} if(a[1]==='enable')s.on=true; fs.writeFileSync(F,JSON.stringify(s)); if(a[0]==='environment'){console.log(JSON.stringify({feature_states:[{feature:{name:'f'},enabled:s.on,feature_state_value:1}],project:{segments:[{id:3,feature_states:[{feature:{name:'f'},enabled:s.seg,feature_segment:{priority:0}}]}]},identity_overrides:[]}));process.exit(0)} console.log(JSON.stringify({enabled:s.on})); if(a.includes('--test')&&!s.on)process.exit(1);`);
  const L = join(d, 'l'); bb.addEntry(L, { case: 'I', phase: 'DETECT', note: 't' }); const h2 = join(d, 'h.mjs'); writeFileSync(h2, 'process.exit(1)'); const old = process.env.FLAGSMITH_BIN; process.env.FLAGSMITH_BIN = bin; try { assert.equal(bb.contain(L, { case: 'I', flag: 'f', identity: 'u', yes: true, health: `node "${h2}"`, retries: 0 }).outcome, 'ROLLBACK_FAILED'); } finally { if (old === undefined) delete process.env.FLAGSMITH_BIN; else process.env.FLAGSMITH_BIN = old; }
});

test('enrolled approvers: passphrase-protected keys, exact scope, one use, expiry, no fallback, pinned list', () => {
  const base = tmp(); const kf = join(base, 'k.pem'); assert.throws(() => enroll(base, 'ana', 'short', kf), /12 characters/); const en = enroll(base, 'ana', 'a long passphrase', kf); assert.match(readFileSync(kf, 'utf8'), /ENCRYPTED PRIVATE KEY/); assert.throws(() => createPrivateKey({ key: readFileSync(kf), passphrase: 'wrong wrong wrong' })); assert.throws(() => enroll(base, 'ana', 'a long passphrase', join(base, 'k2.pem')), /already enrolled/);
  const key = createPrivateKey({ key: readFileSync(kf), passphrase: 'a long passphrase' }); const signer = (b) => edSign(null, Buffer.from(b), key).toString('base64'); const w = cliWorld(); writeFileSync(join(w.d, 'approvers.json'), readFileSync(join(base, 'approvers.json'))); const con = (...x) => w.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'x', '--yes', ...x);
  assert.match(con().out, /signed consent/); const give = (o = {}) => giveConsent(w.d, { case: 'I', flags: ['f'], identity: 'u', approver: 'ana', signer, ...o }); for (const o of [{ flags: ['g'] }, { identity: 'other' }, { case: 'J' }, { segment: '7' }, { now: Date.now() - 1e9 }]) give(o); assert.match(con().out, /signed consent/, 'a consent for anything else does not count'); assert.throws(() => give({ approver: 'eve' }), /enrolled/); assert.throws(() => give({ signer: (b) => edSign(null, Buffer.from(b), generateKeyPairSync('ed25519').privateKey).toString('base64') }), /enrolled/);
  const cf = join(w.d, 'plans/consents.jsonl'); const c = give(); writeFileSync(cf, `${JSON.stringify({ ...c, sig: 'AAAA' })}\n`); assert.match(con().out, /signed consent/, 'forged'); writeFileSync(cf, `${JSON.stringify(c)}\n`); assert.equal(con().code, 0); const sf = join(w.d, 's.json'); const on = w.st(); on.flags.f.enabled = true; writeFileSync(sf, JSON.stringify(on)); const twice = con(); assert.notEqual(twice.code, 0); assert.match(twice.out, /signed consent/, 'a consent works once'); assert.equal(w.st().flags.f.enabled, true, 'nothing changed the second time'); const e = bb.load(w.env.BLACKBOX_FILE).find((x) => x.phase === 'CONTAIN'); assert.equal(e.data.consent_kind, 'ED25519'); assert.equal(e.data.approver, 'ana'); assert.ok(!readFileSync(w.env.BLACKBOX_FILE, 'utf8').includes('PRIVATE')); const v = cliWorld(); writeFileSync(join(v.d, 'approvers.json'), '{"approvers":[]}'); assert.match(v.go('contain', '--case', 'I', '--flag', 'f', '--identity', 'u', '--waive-health', 'x', '--yes').out, /malformed/, 'never read as nobody enrolled');
  process.env.BLACKBOX_APPROVERS_SHA256 = en.pin; try { assert.equal(bb.loadApprovers(base).length, 1); writeFileSync(join(base, 'approvers.json'), readFileSync(join(base, 'approvers.json'), 'utf8').replace('ana', 'eve')); assert.throws(() => bb.loadApprovers(base), /does not match/); assert.throws(() => bb.loadApprovers(tmp()), /does not match/); } finally { delete process.env.BLACKBOX_APPROVERS_SHA256; }
  for (const a of [['approver', 'enroll', '--name', 'x'], ['incident', 'consent', '--case', 'I', '--flag', 'f', '--identity', 'u', '--approver', 'ana']]) assert.equal(run(a, { BLACKBOX_FILE: join(tmp(), 'l') }).j.status, 'REFUSED', 'not at a terminal');
});

test('live experiment state comes from the server, never from the caller; a waiver is part of the signed plan', () => {
  const d = tmp(); assert.match(run(['inspect', '--experiments', '[]'], { FLAGSMITH_BIN: 'none', BLACKBOX_FILE: join(d, 'l') }).j.summary.error, /offline documents/); const s = buildSystem('checkout', { seed: 8 }); const op = { type: 'SET_ENABLED', feature: s.culprit, segment: 1, enabled: false }; const m = { ...s.model, experiments: null }; const mk = (w) => C.makePlan({ model: m, environment: 'Production', op, verification: { health: 'x' }, experimentWaiver: w }); assert.ok(C.policy(mk(null), m).includes('EXPERIMENT_STATE_UNKNOWN')); assert.ok(!C.policy(mk('feature not enabled on this plan'), m).some((b) => /EXPERIMENT/i.test(b))); assert.notEqual(mk('a').plan_hash, mk(null).plan_hash); assert.ok(C.policy(mk('x'), { ...m, experiments: [{ feature: s.culprit, status: 'running' }] }).includes('RUNNING_EXPERIMENT_AFFECTED'), 'a waiver never hides a known experiment');
});

test('locks across machines: a shared directory, host-aware leases, reused process ids', () => {
  const d = tmp(); const f = join(d, 'x'); const lock = `${f}.lock`; const hold = (owner, ageS) => { mkdirSync(lock); writeFileSync(join(lock, 'owner'), owner); const t = new Date(Date.now() - ageS * 1000); utimesSync(lock, t, t); };
  hold('1:n:other-host', 5000); assert.equal(bb.withLock(f, () => 1), 1, 'an expired lease of another machine'); process.env.BLACKBOX_LOCK_DIR = d; try { assert.equal(bb.mutationLock('/a'), bb.mutationLock('/b'), 'two workspaces share one mutation lock'); } finally { delete process.env.BLACKBOX_LOCK_DIR; }
  hold('1:n:other-host', 10); const p = spawn(process.execPath, ['--input-type=module', '-e', `import {withLock} from ${JSON.stringify(pathToFileURL(join(S, 'blackbox.mjs')).href)}; withLock(${JSON.stringify(f)}, () => console.log('got'));`]); let got = false; p.stdout.on('data', () => { got = true; });
  return new Promise((r) => setTimeout(r, 900)).then(() => { assert.equal(got, false, 'a live lease of another machine is respected even though that pid is unknown here'); p.kill(); const g = join(d, 'y'); mkdirSync(`${g}.lock`); writeFileSync(join(`${g}.lock`, 'owner'), `${process.pid}:n`); const t = new Date(Date.now() - 3.6e6); utimesSync(`${g}.lock`, t, t); assert.equal(bb.withLock(g, () => 2), 2, 'this process started after that lock, so its id was reused'); });
});

test('enrolled approvers: a plan runs only with a signature by an enrolled key over exactly that plan', () => {
  const s = buildSystem('checkout', { seed: 11 }); const r = A.candidates(s.model, s.culprit, { affected: [s.affected], healthy: [s.healthy], want: s.want }); const op = r.candidates[0].op; const reh = C.rehearse(new C.OfflineAdapter({ Production: s.model }), { source: 'Production', op, cohort: r.cohort.rows, want: s.want }); const mk = () => C.makePlan({ model: s.model, environment: 'Production', op, rehearsal: reh, verification: { health: 'x' } }); const p = mk();
  const k = generateKeyPairSync('ed25519'); const other = generateKeyPairSync('ed25519'); const approvers = [{ name: 'ana', public_key: k.publicKey.export({ type: 'spki', format: 'pem' }) }]; const by = (key) => (b) => edSign(null, Buffer.from(b), key).toString('base64'); const ans = (q) => ({ approver: 'ana', interactive: true, answers: { environment: 'Production', operation: q.operation, hash: q.plan_hash.slice(0, 12) } });
  assert.equal(C.approve(p, { ...ans(p), approvers }).granted, false); assert.equal(C.approve(p, { ...ans(p), approver: 'eve', approvers, signer: by(k.privateKey) }).granted, false); assert.equal(C.approve(p, { ...ans(p), approvers, signer: by(other.privateKey) }).granted, false);
  const good = C.approve(p, { ...ans(p), approvers, signer: by(k.privateKey) }).token; assert.equal(good.kind, 'ED25519'); assert.equal(C.checkApproval(p, good, { approvers }), null);
  const weak = C.approve(p, ans(p)).token; const hmac = C.approve(p, { ...ans(p), key: 'k' }).token; for (const [t, o] of [[weak, { approvers }], [hmac, { approvers, key: 'k' }], [{ ...good, sig: weak.sig }, { approvers }], [{ ...good, approver: 'eve' }, { approvers }], [{ ...good, at: '2020-01-01T00:00:00Z' }, { approvers }], [good, { approvers: [{ name: 'ana', public_key: other.publicKey.export({ type: 'spki', format: 'pem' }) }] }], [good, {}]]) assert.ok(C.checkApproval(p, t, o)); assert.ok(C.checkApproval(mk(), good, { approvers }), 'another plan'); assert.match(C.checkApproval(p, good, { approvers, now: Date.parse(p.expires_at) + 1 }), /expired/);
  const ad = new C.OfflineAdapter({ Production: s.model }); const d = tmp(); assert.equal(C.execute(ad, p, weak, { stateDir: d, approvers }).status, 'REFUSED_APPROVAL_INVALID'); assert.equal(ad.writes, 0); assert.equal(C.execute(ad, p, good, { stateDir: d, approvers }).status, 'WRITE_SUCCEEDED_VERIFIED'); assert.equal(C.execute(ad, p, good, { stateDir: d, approvers }).status, 'REFUSED_APPROVAL_INVALID', 'once');
});
