// Multiverse: exact answers are checked against brute force; the bounded mode against the exact one.
import test from 'node:test';
import assert from 'node:assert/strict';
import { withApproval } from './fixtures/test-approver.mjs';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as bb from '../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import { commandOracle, coveringArray, ddmin, diagram, explain, explore, factorsBetween, minimalHittingSets, served, toggles, verifyCertificate } from '../skills/flagsmith-blackbox/scripts/engine/multiverse.mjs';
import { buildSystem } from '../skills/flagsmith-blackbox/scripts/engine/workflow.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)); const S = join(ROOT, 'skills/flagsmith-blackbox/scripts'); const tmp = () => mkdtempSync(join(tmpdir(), 'mv-'));
const on = (u) => Object.keys(u).filter((f) => u[f].enabled); const names = (n) => Array.from({ length: n }, (_, i) => `f${i}`);
const setup = (n, causes) => { const good = Object.fromEntries(names(n).map((f) => [f, { enabled: false, value: null }])); const bad = Object.fromEntries(names(n).map((f) => [f, { enabled: true, value: null }])); return { factors: factorsBetween(good, bad), base: bad, oracle: (u) => (causes.some((c) => c.every((f) => on(u).includes(f))) ? 'FAIL' : 'PASS') }; };

test('shapes: single, interaction, redundant, mixed; the blind spot of one-at-a-time is reported', () => {
  const r = (n, c) => explain(setup(n, c));
  const a = r(5, [['f2']]); assert.equal(a.shape, 'SINGLE_CAUSE'); assert.deepEqual(a.fixes, [['f2']]); assert.equal(a.responsibility.f2, 1); assert.equal(a.responsibility.f0, 0); assert.equal(a.one_at_a_time.blind_spot, false);
  const b = r(5, [['f1', 'f3']]); assert.equal(b.shape, 'INTERACTION'); assert.deepEqual(b.fixes, [['f1'], ['f3']]); assert.equal(b.responsibility.f1, 1);
  const c = r(5, [['f1'], ['f3']]); assert.equal(c.shape, 'REDUNDANT_CAUSES'); assert.deepEqual(c.smallest_fix, ['f1', 'f3']); assert.equal(c.responsibility.f1, 0.5); assert.equal(c.one_at_a_time.blind_spot, true);
  assert.equal(r(5, [['f0'], ['f1', 'f2']]).shape, 'MIXED'); for (const x of [a, b, c]) { assert.equal(x.status, 'EXPLAINED'); assert.equal(x.production_writes, 0); assert.equal(x.monotone, true); }
});

test('duality: on random monotone systems fixes are exactly the minimal hitting sets of the causes, and bounded agrees with exact', () => {
  let s = 5; const rnd = (n) => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return Math.floor((s / 4294967296) * n); };
  for (let k = 0; k < 60; k++) {
    const n = 4 + rnd(4); const causes = Array.from({ length: 1 + rnd(3) }, () => [...new Set(Array.from({ length: 1 + rnd(3) }, () => `f${rnd(n)}`))]); const e = explain(setup(n, causes));
    const min = causes.filter((c, i) => !causes.some((d, j) => (d.length < c.length || (d.length === c.length && j < i)) && d.every((x) => c.includes(x)))).map((c) => [...c].sort());
    const set = (xs) => xs.map((x) => [...x].sort().join()).sort(); assert.deepEqual(set(e.causes), set(min)); assert.deepEqual(set(e.fixes), set(minimalHittingSets(min, n)));
    const b = explain({ ...setup(n, causes), exactMax: 1 }); assert.equal(b.mode, 'BOUNDED'); assert.equal(b.smallest_fix.length, e.smallest_fix.length, 'bounded finds a minimum-size fix'); for (const c of b.causes) assert.ok(set(min).includes([...c].sort().join()));
  }
  const big = explain(setup(40, [['f3', 'f30'], ['f17']])); assert.equal(big.mode, 'BOUNDED'); assert.equal(big.status, 'EXPLAINED'); assert.equal(big.smallest_fix.length, 2); assert.ok(big.universes_run < 150, String(big.universes_run));
});

test('honesty: not reproduced, not a flag, unknown and flaky oracles, budget, non-monotone systems', () => {
  const s = setup(4, [['f1']]); assert.equal(explain({ ...s, oracle: () => 'PASS' }).status, 'NOT_REPRODUCED'); assert.equal(explain({ ...s, oracle: () => 'FAIL' }).status, 'NOT_A_FLAG_CAUSE'); assert.equal(explain({ ...s, oracle: () => 'UNKNOWN' }).status, 'ORACLE_UNKNOWN'); assert.equal(explain({ ...s, factors: [] }).status, 'NO_DIFFERENCE');
  assert.equal(explain({ ...setup(20, [['f1', 'f2'], ['f7']]), budget: 6 }).status, 'PARTIALLY_EXPLAINED'); const hole = explain({ ...s, oracle: (u) => (on(u).join() === 'f0,f1' ? 'UNKNOWN' : s.oracle(u)) }); assert.equal(hole.complete, false); assert.equal(hole.status, 'PARTIALLY_EXPLAINED');
  const nm = explain({ ...setup(3, []), oracle: (u) => (on(u).length === 3 || on(u).join() === 'f0' ? 'FAIL' : 'PASS') }); assert.equal(nm.monotone, false);
  let n = 0; const flaky = commandOracle('x', { repeat: 2, run: () => ({ ran: true, status: n++ % 2 }) }); assert.equal(flaky({}), 'UNKNOWN'); assert.equal(commandOracle('x', { run: () => ({ ran: true, status: 125 }) })({}), 'UNKNOWN'); assert.equal(commandOracle('x', { run: () => ({ ran: false }) })({}), 'UNKNOWN'); assert.throws(() => commandOracle(''), /needs a command/);
});

test('certificate: replays, detects tampering, detects a world where the claim is no longer true', () => {
  const s = setup(5, [['f1'], ['f3']]); const { certificate: c } = explain(s); assert.equal(verifyCertificate(c, s.oracle).status, 'REPRODUCED'); assert.equal(verifyCertificate(c).status, 'INTACT_NOT_REPLAYED'); assert.equal(verifyCertificate({ ...c, causes: [['f0']] }, s.oracle).status, 'CERTIFICATE_TAMPERED'); const w = verifyCertificate(c, setup(5, [['f1']]).oracle); assert.equal(w.status, 'NOT_REPRODUCED'); assert.ok(w.wrong.length); assert.equal(verifyCertificate(JSON.parse(JSON.stringify(c)), s.oracle).ok, true);
});

test('covering arrays cover every t-way combination; explore finds and shrinks every planted pair', () => {
  for (const [n, t] of [[4, 2], [10, 2], [6, 3]]) { const lv = Object.fromEntries(names(n).map((f, i) => [f, i % 3 ? [0, 1] : [0, 1, 2]])); const { rows } = coveringArray(lv, t); const ks = names(n); for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) for (const a of lv[ks[i]]) for (const b of lv[ks[j]]) assert.ok(rows.some((r) => r[ks[i]] === a && r[ks[j]] === b)); assert.ok(rows.length < Object.values(lv).reduce((p, l) => p * l.length, 1)); }
  const cur = Object.fromEntries(names(12).map((f) => [f, { enabled: false, value: null }])); for (const [a, b] of [['f0', 'f11'], ['f4', 'f5'], ['f2', 'f9']]) { const r = explore({ levels: toggles(cur), current: cur, oracle: (u) => (u[a].enabled && u[b].enabled ? 'FAIL' : 'PASS') }); assert.deepEqual(r.mines.map((m) => Object.keys(m.change).sort()), [[a, b]]); assert.equal(r.fuse, 2); assert.equal(r.status, 'SWEPT'); assert.ok(r.universes_run < 80); }
  assert.equal(explore({ levels: toggles(cur), current: cur, oracle: () => 'FAIL' }).status, 'ALREADY_FAILING'); const ok = explore({ levels: toggles(cur), current: cur, oracle: () => 'PASS' }); assert.deepEqual(ok.mines, []); assert.equal(ok.fuse, null); assert.equal(explore({ levels: toggles(cur), current: cur, oracle: () => 'PASS', budget: 2 }).status, 'INCOMPLETE'); assert.equal(explore({ levels: {}, current: {}, oracle: () => 'PASS' }).status, 'SWEPT');
});

test('ddmin is 1-minimal; the diagram is generated; undecidable flags are never guessed', () => {
  const f = (s) => ['a', 'd'].every((x) => s.includes(x)); assert.deepEqual(ddmin([...'abcdefgh'], f).sort(), ['a', 'd']); assert.match(diagram(explain(setup(3, [['f0'], ['f1']]))), /failure/); assert.match(diagram({ status: 'NOT_REPRODUCED' }), /NOT_REPRODUCED/);
  const s = buildSystem('checkout'); const ok = served(s.model, s.affected); assert.equal(ok.flags[s.culprit].enabled, true); assert.deepEqual(ok.undecided, []); const m = structuredClone(s.model); m.segments[1].rules = [{ type: 'ALL', conditions: [{ property_: 'plan', operator: 'REGEX', value: 'x' }], rules: [] }]; assert.deepEqual(served(m, s.affected).undecided, [s.culprit]);
});

test('set containment, real processes: partial failures restore everything; a wrong set is refuted and restored', () => {
  const d = tmp(); const sf = join(d, 's.json'); const health = join(d, 'h.mjs'); writeFileSync(health, "import fs from 'node:fs'; const f=JSON.parse(fs.readFileSync(process.env.FAKE_FLAGSMITH_STATE)).flags; process.exit(f.a.enabled||f.b.enabled?1:0);");
  const env = { ...process.env, FLAGSMITH_BIN: join(ROOT, 'tests/fixtures/fake-flagsmith.mjs'), FAKE_FLAGSMITH_STATE: sf, BLACKBOX_FILE: join(d, 'l.jsonl') }; const set = (o = {}) => writeFileSync(sf, JSON.stringify({ loggedIn: true, culprit: 'a', flags: { a: { enabled: true }, b: { enabled: true }, c: { enabled: true } }, overrides: {}, audit: [], ...o })); const flags = () => Object.entries(JSON.parse(readFileSync(sf)).flags).map(([k, v]) => k + Number(v.enabled)).join(); const raw = (...x) => { const r = spawnSync(process.execPath, [join(S, 'blackbox.mjs'), ...x], { env, encoding: 'utf8' }); let j = null; try { j = JSON.parse(r.stdout.trim().split('\n').pop()); } catch { /* text */ } return { code: r.status, out: r.stdout + r.stderr, j }; }; const go = (...x) => (x[0] === 'contain' ? withApproval(env.BLACKBOX_FILE, () => raw(...x)) : raw(...x)); const con = (f) => go('contain', '--case', 'I', '--flag', f, '--identity', 'u', '--health', `node "${health}"`, '--retries', '0', '--yes');
  set(); go('open', '--case', 'I', '--title', 't'); assert.equal(con('a').code, 4); assert.equal(con('b').code, 4); assert.equal(con('a,c').code, 4); assert.equal(flags(), 'a1,b1,c1', 'all restored'); const r = con('a,b'); assert.equal(r.code, 0, r.out); assert.equal(flags(), 'a0,b0,c1'); assert.ok(bb.verifyChain(bb.load(env.BLACKBOX_FILE)).ok); assert.match(con('a,c').out, /already disabled/); assert.equal(flags(), 'a0,b0,c1');
  set({ overrides: { u: { b: true } } }); go('open', '--case', 'J', '--title', 't'); const q = go('contain', '--case', 'J', '--flag', 'a,b', '--identity', 'u', '--health', `node "${health}"`, '--retries', '0', '--yes'); assert.equal(q.code, 3, q.out); assert.equal(flags(), 'a1,b1,c1', 'one flag not reaching the user undoes the whole set'); assert.notEqual(con('a,a').code, 0);
});

test('one command, incident to evidence; the demo proves the blind spot end to end', () => {
  const d = tmp(); const app = join(ROOT, 'demo/multiverse/run.mjs'); const mk = (n, on) => { const f = join(d, n); writeFileSync(f, JSON.stringify({ id: 1, name: 'Production', project: { id: 1, name: 'shop', segments: [] }, identity_overrides: [], experiments: [], feature_states: ['new_pricing', 'tax_engine_v2', 'dark_mode'].map((x, i) => ({ feature: { id: i + 1, name: x }, enabled: on.includes(x), feature_state_value: null, django_id: i + 1, multivariate_feature_state_values: [] })) })); return f; };
  const env = { ...process.env, BLACKBOX_FILE: join(d, 'l.jsonl') }; const ops = (...x) => { const r = spawnSync(process.execPath, [join(S, 'ops.mjs'), ...x], { env, encoding: 'utf8' }); return { code: r.status, j: JSON.parse(r.stdout) }; }; const out = join(d, 'capsule');
  const r = ops('incident', 'run', '--case', 'I', '--title', 'NaN totals', '--identity', 'user-9', '--good', mk('g.json', []), '--state', mk('b.json', ['new_pricing', 'dark_mode', 'tax_engine_v2']), '--oracle', `node "${app}" app`, '--dir', out); assert.equal(r.code, 0, JSON.stringify(r.j)); assert.equal(r.j.status, 'AWAITING_DECISION'); assert.deepEqual(r.j.summary.smallest_fix, ['new_pricing', 'tax_engine_v2']); assert.ok(r.j.summary.next_command.includes('new_pricing,tax_engine_v2')); for (const s of Object.values(r.j.summary.stages)) assert.notEqual(s, 'FAILED');
  const pm = readFileSync(join(out, 'postmortem.md'), 'utf8'); assert.match(pm, /REDUNDANT_CAUSES/); assert.match(pm, /```mermaid/); assert.ok(!readFileSync(env.BLACKBOX_FILE, 'utf8').includes('user-9')); assert.equal(ops('verify-export', '--dir', out).j.status, 'VERIFIED'); assert.equal(ops('multiverse', 'verify', '--certificate', join(out, 'certificate.json'), '--oracle', `node "${app}" app`).j.status, 'REPRODUCED');
  const demo = spawnSync(process.execPath, [app], { encoding: 'utf8' }); assert.equal(demo.status, 0, demo.stderr); assert.match(demo.stdout, /REFUTED_RESTORED[\s\S]*REDUNDANT_CAUSES[\s\S]*REPRODUCED[\s\S]*CERTIFICATE_TAMPERED[\s\S]*CONTAINED_AND_HEALTHY[\s\S]*loyalty/);
});

test('masking: failures that hide inside other failures are still found', () => {
  const cur = Object.fromEntries(names(9).map((f) => [f, { enabled: false, value: null }]));
  for (const planted of [[['f0'], ['f3', 'f7']], [['f1'], ['f2'], ['f4', 'f5'], ['f6', 'f8']], [['f0', 'f1'], ['f1', 'f2'], ['f7', 'f8']]]) { const r = explore({ levels: toggles(cur), current: cur, oracle: (u) => (planted.some((p) => p.every((f) => u[f].enabled)) ? 'FAIL' : 'PASS') }); assert.deepEqual(r.mines.map((m) => Object.keys(m.change).join()).sort(), planted.map((p) => p.join()).sort()); assert.equal(r.status, 'SWEPT'); assert.equal(r.coverage, 1); }
  let n = 0; const part = explore({ levels: toggles(cur), current: cur, oracle: () => (n++ === 2 ? 'UNKNOWN' : 'PASS') }); assert.ok(['SWEPT', 'INCOMPLETE'].includes(part.status));
});

test('audit: an undecided single revert is not reported as a blind spot, time limits stop the run, junk is not a certificate', () => {
  const s = setup(3, [['f0'], ['f1']]); const r = explain({ ...s, oracle: (u) => (on(u).length === 2 ? 'UNKNOWN' : s.oracle(u)) }); assert.equal(r.one_at_a_time.blind_spot, null); assert.equal(r.complete, false);
  assert.equal(explain({ ...s, maxMs: -1 }).status, 'ORACLE_UNKNOWN'); for (const j of [null, {}, 'x', { claims: [] }]) assert.equal(verifyCertificate(j, () => 'PASS').ok, false);
});
