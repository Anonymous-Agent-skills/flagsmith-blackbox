import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  addEntry, load, verifyChain, status, report, prove, pseudonym, checkpoint,
  verifyCheckpoints, exportCase, entryHash, GENESIS,
} from '../skills/flagsmith-blackbox/scripts/blackbox.mjs';

const dir = () => mkdtempSync(join(tmpdir(), 'bb-'));
const fresh = () => join(dir(), 'ledger.jsonl');
const T = (m) => `2026-11-29T14:${String(m).padStart(2, '0')}:00Z`;
const open = (f, id = 'INC-1') => addEntry(f, { case: id, phase: 'DETECT', note: 'checkout 500s', ts: T(2), data: { title: 'Checkout 500s', incident_at: T(2), identity: pseudonym(id, 'user-1') } });
const STATE = { enabled: true, feature_state_value: 'v2', overrides: [] };
const snap = (f, ts = T(5)) => addEntry(f, { case: 'INC-1', phase: 'SNAPSHOT', note: 'state saved', ts, data: { state: STATE, rollback_cmd: 'flagsmith flag enable new_pricing' } });
// a fake runner: maps a command string to {ran,status,out}; unknown commands "did not run"
const runner = (table) => (argv) => table[argv.join(' ')] ?? { ran: false, status: null, out: 'ENOENT' };
const OK = { ran: true, status: 0, out: 'ok' };

function fullCase(f, { health = true } = {}) {
  open(f);
  addEntry(f, { case: 'INC-1', phase: 'SUSPECT', note: 'ranked', ts: T(4), data: { suspects: [{ flag: 'new_pricing', share: 0.8, reasons: ['changed 6 min before'] }] } });
  snap(f);
  addEntry(f, { case: 'INC-1', phase: 'CONTAIN', note: 'killed', cmd: 'flagsmith flag disable new_pricing', ts: T(7) });
  const run = runner({ 'sane': OK, 'eval new_pricing --identity user-1 --test': { ran: true, status: 1, out: 'disabled' }, 'eval new_pricing --identity user-1 --json': { ran: true, status: 0, out: '{"enabled":false}' }, 'healthcheck': OK });
  prove(f, { case: 'INC-1', kind: 'flag', expect: 'fail', sanity: 'sane', argv: ['eval', 'new_pricing', '--identity', 'user-1', '--test'], ts: T(8), run });
  if (health) prove(f, { case: 'INC-1', kind: 'health', expect: 'pass', argv: ['healthcheck'], ts: T(9), run });
  addEntry(f, { case: 'INC-1', phase: 'FOLLOWUP', note: 'PR opened', ts: T(20), data: { url: 'https://example.test/pr/1' } });
}

test('rollback needs the FULL state and the script computes its hash', () => {
  const f = fresh(); open(f);
  assert.throws(() => addEntry(f, { case: 'INC-1', phase: 'CONTAIN', note: 'kill' }), /SNAPSHOT/);
  assert.throws(() => addEntry(f, { case: 'INC-1', phase: 'SNAPSHOT', note: 's', data: { rollback_cmd: 'r' } }), /data\.state/);
  const e = addEntry(f, { case: 'INC-1', phase: 'SNAPSHOT', note: 's', data: { state: STATE, rollback_cmd: 'r', state_hash: 'forged' } });
  assert.notEqual(e.data.state_hash, 'forged');
  assert.equal(e.data.state_hash.length, 64);
});

test('PROVE cannot be typed in; only the prove command can write it', () => {
  const f = fresh(); open(f); snap(f);
  addEntry(f, { case: 'INC-1', phase: 'CONTAIN', note: 'c' });
  assert.throws(() => addEntry(f, { case: 'INC-1', phase: 'PROVE', note: 'trust me', data: { verified: true } }), /produced by the prove command/);
});

test('prove runs the check and derives verified from the real exit code', () => {
  const f = fresh(); open(f); snap(f); addEntry(f, { case: 'INC-1', phase: 'CONTAIN', note: 'c' });
  const run = runner({ 'sane': OK, 'eval x --test': { ran: true, status: 0, out: 'still enabled' } });
  const e = prove(f, { case: 'INC-1', kind: 'flag', expect: 'fail', sanity: 'sane', argv: ['eval', 'x', '--test'], run });
  assert.equal(e.data.verified, false); // flag is still on: exit 0 where failure was required
});

test('a command that did not run (missing CLI) is never proof', () => {
  const f = fresh(); open(f); snap(f); addEntry(f, { case: 'INC-1', phase: 'CONTAIN', note: 'c' });
  const e = prove(f, { case: 'INC-1', kind: 'flag', expect: 'fail', sanity: 'sane', argv: ['nope'], run: runner({ sane: OK }) });
  assert.equal(e.data.verified, false);
  assert.equal(e.data.ran, false);
});

test('a must-fail proof needs a sanity command, and a failing sanity records nothing', () => {
  const f = fresh(); open(f); snap(f); addEntry(f, { case: 'INC-1', phase: 'CONTAIN', note: 'c' });
  assert.throws(() => prove(f, { case: 'INC-1', kind: 'flag', expect: 'fail', argv: ['x'], run: runner({}) }), /sanity/);
  const before = load(f).length;
  assert.throws(() => prove(f, { case: 'INC-1', kind: 'flag', expect: 'fail', sanity: 'sane', argv: ['x'], run: runner({ sane: { ran: true, status: 1, out: 'auth error' } }) }), /sanity command failed/);
  assert.equal(load(f).length, before);
});

test('cannot close with only the flag proof: recovery needs a health proof or a recorded waiver', () => {
  const f = fresh(); fullCase(f, { health: false });
  assert.throws(() => addEntry(f, { case: 'INC-1', phase: 'CLOSE', note: 'done' }), /health proof/);
  prove(f, { case: 'INC-1', kind: 'health', waive: 'no synthetic check exists yet' });
  addEntry(f, { case: 'INC-1', phase: 'CLOSE', note: 'closed' });
  assert.equal(status(f, 'INC-1').open, false);
  assert.match(report(f, 'INC-1'), /WAIVED \(no synthetic check exists yet\)/);
});

test('the flag proof can never be waived', () => {
  const f = fresh(); open(f);
  assert.throws(() => prove(f, { case: 'INC-1', kind: 'flag', waive: 'skip' }), /cannot be waived/);
});

test('real identities are pseudonymised in the command and output', () => {
  const f = fresh(); open(f); snap(f); addEntry(f, { case: 'INC-1', phase: 'CONTAIN', note: 'c' });
  const run = runner({ 'sane': OK, 'eval f --identity alice@corp.com --test': { ran: true, status: 1, out: 'alice@corp.com is off' } });
  const e = prove(f, { case: 'INC-1', kind: 'flag', expect: 'fail', sanity: 'sane', argv: ['eval', 'f', '--identity', 'alice@corp.com', '--test'], run });
  const raw = readFileSync(f, 'utf8');
  assert.ok(!raw.includes('alice@corp.com'));
  assert.ok(e.cmd.includes(pseudonym('INC-1', 'alice@corp.com')));
});

test('phases cannot go backwards and closed cases are sealed', () => {
  const f = fresh(); fullCase(f);
  assert.throws(() => addEntry(f, { case: 'INC-1', phase: 'SUSPECT', note: 'again' }), /go back/);
  addEntry(f, { case: 'INC-1', phase: 'CLOSE', note: 'closed' });
  assert.throws(() => addEntry(f, { case: 'INC-1', phase: 'FOLLOWUP', note: 'late' }), /closed/);
});

test('editing or deleting an entry is detected, and appending is then refused', () => {
  const f = fresh(); fullCase(f);
  writeFileSync(f, readFileSync(f, 'utf8').replace('killed', 'nothing happened'));
  const v = verifyChain(load(f));
  assert.equal(v.ok, false);
  assert.throws(() => addEntry(f, { case: 'INC-1', phase: 'CLOSE', note: 'x' }), /tampered/);
});

// An attacker with write access to the whole file can recompute every hash. The chain alone cannot see it.
function rewriteHistory(f) {
  const es = load(f);
  let prev = GENESIS;
  const out = es.map((e) => {
    const body = { ...e, note: e.phase === 'CONTAIN' ? 'did nothing' : e.note, prev };
    delete body.hash;
    const n = { ...body, hash: entryHash(body) };
    prev = n.hash;
    return JSON.stringify(n);
  });
  writeFileSync(f, out.join('\n') + '\n');
}

test('a fully recomputed chain passes the chain check but FAILS the checkpoint', () => {
  const d = dir(); const f = join(d, 'ledger.jsonl'); const cp = join(d, 'checkpoints.jsonl');
  fullCase(f);
  checkpoint(f, cp, { git: 'abc123' });
  rewriteHistory(f);
  assert.equal(verifyChain(load(f)).ok, true); // the forgery is internally consistent
  const cps = readFileSync(cp, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const r = verifyCheckpoints(load(f), cps);
  assert.equal(r.ok, false);
  assert.match(r.reason, /rewritten/);
});

test('signed checkpoints: the signature is verified with the key and rejected when forged', () => {
  const d = dir(); const f = join(d, 'ledger.jsonl'); const cp = join(d, 'checkpoints.jsonl');
  fullCase(f);
  checkpoint(f, cp, { key: 'k1', git: 'abc123' });
  const cps = readFileSync(cp, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(verifyCheckpoints(load(f), cps, 'k1'), { ok: true, checkpoints: 1, signedVerified: 1 });
  assert.equal(verifyCheckpoints(load(f), cps, 'wrong-key').ok, false);
});

test('secrets never reach the ledger', () => {
  const f = fresh(); open(f);
  addEntry(f, { case: 'INC-1', phase: 'SNAPSHOT', note: 'key ser.ABCDEFGHIJKLMNOP leaked', cmd: 'curl -H "Authorization: Api-Key abcdef123456"', data: { state: { a: 1 }, rollback_cmd: 'r' } });
  const raw = readFileSync(f, 'utf8');
  assert.ok(!raw.includes('ABCDEFGHIJKLMNOP') && !raw.includes('abcdef123456'));
});

test('report states time to contain, proofs, why each suspect, and the original state hash', () => {
  const f = fresh(); fullCase(f);
  const md = report(f, 'INC-1');
  assert.match(md, /Time to contain:\*\* 5 min/);
  assert.match(md, /changed 6 min before/);
  assert.match(md, /Original state hash/);
  assert.match(md, /\*\*flag\*\*: VERIFIED/);
  assert.match(md, /\*\*health\*\*: VERIFIED/);
});

test('an exported case package verifies offline with its own copy of the script', () => {
  const d = dir(); const f = join(d, 'ledger.jsonl'); const cp = join(d, 'checkpoints.jsonl');
  fullCase(f); checkpoint(f, cp, { git: 'abc123' });
  const out = join(d, 'pkg');
  exportCase(f, cp, 'INC-1', out);
  for (const x of ['blackbox.jsonl', 'postmortem.md', 'suspects.json', 'rollback.json', 'verification.json', 'blackbox.mjs', 'VERIFY.txt', 'checkpoints.jsonl']) assert.ok(existsSync(join(out, x)), x);
  const env = { ...process.env, BLACKBOX_FILE: join(out, 'blackbox.jsonl'), BLACKBOX_CHECKPOINTS: join(out, 'checkpoints.jsonl') };
  assert.equal(spawnSync('node', [join(out, 'blackbox.mjs'), 'verify'], { env }).status, 0);
  writeFileSync(join(out, 'blackbox.jsonl'), readFileSync(join(out, 'blackbox.jsonl'), 'utf8').replace('killed', 'x'));
  assert.equal(spawnSync('node', [join(out, 'blackbox.mjs'), 'verify'], { env }).status, 1);
});
