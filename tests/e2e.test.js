// End-to-end: the real blackbox.mjs run as child processes against a test double named like the flagsmith
// CLI. This exercises real process boundaries, real exit codes and the real ledger on disk. It does NOT
// exercise real Flagsmith (see README, "Status").
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn, spawnSync } from 'node:child_process';
import { withApproval } from './fixtures/test-approver.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const BB = `${ROOT}skills/flagsmith-blackbox/scripts/blackbox.mjs`;
const FAKE = `${ROOT}tests/fixtures/fake-flagsmith.mjs`;
const HEALTH = `node "${ROOT}tests/fixtures/fake-health.mjs"`;
const INCIDENT = new Date(Date.now() - 20 * 60000).toISOString();
const at = (m) => new Date(Date.parse(INCIDENT) + m * 60000).toISOString();

function world(over = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'e2e-'));
  const src = join(dir, 'src'); mkdirSync(src);
  writeFileSync(join(src, 'checkout.js'), 'if (flags.new_pricing) price();\nif (flags.new_pricing) tax();\n');
  const state = {
    loggedIn: true, culprit: 'new_pricing',
    flags: { new_pricing: { enabled: true }, dark_mode: { enabled: true } },
    overrides: {},
    audit: [
      { created_date: at(-6), log: 'Flag state / Remote Config value updated for feature: new_pricing', author: { email: 'raj@shop.example' }, related_object_type: 'FEATURE_STATE' },
      { created_date: at(-300), log: 'Flag state / Remote Config value updated for feature: dark_mode', author: { email: 'ana@shop.example' }, related_object_type: 'FEATURE_STATE' },
    ],
    ...over,
  };
  const stateFile = join(dir, 'state.json');
  writeFileSync(stateFile, JSON.stringify(state));
  const env = { ...process.env, FLAGSMITH_BIN: FAKE, FAKE_FLAGSMITH_STATE: stateFile, BLACKBOX_FILE: join(dir, 'ledger.jsonl'), BLACKBOX_CHECKPOINTS: join(dir, 'cp.jsonl') };
  const once = (...args) => {
    const r = spawnSync('node', [BB, ...args], { env, encoding: 'utf8' });
    const text = r.status === 0 ? r.stdout : r.stdout || r.stderr;
    let json; try { json = JSON.parse(text.trim().split('\n').pop()); } catch { /* markdown report */ }
    return { code: r.status, json, j: json, text: r.stdout, err: r.stderr };
  };
  // A stand-in for the person approves exactly the plan that contain printed, then the same command runs again.
  const bb = (...args) => (args[0] === 'contain' ? withApproval(env.BLACKBOX_FILE, () => once(...args)) : once(...args));
  const flags = () => JSON.parse(readFileSync(stateFile, 'utf8')).flags;
  const setState = (f) => { const s = JSON.parse(readFileSync(stateFile, 'utf8')); f(s); writeFileSync(stateFile, JSON.stringify(s)); };
  return { dir, src, bb, flags, setState, env, stateFile };
}
const open = (w, id = 'INC-1') => w.bb('open', '--case', id, '--title', 'Checkout 500s', '--incident-at', INCIDENT, '--identity', 'user-123');
const CONTAIN = (flag, extra = []) => ['contain', '--case', 'INC-1', '--flag', flag, '--identity', 'user-123', '--health', HEALTH, '--retries', '0', '--yes', ...extra];

test('happy path: investigate -> contain -> follow-up -> close -> verify -> export, all through the CLI', () => {
  const w = world();
  assert.equal(open(w).code, 0);
  const inv = w.bb('investigate', '--case', 'INC-1', '--incident-at', INCIDENT, '--root', w.src);
  assert.equal(inv.code, 0, inv.err);
  assert.equal(inv.json.suspects[0].flag, 'new_pricing');
  assert.match(inv.json.suspects[0].reasons.join(' '), /referenced by 1 file\b/);

  const c = w.bb(...CONTAIN('new_pricing'));
  assert.equal(c.code, 0, c.err);
  assert.equal(c.json.outcome, 'CONTAINED_AND_HEALTHY');
  assert.equal(w.flags().new_pricing.enabled, false);

  assert.equal(w.bb('status', '--case', 'INC-1').json.missing.length, 1); // only the follow-up is left
  assert.equal(w.bb('log', '--case', 'INC-1', '--phase', 'FOLLOWUP', '--note', 'issue opened', '--data', '{"url":"https://x.test/1"}').code, 0);
  assert.equal(w.bb('log', '--case', 'INC-1', '--phase', 'CLOSE', '--note', 'closed').code, 0);
  assert.equal(w.bb('checkpoint').code, 0);
  assert.equal(w.bb('verify').json.ok, true);
  const rep = w.bb('report', '--case', 'INC-1').text;
  assert.match(rep, /Time to contain/);
  const raw = readFileSync(w.env.BLACKBOX_FILE, 'utf8');
  assert.ok(!raw.includes('user-123'), 'real identity must not be in the ledger');
  assert.ok(!raw.includes(FAKE), 'no local filesystem path of the CLI binary in the evidence');
});

test('wrong suspect: the app is still broken, so the flag is RESTORED and the next suspect is contained', () => {
  const w = world({ culprit: 'dark_mode' });
  open(w);
  w.bb('investigate', '--case', 'INC-1', '--incident-at', INCIDENT, '--root', w.src);
  const first = w.bb(...CONTAIN('new_pricing'));
  assert.equal(first.code, 4);
  assert.equal(first.json.outcome, 'REFUTED_RESTORED');
  assert.equal(w.flags().new_pricing.enabled, true, 'an unrelated flag must not be left disabled in production');
  assert.match(w.bb('status', '--case', 'INC-1').json.missing.join(), /SNAPSHOT/);

  const second = w.bb(...CONTAIN('dark_mode'));
  assert.equal(second.code, 0, second.err);
  assert.equal(w.flags().dark_mode.enabled, false);
  w.bb('log', '--case', 'INC-1', '--phase', 'FOLLOWUP', '--note', 'issue', '--data', '{}');
  assert.equal(w.bb('log', '--case', 'INC-1', '--phase', 'CLOSE', '--note', 'closed').code, 0);
  const rep = w.bb('report', '--case', 'INC-1').text;
  assert.match(rep, /ROLLED BACK: new_pricing was not the cause/);
  assert.equal(w.bb('verify').json.ok, true);
});

test('a logged-out CLI changes nothing and cannot pass as proof', () => {
  const w = world({ loggedIn: false });
  open(w);
  const r = w.bb(...CONTAIN('new_pricing'));
  assert.notEqual(r.code, 0);
  assert.match(r.err, /authenticated|Nothing was changed/);
  assert.equal(w.flags().new_pricing.enabled, true);
  assert.match(w.bb('status', '--case', 'INC-1').json.missing.join(), /SNAPSHOT/);
});

test('an identity override still serving the flag is reported, not claimed as contained', () => {
  const w = world({ overrides: { 'user-123': { new_pricing: true } } });
  open(w);
  const r = w.bb(...CONTAIN('new_pricing'));
  assert.equal(r.code, 3);
  assert.equal(r.json.outcome, 'NOT_CONTAINED');
  assert.match(r.json.reason, /override/);
});

test('the recovery check must be decided before anything is changed', () => {
  const w = world();
  open(w);
  const r = w.bb('contain', '--case', 'INC-1', '--flag', 'new_pricing', '--identity', 'user-123');
  assert.notEqual(r.code, 0);
  assert.match(r.err, /Nothing was changed/);
  assert.equal(w.flags().new_pricing.enabled, true);
});

test('a flag that is already off is refused: it is not what is serving the failure', () => {
  const w = world({ flags: { new_pricing: { enabled: false }, dark_mode: { enabled: true } } });
  open(w);
  const r = w.bb(...CONTAIN('new_pricing'));
  assert.notEqual(r.code, 0);
  assert.match(r.err, /already disabled/);
});

test('waiving the health check is recorded and shown, never silent', () => {
  const w = world();
  open(w);
  const r = w.bb('contain', '--case', 'INC-1', '--flag', 'new_pricing', '--identity', 'user-123', '--yes', '--waive-health', 'no health endpoint yet');
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.outcome, 'CONTAINED_HEALTH_WAIVED');
  assert.match(w.bb('report', '--case', 'INC-1').text, /WAIVED \(no health endpoint yet\)/);
});

test('twelve concurrent writers keep one valid chain with no lost entries', async () => {
  const w = world();
  await Promise.all(Array.from({ length: 12 }, (_, i) => new Promise((res) => {
    spawn('node', [BB, 'open', '--case', `C${i}`, '--title', 't'], { env: w.env }).on('close', res);
  })));
  const v = w.bb('verify');
  assert.equal(v.json.ok, true);
  assert.equal(v.json.entries, 12);
});
