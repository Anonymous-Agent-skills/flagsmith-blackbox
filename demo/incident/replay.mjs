// REPLAY of a whole Black Box case. The real scripts run as child processes; the `flagsmith` CLI and the
// app's health check are TEST DOUBLES (tests/fixtures), so no Flagsmith is contacted and the audit log is
// a hand-written fixture. In a live run the same commands hit the real CLI.
//   npm run demo:incident            full walkthrough
//   BUDGET=1 npm run demo:incident   also prints an estimated context cost (chars/4)
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { load, entryHash, GENESIS } from '../../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import { approveTest, enrollTest } from '../../tests/fixtures/test-approver.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const BB = `${root}skills/flagsmith-blackbox/scripts/blackbox.mjs`;
const tmp = mkdtempSync(join(tmpdir(), 'blackbox-replay-'));
const ledger = join(tmp, 'blackbox.jsonl');
const stateFile = join(tmp, 'world.json');
const src = join(tmp, 'src'); mkdirSync(src);
writeFileSync(join(src, 'pricing.js'), 'if (flags.new_pricing) applyNewPricing();\n');
writeFileSync(join(src, 'ui.js'), 'if (flags.dark_mode) darkTheme();\n');

// The world: new_pricing changed 6 minutes before the incident (the obvious suspect), but the real
// culprit is dark_mode. The replay shows what happens when the top suspect is WRONG.
const incident = new Date(Date.now() - 20 * 60000).toISOString(); // the incident started 20 minutes ago
const at = (m) => new Date(Date.parse(incident) + m * 60000).toISOString();
writeFileSync(stateFile, JSON.stringify({
  loggedIn: true, culprit: 'dark_mode', overrides: {},
  flags: { new_pricing: { enabled: true }, dark_mode: { enabled: true } },
  audit: [
    { created_date: at(-42), log: 'New Flag / Remote Config created: new_pricing', author: { email: 'raj@shop.example' }, related_object_type: 'FEATURE' },
    { created_date: at(-6), log: 'Flag state / Remote Config value updated for feature: new_pricing', author: { email: 'raj@shop.example' }, related_object_type: 'FEATURE_STATE' },
    { created_date: at(-95), log: 'Flag state / Remote Config value updated for feature: dark_mode', author: { email: 'ana@shop.example' }, related_object_type: 'FEATURE_STATE' },
  ],
}));
const env = { ...process.env, BLACKBOX_FILE: ledger, BLACKBOX_CHECKPOINTS: join(tmp, 'checkpoints.jsonl'), FLAGSMITH_BIN: `${root}tests/fixtures/fake-flagsmith.mjs`, FAKE_FLAGSMITH_STATE: stateFile };
const HEALTH = `node "${root}tests/fixtures/fake-health.mjs"`;
const sizes = [];
const bb = (...args) => {
  try { const out = execFileSync('node', [BB, ...args], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); sizes.push(out.length); return { code: 0, out: out.trim() }; }
  catch (e) { const out = (e.stdout || e.stderr || '').trim(); sizes.push(out.length); return { code: e.status, out }; }
};
enrollTest(tmp); // the person who approves is a labelled TEST APPROVER
const step = (t) => console.log(`\n== ${t}`);
// Every step states the exit code it must produce; a replay that goes wrong fails instead of printing a wrong story.
const wrong = [];
const show = (r, want = 0) => { console.log(`   [exit ${r.code}] ${r.out}`); if (r.code !== want) wrong.push(`expected exit ${want}, got ${r.code}: ${r.out.slice(0, 160)}`); return r; };

step('1 DETECT: the affected user id is stored pseudonymised');
show(bb('open', '--case', 'INC-1', '--title', 'Checkout returns 500 for some users', '--incident-at', incident, '--identity', 'user-123'));

step('2 INVESTIGATE: one call reads the flags and audit log, counts code references, ranks, and logs it');
const inv = bb('investigate', '--case', 'INC-1', '--incident-at', incident, '--root', src);
for (const s of JSON.parse(inv.out).suspects) console.log(`   ${s.flag} ${Math.round(s.share * 100)}%: ${s.reasons.join('; ')}`);

// The order comes from the ranking and the outcome from the checks; neither is scripted here.
let n = 3; let contained = null;
for (const { flag } of JSON.parse(inv.out).suspects) {
  step(`${n++} CONTAIN suspect ${flag}: save state, disable, prove flag off, check the app`);
  const contain = () => bb('contain', '--case', 'INC-1', '--flag', flag, '--identity', 'user-123', '--health', HEALTH, '--retries', '0');
  const ask = show(contain(), 8); // nothing has changed yet: the exact step waits for a person
  console.log(`   [TEST APPROVER signs plan ${JSON.parse(ask.out).plan_id}]`); approveTest(ledger, JSON.parse(ask.out).plan_id);
  const r = contain();
  const culprit = JSON.parse(readFileSync(stateFile, 'utf8')).culprit;
  show(r, flag === culprit ? 0 : 4);
  if (r.code === 0) { contained = flag; break; }
  console.log(`   -> the app is still broken, so ${flag} was NOT the cause. It was restored automatically.`);
}
if (!contained) wrong.push('no suspect was contained');

step('guardrails that refuse');
show(bb('log', '--case', 'INC-1', '--phase', 'PROVE', '--note', 'trust me', '--data', '{"verified":true}'), 1);
show(bb('log', '--case', 'INC-1', '--phase', 'CLOSE', '--note', 'done'), 1);

step('FOLLOWUP, CLOSE, checkpoint, verify');
bb('log', '--case', 'INC-1', '--phase', 'FOLLOWUP', '--note', 'fix PR opened; re-introduce via flagsmith-prove-it', '--data', '{"url":"https://github.com/example/shop/pull/42"}');
show(bb('log', '--case', 'INC-1', '--phase', 'CLOSE', '--note', 'case closed'));
show(bb('checkpoint'));
show(bb('verify'));
console.log('\n' + bb('report', '--case', 'INC-1').out + '\n');

step('EXPORT: a package a second developer can verify without trusting the agent');
show(bb('export', '--case', 'INC-1', '--dir', join(tmp, 'INC-1-package')));

step('TAMPER ATTEMPTS');
const attempt = (label, mutate) => {
  const orig = readFileSync(ledger, 'utf8'); mutate();
  const r = bb('verify'); if (r.code !== 1) wrong.push(`tampering not detected: ${label}`); console.log(`   ${label} -> [exit ${r.code}] ${r.out}`);
  writeFileSync(ledger, orig);
};
attempt('edit one entry            ', () => writeFileSync(ledger, readFileSync(ledger, 'utf8').replace(`disabled ${contained}`, 'did nothing')));
attempt('rewrite + recompute chain ', () => {
  let prev = GENESIS;
  writeFileSync(ledger, load(ledger).map((e) => {
    const b = { ...e, note: e.phase === 'CONTAIN' ? 'did nothing' : e.note, prev }; delete b.hash;
    const n = { ...b, hash: entryHash(b) }; prev = n.hash; return JSON.stringify(n);
  }).join('\n') + '\n');
});
console.log('   (the second forgery is internally consistent: only the checkpoint exposes it)');

if (process.env.BUDGET || process.argv.includes('--budget')) {
  const skill = readFileSync(`${root}skills/flagsmith-blackbox/SKILL.md`, 'utf8').length;
  const out = sizes.reduce((n, c) => n + c, 0);
  console.log(`\nESTIMATED context cost (chars/4; excludes real flagsmith CLI output and the agent's own reasoning):\n  SKILL.md        ~${Math.ceil(skill / 4)} tokens\n  script outputs  ~${Math.ceil(out / 4)} tokens across ${sizes.length} calls (whole incident, including the wrong-suspect detour)`);
}
if (wrong.length) { console.error('REPLAY FAILED', wrong); process.exitCode = 1; }
