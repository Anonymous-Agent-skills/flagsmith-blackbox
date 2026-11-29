// npm run demo:multiverse. Two flags each break checkout on their own. One-at-a-time containment clears BOTH culprits;
// the multiverse proves the real cause without touching production, then the pair is contained as one step.
// The app below is real code run as a process. The flagsmith CLI is the TEST DOUBLE in tests/fixtures.
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { approveTest, enrollTest } from '../../tests/fixtures/test-approver.mjs';

const self = fileURLToPath(import.meta.url);
// ---------- the app: `run.mjs app` runs checkout once under the flags it is given ----------
if (process.argv[2] === 'app') {
  const uni = process.env.BLACKBOX_UNIVERSE; const src = JSON.parse(readFileSync(uni ?? process.env.FAKE_FLAGSMITH_STATE, 'utf8')).flags;
  const on = (f) => src[f]?.enabled === true;
  const price = on('new_pricing') ? Number(undefined) : 100; // bug 1: the new price service returns nothing
  const tax = on('tax_engine_v2') ? Number('n/a') : 20; // bug 2, independent of bug 1
  const total = price + tax; const points = on('loyalty') && on('gift_cards') ? total / 0 : 1; // bug 3: only together, not live yet
  process.exit(Number.isFinite(total) && Number.isFinite(points) ? 0 : 1);
}

const root = join(fileURLToPath(new URL('../..', import.meta.url))); const d = mkdtempSync(join(tmpdir(), 'multiverse-demo-')); const fx = join(d, 'fx'); cpSync(join(root, 'tests/fixtures'), fx, { recursive: true });
const S = join(root, 'skills/flagsmith-blackbox/scripts'); const sf = join(d, 'state.json'); const flags = { new_pricing: 1, tax_engine_v2: 1, dark_mode: 1, loyalty: 0, gift_cards: 0, banner: 1 };
writeFileSync(sf, JSON.stringify({ loggedIn: true, culprit: 'new_pricing', overrides: {}, audit: [], flags: Object.fromEntries(Object.entries(flags).map(([k, v]) => [k, { enabled: !!v }])) }));
const doc = (on) => { const f = join(d, `${on.join('-') || 'none'}.json`); writeFileSync(f, JSON.stringify({ id: 1, name: 'Production', project: { id: 1, name: 'shop', segments: [] }, identity_overrides: [], experiments: [], feature_states: Object.keys(flags).map((n, i) => ({ feature: { id: i + 1, name: n }, enabled: on.includes(n), feature_state_value: null, django_id: i + 1, multivariate_feature_state_values: [] })) })); return f; };
const bad = doc(Object.keys(flags).filter((k) => flags[k])); const good = doc([]);
const env = { ...process.env, FLAGSMITH_BIN: join(fx, 'fake-flagsmith.mjs'), FAKE_FLAGSMITH_STATE: sf, BLACKBOX_FILE: join(d, 'ledger.jsonl'), BLACKBOX_CHECKPOINTS: join(d, 'cp.jsonl') };
const oracle = `node "${self}" app`; const wrong = [];
const run = (script, args, want) => { const r = spawnSync(process.execPath, [join(S, script), ...args], { env, encoding: 'utf8' }); let j; try { j = JSON.parse((r.stdout || r.stderr).trim().split('\n').pop()); } catch { j = {}; } if (want !== undefined && r.status !== want) wrong.push(`${script} ${args.slice(0, 2).join(' ')}: expected exit ${want}, got ${r.status} ${r.stdout}${r.stderr}`); return j; };
const step = (t) => console.log(`\n== ${t}`); const contain = (f, want) => { const args = ['contain', '--case', 'INC-7', '--flag', f, '--identity', 'user-9', '--health', oracle, '--retries', '0']; enrollTest(d); approveTest(env.BLACKBOX_FILE, run('blackbox.mjs', args, 8).plan_id); return run('blackbox.mjs', args, want); }; // the approver is a labelled TEST APPROVER

step('1 ONE AT A TIME: the usual method');
run('blackbox.mjs', ['open', '--case', 'INC-7', '--title', 'Checkout totals are NaN', '--identity', 'user-9'], 0);
for (const f of ['new_pricing', 'tax_engine_v2', 'dark_mode', 'banner']) console.log(`   disable ${f.padEnd(14)} -> ${contain(f, 4).outcome}`);
console.log('   every flag was cleared. Both culprits included.');

step('2 MULTIVERSE: run the real app in counterfactual universes, production untouched');
const before = readFileSync(sf, 'utf8'); const cert = join(d, 'certificate.json');
const m = run('ops.mjs', ['multiverse', 'explain', '--case', 'INC-7', '--good', good, '--state', bad, '--identity', 'user-9', '--oracle', oracle, '--out', cert], 0).summary ?? {};
console.log(`   ${m.universes_run} of ${m.universes_possible} universes, mode ${m.mode}, shape ${m.shape}\n   minimal causes: ${JSON.stringify(m.causes)}\n   smallest fix:   ${JSON.stringify(m.smallest_fix)}\n   responsibility: ${JSON.stringify(m.responsibility)}`);
if (readFileSync(sf, 'utf8') !== before) wrong.push('production state changed during the analysis');
if (JSON.stringify(m.smallest_fix) !== '["new_pricing","tax_engine_v2"]') wrong.push('wrong fix');

step('3 CERTIFICATE: anyone can replay the proof; a forged one is caught');
console.log(`   replay  -> ${run('ops.mjs', ['multiverse', 'verify', '--certificate', cert, '--oracle', oracle], 0).status}`);
const forged = join(d, 'forged.json'); writeFileSync(forged, readFileSync(cert, 'utf8').replaceAll('tax_engine_v2', 'dark_mode')); console.log(`   forged  -> ${run('ops.mjs', ['multiverse', 'verify', '--certificate', forged, '--oracle', oracle], 1).status}`);

step('4 CONTAIN THE SET: one atomic step, both proven off, app healthy');
console.log(`   -> ${contain((m.smallest_fix ?? ['none']).join(','), 0).outcome}`);

step('5 NEXT INCIDENT: sweep every pair of flag states from the healthy configuration');
const x = run('ops.mjs', ['multiverse', 'explore', '--case', 'INC-7', '--state', doc(['dark_mode', 'banner']), '--identity', 'user-9', '--oracle', oracle], 1).summary ?? {};
console.log(`   ${x.rows} covering rows instead of ${x.combinations_possible} combinations; fuse length ${x.fuse}`); for (const y of x.mines ?? []) console.log(`   latent failure, ${y.distance} change(s) away: ${Object.keys(y.change).join(' + ')}`);
if (!(x.mines ?? []).some((y) => Object.keys(y.change).sort().join() === 'gift_cards,loyalty')) wrong.push('the latent interaction was not found');

step('6 EVIDENCE');
run('blackbox.mjs', ['checkpoint'], 0); console.log(`   ledger  -> ${JSON.stringify(run('blackbox.mjs', ['verify'], 0).ok)}`);
if (wrong.length) { console.error('DEMO FAILED', wrong); process.exitCode = 1; }
