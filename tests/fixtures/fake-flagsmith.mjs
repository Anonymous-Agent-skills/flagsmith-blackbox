#!/usr/bin/env node
// TEST DOUBLE for the `flagsmith` CLI. Not Flagsmith. It reproduces only behaviour the CLI docs state:
//   - `eval <flag> --test` exits non-zero when the flag is disabled
//   - `flag enable|disable|update`, `flag get`, `feature list`, `api <path>`; --json/--jq are accepted
//   - every command fails when logged out
// The JSON output SHAPES below are assumptions (the real shapes are unverified), which is why the scripts
// under test search for keys instead of depending on an exact layout.
// State file: FAKE_FLAGSMITH_STATE = { loggedIn, flags:{name:{enabled,feature_state_value}},
//   overrides:{identity:{flag:bool}}, audit:[...] }
import { readFileSync, writeFileSync } from 'node:fs';

const file = process.env.FAKE_FLAGSMITH_STATE;
const st = JSON.parse(readFileSync(file, 'utf8'));
const save = () => writeFileSync(file, JSON.stringify(st));
const all = process.argv.slice(2);
const [a, b, c, ...rest] = all;
const opt = (name) => { const i = all.indexOf(name); return i >= 0 ? all[i + 1] : undefined; };
const fail = (msg, code = 1) => { console.error(msg); process.exit(code); };

if (!st.loggedIn) fail('error: not logged in. Run `flagsmith login`.');

if (a === 'flag' && b === 'get') {
  const f = st.flags[c]; if (!f) fail(`error: no such flag ${c}`);
  console.log(JSON.stringify({ name: c, enabled: f.enabled, feature_state_value: f.feature_state_value ?? null }));
} else if (a === 'flag' && (b === 'enable' || b === 'disable')) {
  if (!st.flags[c]) fail(`error: no such flag ${c}`);
  st.flags[c].enabled = b === 'enable'; save(); console.log(`${c} ${b}d`);
} else if (a === 'flag' && b === 'update') {
  if (!st.flags[c]) fail(`error: no such flag ${c}`);
  if (rest.includes('--enable')) st.flags[c].enabled = true;
  if (rest.includes('--disable')) st.flags[c].enabled = false;
  save(); console.log(`${c} updated`);
} else if (a === 'eval' || a === 'evaluate') {
  const f = st.flags[b]; if (!f) fail(`error: no such flag ${b}`);
  const id = opt('--identity');
  const eff = st.overrides?.[id]?.[b] ?? f.enabled;
  console.log(JSON.stringify({ name: b, enabled: eff, value: f.feature_state_value ?? null }));
  if (all.includes('--test') && !eff) process.exit(1);
} else if (a === 'feature' && b === 'list') {
  console.log(JSON.stringify(Object.keys(st.flags).map((name) => ({ name }))));
} else if (a === 'api') {
  if (b !== 'api/v1/audit/') fail(`error: 404 ${b}`);
  console.log(JSON.stringify({ count: st.audit.length, next: null, results: st.audit }));
} else {
  fail(`unsupported in test double: ${process.argv.slice(2).join(' ')}`, 2);
}
