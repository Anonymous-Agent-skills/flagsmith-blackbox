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

// Contract read from the CLI source (v2.0.0): a write without a terminal needs --yes, otherwise it is a usage error (exit 2).
const WRITES = ['enable', 'disable', 'update', 'delete', 'reorder'];
if (a === 'flag' && WRITES.includes(b) && !all.includes('--yes') && !st.noConfirm) fail(`Error: pass --yes to confirm "Update ${c}?" without an interactive terminal`, 2);
const pos = rest.filter((x, i) => !x.startsWith('-') && !rest[i - 1]?.startsWith('--'));
if (!st.loggedIn) fail('error: not logged in. Run `flagsmith login`.');

// Optional segment mode: st.segments=[{id,name,rules,overrides:{flag:{enabled,priority}}}], st.members={identity:[segmentId]}.
// Its precedence code is deliberately independent of engine/trace.mjs, so comparing the two is a real comparison.
const seg = st.segments?.find((s) => String(s.id) === opt('--segment'));
const FEATURE_ID = (n) => Object.keys(st.flags).indexOf(n) + 1;
const fstate = (n, enabled, extra = {}) => ({ feature: { id: FEATURE_ID(n), name: n, type: 'STANDARD' }, enabled, feature_state_value: st.flags[n].feature_state_value ?? null, django_id: FEATURE_ID(n), multivariate_feature_state_values: [], ...extra });

if (a === '--version') {
  console.log('flagsmith-test-double 0.0.0');
} else if (a === 'flag' && b === 'update' && seg) {
  if (!st.failWrites) { seg.overrides[c].enabled = rest.includes('--enable'); save(); }
  if (st.failWrites || st.writeThenTimeout) fail('error: connection reset by peer');
  console.log(`${c} updated for segment ${seg.id}`);
} else if (a === 'flag' && b === 'get' && seg) {
  if (!seg.overrides[c]) fail(`Error: "${c}" has no override for segment ${seg.id} in Production`);
  console.log(JSON.stringify({ feature: c, type: 'standard', segment: { id: seg.id, name: seg.name }, priority: seg.overrides[c].priority, enabled: seg.overrides[c].enabled, value: null }));
} else if (a === 'flag' && opt('--identifier') !== undefined) {
  const id = opt('--identifier'); const o = st.overrides?.[id];
  if (b !== 'update' && o?.[c] === undefined) fail(`Error: "${c}" has no override for identifier "${id}" in Production`);
  if (b === 'delete') delete o[c];
  if (b === 'update') ((st.overrides ??= {})[id] ??= {})[c] = rest.includes('--enable');
  save(); console.log(JSON.stringify({ feature: c, type: 'standard', identifier: id, enabled: st.overrides[id]?.[c] ?? false, value: null }));
} else if (a === 'flag' && b === 'reorder') {
  pos.forEach((x, i) => { st.segments.find((y) => String(y.id) === x).overrides[c].priority = i; }); save(); console.log(`${c} reordered`);
} else if (a === 'flag' && b === 'list') {
  const f = opt('--feature');
  console.log(JSON.stringify((st.segments ?? []).filter((x) => x.overrides[f]).map((x) => ({ feature: f, type: 'standard', segment: { id: x.id, name: x.name }, priority: x.overrides[f].priority, enabled: x.overrides[f].enabled, value: null }))));
} else if (a === 'flag' && b === 'get') {
  const f = st.flags[c]; if (!f) fail(`error: no such flag ${c}`);
  console.log(JSON.stringify({ feature: c, type: 'standard', description: '', enabled: f.enabled, value: f.feature_state_value ?? null, segment_overrides: (st.segments ?? []).filter((x) => x.overrides[c]).length, identity_overrides: Object.values(st.overrides ?? {}).filter((x) => x[c] !== undefined).length, code_references: 0, lifecycle_stage: 'live' }));
} else if (a === 'flag' && (b === 'enable' || b === 'disable')) {
  if (!st.flags[c]) fail(`error: no such flag ${c}`);
  if (st.failWrites) fail('error: connection reset by peer');
  st.flags[c].enabled = b === 'enable'; save();
  if (st.writeThenTimeout) fail('error: connection reset by peer');
  console.log(`${c} ${b}d`);
} else if (a === 'flag' && b === 'update') {
  if (!st.flags[c]) fail(`error: no such flag ${c}`);
  if (rest.includes('--enable')) st.flags[c].enabled = true;
  if (rest.includes('--disable')) st.flags[c].enabled = false;
  if (opt('--value') !== undefined) st.flags[c].feature_state_value = opt('--type') === 'integer' ? Number(opt('--value')) : opt('--type') === 'boolean' ? opt('--value') === 'true' : opt('--value');
  save(); console.log(`${c} updated`);
} else if (a === 'eval' || a === 'evaluate') {
  const id = opt('--identity');
  if (b === undefined || b.startsWith('-')) { console.log(JSON.stringify({ flags: Object.fromEntries(Object.entries(st.flags).filter(([, x]) => x.enabled || !st.hideDisabled).map(([n, x]) => [n, { name: n, enabled: x.enabled, value: null }])) })); process.exit(0); }
  if (st.evalLag > 0) { st.evalLag--; save(); console.log(JSON.stringify({ name: b, enabled: true, value: null })); process.exit(0); }
  const f = st.flags[b]; if (!f) fail(`Error: no flag named "${b}" was resolved`);
  if (st.hideDisabled && !f.enabled) fail(`Error: no flag named "${b}" was resolved`);
  const eff = st.overrides?.[id]?.[b] 
    ?? (st.segments ?? []).filter((s) => s.overrides[b] && (st.members?.[id] ?? []).includes(s.id)).sort((x, y) => x.overrides[b].priority - y.overrides[b].priority)[0]?.overrides[b].enabled
    ?? f.enabled;
  console.log(JSON.stringify({ name: b, enabled: eff, value: f.feature_state_value ?? null }));
  if (all.includes('--test') && !eff) process.exit(1);
} else if (a === 'feature' && b === 'list') {
  console.log(JSON.stringify(Object.keys(st.flags).map((name) => ({ name }))));
} else if (a === 'environment' && b === 'document') {
    console.log(JSON.stringify({
      id: 1, api_key: 'ser.FAKEFAKEFAKE123', name: st.envName ?? 'Production',
      project: { id: 1, name: 'shop', segments: (st.segments ?? []).map((s) => ({ id: s.id, name: s.name, rules: s.rules ?? [], feature_states: Object.entries(s.overrides).map(([n, o]) => fstate(n, o.enabled, { feature_segment: { priority: o.priority } })) })) },
      feature_states: Object.entries(st.flags).map(([n, f]) => fstate(n, f.enabled)),
      identity_overrides: Object.entries(st.overrides ?? {}).map(([identifier, o]) => ({ identifier, identity_features: Object.entries(o).map(([n, en]) => fstate(n, en)) })),
    }));
} else if (a === 'api') {
  if (b.startsWith('api/v1/environment-document')) fail('{"detail":"Authentication credentials were not provided."}\nError: GET returned 401 Unauthorized');
  else if (/^api\/v1\/(projects\/1\/)?audit\/(\?|$)/.test(b)) {
    if (st.masterKey && !b.includes('projects/')) fail('Error: GET returned 500 Internal Server Error');
    const page = Number(new URLSearchParams(b.split('?')[1]).get('page') ?? 1);
    const size = st.pageSize ?? 1000;
    if (st.failPage === page) fail('error: 503 service unavailable');
    const more = page * size < st.audit.length;
    console.log(JSON.stringify({ count: st.audit.length, next: more ? `https://api.flagsmith.com/${b.split('?')[0]}?page=${page + 1}` : null, results: st.audit.slice((page - 1) * size, page * size) }));
  } else if (b.startsWith('api/v1/features/featurestates/')) {
    console.log(JSON.stringify({ count: 1, next: null, results: (st.stateTimes ?? []).map(([n, t]) => ({ feature: FEATURE_ID(n), updated_at: t, feature_segment: null, identity: null })) }));
  } else if (b === 'version/' && st.version) console.log(JSON.stringify(st.version));
  else fail(`error: 404 ${b}`);
} else {
  fail(`unsupported in test double: ${process.argv.slice(2).join(' ')}`, 2);
}
