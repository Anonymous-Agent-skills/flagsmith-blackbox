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
const root = JSON.parse(readFileSync(file, 'utf8')); let st = root;
const save = () => writeFileSync(file, JSON.stringify(root));
const all = process.argv.slice(2); const ei = all.indexOf('-e'); const ekey = ei >= 0 ? all.splice(ei, 2)[1] : null;
// Environments: root.envs = { name: { id, api_key, flags, segments, overrides } }. -e selects one by its client key. Like the real CLI (v2.0.0),
// FLAGSMITH_ENVIRONMENT_KEY silently wins over -e for evaluations.
const MAIN_KEY = 'ClientKeyProduction'; const envNamed = (n) => (n === (root.envName ?? 'Production') ? root : root.envs?.[n]);
const byKey = (k) => (k === MAIN_KEY ? root : Object.values(root.envs ?? {}).find((e) => e.api_key === k));
const pickEnv = (e) => { if (e && e !== root) st = new Proxy(e, { get: (t, k) => (k in t ? t[k] : root[k]), set: (t, k, v) => { (k === 'calls' ? root : t)[k] = v; return true; } }); };
if (ekey && !byKey(ekey)) { console.error(`Error: no environment with key ${ekey}`); process.exit(1); }
if (ekey) pickEnv(byKey(ekey));
if (['eval', 'evaluate'].includes(all[0]) && process.env.FLAGSMITH_ENVIRONMENT_KEY) { st = root; pickEnv(byKey(process.env.FLAGSMITH_ENVIRONMENT_KEY)); }
const [a, b, c, ...rest] = all;
const opt = (name) => { const i = all.indexOf(name); return i >= 0 ? all[i + 1] : undefined; };
const fail = (msg, code = 1) => { console.error(msg); process.exit(code); };
// Fault injection: st.die is a JS expression over `a` (argv) and `st`; a truthy result is the error text. st.lie names write verbs that exit 0 without writing.
st.calls = (st.calls ?? 0) + 1;
if (st.die) { const why = new Function('a', 'st', `return ${st.die}`)(all, st); save(); if (why) fail(`error: ${why}`); }
if (st.lie?.includes(b)) { console.log('{}'); process.exit(0); }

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
  st.flags[c].enabled = b === 'enable'; if (b === 'disable') for (const [n, x] of Object.entries(st.onDisable ?? {})) st.flags[n].enabled = x; save();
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
  if (b === undefined || b.startsWith('-')) { console.log(JSON.stringify({ flags: Object.fromEntries(Object.entries(st.flags).map(([n, x]) => [n, { name: n, enabled: st.overrides?.[id]?.[n] ?? (st.segments ?? []).filter((s) => s.overrides[n] && (st.members?.[id] ?? []).includes(s.id)).sort((p, q) => p.overrides[n].priority - q.overrides[n].priority)[0]?.overrides[n].enabled ?? x.enabled, value: x.feature_state_value ?? null }]).filter(([, x]) => x.enabled || !st.hideDisabled)) })); process.exit(0); }
  if (st.evalLag > 0) { st.evalLag--; save(); console.log(JSON.stringify({ name: b, enabled: true, value: null })); process.exit(0); }
  const f = st.flags[b]; if (!f) fail(`Error: no flag named "${b}" was resolved`);
  if (st.hideDisabled && !f.enabled) fail(`Error: no flag named "${b}" was resolved`);
  const eff = st.overrides?.[id]?.[b] 
    ?? (st.segments ?? []).filter((s) => s.overrides[b] && (st.members?.[id] ?? []).includes(s.id)).sort((x, y) => x.overrides[b].priority - y.overrides[b].priority)[0]?.overrides[b].enabled
    ?? f.enabled;
  console.log(JSON.stringify({ name: b, enabled: eff, value: f.feature_state_value ?? null }));
  if (all.includes('--test') && !eff) process.exit(1);
} else if (a === 'feature' && b === 'list') {
  console.log(JSON.stringify(Object.keys(st.flags).filter((n) => !st.archived?.includes(n) || all.includes('--include-archived')).map((name) => ({ id: FEATURE_ID(name), name }))));
} else if (a === 'feature' && b === 'update') {
  if (!st.flags[c]) fail(`Error: feature "${c}" not found`); if (st.archiveFails) fail('Error: PATCH returned 503');
  if (!st.lie?.includes('archive')) { const set = new Set(st.archived ?? []); if (all.includes('--archive')) set.add(c); if (all.includes('--unarchive')) set.delete(c); st.archived = [...set]; save(); } console.log(JSON.stringify({ id: FEATURE_ID(c), name: c })); // no confirmation and no archive state in the output, as in CLI v2.0.0
} else if (a === 'environment' && b === 'list') {
  console.log(JSON.stringify([{ id: 1, name: root.envName ?? 'Production', api_key: MAIN_KEY, project: 1 }, ...Object.entries(root.envs ?? {}).map(([name, e]) => ({ id: e.id, name, api_key: e.api_key, project: 1 }))]));
} else if (a === 'environment' && b === 'clone') {
  const from = envNamed(c); if (!from) fail(`Error: environment "${c}" not found in project 1`); if (envNamed(pos[0])) fail('Error: name already in use');
  if (st.cloneFails) fail('Error: POST returned 403 Forbidden: environment limit reached');
  const copy = (x) => JSON.parse(JSON.stringify(x ?? null)); const id = 2 + Object.keys(root.envs ?? {}).length; // identity overrides are NOT cloned, as on a real server
  const fl = copy(from.flags); if (root.partialClone) delete fl[Object.keys(fl).at(-1)];
  (root.envs ??= {})[pos[0]] = { id, api_key: `ClientKey${id}${pos[0].replace(/\W/g, '')}`, flags: fl, segments: copy(from.segments) ?? [], overrides: {} }; save();
  console.log(JSON.stringify({ id, name: pos[0], api_key: root.envs[pos[0]].api_key, project: 1 }));
} else if (a === 'environment' && b === 'delete') {
  if (!all.includes('--yes')) fail(`Error: pass --yes to confirm "delete environment ${c}" without an interactive terminal`, 2);
  if (!root.envs?.[c]) fail(`Error: environment "${c}" not found in project 1`); if (root.deleteFails) fail('Error: DELETE returned 503 service unavailable'); if (!root.deleteLies) delete root.envs[c]; save();
} else if (a === 'environment' && b === 'document') {
  if (c && !c.startsWith('-')) { const e = envNamed(c); if (!e) fail(`Error: environment "${c}" not found in project 1`); st = root; pickEnv(e); }
  const meName = st === root ? root.envName ?? 'Production' : Object.entries(root.envs).find(([, e]) => e.api_key === st.api_key)[0];
    console.log(JSON.stringify({
      id: st === root ? 1 : st.id, api_key: st === root ? MAIN_KEY : st.api_key, name: meName,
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
  } else if (/^api\/v1\/projects\/1\/features\/\d+\/$/.test(b)) { const n = Object.keys(st.flags)[Number(b.split('/')[5]) - 1]; if (!n) fail('Error: GET returned 404 Not Found'); console.log(JSON.stringify({ id: Number(b.split('/')[5]), name: n, is_archived: !!st.archived?.includes(n) })); } else if (b.startsWith('api/v1/features/featurestates/')) {
    console.log(JSON.stringify({ count: 1, next: null, results: (st.stateTimes ?? []).map(([n, t]) => ({ feature: FEATURE_ID(n), updated_at: t, feature_segment: null, identity: null })) }));
  } else if (b === 'version/' && st.version !== null) console.log(JSON.stringify(st.version ?? { experimentation_enabled: false }));
  else fail(`error: 404 ${b}`);
} else {
  fail(`unsupported in test double: ${process.argv.slice(2).join(' ')}`, 2);
}
