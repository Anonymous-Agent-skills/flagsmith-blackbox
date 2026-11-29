// Differential test: our evaluator against the official Flagsmith engine shipped in @flagsmith/nodejs (an independent implementation).
// Where ours decides, it must agree. Where it cannot decide, it must say so instead of guessing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { evaluate, keyFor, normalize } from '../skills/flagsmith-blackbox/scripts/engine/model.mjs';

const E = join(fileURLToPath(new URL('..', import.meta.url)), 'node_modules/@flagsmith/nodejs/build/esm/flagsmith-engine');
const skip = existsSync(E) ? false : 'run npm install first';

test('evaluation agrees with the official engine on random environments', { skip }, async () => {
  const load = (f) => import(pathToFileURL(join(E, f)).href); const { getEvaluationResult, IdentityModel, TraitModel } = await load('index.js'); const { buildEnvironmentModel } = await load('environments/util.js'); const { getEvaluationContext } = await load('evaluation/evaluationContext/mappers.js');
  let s = 20261129; const n = (k) => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return Math.floor((s / 4294967296) * k); }; const pick = (xs) => xs[n(xs.length)];
  const OPS = ['EQUAL', 'NOT_EQUAL', 'CONTAINS', 'NOT_CONTAINS', 'GREATER_THAN', 'GREATER_THAN_INCLUSIVE', 'LESS_THAN', 'LESS_THAN_INCLUSIVE', 'IN', 'MODULO', 'IS_SET', 'IS_NOT_SET', 'PERCENTAGE_SPLIT', 'REGEX']; const VALS = ['a', 'ab', 'true', 'false', 'True', '1', '5', '10', '2.5', '', '3|1', '["a","5"]', '[5,1]', 'a,b,5', 'x', '1.2.3:semver', '50']; const TR = ['a', 'ab', '', true, false, 0, 1, 5, 10, 2.5, '5', 'x', null, undefined, 4]; const PROPS = ['p', 'q', 'r', '$.identity.identifier', '$.environment.name', '$.identity.traits.p', "$.identity.traits['q']", '$.flags.f1.enabled'];
  const cond = () => { const operator = pick(OPS); return { operator, property_: operator === 'PERCENTAGE_SPLIT' ? pick(['', null, '$.identity.identifier', 'p']) : pick(PROPS), value: operator === 'PERCENTAGE_SPLIT' ? String(n(101)) : pick(VALS) }; };
  const rule = (d) => ({ type: pick(['ALL', 'ANY', 'NONE']), conditions: Array.from({ length: n(3) }, cond), rules: d ? Array.from({ length: n(3) }, () => rule(d - 1)) : [] });
  let id = 1; const fs = (name, x = {}) => ({ feature: { id: Number(name.slice(1)) + 1, name, type: 'STANDARD' }, enabled: n(2) === 1, feature_state_value: pick([null, 'v', 5, true, '', 0, false]), django_id: id++, featurestate_uuid: '00000000-0000-4000-8000-000000000000', multivariate_feature_state_values: n(3) ? [] : Array.from({ length: 1 + n(3) }, (_, i) => ({ id: 10 - i + n(3) * 20, percentage_allocation: n(40), mv_fs_value_uuid: '00000000-0000-4000-8000-000000000001', multivariate_feature_option: { id: i, value: `mv${i}`, key: pick([undefined, `k${i}`]) } })), ...x });
  let decided = 0; let undecided = 0; const bad = []; const names = ['f0', 'f1'];
  for (let k = 0; k < 4000; k++) {
    const doc = { id: 1, api_key: 'envkey', name: 'Prod', project: { id: 1, name: 'p', hide_disabled_flags: false, organisation: { id: 1, name: 'o', feature_analytics: false, stop_serving_flags: false, persist_trait_data: true }, segments: Array.from({ length: n(4) }, (_, i) => ({ id: i + 1, name: `s${i}`, rules: Array.from({ length: n(3) }, () => rule(2)), feature_states: names.filter(() => n(2)).map((f) => fs(f, { feature_segment: { priority: n(3) } })) })) }, feature_states: names.map((f) => fs(f)), identity_overrides: n(3) ? [] : [{ identifier: 'user-1', identity_uuid: 'u', created_date: '2026-01-01T00:00:00Z', environment_api_key: 'envkey', identity_traits: [], identity_features: names.filter(() => n(2)).map((f) => fs(f)) }] };
    const traits = Object.fromEntries(['p', 'q', 'r'].map((t) => [t, pick(TR)]).filter(([, v]) => v !== undefined)); const identifier = pick(['user-1', 'user-2', '5']);
    const official = getEvaluationResult(getEvaluationContext(buildEnvironmentModel(structuredClone(doc)), new IdentityModel('2026-01-01', Object.entries(traits).map(([a, b]) => new TraitModel(a, b)), [], 'envkey', identifier))).flags; const m = normalize(doc, { experiments: [] });
    for (const f of names) {
      const e = evaluate(m, f, { identifier, traits, key: keyFor(m, identifier) }); if (e.enabled === undefined || e.unsupported.length) { undecided++; continue; }
      decided++; const o = official[f]; const got = JSON.stringify([e.enabled, e.value ?? null]); const exp = JSON.stringify([o.enabled, o.value ?? null]); if (got !== exp) bad.push({ f, got, exp, steps: e.steps, traits, identifier, doc });
    }
  }
  assert.equal(bad.length, 0, bad[0] && `${bad.length} disagreements, first: ${JSON.stringify(bad[0]).slice(0, 2500)}`); assert.ok(decided > 3000, `decided ${decided}, undecided ${undecided}`);
});
