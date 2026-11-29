// Engine 03 (canonical state), 05 (evaluation trace + taxonomy), 18 (digital twin).
import { createHash } from 'node:crypto';
import { canon, sha, redact } from '../blackbox.mjs';
import { entity } from './core.mjs';

// ---------- 03: a field is VALUE, NULL, MISSING or UNSUPPORTED. Never coerced by truthiness. ----------
const field = (o, k, ok = () => true) =>
  !o || typeof o !== 'object' || !(k in o) || o[k] === undefined ? { state: 'MISSING' }
  : o[k] === null ? { state: 'NULL', value: null }
  : ok(o[k]) ? { state: 'VALUE', value: o[k] } : { state: 'UNSUPPORTED', value: o[k] };
const isBool = (v) => typeof v === 'boolean';
const isScalar = (v) => ['string', 'number', 'boolean'].includes(typeof v);
const val = (f) => (f?.state === 'VALUE' ? f.value : undefined);

export const own = (o, k) => (o && Object.hasOwn(o, k) ? o[k] : undefined); // names like "constructor" are data, not prototype members
const bad = (what) => { throw new Error(`unsupported environment document: ${what}`); };
const list = (x, what) => (x === undefined ? [] : !Array.isArray(x) ? bad(`${what} is not a list`) : x.every((y) => y && typeof y === 'object' && !Array.isArray(y)) ? x : bad(`${what} contains something that is not an object`));
const okRules = (rs, depth = 0) => Array.isArray(rs) && depth < 50 && rs.every((r) => r && typeof r === 'object' && ['ALL', 'ANY', 'NONE'].includes(r.type) && (r.conditions === undefined || (Array.isArray(r.conditions) && r.conditions.every((c) => c && typeof c === 'object' && typeof c.operator === 'string'))) && (r.rules === undefined || okRules(r.rules, depth + 1)));
const fs = (s) => ({
  enabled: field(s, 'enabled', isBool), value: field(s, 'feature_state_value', isScalar),
  hash_id: s?.django_id ?? s?.featurestate_uuid ?? null,
  variants: Array.isArray(s?.multivariate_feature_state_values) && s.multivariate_feature_state_values.every((v) => v && typeof v === 'object')
    ? s.multivariate_feature_state_values.map((v) => ({ id: v.id ?? v.multivariate_feature_option?.id ?? null, order: v.id ?? (/^[0-9a-f-]{32,36}$/i.test(v.mv_fs_value_uuid ?? '') ? v.mv_fs_value_uuid.replace(/-/g, '').toLowerCase() : '\uffff'), key: field(v.multivariate_feature_option, 'key'), value: field(v.multivariate_feature_option, 'value', isScalar), weight: field(v, 'percentage_allocation', (x) => typeof x === 'number') }))
    : s && 'multivariate_feature_state_values' in s ? { state: 'UNSUPPORTED' } : [],
});

// Flagsmith buckets by `<environment key>_<identifier>`. The key is remembered for this process only: never in the model, a report or a file.
const KEYS = new Map();
export const keyFor = (m, identifier) => { const k = KEYS.get(`${m.project?.id}/${m.environment?.id}`); return k === undefined ? undefined : `${k}_${identifier}`; };
// Input: a Flagsmith environment document. Raw evidence is kept (redacted) beside the normalised values.
export function normalize(doc, { project, environment, experiments = null } = {}) {
  if (!doc || typeof doc !== 'object' || !Array.isArray(doc.feature_states)) bad('feature_states is missing');
  if (doc.project !== undefined && (!doc.project || typeof doc.project !== 'object' || Array.isArray(doc.project))) bad('project is not an object');
  const unknowns = [];
  // Servers that do not hash by the composite key use an internal id we do not have, so nothing is decided for them.
  if (typeof doc.api_key === 'string' && doc.api_key && doc.use_identity_composite_key_for_hashing !== false) KEYS.set(`${doc.project?.id ?? null}/${doc.id ?? null}`, doc.api_key);
  const m = {
    schema: 1, project: { id: doc.project?.id ?? null, name: project ?? doc.project?.name ?? null },
    environment: { id: doc.id ?? null, name: environment ?? doc.name ?? null },
    features: {}, segments: {}, experiments, unknowns, raw: redact({ ...doc, api_key: undefined }),
  };
  if (experiments === null) unknowns.push('experiments were not retrieved');
  for (const s of list(doc.feature_states, 'feature_states')) {
    const n = s.feature?.name;
    if (!n) { unknowns.push('a feature state has no feature name'); continue; }
    m.features[n] = { name: n, id: s.feature.id ?? null, type: s.feature.type ?? null, tags: s.feature.tags ?? null, ...fs(s), segment_overrides: [], identity_overrides: {} };
  }
  if (!doc.project || !('segments' in doc.project)) unknowns.push('segments were not in the document');
  for (const sg of list(doc.project?.segments, 'project.segments')) {
    m.segments[sg.id] = { id: sg.id, name: sg.name ?? null, rules: okRules(sg.rules) ? sg.rules : null };
    if (!okRules(sg.rules)) unknowns.push(`segment ${sg.id} rules are missing or malformed`);
    for (const s of list(sg.feature_states, 'segment feature_states')) {
      const f = own(m.features, s.feature?.name);
      if (!f) { unknowns.push(`segment ${sg.id} overrides an unknown feature`); continue; }
      f.segment_overrides.push({ segment: sg.id, priority: field(s.feature_segment, 'priority', (x) => typeof x === 'number'), ...fs(s) });
    }
  }
  if (!('identity_overrides' in doc)) unknowns.push('identity overrides were not in the document');
  for (const io of list(doc.identity_overrides, 'identity_overrides')) for (const s of list(io.identity_features, 'identity_features')) {
    const f = own(m.features, s.feature?.name);
    if (f) f.identity_overrides[io.identifier] = fs(s);
  }
  for (const f of Object.values(m.features)) {
    f.segment_overrides.sort((a, b) => (val(a.priority) ?? Infinity) === (val(b.priority) ?? Infinity) ? a.segment - b.segment : (val(a.priority) ?? Infinity) - (val(b.priority) ?? Infinity));
    for (const k of ['enabled', 'value']) if (f[k].state === 'UNSUPPORTED' || (k === 'enabled' && f[k].state !== 'VALUE')) unknowns.push(`${f.name}.${k} is ${f[k].state}`);
  }
  return m;
}
const strip = (m) => ({ project: m.project, environment: m.environment, features: m.features, segments: m.segments, experiments: m.experiments });
// A feature-state id is server-managed. It matters only where it decides variant buckets.
function stable(k, v) { return k === 'hash_id' && Array.isArray(this.variants) && !this.variants.length ? undefined : v; }
export const fingerprint = (m) => sha(canon(JSON.parse(JSON.stringify(strip(m), stable))));
// Ids that legitimately differ between an environment and its clone are left out.
export const configFingerprint = (m) => sha(canon(JSON.parse(JSON.stringify({ features: m.features, segments: m.segments }, (k, v) => (k === 'hash_id' ? undefined : v)))));
export const featureFingerprint = (f) => sha(canon(JSON.parse(JSON.stringify(f ?? null, stable))));
// What a snapshot of this feature really covers. Anything unsupported or missing makes it incomplete.
export function snapshotCoverage(m, feature) {
  const f = own(m.features, feature); if (!f) return { complete: false, fields: { feature: 'MISSING' } };
  const ok = (x) => (['VALUE', 'NULL'].includes(x?.state) ? 'COVERED' : x?.state ?? 'MISSING'); const list = (xs, g) => (!Array.isArray(xs) ? 'UNSUPPORTED' : xs.map(g).find((x) => x !== 'COVERED') ?? 'COVERED');
  const vars = [f, ...f.segment_overrides, ...Object.values(f.identity_overrides)];
  const fields = { environment: m.environment.name ? 'COVERED' : 'MISSING', enabled: f.enabled.state === 'VALUE' ? 'COVERED' : f.enabled.state, value: ok(f.value), variants: list(vars.map((x) => x.variants), (v) => (Array.isArray(v) ? list(v, (y) => ok(y.value)) : 'UNSUPPORTED')), weights: list(vars.flatMap((x) => (Array.isArray(x.variants) ? x.variants : [{}])), (v) => ok(v.weight)), segment_overrides: m.unknowns.some((u) => /^segment/.test(u)) ? 'MISSING' : list(f.segment_overrides, (o) => (o.enabled.state === 'VALUE' ? ok(o.value) : o.enabled.state)), priority: list(f.segment_overrides, (o) => ok(o.priority)), identity_overrides: m.unknowns.some((u) => /^identity/.test(u)) ? 'MISSING' : list(Object.values(f.identity_overrides), (o) => (o.enabled.state === 'VALUE' ? ok(o.value) : o.enabled.state)) };
  return { complete: Object.values(fields).every((x) => x === 'COVERED'), fields };
}
// The one snapshot format, for planned changes and for emergency containment. Identifiers are hashed. What it does NOT hold is listed.
export const SNAPSHOT_EXCLUDES = ['identity traits stored on the server', 'change requests and scheduled changes', 'feature description, owners and metadata', 'archive state (project level; see ARCHIVE_FEATURE)', 'server-managed ids, versions and timestamps'];
export function captureSnapshot(m, features, at = new Date().toISOString()) {
  const parts = Object.fromEntries([features].flat().map((n) => {
    const f = own(m.features, n);
    return [n, { state_hash: featureFingerprint(f), coverage: snapshotCoverage(m, n), segments: Object.fromEntries((f?.segment_overrides ?? []).map((o) => [o.segment, sha(canon(m.segments[o.segment] ?? null))])), state: f ? { ...f, identity_overrides: Object.fromEntries(Object.entries(f.identity_overrides).map(([k, v]) => [sha(k), v])) } : null }];
  }));
  const body = JSON.parse(JSON.stringify({ schema: 'ConfigurationSnapshot/1', project: m.project, environment: m.environment, environment_hash: fingerprint(m), features: parts, unsupported: SNAPSHOT_EXCLUDES, unknowns: m.unknowns }));
  return { ...body, complete: Object.values(parts).every((p) => p.coverage.complete), taken_at: at, snapshot_id: `SNAP-${sha(canon(body)).slice(0, 16)}` };
}
export function snapshotIntact(s) {
  if (!s || typeof s !== 'object') return false;
  const { snapshot_id, taken_at, complete, ...body } = s;
  return snapshot_id === `SNAP-${sha(canon(body)).slice(0, 16)}` && complete === Object.values(body.features ?? {}).every((p) => p.coverage?.complete);
}
export function diff(a, b, path = '') {
  if (canon(a ?? null) === canon(b ?? null) && (a === undefined) === (b === undefined)) return [];
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) return [...new Set([...Object.keys(a), ...Object.keys(b)])].sort().flatMap((k) => diff(a[k], b[k], path ? `${path}.${k}` : k));
  return [{ path, before: a === undefined ? { state: 'MISSING' } : a, after: b === undefined ? { state: 'MISSING' } : b }];
}

// ---------- 05: evaluation. Precedence: identity override > segment override (lowest priority number) > default. ----------
// Same construction as the open-source Flagsmith engine: md5(ids joined by ",") mod 9999 / 9998 * 100.
export function hashPct(ids, n = 1) {
  const s = Array(n).fill(ids.map(String)).flat().join(',');
  const p = (Number(BigInt(`0x${createHash('md5').update(s).digest('hex')}`) % 9999n) / 9998) * 100;
  return p === 100 ? hashPct(ids, n + 1) : p;
}
const cast = (v, like) => (typeof like === 'boolean' ? !['False', 'false'].includes(v) : typeof like === 'number' ? parseFloat(v) : String(v));

const UNKNOWN_PATH = Symbol('unknown');
// Segment properties are trait names or context paths. Paths this offline model cannot answer stay undecided.
function property(p, who, m, log, sg) {
  if (!String(p).startsWith('$.')) return own(who.traits, p);
  const t = /^\$\.identity\.traits\.(.+)$/.exec(p)?.[1] ?? /^\$\.identity\.traits\['(.+)'\]$/.exec(p)?.[1];
  if (t !== undefined) return own(who.traits, t);
  if (p === '$.identity.identifier') return who.identifier;
  if (p === '$.environment.name' && m.environment.name !== null) return m.environment.name;
  if (p === '$.identity.key' && who.key !== undefined) return who.key;
  log.unsupported.push(`segment ${sg.id} reads ${p}`); return UNKNOWN_PATH;
}
function condition(c, sg, who, log, m) {
  const op = c.operator; const p = c.property_ ?? c.property;
  if (op === 'PERCENTAGE_SPLIT') {
    const key = p ? (String(p).startsWith('$.') ? property(p, who, m, log, sg) : undefined) : who.key;
    if (key === UNKNOWN_PATH) return null;
    if (!p && who.key === undefined) { log.unsupported.push('PERCENTAGE_SPLIT needs the identity hash key'); return null; }
    if (!key) return false;
    const pct = hashPct([sg.id, key]);
    log.facts.push({ kind: 'percentage', segment: sg.id, pct, limit: Number(c.value) });
    return pct <= parseFloat(String(c.value));
  }
  if (!p) return false;
  const t = property(p, who, m, log, sg);
  if (t === UNKNOWN_PATH) return null;
  if (op === 'IS_SET') return t !== undefined && t !== null;
  if (op === 'IS_NOT_SET') return t === undefined || t === null;
  if (t === undefined) { log.facts.push({ kind: 'trait_missing', segment: sg.id, trait: p }); return false; }
  if (t === null) { log.facts.push({ kind: 'trait_null', segment: sg.id, trait: p }); return false; }
  if (op === 'REGEX' || /:semver$/.test(String(c.value)) || typeof t === 'object' || (c.value !== null && typeof c.value === 'object' && op !== 'IN')) { log.unsupported.push(`${op} on ${p} is SDK-dependent`); return null; }
  if (typeof t === 'number' && Number.isNaN(parseFloat(c.value)) && !['MODULO', 'IN', 'CONTAINS', 'NOT_CONTAINS'].includes(op)) log.facts.push({ kind: 'trait_type', segment: sg.id, trait: p });
  if (typeof t === 'string' && /GREATER|LESS/.test(op) && !Number.isNaN(Number(c.value))) log.facts.push({ kind: 'trait_type', segment: sg.id, trait: p });
  const v = cast(c.value, t);
  switch (op) {
    case 'EQUAL': return t === v;
    case 'NOT_EQUAL': return t !== v;
    case 'CONTAINS': return typeof t === 'string' && t !== '' && t.includes(v);
    case 'NOT_CONTAINS': return typeof t === 'string' && !!c.value && !t.includes(String(c.value));
    case 'GREATER_THAN': return t > v;
    case 'GREATER_THAN_INCLUSIVE': return t >= v;
    case 'LESS_THAN': return t < v;
    case 'LESS_THAN_INCLUSIVE': return t <= v;
    case 'IN': {
      if (!t || typeof t === 'boolean') return false;
      let xs = c.value; if (typeof xs === 'string') { try { const j = JSON.parse(xs); if (Array.isArray(j)) xs = j; } catch { /* comma list */ } }
      return (Array.isArray(xs) ? xs : String(xs).split(',')).includes(String(t)); // numbers inside a JSON list do not match text
    }
    case 'MODULO': { const n = parseFloat(t); const q = String(c.value ?? '').split('|'); const [d, r] = q.map(parseFloat); return q.length === 2 && !Number.isNaN(n) && !Number.isNaN(d) && !Number.isNaN(r) && d !== 0 && n % d === r; }
    default: log.unsupported.push(`operator ${op}`); return null;
  }
}
// Three-valued: null means "could not be decided".
const all3 = (xs) => (xs.includes(false) ? false : xs.includes(null) ? null : true);
const any3 = (xs) => (xs.includes(true) ? true : xs.includes(null) ? null : false);
const not3 = (x) => (x === null ? null : !x);
// Conditions and nested rules are each combined by the rule's type, as in the official engine.
const combine = (type, xs) => (!xs.length ? true : type === 'ANY' ? any3(xs) : type === 'NONE' ? not3(any3(xs)) : all3(xs));
function rule(r, sg, who, log, m) {
  return all3([combine(r.type, (r.conditions ?? []).map((c) => condition(c, sg, who, log, m))), combine(r.type, (r.rules ?? []).map((x) => rule(x, sg, who, log, m)))]);
}
export function inSegment(sg, who, log = { facts: [], unsupported: [] }, m = { environment: { name: null } }) {
  if (!Array.isArray(sg?.rules)) { log.unsupported.push(`segment ${sg?.id} rules unavailable`); return null; }
  return sg.rules.length ? all3(sg.rules.map((r) => rule(r, sg, who, log, m))) : false;
}

export function evaluate(m, feature, who) {
  const log = { facts: [], unsupported: [] }; const steps = [];
  const f = own(m.features, feature);
  const base = { kind: 'SIMULATED_PREDICTION', feature };
  if (!f) return { ...base, found: false, enabled: undefined, source: 'NONE', steps: ['feature not in this environment'], ...log };
  let src = f; let source = 'ENVIRONMENT_DEFAULT'; let segment;
  if (own(f.identity_overrides, who.identifier)) { src = own(f.identity_overrides, who.identifier); source = 'IDENTITY_OVERRIDE'; steps.push('identity override applies'); } else {
    const matched = [];
    for (const o of f.segment_overrides) {
      const hit = inSegment(m.segments[o.segment], who, log, m);
      steps.push(`segment ${o.segment} (priority ${val(o.priority) ?? 'unknown'}): ${hit === null ? 'UNDECIDED' : hit ? 'match' : 'no match'}`);
      if (hit === null && !matched.length) return { ...base, found: true, enabled: undefined, source: 'UNDECIDED', steps, matched, ...log };
      if (hit) matched.push(o);
    }
    if (matched.length) {
      src = matched[0]; source = 'SEGMENT_OVERRIDE'; segment = src.segment;
      if (val(src.priority) === undefined || matched.slice(1).some((o) => val(o.priority) === val(src.priority))) log.facts.push({ kind: 'priority_tie', segment });
    }
    log.matched = matched.map((o) => o.segment);
  }
  steps.push(`source: ${source}`);
  let value = src.value; let variant = null;
  const vs = Array.isArray(src.variants) ? src.variants : (log.unsupported.push('variants'), []);
  if (vs.length) { // identity overrides carry their own variant weights
    if (who.key === undefined || src.hash_id === null) log.unsupported.push('variant allocation needs the identity hash key and the feature state id');
    else {
      const pct = hashPct([src.hash_id, who.key]); let start = 0;
      for (const v of [...vs].sort((a, b) => (typeof a.order === typeof b.order ? (a.order < b.order ? -1 : a.order > b.order ? 1 : 0) : typeof a.order === 'number' ? -1 : 1))) {
        const w = val(v.weight); if (w === undefined) { log.unsupported.push('variant weight'); break; }
        if (pct >= start && pct < start + w) { value = v.value; variant = { id: v.id, key: val(v.key) ?? null }; break; }
        start += w;
      }
      steps.push(`allocation ${pct.toFixed(3)} -> ${variant ? `variant ${variant.id}` : 'control'}`);
    }
  }
  return { ...base, found: true, enabled: val(src.enabled), value: value.state === 'NULL' ? null : val(value), variant, source, segment, steps, ...log };
}

// Compares the local explanation with what Flagsmith really returned. Anything but a match blocks mutation.
export function trace(m, feature, who, observed) {
  const e = evaluate(m, feature, who);
  const res = !e.found || e.enabled === undefined && !e.unsupported.length ? 'TRACE_INCOMPLETE'
    : e.unsupported.length ? 'TRACE_UNSUPPORTED'
    : observed?.enabled === undefined ? 'TRACE_INCOMPLETE'
    : e.enabled === observed.enabled && (observed.hidden || observed.value === undefined || canon(e.value ?? null) === canon(observed.value ?? null)) ? 'TRACE_MATCHES_OBSERVED_RESULT' : 'TRACE_DISAGREES_WITH_OBSERVED_RESULT';
  return entity('EvaluationResult', { feature, result: res, mutation_allowed: res === 'TRACE_MATCHES_OBSERVED_RESULT', explanation: e, observed: observed ?? null });
}

// ---------- Failure taxonomy: code -> [definition, required evidence, remediation, not detectable when, detector] ----------
const fact = (k) => (c) => c.e.facts.some((f) => f.kind === k);
export const TAXONOMY = {
  PROJECT_MISMATCH: ['The client uses another project.', 'expected project', 'fix the project binding', 'expected project not supplied', (c) => c.want.project !== undefined && c.want.project !== c.m.project.name],
  ENVIRONMENT_MISMATCH: ['The client uses another environment.', 'expected environment', 'fix the environment key', 'expected environment not supplied', (c) => c.want.environment !== undefined && c.want.environment !== c.m.environment.name],
  FLAG_MISSING: ['The flag does not exist here.', 'environment state', 'create it or fix the name', 'partial state', (c) => !c.e.found],
  DEFAULT_DISABLED: ['The environment default is off and nothing overrides it.', 'environment state', 'enable the default', 'state unsupported', (c) => c.e.source === 'ENVIRONMENT_DEFAULT' && c.e.enabled === false && c.want.enabled === true],
  DEFAULT_ENABLED: ['The environment default is on and nothing overrides it.', 'environment state', 'disable the default', 'state unsupported', (c) => c.e.source === 'ENVIRONMENT_DEFAULT' && c.e.enabled === true && c.want.enabled === false],
  VALUE_UNEXPECTED: ['The flag serves a different value.', 'expected value', 'update the value', 'expected value not supplied', (c) => c.want.value !== undefined && c.e.found && !c.e.variant && canon(c.e.value ?? null) !== canon(c.want.value)],
  IDENTITY_OVERRIDE: ['An identity override decides the result.', 'identity overrides', 'remove the override', 'overrides not in document', (c) => c.e.source === 'IDENTITY_OVERRIDE'],
  SEGMENT_OVERRIDE: ['A segment override decides the result.', 'segments', 'change that segment override', 'segments not in document', (c) => c.e.source === 'SEGMENT_OVERRIDE'],
  SEGMENT_PRIORITY: ['Several matching segments disagree, so priority decides.', 'segments and priorities', 'reorder priorities', 'priority missing', (c) => (c.e.matched?.length ?? 0) > 1 && new Set(c.f.segment_overrides.filter((o) => c.e.matched.includes(o.segment)).map((o) => canon(o.enabled))).size > 1],
  SEGMENT_PRIORITY_TIE: ['Matching segments share or lack a priority.', 'priorities', 'give each override its own priority', 'no overrides', fact('priority_tie')],
  SEGMENT_NOT_MATCHED: ['Overrides exist but none matches.', 'segments, traits', 'fix traits or rules', 'undecidable rule', (c) => c.f?.segment_overrides.length > 0 && c.e.source === 'ENVIRONMENT_DEFAULT'],
  TRAIT_MISSING: ['A rule needs a trait that is not set.', 'identity traits', 'send the trait', 'traits not supplied', fact('trait_missing')],
  TRAIT_NULL: ['A rule needs a trait that is null.', 'identity traits', 'send a value', 'traits not supplied', fact('trait_null')],
  TRAIT_TYPE_MISMATCH: ['The trait type cannot be compared with the rule value.', 'identity traits', 'send the right type', 'regex rules', fact('trait_type')],
  PERCENTAGE_EXCLUDED: ['The identity hashes outside a percentage split.', 'identity hash key', 'widen the rollout', 'hash key unknown', (c) => c.e.facts.some((f) => f.kind === 'percentage' && f.pct > f.limit)],
  VARIANT_ALLOCATION: ['The identity is bucketed into another variant.', 'variants, hash key', 'change weights or accept', 'hash key unknown', (c) => c.want.variant !== undefined && (c.e.variant?.key ?? null) !== c.want.variant],
  VARIANT_KEY_MISSING: ['A variation has no key, so exposure is not recorded.', 'variants', 'add a key', 'variants unsupported', (c) => Array.isArray(c.f?.variants) && c.f.variants.some((v) => !val(v.key))],
  VARIANT_WEIGHTS_INVALID: ['Weights are unknown or exceed 100.', 'variants', 'fix weights', 'variants unsupported', (c) => Array.isArray(c.f?.variants) && c.f.variants.length > 0 && !(c.f.variants.reduce((s, v) => s + (val(v.weight) ?? NaN), 0) <= 100)],
  ENVIRONMENT_DRIFT: ['Another environment has a different configuration.', 'a second environment', 'promote or align', 'one environment only', (c) => c.other && canon(own(c.other.features, c.feature)?.enabled ?? null) !== canon(c.f?.enabled ?? null)],
  STALE_STATE: ['The client evaluates old state.', 'client state age', 'refresh or shorten polling', 'age not supplied', (c) => c.client.state_age_s !== undefined && c.client.state_age_s > (c.client.max_age_s ?? 60)],
  SDK_MISMATCH: ['The SDK is older than the feature needs.', 'SDK version', 'upgrade the SDK', 'version not supplied', (c) => c.client.sdk_version !== undefined && c.client.min_sdk_version !== undefined && older(c.client.sdk_version, c.client.min_sdk_version)],
  EVENT_INSTRUMENTATION: ['Events are not enabled in the client.', 'client configuration', 'enable events', 'configuration not supplied', (c) => c.client.events_enabled === false],
  OPERATOR_UNSUPPORTED: ['A rule cannot be evaluated offline.', 'segments', 'use the CLI evaluation', '-', (c) => c.e.unsupported.some((u) => /operator|SDK-dependent|rule type/.test(u))],
  EVIDENCE_INCOMPLETE: ['Required evaluation evidence is missing.', 'full state', 'retrieve it', '-', (c) => c.m.unknowns.length > 0 || c.e.enabled === undefined],
};
const older = (a, b) => { const [x, y] = [a, b].map((s) => s.split('.').map(Number)); for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0); return false; };
export function diagnose(m, feature, who, { want = {}, client = {}, other } = {}) {
  const e = evaluate(m, feature, who);
  const c = { m, e, f: own(m.features, feature), feature, want, client, other };
  return Object.entries(TAXONOMY).filter(([, t]) => t[4](c)).map(([code, t]) => ({ code, definition: t[0], evidence: t[1], remediation: t[2], limits: t[3] }));
}

// ---------- 18: digital twin. Pure: the input model is never mutated. ----------
export const OPS = ['SET_ENABLED', 'SET_VALUE', 'SET_SEGMENT_PRIORITIES', 'REMOVE_IDENTITY_OVERRIDE', 'SET_IDENTITY_OVERRIDE', 'SET_VARIANT_WEIGHTS', 'RESTORE_FEATURE', 'ALL_OF', 'ARCHIVE_FEATURE', 'UNARCHIVE_FEATURE', 'NO_CHANGE'];
// A composite changes several flags as one approved step. Everything else touches exactly one.
export const opsOf = (op) => (op?.type === 'ALL_OF' ? op.ops : [op]);
export const featuresOf = (op) => [...new Set(opsOf(op).map((x) => x.feature))];
const V = (value) => (value === null ? { state: 'NULL', value } : { state: 'VALUE', value });
export function applyOp(model, op) {
  if (!OPS.includes(op?.type)) throw new Error(`unsupported operation ${op?.type}`);
  const m = structuredClone(model);
  if (op.type === 'NO_CHANGE') return m;
  if (op.type === 'ALL_OF') {
    if (!Array.isArray(op.ops) || op.ops.length < 2 || featuresOf(op).length !== op.ops.length || op.ops.some((x) => x.type === 'ALL_OF')) throw new Error('a composite needs two or more operations on different features');
    return op.ops.reduce((acc, x) => applyOp(acc, x), m);
  }
  const f = own(m.features, op.feature);
  if (!f) throw new Error(`no such feature ${op.feature}`);
  const over = (id) => { const o = f.segment_overrides.find((x) => String(x.segment) === String(id)); if (!o) throw new Error(`no override for segment ${id}`); return o; };
  if (op.type === 'SET_ENABLED') { if (!isBool(op.enabled)) throw new Error('enabled must be boolean'); (op.segment !== undefined ? over(op.segment) : f).enabled = V(op.enabled); }
  if (op.type === 'SET_VALUE') { if (op.value !== null && !isScalar(op.value)) throw new Error('value must be scalar or null'); (op.segment !== undefined ? over(op.segment) : f).value = V(op.value); }
  if (op.type === 'SET_SEGMENT_PRIORITIES') {
    if (canon([...op.order].map(String).sort()) !== canon(f.segment_overrides.map((o) => String(o.segment)).sort())) throw new Error('order must name every overriding segment exactly once');
    op.order.forEach((id, i) => { over(id).priority = V(i); });
    f.segment_overrides.sort((a, b) => a.priority.value - b.priority.value);
  }
  if (op.type === 'REMOVE_IDENTITY_OVERRIDE') { if (!Object.hasOwn(f.identity_overrides, op.identity)) throw new Error('no such identity override'); delete f.identity_overrides[op.identity]; }
  if (op.type === 'SET_IDENTITY_OVERRIDE') { if (!op.identity || !isBool(op.enabled)) throw new Error('an identity override needs identity and enabled'); const o = own(f.identity_overrides, op.identity); f.identity_overrides[op.identity] = { ...(o ?? { hash_id: null, variants: [] }), enabled: V(op.enabled), value: V(op.value ?? null) }; }
  if (op.type === 'SET_VARIANT_WEIGHTS') {
    if (!Array.isArray(f.variants)) throw new Error('variants are unsupported');
    for (const [id, w] of Object.entries(op.weights)) { const v = f.variants.find((x) => String(x.id) === id); if (!v) throw new Error(`no such variant ${id}`); if (!Number.isFinite(w) || w < 0) throw new Error('weights must be non-negative numbers'); v.weight = V(w); }
    if (f.variants.reduce((n, v) => n + (val(v.weight) ?? NaN), 0) > 100) throw new Error('weights exceed 100');
  }
  if (/ARCHIVE_FEATURE$/.test(op.type)) { if (f.archived?.state !== 'VALUE') throw new Error('the archive state was not read'); f.archived = V(op.type === 'ARCHIVE_FEATURE'); }
  if (op.type === 'RESTORE_FEATURE') m.features[op.feature] = structuredClone(op.state);
  return m;
}
// A narrow inverse where one exists (so it can run through the CLI), a full restore otherwise.
export function inverseOp(m, op) {
  if (op.type === 'NO_CHANGE') return op;
  if (op.type === 'ALL_OF') return { ...op, ops: op.ops.map((x) => inverseOp(m, x)).reverse() };
  if (/ARCHIVE_FEATURE$/.test(op.type)) return { ...op, type: own(m.features, op.feature).archived?.value === true ? 'ARCHIVE_FEATURE' : 'UNARCHIVE_FEATURE' };
  const f = m.features[op.feature];
  if (op.type === 'SET_ENABLED') {
    const was = val((op.segment !== undefined ? f.segment_overrides.find((o) => String(o.segment) === String(op.segment)) : f)?.enabled);
    if (was !== undefined) return { ...op, enabled: was };
  }
  if (op.type === 'SET_VALUE') { const s = op.segment !== undefined ? f.segment_overrides.find((o) => String(o.segment) === String(op.segment)) : f; if (s?.value.state === 'VALUE') return { ...op, value: s.value.value }; }
  if (op.type === 'REMOVE_IDENTITY_OVERRIDE') { const o = own(f.identity_overrides, op.identity); if (o?.enabled.state === 'VALUE' && ['VALUE', 'NULL'].includes(o.value.state) && Array.isArray(o.variants) && !o.variants.length) return { type: 'SET_IDENTITY_OVERRIDE', feature: op.feature, identity: op.identity, enabled: o.enabled.value, value: o.value.value }; }
  if (op.type === 'SET_IDENTITY_OVERRIDE') { const o = own(f.identity_overrides, op.identity); if (!o) return { type: 'REMOVE_IDENTITY_OVERRIDE', feature: op.feature, identity: op.identity }; if (o.enabled.state === 'VALUE' && ['VALUE', 'NULL'].includes(o.value.state)) return { ...op, enabled: o.enabled.value, value: o.value.value }; }
  if (op.type === 'SET_VARIANT_WEIGHTS' && Array.isArray(f.variants)) { const w = Object.fromEntries(Object.keys(op.weights).map((id) => [id, val(f.variants.find((v) => String(v.id) === id)?.weight)])); if (Object.values(w).every((x) => x !== undefined)) return { ...op, weights: w }; }
  if (op.type === 'SET_SEGMENT_PRIORITIES' && f.segment_overrides.every((o, i) => val(o.priority) === i)) return { ...op, order: f.segment_overrides.map((o) => o.segment) }; // the CLI writes 0..n-1, so only that can be restored exactly
  return { type: 'RESTORE_FEATURE', feature: op.feature, state: structuredClone(f) };
}
export function simulate(m, op, cohort) {
  const after = applyOp(m, op);
  const pick = (e) => ({ enabled: e.enabled, value: e.value ?? null, variant: e.variant?.id ?? null });
  const rows = cohort.map((who) => {
    const before = pick(evaluate(m, op.feature, who)); const now = pick(evaluate(after, op.feature, who));
    const others = Object.keys(m.features).filter((n) => n !== op.feature && canon(pick(evaluate(m, n, who))) !== canon(pick(evaluate(after, n, who))));
    return { identifier: who.identifier, category: who.category, via: who.via, synthetic: who.synthetic, before, after: now, unexpected_features: others };
  });
  return { label: 'SIMULATED_PREDICTION', after, rows, diff: diff(strip(m).features, strip(after).features) };
}
