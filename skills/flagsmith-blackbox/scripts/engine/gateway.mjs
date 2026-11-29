// Engine 02: the single boundary to Flagsmith. Argument arrays only, no shell, no secrets in output.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { defaultRun, redactText, resolveBin } from '../blackbox.mjs';
import { conf } from './config.mjs';

export const scrub = (s) => redactText(s ?? '');

export class GatewayError extends Error {
  constructor(code, message) { super(scrub(message).slice(0, 300)); this.code = code; }
}

export function classify(r) {
  const t = `${r.stderr ?? ''} ${r.out ?? ''}`;
  if (r.errorCode === 'ENOENT') return 'CLI_NOT_FOUND';
  if (r.status === 2) return 'VALIDATION_ERROR'; // the CLI's usage errors, including a write that was not confirmed
  if (r.errorCode === 'ETIMEDOUT' || /timed? ?out/i.test(t)) return 'TIMEOUT';
  if (/\b401\b|not logged in|unauthenti|invalid (token|credential)/i.test(t)) return 'AUTHENTICATION_ERROR';
  if (/\b403\b|forbidden|permission/i.test(t)) return 'AUTHORIZATION_ERROR';
  if (/\b429\b|rate.?limit|throttl/i.test(t)) return 'RATE_LIMITED';
  if (/\b404\b|no such|no flag named|no feature named|not found/i.test(t)) return 'RESOURCE_NOT_FOUND';
  if (/\b400\b|\b422\b|invalid|unsupported/i.test(t)) return 'VALIDATION_ERROR';
  if (/\b50[0-9]\b|ECONN|ENOTFOUND|EAI_AGAIN|connection|network/i.test(t)) return 'NETWORK_ERROR';
  return 'UNKNOWN_CLI_ERROR';
}
const TRANSIENT = new Set(['NETWORK_ERROR', 'RATE_LIMITED', 'TIMEOUT']);
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

// A value beginning with "-" could be read as an option by the CLI, so it is refused.
const arg = (v, what) => {
  const s = String(v ?? '');
  if (!s || s.startsWith('-') || /[\0\r\n]/.test(s)) throw new GatewayError('VALIDATION_ERROR', `${what} is empty or not a safe argument`);
  return s;
};
const READ_PATHS = /^api\/v1\/(audit|environment-document|environments|projects|features|organisations|segments)(\/[\w./-]*)?(\?[\w=&%.:+-]*)?$|^version\/$/;

// Typed write allowlist. Only commands the CLI documents (and this repo already uses) compile to argv.
// `--yes` answers the CLI's own confirmation. It is part of the plan a person approves, never added later.
const typed = (v) => (typeof v === 'boolean' ? ['--value', String(v), '--type', 'boolean'] : Number.isInteger(v) ? ['--value', String(v), '--type', 'integer'] : typeof v === 'string' && !v.startsWith('-') ? ['--value', v, '--type', 'string'] : null);
// Every command of an operation, or null when any part of it has no verified CLI command.
export function compileAll(op, bin = 'flagsmith') { const all = (op?.type === 'ALL_OF' ? op.ops : [op]).map((x) => compileOp(x, bin)); return all.every(Boolean) ? all : null; }
export function compileOp(op, bin = 'flagsmith') {
  const c = compileWrite(op, bin); return c ? [...c, '--yes'] : null;
}
function compileWrite(op, bin) {
  if (op?.type === 'SET_ENABLED' && typeof op.enabled === 'boolean') {
    const f = arg(op.feature, 'feature');
    return op.segment !== undefined
      ? [bin, 'flag', 'update', f, '--segment', arg(op.segment, 'segment'), op.enabled ? '--enable' : '--disable']
      : [bin, 'flag', op.enabled ? 'enable' : 'disable', f];
  }
  if (op?.type === 'SET_VALUE') { const v = typed(op.value); return v && [bin, 'flag', 'update', arg(op.feature, 'feature'), ...(op.segment !== undefined ? ['--segment', arg(op.segment, 'segment')] : []), ...v]; }
  if (op?.type === 'REMOVE_IDENTITY_OVERRIDE') return [bin, 'flag', 'delete', arg(op.feature, 'feature'), '--identifier', arg(op.identity, 'identity')];
  if (op?.type === 'SET_IDENTITY_OVERRIDE' && typeof op.enabled === 'boolean') { const v = op.value === null ? [] : typed(op.value); return v && [bin, 'flag', 'update', arg(op.feature, 'feature'), '--identifier', arg(op.identity, 'identity'), op.enabled ? '--enable' : '--disable', ...v]; }
  // `flag update --weight <variant id>=<percentage>` and `feature update --archive`: official CLI v2.0.0.
  if (op?.type === 'SET_VARIANT_WEIGHTS') { const w = Object.entries(op.weights ?? {}); return w.length && w.every(([k, x]) => /^\d+$/.test(k) && Number.isFinite(x) && x >= 0 && x <= 100) ? [bin, 'flag', 'update', arg(op.feature, 'feature'), ...w.flatMap(([k, x]) => ['--weight', `${k}=${x}`])] : null; }
  if (op?.type === 'ARCHIVE_FEATURE' || op?.type === 'UNARCHIVE_FEATURE') return [bin, 'feature', 'update', arg(op.feature, 'feature'), op.type === 'ARCHIVE_FEATURE' ? '--archive' : '--unarchive'];
  if (op?.type === 'SET_SEGMENT_PRIORITIES') return [bin, 'flag', 'reorder', arg(op.feature, 'feature'), ...op.order.map((x) => arg(x, 'segment'))];
  return null; // known to the planner and the twin, but no verified CLI command: live execution is refused
}

const unkeyed = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^FLAGSMITH_ENVIRONMENT(_KEY(_.*)?)?$/i.test(k)));
export class Gateway {
  constructor({ run = (argv, o = {}) => defaultRun(argv, { timeout: conf().gateway.timeoutMs, ...o }), bin = process.env.FLAGSMITH_BIN || 'flagsmith', retries = conf().gateway.retries, backoffMs = conf().gateway.backoffMs, meter } = {}) {
    Object.assign(this, { run, bin, retries, backoffMs, meter });
  }
  exec(args) {
    const t = Date.now();
    const r = this.pinned ? this.run([this.bin, ...args, '-e', this.pinned], { env: unkeyed() }) : this.run([this.bin, ...args]);
    this.meter?.cli(Date.now() - t, (r.stdout ?? r.out ?? '').length);
    return r;
  }
  // Bounded retries: READS ONLY.
  read(args, { json = true } = {}) {
    for (let i = 0; ; i++) {
      const r = this.exec(args);
      if (r.ran && r.status === 0) {
        if (!json) return r.stdout ?? r.out;
        try { return JSON.parse(r.stdout ?? r.out); } catch { throw new GatewayError('MALFORMED_RESPONSE', `${args.slice(0, 2).join(' ')} did not print JSON`); }
      }
      const code = classify(r);
      if (!TRANSIENT.has(code) || i >= this.retries) throw new GatewayError(code, code === 'CLI_NOT_FOUND' ? 'the flagsmith CLI was not found; install it, set FLAGSMITH_BIN, or work offline with --state <environment document>' : r.out || r.errorCode || 'command did not run');
      this.meter?.retry();
      sleep(this.backoffMs * 2 ** i);
    }
  }
  // With FLAGSMITH_ENVIRONMENT_KEY set, the official CLI (v2.0.0) evaluates THAT environment and ignores -e. A pinned gateway therefore passes the
  // environment explicitly and removes those variables, so that reads, writes and evaluations all reach the same environment.
  pin(clientKey) { if (typeof clientKey === 'string' && /^[A-Za-z0-9]{8,}$/.test(clientKey)) this.pinned = clientKey; return this; }
  // What really runs. A test double, an alias or a wrapper is never reported as the official tool.
  identify() {
    if (this.identity) return this.identity; let v = null; try { v = this.version(); } catch { /* not runnable */ }
    const [first, second] = resolveBin(this.bin); const path = second ?? first; const m = /^flagsmith version v?(\d+\.\d+\.\d+\S*)/m.exec(v ?? ''); let sha256 = null; let pkg = null;
    try { sha256 = createHash('sha256').update(readFileSync(path)).digest('hex'); const p = join(dirname(path), 'package.json'); if (existsSync(p)) pkg = JSON.parse(readFileSync(p, 'utf8')); } catch { /* found on PATH by the system */ }
    const official = !!m && /^@flagsmith\/cli(_|$)/.test(pkg?.name ?? '') && pkg.version === m[1];
    return (this.identity = { kind: v === null ? 'UNAVAILABLE' : /test-double/.test(v) ? 'TEST_DOUBLE' : official ? 'OFFICIAL_CLI' : m ? 'CLI_UNVERIFIED_ORIGIN' : 'UNKNOWN_TOOL', version: m?.[1] ?? v, package: pkg?.name ?? null, sha256 });
  }
  version() { return this.read(['--version'], { json: false }).trim(); }
  api(path) {
    if (!READ_PATHS.test(path) || path.includes('..')) throw new GatewayError('VALIDATION_ERROR', `path is not on the read allowlist: ${path.slice(0, 80)}`);
    return this.read(['api', path, '--json']);
  }
  listFlags() {
    const j = this.read(['feature', 'list', '--json']);
    const a = Array.isArray(j) ? j : j?.results;
    if (!Array.isArray(a) || a.some((f) => typeof f?.name !== 'string')) throw new GatewayError('MALFORMED_RESPONSE', 'feature list has no name fields');
    return a;
  }
  getFlag(f, segment) { return this.read(['flag', 'get', arg(f, 'feature'), ...(segment !== undefined ? ['--segment', arg(segment, 'segment')] : []), '--json']); }
  // The CLI evaluates transiently with exactly the traits given, and infers their type from the text.
  traitArgs(traits = {}) {
    return Object.entries(traits).flatMap(([k, v]) => {
      if (!k || k.includes('=') || /[\0\r\n]/.test(`${k}${v}`)) throw new GatewayError('VALIDATION_ERROR', `trait ${k} cannot be passed to the CLI`);
      if (v !== null && !['string', 'number', 'boolean'].includes(typeof v)) throw new GatewayError('VALIDATION_ERROR', `trait ${k} has an unsupported type`);
      if (typeof v === 'string' && (['true', 'false', 'null'].includes(v) || (v.trim() !== '' && !Number.isNaN(Number(v))) || /^[+-]?(inf|infinity|nan)$/i.test(v))) throw new GatewayError('VALIDATION_ERROR', `trait ${k} is text that the CLI would read as another type`);
      return ['--trait', `${k}=${v}`];
    });
  }
  evaluate(f, identity, traits = {}) {
    const t = this.traitArgs(traits);
    let j;
    try { j = this.read(['eval', arg(f, 'feature'), '--identity', arg(identity, 'identity'), ...t, '--json']); } catch (e) {
      // The environment may hide disabled flags. Only an existing flag that a successful evaluation leaves out counts as off.
      if (e.code !== 'RESOURCE_NOT_FOUND' || !/no flag named/.test(e.message) || !this.listFlags().some((x) => x.name === f)) throw e;
      const all = this.read(['eval', '--identity', arg(identity, 'identity'), ...t, '--json'])?.flags;
      if (!all || typeof all !== 'object' || Object.keys(all).some((k) => k.toLowerCase() === String(f).toLowerCase())) throw e;
      return { enabled: false, value: null, hidden: true };
    }
    if (typeof j?.enabled !== 'boolean') throw new GatewayError('MALFORMED_RESPONSE', 'evaluation has no boolean "enabled"');
    return { enabled: j.enabled, value: j.value ?? j.feature_state_value ?? null };
  }
  // The CLI (v2.0.0) archives but never prints the archive state, so it is read from the API.
  isArchived(project, feature) { const j = this.api(`api/v1/projects/${Number(project)}/features/${Number(feature)}/`); if (typeof j?.is_archived !== 'boolean') throw new GatewayError('MALFORMED_RESPONSE', 'feature has no boolean is_archived'); return j.is_archived; }
  // All flags for one user in a single call. Used to prove that nothing else changed for them.
  evaluateAll(identity, traits = {}) {
    const j = this.read(['eval', '--identity', arg(identity, 'identity'), ...this.traitArgs(traits), '--json'])?.flags;
    if (!j || typeof j !== 'object') throw new GatewayError('MALFORMED_RESPONSE', 'evaluation has no flags');
    return Object.fromEntries(Object.entries(j).map(([k, f]) => { if (typeof f?.enabled !== 'boolean') throw new GatewayError('MALFORMED_RESPONSE', `evaluation of ${k} has no boolean "enabled"`); return [k, { enabled: f.enabled, value: f.value ?? f.feature_state_value ?? null }]; }));
  }
  // Running experiments, or null when they cannot be read (and then nothing is assumed).
  liveExperiments(doc) {
    try { if (this.api('version/')?.experimentation_enabled === false) return []; } catch { /* older servers do not say */ }
    const k = process.env.FLAGSMITH_CLIENT_ENVIRONMENT_KEY ?? doc.api_key; if (!k || /^ser\./.test(k)) return null;
    try { const j = this.experiments(k); const rows = Array.isArray(j) ? j : j?.results; const names = new Map((doc.feature_states ?? []).map((s) => [s.feature?.id, s.feature?.name])); const out = rows.map((e) => ({ feature: typeof e.feature === 'string' ? e.feature : names.get(e.feature?.id ?? e.feature), status: e.status })); return j?.next || out.some((e) => !e.feature || typeof e.status !== 'string') ? null : out; } catch { return null; }
  }
  environmentDocument() { return this.read(['environment', 'document', '--json']); } // the SDK endpoint would need a server-side key
  environments(project) { return this.api(`api/v1/environments/?project=${encodeURIComponent(project)}`); }
  segments(project) { return this.api(`api/v1/projects/${encodeURIComponent(project)}/segments/`); }
  experiments(env) { return this.api(`api/v1/environments/${encodeURIComponent(env)}/experiments/`); }
  warehouse(env) { return this.api(`api/v1/environments/${encodeURIComponent(env)}/warehouse-connections/`); }

  // Follows `next`, deduplicates, and always says whether the evidence window is complete.
  auditPages({ since, maxPages = conf().gateway.maxPages, maxMs = conf().gateway.maxMs, environment, project } = {}) {
    const t0 = Date.now(); let outside = 0; let otherEnv = 0;
    const seen = new Set(); const entries = [];
    let oldest0 = Infinity; // api/v1/audit/ itself answers 500 to Master API keys on real servers
    let path = project === undefined ? 'api/v1/audit/' : `api/v1/projects/${Number(project)}/audit/`;
    let pages = 0; let truncated = null; let error = null; let duplicates = 0;
    while (path) {
      if (Date.now() - t0 > maxMs) { truncated = `time limit ${maxMs}ms`; break; }
      if (pages >= maxPages) { truncated = `page limit ${maxPages}`; break; }
      let j;
      try { j = this.api(path); } catch (e) { error = { code: e.code ?? 'UNKNOWN_CLI_ERROR', message: e.message }; truncated = `page ${pages + 1} unavailable: ${error.code}`; break; }
      const rows = Array.isArray(j) ? j : j?.results;
      if (!Array.isArray(rows)) { error = { code: 'MALFORMED_RESPONSE', message: 'audit page has no results' }; truncated = 'malformed page'; break; }
      pages++;
      let oldest = Infinity;
      for (const e of rows) {
        if (!e || typeof e !== 'object') { truncated ??= 'a page contained malformed rows'; continue; }
        const k = e.id !== undefined ? `#${e.id}` : JSON.stringify([e.created_date, e.log, e.related_object_type, e.author?.email]);
        const t = Date.parse(e.created_date);
        if (t < oldest) oldest = t;
        if (t < oldest0) oldest0 = t;
        if (seen.has(k)) { duplicates++; continue; }
        seen.add(k);
        // Another environment's change cannot explain this one's incident; project-level changes have no environment and stay.
        if (environment !== undefined && e.environment && ![e.environment.name, String(e.environment.id), e.environment.api_key].includes(String(environment))) { otherEnv++; continue; }
        if (since && t < Date.parse(since)) { outside++; continue; } // outside the evidence window
        entries.push(e);
      }
      if (!j.next) break;
      if (since && oldest < Date.parse(since)) break; // newest first: everything still needed has been read
      const m = /(api\/v1\/(?:projects\/\d+\/)?audit\/\?.*)$/.exec(String(j.next)); // the host in `next` is never followed
      if (!m || m[1] === path) { truncated = 'unrecognised next link'; break; }
      path = m[1];
    }
    // A 200 with nothing in it is what a plan without audit visibility returns. Absence of rows is not absence of changes.
    if (since && !truncated && oldest0 > Date.parse(since)) truncated = oldest0 === Infinity ? 'the audit log is empty: the plan may not show it' : 'the audit log does not reach back to the start of the window (new project, or the plan limits it)';
    return { entries, pages, duplicates, outside_window: outside, other_environment: otherEnv, complete: !truncated, truncated_reason: truncated, error };
  }

  // Audit log through the project endpoint; if it shows nothing, the last-updated times of the feature states (one per state, no history).
  changeEvidence({ since, maxPages, environment } = {}) {
    let doc = null; try { doc = this.environmentDocument(); } catch { /* audit only */ }
    const pid = Number.isInteger(doc?.project?.id) ? doc.project.id : undefined; const env = environment ?? doc?.name;
    let pages = this.auditPages({ since, maxPages, environment: env, project: pid });
    if (!pages.pages && pid !== undefined) pages = this.auditPages({ since, maxPages, environment: env });
    if (pages.entries.length || !Number.isInteger(doc?.id)) { if (!pages.pages) throw new GatewayError(pages.error.code, `audit log request failed: ${pages.error.message}`); return { pages, audit: pages.entries, source: 'AUDIT_LOG' }; }
    const names = new Map((doc.feature_states ?? []).map((s) => [s.feature?.id, s.feature?.name])); const audit = []; let n = 0; let path = `api/v1/features/featurestates/?environment=${doc.id}`;
    try {
      while (path && n++ < (maxPages ?? conf().gateway.maxPages)) {
        const j = this.api(path); for (const r of j.results ?? []) if (names.get(r.feature) && r.updated_at) audit.push({ created_date: r.updated_at, log: `Flag state last updated for feature: ${names.get(r.feature)}${r.feature_segment ? ' (segment override)' : ''}${r.identity ? ' (identity override)' : ''}`, related_object_type: 'FEATURE_STATE' });
        path = /(api\/v1\/features\/featurestates\/\?.*)$/.exec(String(j.next ?? ''))?.[1] ?? null;
      }
    } catch (e) { if (!pages.pages) throw e; }
    return { pages: { ...pages, complete: false, truncated_reason: 'the audit log shows nothing; only the LAST update of each state is known' }, audit, source: 'FEATURE_STATE_TIMESTAMPS' };
  }

  // Exactly one attempt. Callers (the executor) must re-read before deciding anything else.
  write(op) {
    const argv = compileOp(op, this.bin);
    if (!argv) throw new GatewayError('VALIDATION_ERROR', `UNSUPPORTED_LIVE_MUTATION: ${op?.type}`);
    const r = this.exec(argv.slice(1));
    return { sent: r.ran || r.errorCode === 'ETIMEDOUT', ok: r.ran && r.status === 0, code: r.ran && r.status === 0 ? null : classify(r) };
  }
}

// Engine 21: counters for what this process really did. Tokens are only ever what a provider reported.
export class Meter {
  constructor() { this.m = { cli_calls: 0, http_calls: 0, retries: 0, bytes_returned: 0, cli_ms: 0, cache_hits: 0, cache_misses: 0, output_characters: 0 }; }
  cli(ms, bytes) { this.m.cli_calls++; this.m.cli_ms += ms; this.m.bytes_returned += bytes; }
  retry() { this.m.retries++; }
  report() { const na = 'UNAVAILABLE'; return { ...this.m, model_input_tokens: na, model_output_tokens: na, cache_creation_tokens: na, cache_read_tokens: na, estimated_cost: na }; }
}
// Read cache. `forWrite` callers get a refusal: cached state never authorises a write.
export class ReadCache {
  constructor(meter, ttlMs = conf().cache.ttlMs) { this.map = new Map(); this.meter = meter; this.ttl = ttlMs; }
  get({ project, environment, resource, operation, identity = '', fingerprint = '', window = '' }, load, { forWrite = false } = {}) {
    if (forWrite) return load();
    const k = JSON.stringify([project, environment, resource, operation, identity, fingerprint, window]);
    const hit = this.map.get(k);
    if (hit && Date.now() - hit.t < this.ttl) { if (this.meter) this.meter.m.cache_hits++; return hit.v; }
    if (this.meter) this.meter.m.cache_misses++;
    const v = load();
    this.map.set(k, { v, t: Date.now() });
    return v;
  }
  invalidate() { this.map.clear(); } // after any mutation, rollback or drift
}
// Compact, stable output. Truncation is always declared.
export function envelope({ ok = true, status = ok ? 'SUCCESS' : 'FAILED', summary = {}, evidence_ref = null, warnings = [], unknowns = [], next_actions = [] }, max = conf().output.maxChars) {
  const out = { ok, status, summary, evidence_ref, warnings, unknowns, next_actions };
  if (JSON.stringify(out).length <= max) return out;
  const trunc = {}; const { listItems: N, textChars: T } = conf().output;
  const cut = (v, path) => {
    if (Array.isArray(v)) { if (v.length > N) trunc[path] = { shown: N, total: v.length }; return v.slice(0, N).map((x, i) => cut(x, `${path}[${i}]`)); }
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, cut(x, `${path}.${k}`)]));
    if (typeof v === 'string' && v.length > T) { trunc[path] = { shown: T, total: v.length }; return v.slice(0, T); }
    return v;
  };
  const small = { ...out, summary: cut(summary, 'summary'), truncated: trunc };
  if (JSON.stringify(small).length <= max) return small;
  return { ...out, summary: { omitted: true, keys: Object.keys(summary) }, truncated: { summary: { shown: 0, total: JSON.stringify(summary).length } } };
}
