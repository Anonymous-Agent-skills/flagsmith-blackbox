// Engine 15: experimentation. All numbers here are INDEPENDENT_CALCULATION, never Flagsmith results.
import { canon, sha } from '../blackbox.mjs';
import { evaluate, keyFor } from './model.mjs';
import { entity } from './core.mjs';
import { conf } from './config.mjs';

// ---------- numerics ----------
const lgamma = (x) => {
  const c = [76.18009172947146, -86.50532032941678, 24.01409824083091, -1.231739572450155, 1.208650973866179e-3, -5.395239384953e-6];
  let y = x; const t = x + 5.5 - (x + 0.5) * Math.log(x + 5.5); let s = 1.000000000190015;
  for (const k of c) s += k / ++y;
  return -t + Math.log((2.5066282746310005 * s) / x);
};
function gammaQ(a, x) { // upper regularised incomplete gamma
  if (x <= 0) return 1;
  if (x < a + 1) { let s = 1 / a; let d = s; for (let n = 1; n < 1000; n++) { d *= x / (a + n); s += d; if (Math.abs(d) < Math.abs(s) * 1e-14) break; } return 1 - s * Math.exp(-x + a * Math.log(x) - lgamma(a)); }
  let b = x + 1 - a; let c = 1e300; let d = 1 / b; let h = d;
  for (let i = 1; i < 1000; i++) { const an = -i * (i - a); b += 2; d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300; c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300; d = 1 / d; const e = d * c; h *= e; if (Math.abs(e - 1) < 1e-14) break; }
  return Math.exp(-x + a * Math.log(x) - lgamma(a)) * h;
}
export const chi2sf = (x, df) => gammaQ(df / 2, x / 2);
export const normSf2 = (z) => chi2sf(z * z, 1); // two-sided
export function normInv(p) { let lo = -10; let hi = 10; const cdf = (z) => (z >= 0 ? 1 - normSf2(z) / 2 : normSf2(z) / 2); for (let i = 0; i < 100; i++) { const m = (lo + hi) / 2; if (cdf(m) < p) lo = m; else hi = m; } return (lo + hi) / 2; }
const num = (o) => { for (const [k, v] of Object.entries(o)) if (!Number.isFinite(v) || v < 0) throw new Error(`${k} must be a non-negative number`); };

// ---------- calculations ----------
export function sampleSize({ baseline, mde, alpha = conf().experiment.alpha, power = conf().experiment.power, comparisons = 1 }) {
  if (!(baseline > 0 && baseline < 1 && mde !== 0 && baseline + mde > 0 && baseline + mde < 1)) throw new Error('baseline and baseline+mde must be in (0,1)');
  const p = baseline + mde / 2; const z = normInv(1 - alpha / comparisons / 2) + normInv(power);
  return Math.ceil((2 * z * z * p * (1 - p)) / (mde * mde));
}
export function detectableEffect({ baseline, perArm, alpha = conf().experiment.alpha, power = conf().experiment.power }) { let lo = 1e-9; let hi = 1 - baseline - 1e-9; for (let i = 0; i < 100; i++) { const m = (lo + hi) / 2; if (sampleSize({ baseline, mde: m, alpha, power }) > perArm) lo = m; else hi = m; } return hi; }
export function wilson(c, n, z = 1.959964) { if (!n) return [0, 1]; const p = c / n; const d = 1 + (z * z) / n; const m = (p + (z * z) / (2 * n)) / d; const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d; return [Math.max(0, m - h), Math.min(1, m + h)]; }
export function newcombe(c1, n1, c2, n2) { const [l1, u1] = wilson(c1, n1); const [l2, u2] = wilson(c2, n2); const p1 = c1 / n1; const p2 = c2 / n2; const d = p2 - p1; return [d - Math.hypot(p2 - l2, u1 - p1), d + Math.hypot(u2 - p2, p1 - l1)]; }
export function fisher(c1, n1, c2, n2) {
  const K = c1 + c2; const N = n1 + n2; const lc = (n, k) => lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1);
  const pr = (x) => Math.exp(lc(n1, x) + lc(n2, K - x) - lc(N, K)); const p0 = pr(c1); let s = 0;
  for (let x = Math.max(0, K - n2); x <= Math.min(K, n1); x++) { const p = pr(x); if (p <= p0 * (1 + 1e-7)) s += p; }
  return Math.min(1, s);
}
export function proportion({ c1, n1, c2, n2 }) {
  num({ c1, n1, c2, n2 });
  if (c1 > n1 || c2 > n2) throw new Error('conversions cannot exceed exposures');
  if (!n1 || !n2) return { status: 'INSUFFICIENT_SAMPLE' };
  const pool = (c1 + c2) / (n1 + n2); const small = Math.min(n1 * pool, n1 * (1 - pool), n2 * pool, n2 * (1 - pool)) < 5;
  const se = Math.sqrt(pool * (1 - pool) * (1 / n1 + 1 / n2));
  return { status: 'OK', method: small ? 'FISHER_EXACT' : 'POOLED_Z', diff: c2 / n2 - c1 / n1, p: small ? fisher(c1, n1, c2, n2) : se ? normSf2((c2 / n2 - c1 / n1) / se) : 1, ci95: newcombe(c1, n1, c2, n2), source: 'INDEPENDENT_CALCULATION' };
}
export function srm(observed, allocation, alpha = conf().experiment.srmAlpha) {
  const n = observed.reduce((s, x) => s + x, 0); const tot = allocation.reduce((s, x) => s + x, 0);
  if (observed.length !== allocation.length || observed.length < 2 || allocation.some((x) => !(x > 0))) throw new Error('observed and allocation must have the same length and positive allocation');
  if (!n) return { status: 'INSUFFICIENT_SAMPLE' };
  const chi = observed.reduce((s, x, i) => { const e = (n * allocation[i]) / tot; return s + (x - e) ** 2 / e; }, 0);
  const p = chi2sf(chi, observed.length - 1);
  return { status: p < alpha ? 'SRM_DETECTED' : 'OK', p };
}
// Revenue per user from summary statistics. Normal approximation: refused below minN.
export function meanDiff({ m1, s1, n1, m2, s2, n2, minN = conf().experiment.meanMinN }) {
  num({ s1, n1, s2, n2 });
  if (n1 < minN || n2 < minN) return { status: 'INSUFFICIENT_SAMPLE' };
  const se = Math.sqrt((s1 * s1) / n1 + (s2 * s2) / n2); const d = m2 - m1;
  return { status: 'OK', method: 'WELCH_LARGE_SAMPLE', diff: d, p: se ? normSf2(d / se) : d ? 0 : 1, ci95: [d - 1.959964 * se, d + 1.959964 * se], source: 'INDEPENDENT_CALCULATION' };
}
export function holm(ps) { const idx = ps.map((p, i) => [p, i]).sort((a, b) => a[0] - b[0]); const out = []; let m = 0; idx.forEach(([p, i], k) => { m = Math.max(m, Math.min(1, p * (ps.length - k))); out[i] = m; }); return out; }
// Continuous monitoring: always-valid confidence sequence (normal mixture / mSPRT, tau fixed in the plan).
// Asymptotic, so nothing is decided below minN per arm. Operating characteristics are simulated in the tests.
export function confidenceSequence({ c1, n1, c2, n2, alpha = conf().experiment.alpha, tau = conf().experiment.tau, minN = conf().experiment.sequentialMinN }) {
  num({ c1, n1, c2, n2 });
  if (n1 < minN || n2 < minN) return { status: 'INSUFFICIENT_SAMPLE' };
  const p1 = (c1 + 0.5) / (n1 + 1); const p2 = (c2 + 0.5) / (n2 + 1); // zero events stay finite
  const v = (p1 * (1 - p1)) / n1 + (p2 * (1 - p2)) / n2; const t = tau * tau; const d = c2 / n2 - c1 / n1;
  const r = Math.sqrt(((v * (v + t)) / t) * (2 * Math.log(1 / alpha) + Math.log((v + t) / v)));
  return { status: 'OK', method: 'ALWAYS_VALID_NORMAL_MIXTURE', diff: d, cs: [d - r, d + r], decided: Math.abs(d) > r, source: 'INDEPENDENT_CALCULATION' };
}

// ---------- A. pre-registration ----------
const REQ = ['hypothesis', 'control', 'treatments', 'primary_metric', 'secondary_metrics', 'guardrails', 'baseline', 'mde', 'alpha', 'power', 'allocation', 'sample_size_per_arm', 'duration_days', 'stop_rule', 'segment_analysis'];
export function preregister(plan, at = new Date().toISOString()) {
  const miss = REQ.filter((k) => plan[k] === undefined);
  if (miss.length) throw new Error(`pre-registration is missing: ${miss.join(', ')}`);
  const need = sampleSize({ baseline: plan.baseline, mde: plan.mde, alpha: plan.alpha, power: plan.power, comparisons: plan.treatments.length });
  if (plan.sample_size_per_arm < need) throw new Error(`sample_size_per_arm ${plan.sample_size_per_arm} is below the required ${need}`);
  const p = JSON.parse(JSON.stringify({ ...plan, registered_at: at }));
  return Object.freeze(entity('ExperimentPlan', { plan: p, hash: sha(canon(p)), registered_at: at }));
}
export function checkPrereg(reg, used) {
  if (sha(canon(reg.plan)) !== reg.hash) return { status: 'PREREGISTRATION_TAMPERED' };
  const dev = Object.keys(used).filter((k) => canon(used[k]) !== canon(reg.plan[k] ?? null));
  return { status: dev.length ? 'POST_HOC_DEVIATION' : 'PRE_REGISTERED', deviations: dev };
}

// ---------- B. instrumentation preflight (static; text evidence) ----------
export function preflight(files, { flag, event, metricEvent, variants, warehouse, sdkVersion } = {}) {
  const all = Object.values(files).join('\n'); const F = []; const loc = (re) => { for (const [p, t] of Object.entries(files)) { const i = t.split('\n').findIndex((l) => re.test(l)); if (i >= 0) return `${p}:${i + 1}`; } return null; }; const add = (level, code, why, at) => F.push({ level, code, why, at: (at && loc(at)) ?? null });
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (!/flagsmith/i.test(all)) add('ERROR', 'SDK_NOT_FOUND', 'no Flagsmith SDK reference');
  if (!/enableEvents\s*[:=]\s*true|enable_events\s*=\s*True|withEnableEvents\(true\)|WithEvents\(/.test(all)) add('ERROR', 'EVENTS_NOT_ENABLED', 'events are never enabled', /enableEvents|enable_events|\.init\(/);
  const exp = new RegExp(`(getExperimentFlag|useExperiment|get_experiment_flag|GetExperimentFlag)\\([^)]*['"\`]${esc(flag)}['"\`]`);
  if (!exp.test(all)) add('ERROR', 'EXPOSURE_NOT_RECORDED', `no experiment-flag call for ${flag}`);
  const tr = all.match(/(?:trackEvent|track_event|TrackEvent)\(\s*['"`]([^'"`]+)['"`]/g)?.map((s) => /['"`]([^'"`]+)/.exec(s)[1]) ?? [];
  if (!tr.includes(event)) add('ERROR', tr.some((x) => x.toLowerCase() === event.toLowerCase()) ? 'EVENT_CASE_MISMATCH' : 'CONVERSION_NOT_TRACKED', `event ${event} is not sent exactly`, /trackEvent|track_event|TrackEvent/);
  if (metricEvent === undefined) add('UNKNOWN', 'METRIC_EVENT_UNKNOWN', 'metric event name not supplied'); else if (metricEvent !== event) add('ERROR', 'METRIC_EVENT_MISMATCH', 'metric and code use different event names');
  if (/identif(y|ier)\w*\s*[(:=]\s*[^\n;]*(Math\.random|randomUUID|uuid4?\(|Date\.now)/.test(all)) add('ERROR', 'IDENTITY_UNSTABLE', 'identity is generated per call', /identif(y|ier)\w*\s*[(:=]\s*[^\n;]*(Math\.random|randomUUID|uuid4?\(|Date\.now)/);
  if (!/flushEvents|\.close\(\)|FlushEvents/.test(all)) add('WARNING', 'NO_FLUSH', 'events are never flushed');
  if (!/catch|except|onError/.test(all)) add('WARNING', 'NO_ERROR_FALLBACK', 'no fallback when Flagsmith is unreachable');
  for (const [p, t] of Object.entries(files)) if (exp.test(t) && tr.length && t.search(/trackEvent|track_event|TrackEvent/) >= 0 && t.search(/trackEvent|track_event|TrackEvent/) < t.search(exp)) add('WARNING', 'CONVERSION_BEFORE_EXPOSURE', `${p}: conversions before first exposure are not counted`);
  if (!variants) add('UNKNOWN', 'VARIANTS_UNKNOWN', 'variants not supplied'); else if (variants.some((v) => !v.key)) add('ERROR', 'VARIATION_KEY_MISSING', 'unkeyed variation records no exposure');
  if (warehouse === undefined) add('UNKNOWN', 'WAREHOUSE_UNKNOWN', 'warehouse status not supplied'); else if (!warehouse) add('ERROR', 'NO_WAREHOUSE', 'no warehouse connection');
  if (!sdkVersion) add('UNKNOWN', 'SDK_VERSION_UNKNOWN', 'SDK version not supplied');
  add('INFO', 'STATIC_ANALYSIS', 'text search only; run the application rehearsal as well');
  return { findings: F, pass: !F.some((f) => f.level === 'ERROR' || f.level === 'UNKNOWN'), status: F.some((f) => f.level === 'ERROR') ? 'FAIL' : F.some((f) => f.level === 'UNKNOWN') ? 'UNKNOWN' : 'PASS' };
}

// ---------- C. rehearsal traffic: labelled synthetic, deterministic ----------
export function rehearseTraffic(model, feature, { visitors = conf().experiment.visitors, bystanders = conf().experiment.bystanders, rate = () => 0.3, seed = 1, dropExposures = 0 } = {}) {
  let s = seed >>> 0; const rnd = () => { s = (s + 0x6d2b79f5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  if (keyFor(model, 'probe') === undefined) throw new Error('the environment key is unknown, so variants cannot be allocated (use an environment document that contains api_key)');
  const events = []; const assigned = {};
  for (let i = 0; i < visitors; i++) {
    const id = `synthetic-visitor-${i}`; const who = { identifier: id, traits: {}, key: keyFor(model, id) };
    const r = evaluate(model, feature, who); assigned[id] = r.variant?.key ?? 'control';
    if (evaluate(model, feature, who).variant?.id !== r.variant?.id) throw new Error('allocation is not stable');
    if (rnd() >= dropExposures) events.push({ type: 'exposure', id, variant: assigned[id], synthetic: true });
    if (rnd() < rate(assigned[id])) events.push({ type: 'conversion', id, synthetic: true });
  }
  for (let i = 0; i < bystanders; i++) events.push({ type: 'conversion', id: `synthetic-bystander-${i}`, synthetic: true });
  const exposed = new Map(events.filter((e) => e.type === 'exposure').map((e) => [e.id, e.variant])); const arms = {};
  for (const v of exposed.values()) (arms[v] ??= { exposures: 0, conversions: 0 }).exposures++;
  let orphan = 0;
  for (const e of events) if (e.type === 'conversion') { if (exposed.has(e.id)) arms[exposed.get(e.id)].conversions++; else orphan++; }
  return { label: 'SYNTHETIC', arms, unjoined_conversions: orphan, bystanders_excluded: ![...exposed.keys()].some((k) => k.includes('bystander')), missing_exposures: visitors - exposed.size, warehouse_arrival: 'NOT_VERIFIED_OFFLINE', pass: exposed.size === visitors && orphan >= bystanders };
}

// ---------- E. decision: a good primary metric alone never authorises a rollout ----------
// metrics: [{ name, role: primary|secondary|revenue|guardrail, direction: 1|-1, c1,n1,c2,n2 } | {..., m1,s1,n1,m2,s2,n2}]
export function decide({ reg, used = {}, arms, allocation, metrics, segments = [], instrumentation, sequential = false }) {
  const reasons = [];
  const pr = reg ? checkPrereg(reg, used) : { status: 'NOT_PRE_REGISTERED' };
  if (pr.status !== 'PRE_REGISTERED') reasons.push(pr.status);
  if (instrumentation !== 'PASS') reasons.push('INSTRUMENTATION_NOT_VERIFIED');
  const sr = srm(arms, allocation); if (sr.status !== 'OK') reasons.push(sr.status);
  if (reg && Math.min(...arms) < reg.plan.sample_size_per_arm && !sequential) reasons.push('INSUFFICIENT_SAMPLE');
  const alpha = reg?.plan.alpha ?? conf().experiment.alpha;
  const test = (x) => (x.c1 !== undefined ? proportion(x) : meanDiff(x));
  const res = metrics.map((x) => ({ ...x, r: test(x) }));
  const fam = res.filter((x) => x.role !== 'guardrail'); const adj = holm(fam.map((x) => x.r.p ?? 1)); fam.forEach((x, i) => { x.p_adjusted = adj[i]; });
  const primary = res.filter((x) => x.role === 'primary');
  if (primary.length !== 1) throw new Error('exactly one primary metric is required');
  const good = (x) => x.r.status === 'OK' && x.r.diff * x.direction > 0; const bad = (x) => x.r.status === 'OK' && x.r.diff * x.direction < 0;
  let win = good(primary[0]) && primary[0].p_adjusted < alpha;
  if (sequential) { const cs = confidenceSequence({ ...primary[0], alpha, tau: reg?.plan.tau ?? conf().experiment.tau }); win = cs.status === 'OK' && cs.decided && good(primary[0]); if (cs.status !== 'OK') reasons.push(cs.status); }
  const conflicts = [];
  for (const x of res) {
    if (x.r.status !== 'OK') reasons.push(`${x.name}: ${x.r.status}`);
    else if (x.role === 'guardrail' && bad(x) && x.r.p < alpha) conflicts.push(`GUARDRAIL_BREACH: ${x.name}`); // uncorrected on purpose: harm detection stays sensitive
    else if (['revenue', 'secondary'].includes(x.role) && bad(x) && x.r.p < alpha) conflicts.push(`${x.role.toUpperCase()}_CONFLICT: ${x.name}`);
  }
  for (const s of segments) { const r = test(s); if (r.status === 'OK' && r.diff * s.direction < 0 && r.p < alpha / segments.length) conflicts.push(`SEGMENT_HARMED: ${s.name}`); }
  const decision = conflicts.some((c) => /GUARDRAIL/.test(c)) ? 'STOP' : reasons.length ? 'NOT_DECIDABLE' : conflicts.length ? 'HUMAN_REVIEW_REQUIRED' : win ? 'ELIGIBLE_FOR_ROLLOUT_PLAN' : 'NO_WINNER';
  return entity('ExperimentVerdict', { decision, authorises_rollout: false, reasons, conflicts, preregistration: pr, srm: sr, metrics: res.map((x) => ({ name: x.name, role: x.role, ...x.r, p_adjusted: x.p_adjusted })) });
}

// ---------- F. staged rollout ----------
export function nextStage({ stages = conf().rollout.stages, current, measurement, health, guardrails, cohort, approval, preauthorisedRollback = false }) {
  if (!stages.includes(current) && current !== 0) throw new Error('current is not a configured stage');
  if (guardrails === 'FAIL' || health === 'FAIL' || cohort === 'FAIL') return { action: preauthorisedRollback ? 'ROLLBACK_PREAUTHORISED' : 'STOP_AND_REQUEST_ROLLBACK_APPROVAL' };
  const g = { measurement, health, guardrails, cohort }; const waiting = Object.keys(g).filter((k) => g[k] !== 'PASS');
  if (waiting.length) return { action: 'HOLD', waiting };
  const to = stages.find((s) => s > current);
  if (to === undefined) return { action: 'COMPLETE' };
  return approval?.stage === to && approval?.approver ? { action: 'ADVANCE', to } : { action: 'AWAIT_APPROVAL', to };
}
// ---------- G ----------
export function completionPlan({ decision, flag, winner, patch = null, patchTested = false, deployed = false, remainingReferences }) {
  if (decision !== 'ELIGIBLE_FOR_ROLLOUT_PLAN') return { status: 'REFUSED', reason: `decision is ${decision}` };
  const steps = ['verify winner', 'approve release plan', 'apply local patch', 'run tests', 'deploy', 'reconcile flag state', 'archive'];
  return { status: deployed && patchTested && remainingReferences === 0 ? 'READY_TO_REQUEST_ARCHIVE' : 'RELEASE_PLAN', flag, winner, steps, patch, archive_allowed: deployed === true && patchTested === true && remainingReferences === 0 };
}
