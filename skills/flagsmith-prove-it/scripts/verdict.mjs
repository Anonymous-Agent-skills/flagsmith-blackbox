#!/usr/bin/env node
// Decision guard for a two-arm Flagsmith experiment. Zero dependencies.
//
//   node verdict.mjs plan    --baseline 0.10 --mde 0.02
//   node verdict.mjs guard   --control-n 400 --control-f 4 --variant-n 400 --variant-f 19   (failure-rate regression watch)
//   node verdict.mjs verdict --control-n 500 --control-c 50 --variant-n 510 --variant-c 71 \
//                            [--split 0.5] [--min-n 400]
//
// Prints ONE line of JSON so an agent reads ~60 tokens, not a results dump.
// verdict values: INVALID | KEEP_RUNNING | SHIP_VARIANT | KEEP_CONTROL | INCONCLUSIVE

import { pathToFileURL } from 'node:url';

const args = parse(process.argv.slice(2));
const cmd = process.argv[2];

// Standard normal CDF (Abramowitz & Stegun 7.1.26, |error| < 1.5e-7).
function phi(x) {
  const t = 1 / (1 + 0.3275911 * Math.abs(x) / Math.SQRT2);
  const y = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-(x * x) / 2);
  return x >= 0 ? (1 + y) / 2 : (1 - y) / 2;
}
const twoSided = (z) => 2 * (1 - phi(Math.abs(z)));
// Standard normal quantile by bisection on phi.
const zOf = (p) => { let lo = -9; let hi = 9; for (let i = 0; i < 80; i++) { const m = (lo + hi) / 2; if (phi(m) < p) lo = m; else hi = m; } return (lo + hi) / 2; };
const prob = (v, name, max = 0.5) => { if (!(v > 0 && v < max)) throw new Error(`${name} must be between 0 and ${max}`); return v; };
const r = (x, d = 4) => Number(x.toFixed(d));

export function planSampleSize({ baseline, mde, alpha = 0.05, power = 0.8 }) {
  prob(alpha, 'alpha'); prob(power, 'power', 1);
  if (!(baseline > 0 && baseline < 1) || !(mde > 0)) throw new Error('baseline must be in (0,1) and mde > 0');
  const p2 = baseline + mde;
  if (p2 >= 1) throw new Error('baseline + mde must be < 1');
  const pbar = (baseline + p2) / 2;
  const n = (2 * (zOf(1 - alpha / 2) + zOf(power)) ** 2 * pbar * (1 - pbar)) / mde ** 2;
  return Math.ceil(n);
}

export function verdict({ controlN, controlC, variantN, variantC, split = 0.5, minN = 0, alpha = 0.05, srmAlpha = 0.001 }) {
  prob(alpha, 'alpha'); prob(srmAlpha, 'srm-alpha'); prob(split, 'split', 1);
  for (const [k, v] of Object.entries({ controlN, controlC, variantN, variantC })) {
    if (!Number.isFinite(v) || v < 0) throw new Error(`${k} must be a non-negative number`);
  }
  if (controlC > controlN || variantC > variantN) throw new Error('conversions cannot exceed exposures');
  const n = controlN + variantN;
  if (controlN === 0 || variantN === 0) return { verdict: 'KEEP_RUNNING', reason: 'an arm has no exposures yet' };

  // Sample ratio mismatch: observed split vs the allocation you configured.
  const expectedC = n * (1 - split);
  const expectedV = n * split;
  const chi = (controlN - expectedC) ** 2 / expectedC + (variantN - expectedV) ** 2 / expectedV;
  const srmP = twoSided(Math.sqrt(chi));
  if (srmP < srmAlpha) {
    return { verdict: 'INVALID', reason: 'sample ratio mismatch: traffic split is not what was configured; fix exposures before trusting results', srmP: r(srmP, 6) };
  }
  if (controlN < minN || variantN < minN) {
    return { verdict: 'KEEP_RUNNING', reason: `below pre-declared sample size (${minN}/arm); do not peek-and-stop`, controlN, variantN };
  }

  // The normal approximation needs about five expected events and non-events per arm; below that no p-value is given.
  const rate = (controlC + variantC) / n;
  if (Math.min(controlN, variantN) * Math.min(rate, 1 - rate) < 5) return { verdict: 'KEEP_RUNNING', reason: 'too few events for this test (fewer than 5 expected per arm)', controlN, variantN };
  const p1 = controlC / controlN;
  const p2 = variantC / variantN;
  const pool = (controlC + variantC) / n;
  const se0 = Math.sqrt(pool * (1 - pool) * (1 / controlN + 1 / variantN));
  const z = se0 === 0 ? 0 : (p2 - p1) / se0;
  const p = twoSided(z);
  const se = Math.sqrt((p1 * (1 - p1)) / controlN + (p2 * (1 - p2)) / variantN);
  const diff = p2 - p1;
  const out = {
    controlRate: r(p1), variantRate: r(p2),
    absLift: r(diff), relLift: p1 > 0 ? r(diff / p1) : null,
    ci95: [r(diff - zOf(1 - alpha / 2) * se), r(diff + zOf(1 - alpha / 2) * se)],
    p: r(p, 5), srmP: r(srmP, 4),
  };
  if (p < alpha && diff > 0) return { verdict: 'SHIP_VARIANT', ...out };
  if (p < alpha && diff < 0) return { verdict: 'KEEP_CONTROL', ...out };
  return { verdict: 'INCONCLUSIVE', reason: 'no significant difference at the pre-declared sample size; keep control, remove the experiment', ...out };
}

// Recovery guardrail: while a fix is re-introduced gradually, watch the FAILURE rate.
// RESTORE if the variant is significantly worse than control (one-sided, alpha 0.05).
export function guard({ controlN, controlF, variantN, variantF, minN = 100, alpha = 0.05 }) {
  prob(alpha, 'alpha');
  for (const [k, v] of Object.entries({ controlN, controlF, variantN, variantF })) {
    if (!Number.isFinite(v) || v < 0) throw new Error(`${k} must be a non-negative number`);
  }
  if (controlF > controlN || variantF > variantN) throw new Error('failures cannot exceed exposures');
  if (controlN < minN || variantN < minN) return { action: 'CONTINUE', reason: `fewer than ${minN} exposures per arm; keep the rollout small` };
  const pc = controlF / controlN;
  const pv = variantF / variantN;
  const pool = (controlF + variantF) / (controlN + variantN);
  const se = Math.sqrt(pool * (1 - pool) * (1 / controlN + 1 / variantN));
  const z = se === 0 ? 0 : (pv - pc) / se;
  const pOne = 1 - phi(z);
  const out = { controlFailRate: r(pc), variantFailRate: r(pv), pOneSided: r(pOne, 5) };
  return pOne < alpha && pv > pc
    ? { action: 'RESTORE', reason: 'variant fails significantly more than control: run the case rollback_cmd now', ...out }
    : { action: 'CONTINUE', reason: 'no significant regression', ...out };
}

function parse(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) o[argv[i].slice(2)] = Number(argv[i + 1]);
  }
  return o;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (cmd === 'plan') {
      console.log(JSON.stringify({ perArm: planSampleSize({ baseline: args.baseline, mde: args.mde, alpha: args.alpha, power: args.power }), note: `alpha ${args.alpha ?? 0.05}, power ${args.power ?? 0.8}, two-sided; declare this BEFORE starting` }));
    } else if (cmd === 'verdict') {
      console.log(JSON.stringify(verdict({
        controlN: args['control-n'], controlC: args['control-c'],
        variantN: args['variant-n'], variantC: args['variant-c'],
        split: args.split ?? 0.5, minN: args['min-n'] ?? 0, alpha: args.alpha, srmAlpha: args['srm-alpha'],
      })));
    } else if (cmd === 'guard') {
      console.log(JSON.stringify(guard({
        controlN: args['control-n'], controlF: args['control-f'],
        variantN: args['variant-n'], variantF: args['variant-f'], minN: args['min-n'] ?? 100, alpha: args.alpha,
      })));
    } else {
      console.error('usage: verdict.mjs plan|verdict|guard ...  (see header comment)');
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ error: e.message }));
    process.exit(1);
  }
}
