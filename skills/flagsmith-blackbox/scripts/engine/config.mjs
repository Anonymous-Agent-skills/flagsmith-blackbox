// Live configuration. Every tunable is read at call time: default < .flagsmith/config.json (or BLACKBOX_CONFIG) < environment.
// Environment name: BLACKBOX_<SECTION>_<KEY>, e.g. BLACKBOX_RANKING_HALFLIFEH=6. Each value has safe bounds; anything else is an error.
// Safety gates (approval, drift, rollback, rehearsal) are code on purpose and cannot be configured away.
import { readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';

// [default, min, max] for numbers; { list } for arrays of patterns/objects that are ADDED to the built-in ones.
export const SCHEMA = {
  gateway: { retries: [2, 0, 5], backoffMs: [50, 1, 5000], timeoutMs: [60000, 1000, 600000], maxPages: [10, 1, 1000], maxMs: [120000, 1000, 3600000] },
  ranking: { windowH: [48, 1, 8760], halfLifeH: [3, 0.1, 720], coincideMin: [2, 0, 120], strong: [0.5, 0.05, 1], possible: [0.25, 0.01, 1], top: [5, 1, 100], contradictionFactor: [0.3, 0, 1], deployWindowMin: [30, 1, 1440] },
  weights: { temporal: [0.35, 0, 1], transition: [0.15, 0, 1], value_change: [0.05, 0, 1], segment_change: [0.08, 0, 1], identity_change: [0.05, 0, 1], priority_change: [0.05, 0, 1], code_refs: [0.07, 0, 1], route_overlap: [0.1, 0, 1], deployment_overlap: [0.03, 0, 1], experiment_change: [0.03, 0, 1], prior_incident: [0.04, 0, 1] },
  suspects: { feature_state: [1, 0, 1], change_request: [0.8, 0, 1], feature: [0.4, 0, 1], other: [0.2, 0, 1], codeRefFactor: [0.1, 0, 1], top: [3, 1, 100] },
  cohort: { search: [3000, 100, 100000] },
  plan: { ttlMin: [30, 1, 1440], rollbackTtlMin: [1440, 1, 10080] },
  verify: { retries: [2, 0, 20], intervalMs: [500, 0, 60000], timeoutMs: [10000, 100, 300000] },
  cache: { ttlMs: [30000, 0, 600000] },
  output: { maxChars: [6000, 500, 200000], listItems: [5, 1, 1000], textChars: [300, 40, 10000] },
  debt: { staleDays: [90, 1, 3650] },
  memory: { minSimilarity: [0.2, 0, 1] },
  experiment: { alpha: [0.05, 0.0001, 0.1], power: [0.8, 0.5, 0.999], srmAlpha: [0.001, 0.00001, 0.05], tau: [0.05, 0.001, 1], sequentialMinN: [200, 100, 1000000], meanMinN: [100, 30, 1000000], visitors: [200, 1, 1000000], bystanders: [50, 0, 1000000] },
  rollout: { stages: { list: [10, 25, 50, 75, 100], replace: true, ok: (a) => a.length > 0 && a.every((x, i) => Number.isFinite(x) && x > 0 && x <= 100 && (i === 0 || x > a[i - 1])) } },
  // Real rehearsal clones are created only in these project ids. Empty means never.
  rehearsal: { projects: { list: [], ok: (a) => a.every((x) => Number.isInteger(x) && x > 0) }, ttlMin: [60, 5, 1440] },
  environments: { production: { list: [], ok: regexes } }, // extra names that count as production; none can be made non-production
  router: { routes: { list: [], ok: (a) => a.every((r) => r?.workflow && r.match && r.command && regexes([r.match])) } },
  multiverse: { budget: [4096, 4, 1000000], exactMax: [8, 1, 20], maxMs: [600000, 1000, 86400000], repeat: [1, 1, 20], strength: [2, 1, 4], seed: [1, 0, 4294967295] },
  benchmark: { trials: [5, 1, 1000], seed: [7, 0, 4294967295] },
};
function regexes(a) { return a.every((x) => { try { return typeof x === 'string' && !!RegExp(x); } catch { return false; } }); }
export const configFile = () => process.env.BLACKBOX_CONFIG || join(dirname(process.env.BLACKBOX_FILE || '.flagsmith/blackbox.jsonl'), 'config.json');
const bad = (m) => { throw new Error(`configuration: ${m}`); };

function read(file) {
  let t; try { t = readFileSync(file, 'utf8').replace(/^\uFEFF/, ''); } catch (e) { if (e.code === 'ENOENT') return {}; throw e; }
  try { const o = JSON.parse(t); return o && typeof o === 'object' && !Array.isArray(o) ? o : bad(`${file} must be an object`); } catch (e) { return bad(e.message); }
}
let cache = { key: null, value: null };
export function conf() {
  const file = configFile(); let m = 0; try { const s = statSync(file); m = `${s.mtimeMs}:${s.size}`; } catch { /* no file */ }
  const env = Object.keys(process.env).filter((k) => /^BLACKBOX_[A-Z]+_\w+$/.test(k)).map((k) => `${k}=${process.env[k]}`).join('|');
  const key = `${file}|${m}|${env}`; if (cache.key === key) return cache.value;
  const user = read(file); const out = {};
  for (const s of Object.keys(user)) { if (!Object.hasOwn(SCHEMA, s)) bad(`unknown section ${s}`); for (const k of Object.keys(user[s] ?? {})) if (!Object.hasOwn(SCHEMA[s], k)) bad(`unknown setting ${s}.${k}`); }
  for (const [s, keys] of Object.entries(SCHEMA)) {
    out[s] = {};
    for (const [k, d] of Object.entries(keys)) {
      const e = process.env[`BLACKBOX_${s}_${k}`.toUpperCase()]; let v = user[s]?.[k];
      if (e !== undefined) { try { v = JSON.parse(e); } catch { v = e; } }
      if (Array.isArray(d)) { v ??= d[0]; if (typeof v !== 'number' || !(v >= d[1] && v <= d[2])) bad(`${s}.${k} must be a number from ${d[1]} to ${d[2]}`); out[s][k] = v; } else { if (v !== undefined && (!Array.isArray(v) || !d.ok(v))) bad(`${s}.${k} is not valid`); out[s][k] = v === undefined ? d.list : d.replace ? v : [...d.list, ...v]; }
    }
  }
  if (out.ranking.possible > out.ranking.strong) bad('ranking.possible must not exceed ranking.strong');
  cache = { key, value: out }; return out;
}
