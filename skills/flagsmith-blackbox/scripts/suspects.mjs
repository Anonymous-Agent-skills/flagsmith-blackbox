#!/usr/bin/env node
// Rank which flag change most likely caused an incident. Zero dependencies.
//
//   (add --data-only to print just {"suspects":[...]} for blackbox.mjs --data)
//   flagsmith api "api/v1/audit/?environment=<env id>" --json | \
//     node suspects.mjs --incident 2026-11-29T14:02:00Z --flags checkout_v2,new_pricing [--refs '{"checkout_v2":14}']
//
// Input: Flagsmith audit-log entries ({created_date, log, author, related_object_type}); either a bare
// array or {results: [...]}. The flag is found by matching known flag names inside `log`.
// This is a ranked LIST OF SUSPECTS, not proof: the PROVE phase still has to confirm by evaluating.
import { readFileSync } from 'node:fs';

import { pathToFileURL } from 'node:url';
import { conf } from './engine/config.mjs';


export function rank({ audit, incidentAt, flags, refs = {}, windowHours = conf().ranking.windowH, top = conf().suspects.top }) {
  const W = conf().suspects; const WEIGHT = { FEATURE_STATE: W.feature_state, CHANGE_REQUEST: W.change_request, FEATURE: W.feature };
  const HALF_LIFE_H = conf().ranking.halfLifeH; // a change right before the incident matters far more than one yesterday
  const raw = Array.isArray(audit) ? audit : audit?.results ?? [];
  if (!Array.isArray(raw)) throw new Error('the audit log is not a list');
  const entries = raw.filter((e) => e && typeof e === 'object');
  const t0 = new Date(incidentAt).getTime();
  if (Number.isNaN(t0)) throw new Error('--incident must be an ISO timestamp');
  const per = Object.create(null);
  let after = 0;
  for (const e of entries) {
    const t = new Date(e.created_date).getTime();
    if (Number.isNaN(t)) continue;
    const flag = flags.find((f) => new RegExp(`(?<![\\w-])${f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`).test(e.log ?? ''));
    if (!flag) continue;
    if (t > t0) { after++; continue; } // changes AFTER the incident are remediation, not cause
    const dh = (t0 - t) / 3.6e6;
    if (dh > windowHours) continue;
    const w = WEIGHT[e.related_object_type] ?? W.other;
    const p = (per[flag] ??= { flag, score: 0, changes: 0, last: null });
    p.score += w * Math.pow(0.5, dh / HALF_LIFE_H);
    p.changes++;
    if (/\bcreated\b/i.test(e.log ?? '') && (!p.created || t > p.created)) p.created = t;
    if (!p.last || t > p.last.t) p.last = { t, at: e.created_date, by: e.author?.email ?? 'unknown', log: e.log };
  }
  const list = Object.values(per).map((p) => {
    const bonus = W.codeRefFactor * Math.log2(1 + (refs[p.flag] ?? 0)); // more code references = bigger blast surface
    return { ...p, score: p.score + bonus };
  });
  const sum = list.reduce((s, p) => s + p.score, 0) || 1;
  const suspects = list.sort((a, b) => b.score - a.score).slice(0, top).map((p) => ({
    flag: p.flag,
    score: Number(p.score.toFixed(3)),
    share: Number((p.score / sum).toFixed(3)),
    minutesBefore: Math.round((t0 - p.last.t) / 60000),
    changes: p.changes,
    codeRefs: refs[p.flag] ?? 0,
    reasons: [
      `last changed ${Math.round((t0 - p.last.t) / 60000)} min before the incident by ${p.last.by}`,
      ...(p.changes > 1 ? [`${p.changes} changes inside the ${windowHours}h window`] : []),
      ...(p.created ? [`flag was created ${Math.round((t0 - p.created) / 60000)} min before the incident (brand new, no track record)`] : []),
      ...((refs[p.flag] ?? 0) > 0 ? [`referenced by ${refs[p.flag]} file${refs[p.flag] === 1 ? '' : 's'} (blast surface)`] : []),
    ],
    lastChange: { at: p.last.at, by: p.last.by, log: p.last.log },
  }));
  return { incident: incidentAt, suspects, ignoredAfterIncident: after };
}

function parse(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) if (argv[i].startsWith('--')) o[argv[i].slice(2)] = argv[i + 1] === undefined || argv[i + 1].startsWith('--') ? true : argv[++i];
  return o;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const a = parse(process.argv.slice(2));
    const raw = a.audit ? readFileSync(a.audit, 'utf8') : readFileSync(0, 'utf8');
    const out = rank({
      audit: JSON.parse(raw), incidentAt: a.incident, flags: (a.flags ?? '').split(',').filter(Boolean),
      refs: a.refs ? JSON.parse(a.refs) : {}, windowHours: a['window-hours'] ? Number(a['window-hours']) : undefined, top: a.top ? Number(a.top) : undefined,
    });
    console.log(JSON.stringify(a['data-only'] ? { suspects: out.suspects } : out));
  } catch (e) {
    console.error(JSON.stringify({ error: e.message }));
    process.exit(1);
  }
}
