// Command table for ops.mjs: families, help, argument validation, and the commands that are not engines by themselves.
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as bb from './blackbox.mjs';
import * as A from './engine/analysis.mjs';
import * as C from './engine/change.mjs';
import * as D from './engine/debt.mjs';
import * as M from './engine/model.mjs';
import * as X from './engine/experiment.mjs';
import { evaluatePolicy, learning, loadRules } from './engine/core.mjs';
import { Gateway } from './engine/gateway.mjs';
import { conf, configFile } from './engine/config.mjs';
import * as U from './engine/multiverse.mjs';
import * as Z from './engine/disposable.mjs';
import { exportPackage, parseJson } from './ops.mjs';
import { advanceAttempt, advanceCase, assertCase, runSystem, SYSTEMS } from './engine/workflow.mjs';

const GLOBAL = 'case state experiments traits identity-key metrics human json help'.split(' ');
const CH = 'healthy healthy-traits want candidate allow-default-scope';
// name | handler | required | optional | description
export const SPEC = Object.fromEntries(`
route|route|text||pick the one workflow to load
inspect|env-list||environment|environments and flags
diagnose|trace|flag identity|observed want|why an identity gets this value
why|trace|flag identity|observed want|same as diagnose
trace|trace|flag identity|observed want|same as diagnose
incident open|open|case title|incident-at identity|open a case
incident investigate|timeline|incident-at|audit flags max-pages environment root route deployments commits|timeline and suspects
timeline|timeline|incident-at|audit flags max-pages environment root route deployments commits|same as incident investigate
incident cohorts|cohort|flag|affected healthy healthy-traits|synthetic cohort
cohort|cohort|flag|affected healthy healthy-traits|same as incident cohorts
incident candidates|candidates|flag affected|${CH}|ranked fixes
candidates|candidates|flag affected|${CH}|same as incident candidates
incident rehearse|rehearse|flag affected|${CH}|offline rehearsal
rehearse|rehearse|flag affected|${CH}|same as incident rehearse
incident plan|plan|flag affected|${CH} health waive-health experiment-waiver ttl-min|exact plan for approval
plan|plan|flag affected|${CH} health waive-health experiment-waiver ttl-min|same as incident plan
incident approve|approve|plan approver||terminal only: a person approves
approve|approve|plan approver||same as incident approve
incident consent|consent|case flag identity approver|segment|terminal only: approve the pending containment plan for exactly this
approver enroll|enroll|name||terminal only: create an approver key; signatures become mandatory
incident apply|execute|plan case|offline allow-gaps|run the approved plan
execute|execute|plan case|offline allow-gaps|same as incident apply
incident verify|verify|plan case|offline health health-url telemetry|layered verification
incident rollback|rollback|plan case|offline|conflict-aware rollback
rollback|rollback|plan case|offline|same as incident rollback
incident report|report|case||postmortem from the ledger
incident export|export|case dir||evidence package
incident learn|learn|case||learning package, pending validation
multiverse explain|mv-explain|good identity oracle|out|minimal causes and smallest fix, by counterfactual, zero production writes
multiverse explore|mv-explore|identity oracle|strength seed|sweep every flag combination of the given strength for latent failures
multiverse verify|mv-verify|certificate|oracle|replay a causal certificate
incident run|incident-run|case title good identity oracle dir|incident-at audit|incident to evidence in one command; stops before any change
readiness|readiness|input||gates before acting
case|case|case|to note|case state
environment list|env-list||environment|environments and flags
environment diff|diff|source target||exact differences
environment promote-plan|promote|source target|flags tags include|promotion manifest
promote|promote|source target|flags tags include|same as environment promote-plan
environment rehearse|promote-rehearse|source target|flags tags include|rehearse each promoted flag offline
environment rehearse-plan|dis-plan|case flag affected|healthy healthy-traits want max ttl-min|plan a real rehearsal in a disposable clone (nothing is created)
environment rehearse-run|dis-run|case plan||run the approved rehearsal in a real disposable clone
environment cleanup-plan|dis-cleanup-plan|case name||plan the deletion of a disposable clone
environment cleanup|dis-cleanup|case plan||delete the approved disposable clone and verify it is gone
environment disposable|dis-list|||disposable clones: mine, overdue, and look-alikes that are never touched
experiment preflight|exp:preflight|input||instrumentation check
experiment plan|exp:preregister|input||locked pre-registration
experiment rehearse|exp-rehearse|flag|visitors bystanders|synthetic traffic
experiment status|exp-status|environment||read experiments from Flagsmith
experiment decide|exp:decide|input||multi-metric decision
experiment rollout-plan|exp:nextStage|input||next rollout stage
experiment verify|exp-verify|input||compare use with the pre-registration
experiment cleanup-plan|exp:completionPlan|input||completion plan
experiment|experiment|fn input||any experiment function
flags scan|scan||root|code references
flags debt|debt||root repos-total last-changed|debt classes
debt|debt||root repos-total last-changed|same as flags debt
flags cleanup-plan|cleanup-plan|flag keep|root out repos-total last-changed|local patch, or a refusal with evidence
patch|patch|flag keep|root out|raw local patch
flags cleanup-verify|cleanup-verify|flag keep|root test|apply on a copy, test, reverse
flags cleanup-status|cleanup-status|flag|keep root repos-total last-changed usage external-checked|one of six cleanup answers, with evidence
flags archive-plan|archive-plan|flag case|keep root repos-total last-changed usage external-checked undo|plan archiving (or --undo) for approval; archived flags are still served
graph|graph|flag|root|impact summary
remember|remember|input||store an incident fingerprint
similar|similar|input||similar past incidents
evidence verify|ev-verify|||verify ledger and checkpoints
evidence export|export|case dir||evidence package
verify-export|verify-export|dir|public-key|verify a package
export|export|case dir||same as evidence export
policy|policy|||active rules
simulate|simulate|system|seed|run a simulated incident (a new one every time unless --seed)
config|config|||every live setting and where it comes from
benchmark run|bench||trials out base|scenarios B01-B12
benchmark report|bench-report||out|last benchmark
doctor|doctor|||environment check
self-test|self-test|||all simulated systems
`.trim().split('\n').map((l) => { const [n, to, req, opt, desc] = l.split('|'); return [n, { to, req: req.split(' ').filter(Boolean), opt: opt.split(' ').filter(Boolean), desc }]; }));

const usage = (n) => `ops.mjs ${n} ${SPEC[n].req.map((x) => `--${x} <${x}>`).join(' ')} ${SPEC[n].opt.map((x) => `[--${x}]`).join(' ')}\n  ${SPEC[n].desc}\n  global: ${GLOBAL.map((x) => `[--${x}]`).join(' ')}\n  exit: 0 ok, 1 refused or failed, 2 bad arguments`;
export function resolveCommand(argv, parse) {
  const bad = (error) => ({ exit: 2, text: JSON.stringify({ ok: false, status: 'BAD_ARGUMENTS', summary: { error }, evidence_ref: null, warnings: [], unknowns: [], next_actions: ['ops.mjs help'] }) });
  if (!argv.length || ['help', '--help', '-h'].includes(argv[0])) return { exit: 0, text: Object.keys(SPEC).map((n) => `${n.padEnd(26)} ${SPEC[n].desc}`).join('\n') };
  const two = `${argv[0]} ${argv[1]}`; const n = SPEC[two] ? two : argv[0]; const s = Object.hasOwn(SPEC, n) ? SPEC[n] : null;
  if (!s) return bad(`unknown command: ${argv[0]}`);
  const rest = argv.slice(n === two ? 2 : 1); const a = parse(rest);
  if (a.help) return { exit: 0, text: usage(n) };
  const unk = Object.keys(a).find((k) => ![...GLOBAL, ...s.req, ...s.opt].includes(k)); if (unk) return bad(`unknown option --${unk} for ${n}`);
  const miss = s.req.filter((k) => a[k] === undefined || a[k] === true); if (miss.length) return bad(`${n} needs ${miss.map((x) => `--${x}`).join(', ')}`);
  if (a.case !== undefined && !/^[\w.-]{1,64}$/.test(a.case)) return bad('--case may contain letters, digits, dot, dash and underscore only');
  if (s.to.startsWith('exp:')) { a.fn = s.to.slice(4); return { cmd: 'experiment', a }; }
  return { cmd: s.to, a };
}

const who = (a, m) => ({ identifier: a.identity, traits: parseJson(a.traits, {}), key: a['identity-key'] ?? M.keyFor(m, a.identity) });
function causal({ a, model, ev }) {
  const bad = model(); const good = model(a.good); const g = U.served(good, who(a, good)); const b = U.served(bad, who(a, bad)); if (bb.canon(good.project) !== bb.canon(bad.project)) throw new Error('the two states belong to different projects');
  if (good.environment.name !== bad.environment.name) ev('EVALUATION_TRACE', { warning: `comparing environment ${good.environment.name} with ${bad.environment.name}` });
  const undecided = [...new Set([...g.undecided, ...b.undecided])];
  if (undecided.length) throw new Error(`cannot decide what the user is served for: ${undecided.join(', ')} (pass --traits or --identity-key)`);
  const r = U.explain({ factors: U.factorsBetween(g.flags, b.flags), base: b.flags, oracle: U.commandOracle(a.oracle), oracleId: createHash('sha256').update(a.oracle).digest('hex') });
  const { certificate, ...rest } = r; ev('CAUSAL_CERTIFICATE', { ...rest, certificate_sha256: certificate?.sha256 ?? null, diagram: U.diagram(r) });
  if (a.out && certificate) writeFileSync(a.out, JSON.stringify(certificate, null, 2));
  return r;
}
const BENCH = () => join(dirname(fileURLToPath(import.meta.url)), '../../../bench/benchmark.mjs');
export async function extra(cmd, x) {
  const { a, g, model, adapter, say, json, ev, ledger, base, cps, plans } = x;
  const planFile = (s) => join(plans, `${a.plan}.${s}.json`); const man = () => C.promotionManifest(model(a.source), model(a.target), { flags: a.flags?.split(','), tags: a.tags?.split(','), include: a.include?.split(',') });
  switch (cmd) {
    case 'open': { const e = bb.addEntry(ledger, { case: a.case, phase: 'DETECT', note: a.title, data: { title: a.title, incident_at: a['incident-at'], ...(a.identity ? { identity: bb.pseudonym(a.case, a.identity) } : {}) } }); say({ status: 'OPEN', summary: { seq: e.seq }, next_actions: ['incident investigate'] }); break; }
    case 'mv-explain': { const r = causal(x); say({ ok: r.status === 'EXPLAINED', status: r.status, summary: { ...r, certificate: undefined, certificate_sha256: r.certificate?.sha256 ?? null }, evidence_ref: a.out ?? null, warnings: ['results are as good as the oracle command'], next_actions: r.smallest_fix ? [`blackbox.mjs contain --flag ${r.smallest_fix.join(',')}`] : [] }); break; }
    case 'mv-explore': { const m = model(); const { flags, undecided } = U.served(m, who(a, m)); const r = U.explore({ levels: U.toggles(flags), current: flags, oracle: U.commandOracle(a.oracle), strength: a.strength === undefined ? undefined : Number(a.strength), seed: a.seed === undefined ? undefined : Number(a.seed) }); ev('LATENT_RISK', { ...r, undecided }); say({ ok: r.status === 'SWEPT' && !r.mines.length && !undecided.length, status: r.mines.length ? 'LATENT_FAILURES_FOUND' : r.status, summary: r, unknowns: undecided }); break; }
    case 'mv-verify': { const r = U.verifyCertificate(json(`@${a.certificate}`), a.oracle ? U.commandOracle(a.oracle) : undefined); say({ ok: r.ok, status: r.status, summary: r }); break; }
    case 'incident-run': {
      const st = {}; const id = { ...a, identity: bb.pseudonym(a.case, a.identity) };
      bb.addEntry(ledger, { case: a.case, phase: 'DETECT', note: a.title, data: { title: a.title, incident_at: a['incident-at'], identity: id.identity } }); st.open = 'DONE';
      if (a.audit && a['incident-at']) { const j = json(`@${a.audit}`); const flags = Object.keys(model().features); const s = A.rankSuspects({ tl: A.timeline({ audit: j.results ?? j, incidentAt: a['incident-at'], flags }), incidentAt: a['incident-at'], flags }); ev('SUSPECT_RANKED', { suspects: s.slice(0, conf().ranking.top) }); st.timeline = 'DONE'; } else st.timeline = 'SKIPPED: needs --audit and --incident-at';
      const r = causal(x); st.multiverse = r.status; st.certificate = r.certificate ? U.verifyCertificate(r.certificate, U.commandOracle(a.oracle)).status : 'NONE';
      if (r.smallest_fix) { // rehearse the exact restore of each flag on the offline double
        const good = model(a.good); const bad = model(); const rows = r.smallest_fix.map((f) => ({ flag: f, ...(good.features[f] && bad.features[f] ? C.rehearsePromotion(new C.OfflineAdapter({ [bad.environment.name]: bad }), bad.environment.name, { type: 'RESTORE_FEATURE', feature: f, state: good.features[f] }) : { decision: 'NOT_POSSIBLE' }) })); ev('REHEARSAL_RESULT', { kind: 'RESTORE', rows }); st.rehearsal = rows.every((y) => y.decision === 'PASSED') ? 'PASSED' : 'BLOCKED';
      } else st.rehearsal = 'SKIPPED: no fix established';
      bb.checkpoint(ledger, cps, { key: process.env.BLACKBOX_SIGNING_KEY }); st.checkpoint = 'DONE';
      // A certificate is never altered, so one whose flag values look like secrets stays out of the package.
      const leaky = r.certificate && bb.canon(bb.redact(r.certificate)) !== bb.canon(JSON.parse(JSON.stringify(r.certificate))); if (leaky) st.certificate = 'WITHHELD: a flag value looks like a secret';
      exportPackage(ledger, cps, a.case, a.dir, { extra: r.certificate && !leaky ? { 'certificate.json': r.certificate } : {} }); st.export = 'DONE';
      // Only a pure "turn these off" fix has a one-step command; anything else is planned through `incident plan`.
      const g0 = U.served(model(a.good), who(a, model(a.good))).flags; const off = r.smallest_fix?.every((f) => g0[f]?.enabled === false);
      const next = !r.smallest_fix ? null : off ? `blackbox.mjs contain --case ${a.case} --flag ${r.smallest_fix.join(',')} --identity <user> --health "<health command>"` : `ops.mjs incident plan --flag ${r.smallest_fix[0]} --affected <user>`;
      say({ ok: r.status === 'EXPLAINED', status: r.status === 'EXPLAINED' ? 'AWAITING_DECISION' : r.status, summary: { stages: st, shape: r.shape ?? null, causes: r.causes ?? null, smallest_fix: r.smallest_fix ?? null, one_at_a_time: r.one_at_a_time ?? null, production_writes: 0, next_command: next }, evidence_ref: a.dir, next_actions: ['a person decides'] }); break;
    }
    case 'env-list': { const m = model(); say({ summary: { environment: m.environment, project: m.project, fingerprint: M.fingerprint(m), flags: Object.values(m.features).map((f) => ({ name: f.name, enabled: f.enabled.value ?? f.enabled.state, overrides: f.segment_overrides.length })) }, unknowns: m.unknowns }); break; }
    case 'diff': { const s = model(a.source); const t = model(a.target); const d = M.diff(s.features, t.features).filter((y) => !/hash_id$|identity_overrides/.test(y.path)); say({ status: d.length ? 'DIFFERENT' : 'SAME', summary: { differences: d } }); break; }
    case 'promote-rehearse': {
      const m = man(); const t = model(a.target); const rows = m.items.filter((i) => i.op.type !== 'NO_CHANGE').map((i) => { const p = evaluatePolicy(loadRules(join(base, 'policy.json')), { action: 'PROMOTE', environment: m.target, flag: i.flag, experiment_running: t.experiments === null ? undefined : false }); const r = C.rehearsePromotion(new C.OfflineAdapter({ [m.target]: t }), m.target, i.op); return { flag: i.flag, policy: p.violations, ...r }; });
      const ok = rows.every((r) => r.decision === 'PASSED' && !r.policy.length) && !m.blocked.length; ev('PROMOTION_RESULT', { manifest_hash: m.manifest_hash, rows, blocked: m.blocked }); say({ ok, status: ok ? 'PASSED' : 'BLOCKED', summary: { manifest_hash: m.manifest_hash, rows, blocked: m.blocked }, warnings: ['rehearsed on the offline double'] }); break;
    }
    case 'verify': {
      const { plan } = C.loadPlan(plans, a.plan); assertCase(plan, a.case); const mf = planFile('model'); if (a.offline) model(planFile('state')); const m = a.offline ? json(`@${mf}`) : model(); const ad = adapter(m, !!a.offline); const c = existsSync(planFile('cohort')) ? json(`@${planFile('cohort')}`) : null;
      if (!c || bb.sha(bb.canon(c)) !== plan.verification_plan.cohort_sha256) throw new Error('the cohort to verify is missing or is not the one in the approved plan');
      for (const p of [...c.affected, ...c.before.map((y) => y.who)]) p.key = a['identity-key'] ?? M.keyFor(m, p.identifier);
      const vp = plan.verification_plan; const given = a['health-url'] ?? a.health;
      if (given !== undefined && given !== vp.health) throw new Error(`the approved plan verifies health with: ${vp.health ?? 'nothing (waived)'}`);
      const health = !vp.health ? undefined : /^https?:\/\//.test(vp.health) ? { url: vp.health } : { command: vp.health };
      const v = await C.verifyLayers({ adapter: ad, plan, affected: c.affected, want: c.want, cohortBefore: c.before, health, waiver: plan.health_waiver, telemetry: json(a.telemetry) });
      ev('HEALTH_VERIFIED', v); if (plan.attempt) { const mv = (...s) => advanceAttempt(ledger, a.case, plan.attempt, s); if (C.caseState(ledger, a.case).attempts[plan.attempt] === 'FLAG_STATE_VERIFIED') { advanceCase(ledger, a.case, 'VERIFYING'); if (v.configuration === 'PASS' && v.identity === 'PASS') mv('IDENTITY_VERIFIED'); if (/^RECOVERY_CONFIRMED/.test(v.overall)) { mv('HEALTH_VERIFIED'); advanceCase(ledger, a.case, 'RECOVERY_CONFIRMED'); } else if (v.overall === 'RECOVERY_NOT_CONFIRMED') mv('REFUTED'); } }
      say({ ok: /^RECOVERY_CONFIRMED/.test(v.overall), status: v.overall, summary: v, next_actions: /^RECOVERY_CONFIRMED/.test(v.overall) ? ['incident report'] : ['incident rollback'] }); break;
    }
    case 'report': say({ summary: { markdown: bb.report(ledger, a.case) } }); break;
    case 'learn': say({ status: 'PENDING_VALIDATION', summary: learning(ledger, a.case), warnings: ['a person must validate this before it is trusted'] }); break;
    case 'exp-rehearse': { const r = X.rehearseTraffic(model(), a.flag, { visitors: a.visitors === undefined ? undefined : Number(a.visitors), bystanders: a.bystanders === undefined ? undefined : Number(a.bystanders) }); say({ ok: r.pass, status: r.pass ? 'PASS' : 'FAIL', summary: r }); break; }
    case 'exp-status': say({ summary: { experiments: g.experiments(a.environment) }, warnings: ['raw Flagsmith response; shape not verified'] }); break;
    case 'exp-verify': { const i = json(a.input); if (!i?.registration?.plan || !i.used) throw new Error('--input needs {"registration": <from experiment plan>, "used": {...}}'); const r = X.checkPrereg(i.registration, i.used); say({ ok: r.status === 'PRE_REGISTERED', status: r.status, summary: r }); break; }
    case 'scan': { const m = model(); const s = D.scan(a.root ?? '.', Object.keys(m.features)); say({ summary: s, warnings: [...(s.complete ? [] : ['dynamic or skipped references remain']), ...(s.parser ? [] : ['@babel/parser is not installed: everything is text evidence'])] }); break; }
    case 'cleanup-plan': case 'cleanup-verify': {
      if (!['true', 'false'].includes(a.keep)) throw new Error('--keep must be true or false');
      const m = model(); const root = a.root ?? '.'; const s = D.scan(root, Object.keys(m.features)); const d = D.classifyDebt([m], s, { reposTotal: a['repos-total'] ? Number(a['repos-total']) : undefined, lastChanged: json(a['last-changed'], {}) }).find((y) => y.flag === a.flag); if (!d) throw new Error(`no such flag ${a.flag}`);
      const p = evaluatePolicy(loadRules(join(base, 'policy.json')), { action: 'ARCHIVE', environment: m.environment.name, flag: a.flag, tags: m.features[a.flag]?.tags ?? [] }); const plan = D.cleanupPatch(root, a.flag, a.keep === 'true', s); const r = D.requestCleanup(plan, d); const impact = D.blastRadius(D.buildGraph({ model: m, sc: s }), a.flag);
      if (r.local_patch === 'REFUSED' || !p.allowed) { ev('CLEANUP_RESULT', { flag: a.flag, refused: [...r.why, ...p.violations] }); say({ ok: false, status: 'CLEANUP_REFUSED', summary: { why: [...r.why, ...p.violations], references: s.refs[a.flag], impact } }); break; }
      if (cmd === 'cleanup-plan') { if (a.out) writeFileSync(a.out, plan.patch); ev('CLEANUP_RESULT', { flag: a.flag, remaining: plan.remaining_references.length }); say({ status: 'LOCAL_PATCH_ONLY', summary: { plan, impact, archive: r.remote_archive, why: r.why } }); } else { const v = D.verifyCleanup(root, plan, a.test ? bb.words(a.test) : undefined); ev('CLEANUP_RESULT', { flag: a.flag, ...v }); say({ ok: v.ok, status: v.ok ? 'VERIFIED_ON_COPY' : 'NOT_VERIFIED', summary: v }); } break;
    }
    case 'cleanup-status': case 'archive-plan': {
      if (a.keep !== undefined && !['true', 'false'].includes(a.keep)) throw new Error('--keep must be true or false');
      const root = a.root ?? '.'; const ad = cmd === 'archive-plan' && !a.state ? new C.CliAdapter(g, { archive: [a.flag] }) : null; const m = ad ? ad.readState() : model(); const f = m.features[a.flag]; if (!f) throw new Error(`no such flag ${a.flag}`);
      const s = D.scan(root, Object.keys(m.features)); const d = D.classifyDebt([m], s, { reposTotal: a['repos-total'] ? Number(a['repos-total']) : undefined, lastChanged: json(a['last-changed'], {}) }).find((y) => y.flag === a.flag); const patch = D.cleanupPatch(root, a.flag, a.keep !== undefined ? a.keep === 'true' : f.enabled.value === true, s); const st = D.cleanupStatus(d, s, { models: [m], usage: json(a.usage), plan: patch.patch ? patch : null, externalConsumersChecked: !!a['external-checked'] });
      if (cmd === 'cleanup-status') { ev('CLEANUP_RESULT', { flag: a.flag, status: st.status, why: st.why }); say({ ok: st.status === 'SAFE_CANDIDATE', status: st.status, summary: { ...st, parser: s.parser, languages: s.languages, proposals: patch.proposals, follow_up: patch.follow_up } }); break; }
      if (!ad) throw new Error('archiving is planned from live state'); const undo = !!a.undo; const cur = f.archived.value; if (cur !== undo) { say({ status: undo ? 'ALREADY_ACTIVE' : 'ALREADY_ARCHIVED', summary: { flag: a.flag, archived: cur } }); break; }
      if (!undo && (st.status !== 'SAFE_CANDIDATE' || st.source_locations.length)) { ev('CLEANUP_RESULT', { flag: a.flag, refused: st.why, status: st.status }); say({ ok: false, status: 'ARCHIVE_REFUSED', summary: { status: st.status, why: st.source_locations.length ? [...st.why, `still referenced at ${st.source_locations.slice(0, 5).join(', ')}: merge the cleanup patch first`] : st.why, evidence: st.evidence } }); break; }
      const op = { type: undo ? 'UNARCHIVE_FEATURE' : 'ARCHIVE_FEATURE', feature: a.flag }; const env = m.environment.name; const tw = C.rehearsePromotion(new C.OfflineAdapter({ [env]: m }), env, op); const reh = { id: `REH-${bb.sha(bb.canon(tw)).slice(0, 10)}`, ...tw, op_hash: bb.sha(bb.canon(op)), source_fingerprint: M.fingerprint(m), uncovered: [], affected: 'NOT_APPLICABLE', healthy: 'NOT_APPLICABLE' };
      const p = C.makePlan({ model: m, environment: env, op, rehearsal: reh, kind: 'ARCHIVE', caseId: a.case, healthWaiver: 'archiving does not change what any user is served' }); const blocks = C.policy(p, m, { adapterMode: 'LIVE', rules: loadRules(join(base, 'policy.json')) }); if (blocks.length) { say({ ok: false, status: 'ARCHIVE_REFUSED', summary: { blocks } }); break; }
      const file = C.savePlan(plans, p); ev('APPROVAL_REQUESTED', { plan_id: p.plan_id, plan_hash: p.plan_hash, kind_of_plan: p.kind, binding: p.binding, cleanup: st.evidence }); say({ status: 'AWAITING_APPROVAL', summary: { plan_id: p.plan_id, operation: p.operation, commands: p.commands, rollback: p.rollback_plan.commands, evidence: st.evidence }, evidence_ref: file, warnings: ['archiving is project wide and does NOT stop the flag from being served', 'each environment is listed in the evidence only when its state was supplied'], next_actions: ['a person runs: approve', 'execute --plan', 'rollback --plan undoes it'] }); break;
    }
    case 'dis-plan': { const people = (s2, t) => (s2 ? String(s2).split(',').map((identifier) => ({ identifier, traits: json(t, {}) })) : []); const p = Z.planRehearsal({ base, g, approvers: bb.loadApprovers(base), caseId: a.case, flag: a.flag, affected: people(a.affected, a.traits), healthy: people(a.healthy, a['healthy-traits']), want: json(a.want, { enabled: false }), max: a.max === undefined ? undefined : Number(a.max), ttlMin: a['ttl-min'] === undefined ? undefined : Number(a['ttl-min']) }); ev('APPROVAL_REQUESTED', { plan_id: p.plan_id, kind_of_plan: p.kind, details: p.details }); say({ status: 'AWAITING_APPROVAL', summary: { plan_id: p.plan_id, ...p.details, expires_at: p.expires_at }, next_actions: ['a person runs: approve', 'environment rehearse-run'] }); break; }
    case 'dis-run': { ev('REHEARSAL_STARTED', { plan_id: a.plan, kind: 'LIVE_DISPOSABLE' }); const r = Z.runRehearsal({ base, g, approvers: bb.loadApprovers(base), key: process.env.BLACKBOX_APPROVAL_KEY }, a.plan); ev('REHEARSAL_RESULT', r); say({ ok: /^PASSED/.test(r.decision), status: r.decision, summary: r, unknowns: r.unsupported_assumptions, next_actions: r.cleanup_plan ? [`a person runs: approve --plan ${r.cleanup_plan}`, `environment cleanup --plan ${r.cleanup_plan}`] : [] }); break; }
    case 'dis-cleanup-plan': { const p = Z.planCleanup({ base, g }, a.name); say({ status: 'AWAITING_APPROVAL', summary: { plan_id: p.plan_id, ...p.details } }); break; }
    case 'dis-cleanup': { const r = Z.cleanup({ base, g, approvers: bb.loadApprovers(base), key: process.env.BLACKBOX_APPROVAL_KEY }, a.plan); ev('REHEARSAL_RESULT', { kind: 'CLEANUP', ...r }); say({ ok: r.status === 'CLEANED_VERIFIED', status: r.status, summary: r }); break; }
    case 'dis-list': { const r = Z.inventory({ base, g }); say({ ok: !r.mine.some((y) => y.expired && y.listed), summary: r }); break; }
    case 'ev-verify': { if (!existsSync(ledger)) { say({ ok: false, status: 'NO_LEDGER', summary: { error: `no ledger at ${ledger}` } }); break; } const es = bb.load(ledger); const v = bb.verifyChain(es); const f = (n) => (process.env[n] ? readFileSync(process.env[n]) : undefined); const pub = f('BLACKBOX_ED25519_PUBLIC_KEY_FILE'); const cp = bb.loadCheckpoints(cps); const c = bb.verifyCheckpoints(es, cp, process.env.BLACKBOX_SIGNING_KEY, pub); const ok = v.ok && c.ok; say({ ok, status: ok ? 'HASH_CHAIN_VALID' : 'LEDGER_TAMPERED', summary: { chain: v, checkpoints: c }, warnings: [...(cp.length ? [] : ['no checkpoint: a rewritten chain would not be noticed']), ...(cp.some((y) => (y.sig && !process.env.BLACKBOX_SIGNING_KEY) || (y.pubsig && !pub)) ? ['SIGNATURE_PRESENT_NOT_AUTHENTICATED'] : []), 'EXTERNAL_ANCHOR_UNAVAILABLE'] }); break; }
    case 'config': say({ summary: { file: configFile(), environment: 'BLACKBOX_<SECTION>_<KEY>', settings: conf() } }); break;
    case 'policy': say({ summary: { rules: loadRules(join(base, 'policy.json')) } }); break;
    case 'simulate': { if (!Object.hasOwn(SYSTEMS, a.system)) throw new Error(`--system must be one of ${Object.keys(SYSTEMS).join(' ')}`); const r = await runSystem(a.system, mkdtempSync(join(tmpdir(), 'sim-')), { seed: a.seed === undefined ? undefined : Number(a.seed) }); say({ ok: r.recovered && r.state.case === 'CLOSED', status: 'SIMULATED', summary: { seed: r.system.seed, suspects: r.suspects.map((s) => s.flag), steps: r.steps, case: r.state.case, evidence: r.workflow.dir } }); break; }
    case 'self-test': { const out = {}; for (const s of Object.keys(SYSTEMS)) { const r = await runSystem(s, mkdtempSync(join(tmpdir(), 'self-'))); out[s] = r.recovered && r.state.case === 'CLOSED' && bb.verifyChain(bb.load(r.workflow.ledger)).ok ? 'PASS' : 'FAIL'; } const ok = Object.values(out).every((v) => v === 'PASS'); say({ ok, status: ok ? 'SUCCESS' : 'FAILED', summary: { label: 'SIMULATED', ...out } }); break; }
    case 'bench': { const { runBenchmark } = await import(`file://${BENCH().replaceAll('\\', '/')}`); const r = await runBenchmark({ trials: a.trials === undefined ? undefined : Number(a.trials), out: a.out, base: a.base }); say({ ok: r.failed === 0, summary: r.summary, evidence_ref: r.file }); break; }
    case 'bench-report': { const { reportBenchmark } = await import(`file://${BENCH().replaceAll('\\', '/')}`); say({ summary: { markdown: reportBenchmark(a.out) } }); break; }
    case 'doctor': { const c = { node: Number(process.versions.node.split('.')[0]) >= 20 ? 'PASS' : 'FAIL', ledger: existsSync(ledger) ? (bb.verifyChain(bb.load(ledger)).ok ? 'PASS' : 'FAIL') : 'NOT_CREATED', policy: (loadRules(join(base, 'policy.json')), 'PASS'), approval_key: process.env.BLACKBOX_APPROVAL_KEY ? 'SET' : 'NOT_SET', approvers: bb.loadApprovers(base).length || 'NONE: live production changes are refused until somebody is enrolled', shared_locks: process.env.BLACKBOX_LOCK_DIR ? 'SET' : 'THIS_MACHINE_ONLY', signing_key: process.env.BLACKBOX_SIGNING_KEY || process.env.BLACKBOX_ED25519_KEY_FILE ? 'SET' : 'NOT_SET' }; const q = new Gateway({ retries: 0 }); try { c.cli = q.version(); c.tool = q.identify(); } catch (e) { c.cli = `UNAVAILABLE: ${e.code}`; } if (!String(c.cli).startsWith('UNAVAILABLE')) try { q.listFlags(); c.auth = 'PASS'; } catch (e) { c.auth = e.code; } const ok = !Object.values(c).includes('FAIL'); say({ ok, status: ok ? 'SUCCESS' : 'FAILED', summary: c, unknowns: String(c.cli).startsWith('UNAVAILABLE') ? ['live Flagsmith not reachable from here'] : [] }); break; }
    default: return false;
  }
  return true;
}
