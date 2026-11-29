// Emergency containment. It has no safety rules of its own: it builds a ChangePlan, and that plan goes through the same snapshot, rehearsal,
// policy, approval, executor, verification and rollback as every planned change (change.mjs, workflow.mjs). What is special is only the order
// of the questions and how the result is told. Nothing in the environment can switch any of it off.
//
//   prepare -> APPROVAL_REQUIRED (exit 8) -> a person approves exactly this plan -> the same command again, or --plan <id> -> verified, or restored
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { addEntry, addEvent, canon, defaultRun, epoch, load, loadApprovers, prove, pseudonym, sha, status, unsettled, words } from '../blackbox.mjs';
import * as A from './analysis.mjs';
import * as C from './change.mjs';
import * as M from './model.mjs';
import { loadRules } from './core.mjs';
import { Gateway } from './gateway.mjs';
import { advanceAttempt, advanceCase, executeTracked, nextAttempt, rewindCase } from './workflow.mjs';

export const EXIT = { CONTAINED_AND_HEALTHY: 0, CONTAINED_HEALTH_WAIVED: 0, RECOVERED: 0, NOTHING_TO_RECOVER: 0, NOT_CONTAINED: 3, REFUTED_RESTORED: 4, ROLLBACK_FAILED: 5, MANUAL_RECOVERY_REQUIRED: 5, EVALUATION_INCONCLUSIVE: 6, STATE_UNKNOWN: 6, SET_NOT_APPLIED: 7, WRITE_NOT_APPLIED: 7, APPROVAL_REQUIRED: 8, BLOCKED: 9, COHORT_HARMED_RESTORED: 10 };
const out = (outcome, reason, extra = {}) => ({ outcome, exit: EXIT[outcome], reason, ...extra });
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const quote = (x) => (/\s/.test(String(x)) ? `"${x}"` : String(x));
export const commandLine = (argv) => argv.map(quote).join(' ');
const UNTOUCHED = ' Nothing was changed.';
const fail = (m) => { throw new Error(m + UNTOUCHED); };

function context(file, { run = defaultRun, key = process.env.BLACKBOX_APPROVAL_KEY } = {}) {
  const base = dirname(file); const fs = process.env.FLAGSMITH_BIN || 'flagsmith';
  const g = new Gateway({ bin: fs, ...(run === defaultRun ? {} : { run, retries: 0 }) });
  return { file, base, fs, g, run: (argv, opts) => (argv[0] === fs ? g.exec(argv.slice(1)) : run(argv, opts)), key, plans: join(base, 'plans'), stateDir: join(base, 'exec'), approvers: loadApprovers(base), rules: loadRules(join(base, 'policy.json')), adapter: new C.CliAdapter(g) };
}
const read = (x) => { try { return x.adapter.readState(); } catch (e) { return fail(`cannot read the environment: ${e.message}`); } };
const enabledAt = (m, flag, { segment, identity } = {}) => {
  const f = M.own(m.features, flag); if (!f) return undefined;
  const s = segment !== undefined ? f.segment_overrides.find((o) => String(o.segment) === String(segment)) : identity !== undefined ? M.own(f.identity_overrides, identity) : f;
  return s?.enabled?.value;
};

// ---------- 1. ask: everything is decided and written down before anything can change ----------
function operation(m, flags, { scope, segment, identity }) {
  const one = (feature) => {
    if (!M.own(m.features, feature)) fail(`there is no flag ${feature} in ${m.environment.name}.`);
    if (scope === 'identity') {
      const o = M.own(m.features[feature].identity_overrides, identity); if (!o) fail(`${feature} has no override for this user.`);
      return { type: 'SET_IDENTITY_OVERRIDE', feature, identity, enabled: false, value: o.value?.value ?? null };
    }
    if (segment !== undefined && !m.features[feature].segment_overrides.some((o) => String(o.segment) === String(segment))) fail(`${feature} has no override for segment ${segment}.`);
    return { type: 'SET_ENABLED', feature, ...(segment !== undefined ? { segment: Number.isInteger(Number(segment)) ? Number(segment) : segment } : {}), enabled: false };
  };
  const ops = flags.map(one); return ops.length === 1 ? ops[0] : { type: 'ALL_OF', feature: flags[0], ops };
}
// Which override keeps the flag on, and the smallest change the planner can prove for it. Proposed only; it needs its own approval.
function proposal(m, flag, who, healthy) {
  const f = M.own(m.features, flag); const mine = M.own(f.identity_overrides, who.identifier);
  const overrides = { identity: mine ? { enabled: mine.enabled.value } : 'none', segments: f.segment_overrides.map((o) => ({ id: o.segment, name: m.segments[o.segment]?.name ?? null, priority: o.priority.value, enabled: o.enabled.value })) };
  const c = A.candidates(m, flag, { affected: [who], healthy, want: { enabled: false } }).candidates.find((x) => !x.refusals.length && x.scope !== 'ENVIRONMENT');
  return { overrides, proposal: c ? { operation: c.op.type, scope: c.scope, segment: c.op.segment ?? null, next: `contain again with ${c.op.segment !== undefined ? `--segment ${c.op.segment}` : c.op.type === 'SET_IDENTITY_OVERRIDE' ? '--scope identity' : 'a plan (ops.mjs incident plan)'}; it needs its own approval` } : null };
}

function prepare(x, o) {
  const { case: id, flag, identity, traits = {}, health, waive, segment } = o;
  if (!id || !flag || !identity) throw new Error('--case, --flag and --identity are required');
  if (o.rollbackCmd) fail('--rollback-cmd is no longer accepted: the restore is derived from the saved state and is part of what the person approves.');
  const flags = String(flag).split(',').map((f) => f.trim()).filter(Boolean);
  if (new Set(flags).size !== flags.length || (String(flag).includes(',') && flags.length < 2)) fail('--flag needs two or more different flags, separated by commas.');
  const scope = o.scope ?? (segment !== undefined ? 'segment' : 'default');
  if (!['default', 'segment', 'identity'].includes(scope) || (scope === 'segment') !== (segment !== undefined)) fail('--scope must be default, segment (with --segment) or identity.');
  if (flags.length > 1 && scope !== 'default') fail('a set is contained on the environment default only.');
  if (!health && !waive) fail('decide the recovery check first: --health "<command that exits 0 when the app is healthy>" or --waive-health "<reason>".');
  if (!status(x.file, id).open) throw new Error(`case ${id} is not open`);
  const m = read(x); assertFinished(x, id, m);
  for (const f of flags) {
    const en = enabledAt(m, f, { segment, identity: scope === 'identity' ? identity : undefined }); if (!M.own(m.features, f)) fail(`there is no flag ${f} in ${m.environment.name}.`);
    if (en === false) fail(`${f} is already disabled${scope === 'default' ? '' : ` for that ${scope}`}, so it is not what is serving the failure (check segment and identity overrides: ${JSON.stringify(proposal(m, f, { identifier: identity, traits, key: M.keyFor(m, identity) }, []).proposal ?? 'no narrow fix found')}).`);
  }
  const op = operation(m, flags, { scope, segment, identity }); const who = { identifier: identity, traits, key: M.keyFor(m, identity) };
  const healthy = (o.healthy ?? []).map((h) => ({ identifier: h, traits: o.healthyTraits ?? {}, key: M.keyFor(m, h) })); const waiver = o.waiveRehearsal ?? null;
  // The explanation of what this user gets must agree with the real evaluation, or nothing is predicted from it.
  for (const f of flags) {
    let obs; try { obs = x.g.evaluate(f, identity, traits); } catch (e) { return out('EVALUATION_INCONCLUSIVE', `${f} could not be evaluated for the affected user (${e.code ?? e.message}).${UNTOUCHED}`); }
    const t = M.trace(m, f, who, obs);
    if (t.result === 'TRACE_UNSUPPORTED' && waiver) continue;
    if (!t.mutation_allowed) return out('EVALUATION_INCONCLUSIVE', `${t.result}: the configuration does not explain what the affected user gets for ${f} (${t.explanation.unsupported.join('; ') || 'pass their --traits, or wait for caches to settle'}).${t.result === 'TRACE_UNSUPPORTED' ? ' If this cannot be decided offline, a person may accept that with --waive-rehearsal "<reason>".' : ''}${UNTOUCHED}`);
    if (obs.enabled === false) fail(`${f} is already off for this user, so it is not what is serving the failure.`);
  }
  // Rehearsed flag by flag on the twin: affected, healthy, bystanders, segment boundaries, override holders, and the rollback.
  const env = m.environment.name; const reh = M.opsOf(op).map((y) => { const c = A.generateCohort(m, y.feature, { affected: [who], healthy }); return C.rehearse(new C.OfflineAdapter({ [env]: m }, { production: [env] }), { source: env, op: y, cohort: c.rows, want: { enabled: false }, uncovered: c.uncovered, allowDefaultScope: scope === 'default', intended: scope === 'default' ? ['ENVIRONMENT_DEFAULT:'] : scope === 'segment' ? [`SEGMENT_OVERRIDE:${segment}`] : [] }); });
  const bad = reh.find((r) => !/^PASSED/.test(r.decision)); const badFlag = bad?.op.feature;
  if (bad && !(bad.undecided_only && waiver)) {
    if (bad.error) return out('BLOCKED', `the rehearsal could not run: ${bad.error}.${UNTOUCHED}`);
    if (bad.affected === 'FAILED' && bad.summary?.not_fixed) return out('NOT_CONTAINED', `disabling ${badFlag} would not reach the affected user: an override serves it.${UNTOUCHED}`, proposal(m, badFlag, who, healthy));
    if (bad.undecided_only) return out('EVALUATION_INCONCLUSIVE', `the effect on ${bad.summary.unknown} identities cannot be decided offline; a person may accept that with --waive-rehearsal "<reason>".${UNTOUCHED}`);
    return out('BLOCKED', `the rehearsal shows harm: healthy ${bad.healthy}, bystanders ${bad.bystanders}, rollback ${bad.rollback}.${UNTOUCHED}`, proposal(m, badFlag, who, healthy));
  }
  const sum = (k) => reh.reduce((n, r) => n + (r.summary?.[k] ?? 0), 0); const worst = (k) => ['FAILED', 'NOT_COVERED', 'NOT_RUN'].find((v) => reh.some((r) => r[k] === v)) ?? 'PASSED';
  const rehearsal = { ...reh[0], op, op_hash: sha(canon(JSON.parse(JSON.stringify(op)))), decision: bad ? 'REHEARSAL_FAILED' : reh.find((r) => r.decision !== 'PASSED')?.decision ?? 'PASSED', undecided_only: !!bad, affected: worst('affected'), healthy: worst('healthy'), bystanders: worst('bystanders'), rollback: worst('rollback'), uncovered: reh.flatMap((r) => r.uncovered), summary: Object.fromEntries(Object.keys(reh[0].summary ?? {}).map((k) => [k, sum(k)])) };
  const people = [{ role: 'AFFECTED', identifier: identity, traits }, ...healthy.map((h) => ({ role: 'HEALTHY', identifier: h.identifier, traits: h.traits })), { role: 'BYSTANDER', identifier: `blackbox-bystander-${sha(`${id}${flag}`).slice(0, 8)}`, traits: {} }];
  const attempt = nextAttempt(x.file, id); const snapshot = M.captureSnapshot(m, flags); // the canonical snapshot, the same one planned changes use
  const plan = C.makePlan({ model: m, environment: env, op, rehearsal, snapshot, kind: 'EMERGENCY_CONTAINMENT', attempt, caseId: id, verification: { ...(health ? { health } : {}), cohort_sha256: sha(canon(people)), want: { enabled: false } }, healthWaiver: waive ?? null, experimentWaiver: o.experimentWaiver ?? null, rehearsalWaiver: waiver, gapsAccepted: healthy.length ? [] : ['healthy'], scope: { scope, segment: segment ?? null, identity: pseudonym(id, identity) }, ttlMin: o.ttlMin });
  const blocks = C.policy(plan, m, { adapterMode: 'LIVE', rules: x.rules });
  if (blocks.length) { addEvent(x.file, { case: id, type: 'APPROVAL_REFUSED', data: { plan_id: plan.plan_id, kind_of_plan: plan.kind, blocks } }); return out('BLOCKED', `${blocks.join(', ')}.${blocks.includes('EXPERIMENT_STATE_UNKNOWN') ? ' The experiment state could not be read; a person may accept that with --experiment-waiver "<reason>".' : ''}${UNTOUCHED}`, { blocks }); }
  rewindCase(x.file, id, 'REHEARSING');
  advanceAttempt(x.file, id, attempt, ['CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', 'REHEARSAL_PASSED'], { feature: flag, op: op.type, state_hash: plan.before_state_hash, snapshot_id: snapshot.snapshot_id });
  advanceCase(x.file, id, 'AWAITING_APPROVAL');
  C.savePlan(x.plans, plan); writeFileSync(join(x.plans, `${plan.plan_id}.people.json`), JSON.stringify(people));
  addEvent(x.file, { case: id, type: 'APPROVAL_REQUESTED', data: { plan_id: plan.plan_id, plan_hash: plan.plan_hash, kind_of_plan: plan.kind, binding: plan.binding, risk: plan.risk } });
  return ask(x, plan);
}
const ask = (x, plan) => out('APPROVAL_REQUIRED', `Nothing was changed. A person approves exactly this step, in their own terminal: ops.mjs approve --plan ${plan.plan_id} --approver <name>. Then run the same contain command again.`, {
  plan_id: plan.plan_id, plan_hash: plan.plan_hash, environment: plan.environment, operation: plan.operation, required_authorization: plan.required_authorization, enrolled_approvers: x.approvers.length, risk: plan.risk, snapshot_id: plan.snapshot.snapshot_id, commands: C.shownCommands(plan).map(commandLine), rollback: plan.rollback_plan.commands.map((c) => commandLine(C.shownCommands({ ...plan, commands: [c] })[0])), expected_impact: plan.expected_impact, rehearsal: { decision: plan.rehearsal_reference.decision, healthy: plan.rehearsal_reference.healthy, uncovered: plan.rehearsal_reference.uncovered.length }, expires_at: plan.expires_at,
  ...(plan.required_authorization === 'AUTHENTICATED_PERSON' && !x.approvers.length && !x.key ? { needs: 'no approver is enrolled: production needs an authenticated approval. A person runs ops.mjs approver enroll --name <name> once.' } : {}),
});

// An approved plan for exactly this request: same case, flags, scope, user and recovery check. Anything else is a different plan.
function findApproved(x, o) {
  const flags = String(o.flag ?? '').split(',').map((f) => f.trim()).filter(Boolean); if (!existsSync(x.plans)) return null;
  for (const f of readdirSync(x.plans).filter((n) => /^PLAN-[0-9a-f]{12}\.json$/.test(n)).sort()) {
    let p; try { p = C.loadPlan(x.plans, f.slice(0, -5)); } catch { continue; }
    if (p.plan?.kind !== 'EMERGENCY_CONTAINMENT' || p.plan.case !== o.case || !p.token || mismatch(p.plan, { ...o, flags }) || existsSync(join(x.stateDir, `nonce-${sha(p.plan.nonce).slice(0, 24)}`))) continue;
    if (C.checkApproval(p.plan, p.token, { key: x.key, approvers: x.approvers, live: true })) continue;
    return p;
  }
  return null;
}
function mismatch(plan, o) {
  const s = plan.binding.scope; const flags = o.flags ?? (o.flag === undefined ? undefined : String(o.flag).split(',').map((f) => f.trim()).filter(Boolean)); const scope = o.scope ?? (o.segment !== undefined ? 'segment' : undefined);
  if (o.case !== undefined && o.case !== plan.case) return 'case';
  if (flags?.length && canon([...flags].sort()) !== canon([...plan.binding.features].sort())) return 'flag';
  if (o.identity !== undefined && pseudonym(plan.case, o.identity) !== s.identity) return 'identity';
  if ((o.segment !== undefined && String(o.segment) !== String(s.segment)) || (scope ?? (o.flags ? 'default' : undefined)) !== undefined && (scope ?? 'default') !== s.scope) return 'scope';
  if (o.health !== undefined && o.health !== plan.verification_plan.health) return 'health';
  if (o.waive !== undefined && !plan.health_waiver) return 'health';
  return null;
}

// ---------- 2. act: only an approved plan, only through the shared executor ----------
export async function contain(file, o) {
  if (process.env.BLACKBOX_REQUIRE_APPROVAL === '1') fail('policy: this workspace uses planned changes only; use `ops.mjs plan|approve|execute`.');
  const x = context(file, o);
  if (o.plan !== undefined) {
    const p = C.loadPlan(x.plans, o.plan); if (p.plan.kind !== 'EMERGENCY_CONTAINMENT') fail(`${o.plan} is not a containment plan.`);
    const bad = mismatch(p.plan, o); if (bad) return out('BLOCKED', `the approved plan is for a different ${bad}.${UNTOUCHED}`, { blocks: ['APPROVAL_MISMATCH'] });
    if (!p.token) return ask(x, p.plan);
    return act(x, p, o);
  }
  if (!o.case || !o.flag || !o.identity) throw new Error('--case, --flag and --identity are required');
  const p = findApproved(x, o); return p ? act(x, p, o) : prepare(x, o);
}

async function act(x, { plan, token }, { retries = 3, intervalMs = 2000, ts }) {
  const id = plan.case; const flags = plan.binding.features; const { file } = x;
  if (!status(file, id).open) throw new Error(`case ${id} is not open`);
  const peopleFile = join(x.plans, `${plan.plan_id}.people.json`); let people; try { people = JSON.parse(readFileSync(peopleFile, 'utf8')); } catch { people = null; }
  if (!people || sha(canon(people)) !== plan.verification_plan.cohort_sha256) return out('BLOCKED', `the people to verify are missing or are not the ones in the approved plan.${UNTOUCHED}`, { blocks: ['COHORT_MISMATCH'] });
  const affected = people.find((p) => p.role === 'AFFECTED'); const byHand = plan.rollback_plan.commands.map(commandLine).join(' && '); const seen = C.shownCommands({ ...plan, commands: plan.rollback_plan.commands }).map(commandLine).join(' && ');
  assertFinished(x, id, read(x));
  let before; try { before = people.map((p) => x.g.evaluateAll(p.identifier, p.traits)); } catch (e) { return out('EVALUATION_INCONCLUSIVE', `the people in the plan could not be evaluated (${e.code ?? e.message}).${UNTOUCHED}`); }
  // The pre-change snapshot is in the ledger before the write. If it cannot be written, nothing is sent.
  const onRecord = (type) => { if (type === 'SNAPSHOT_CAPTURED') addEntry(file, { case: id, phase: 'SNAPSHOT', ts, note: `full configuration of ${flags.join(' and ')} saved before touching it`, cmd: 'flagsmith environment document --json', data: { plan_id: plan.plan_id, snapshot_id: plan.snapshot.snapshot_id, state: plan.snapshot.features, rollback_cmd: seen, coverage: { scope: 'FULL_CONFIGURATION', complete: plan.snapshot.complete, unsupported: plan.snapshot.unsupported } } }); };
  const r = executeTracked({ ledger: file, id, adapter: x.adapter, plan, token, opts: { stateDir: x.stateDir, key: x.key, approvers: x.approvers, rules: x.rules, onRecord } });
  if (/^REFUSED|^NOT_STARTED/.test(r.status)) return r.status === 'REFUSED_APPROVAL_INVALID' ? out('BLOCKED', `${r.reason}.${UNTOUCHED}`, { blocks: ['APPROVAL_INVALID'] }) : out('BLOCKED', `${r.status}: ${r.reason ?? r.blocks.join(', ')}.${UNTOUCHED} Run contain again to make a fresh plan.`, { blocks: r.blocks ?? [r.status] });
  const set = flags.length > 1; const label = flags.join(' and ');
  const undo = (outcome, why, extra = {}) => { const ok = restore(x, plan, token, why, ts, seen); return ok ? out(outcome, `${why}; everything was restored and read back`, extra) : out('ROLLBACK_FAILED', `${why}, and the restore could not be verified. RESTORE BY HAND NOW: ${byHand}`, extra); };
  if (r.status === 'WRITE_NOT_SENT') { const ok = restore(x, plan, token, 'the write was refused', ts, seen); return ok ? out(set ? 'SET_NOT_APPLIED' : 'WRITE_NOT_APPLIED', `the write was refused (${r.code ?? r.reason}). A re-read confirms nothing was changed.`) : out('ROLLBACK_FAILED', `the write was refused and the state could not be read again. CHECK BY HAND: ${byHand}`); }
  try {
    if (r.status !== 'WRITE_SUCCEEDED_VERIFIED') { addEntry(file, { case: id, phase: 'CONTAIN', ts, note: `disable ${label} did not complete`, data: { plan_id: plan.plan_id, completed: false, status: r.status, per_feature: r.per_feature ?? null } }); return undo(set ? 'SET_NOT_APPLIED' : 'WRITE_NOT_APPLIED', `${r.status}${r.failed ? `: stopped at ${r.failed}` : ''}`, { per_feature: r.per_feature ?? null }); }
    addEntry(file, { case: id, phase: 'CONTAIN', ts, note: `disabled ${label}${plan.binding.scope.segment ? ` for segment ${plan.binding.scope.segment}` : plan.binding.scope.scope === 'identity' ? ' for the affected user only' : ''}`, cmd: C.shownCommands(plan).map(commandLine).join(' && '), data: { plan_id: plan.plan_id, set: set ? flags : undefined, segment: plan.binding.scope.segment, completed: true, consent: true, consent_kind: token.kind, approver: token.approver } });
    const tr = x.g.traitArgs(affected.traits);
    for (const f of flags) { // really off for the affected user, through a fresh evaluation and a sanity check
      for (let i = 0; i < retries; i++) { let e; try { e = x.g.evaluate(f, affected.identifier, affected.traits); } catch { break; } if (!e.enabled) break; await sleep(intervalMs); }
      const p = prove(file, { case: id, kind: 'flag', expect: 'fail', ts, run: x.run, sanity: [x.fs, 'flag', 'get', f], argv: [x.fs, 'eval', f, '--identity', affected.identifier, ...tr, '--test'] });
      if (p.data.verified) continue;
      if (p.data.evaluation === 'INCONCLUSIVE') return undo('EVALUATION_INCONCLUSIVE', `${f} could not be evaluated, so nothing is claimed`);
      const m = x.adapter.readState(plan.environment); return undo('NOT_CONTAINED', `${f} was disabled but the affected user still gets it: an override is serving it`, proposal(m, f, { identifier: affected.identifier, traits: affected.traits, key: M.keyFor(m, affected.identifier) }, []));
    }
    // Nothing else moved: every other flag for the affected user and bystanders, and every flag for known healthy users.
    let harmed = null; for (let i = 0; i <= retries; i++) { harmed = cohort(x, people, before, flags); if (!harmed.length) break; if (i < retries) await sleep(intervalMs); }
    addEvent(file, { case: id, type: 'IDENTITY_VERIFIED', data: { attempt: plan.attempt, plan_id: plan.plan_id, people: people.map((p) => ({ role: p.role, identity: pseudonym(id, p.identifier) })), unexpected: harmed } });
    if (harmed.length) return undo('COHORT_HARMED_RESTORED', `people who must not change did: ${harmed.map((h) => `${h.role} ${h.flag}`).join(', ')}`);
    advanceAttempt(file, id, plan.attempt, ['IDENTITY_VERIFIED'], { feature: label }); advanceCase(file, id, 'VERIFYING');
    const confirmed = (o) => { try { advanceAttempt(file, id, plan.attempt, ['HEALTH_VERIFIED'], { feature: label }); advanceCase(file, id, 'RECOVERY_CONFIRMED'); } catch (e) { o.evidence_error = `the result is proven, but the case state could not be updated: ${e.message}`; } return o; };
    const back = { rollback_plan_id: plan.plan_id, rollback_until: plan.rollback_plan.until, rollback_command: `ops.mjs rollback --plan ${plan.plan_id} --case ${id}` };
    if (plan.health_waiver) { prove(file, { case: id, kind: 'health', waive: plan.health_waiver, ts }); return confirmed(out('CONTAINED_HEALTH_WAIVED', `flag proof verified; health proof waived (${plan.health_waiver})`, back)); }
    const h = words(plan.verification_plan.health); for (let i = 0; i <= retries; i++) { const y = x.run(h); if (y.ran && y.status === 0) break; if (i < retries) await sleep(intervalMs); }
    if (prove(file, { case: id, kind: 'health', expect: 'pass', argv: h, ts, run: x.run }).data.verified) return confirmed(out('CONTAINED_AND_HEALTHY', `${label} ${set ? 'are' : 'is'} off for the affected user and the health check passes`, back));
    return undo('REFUTED_RESTORED', `${label} ${set ? 'were' : 'was'} not the cause: the app is still unhealthy with ${set ? 'the whole set' : 'it'} disabled`);
  } catch (e) { // after production was changed nothing may escape as a bare error: put it back, or say exactly how
    let ok = false; try { ok = restore(x, plan, token, `stopped by an error: ${e.message}`, ts, seen); } catch { /* reported below */ }
    return ok ? out('EVALUATION_INCONCLUSIVE', `${e.message}; everything was restored and verified`) : out('ROLLBACK_FAILED', `${e.message}. RESTORE BY HAND NOW: ${byHand}`);
  }
}
function cohort(x, people, before, flags) {
  const bad = [];
  people.forEach((p, i) => { const now = x.g.evaluateAll(p.identifier, p.traits); for (const f of new Set([...Object.keys(before[i]), ...Object.keys(now)])) { if (flags.includes(f) && p.role !== 'HEALTHY') continue; if (canon(before[i][f] ?? null) !== canon(now[f] ?? null)) bad.push({ role: p.role, flag: f }); } });
  return bad;
}
// One rollback implementation for everything: change.mjs rollback. Here it is only recorded in the phase ledger.
function restore(x, plan, token, reason, ts, shown) {
  const { file } = x; const id = plan.case; const note = (f) => { try { f(); } catch { /* bookkeeping never hides the real result */ } };
  const r = C.rollback(x.adapter, plan, { stateDir: x.stateDir, token, key: x.key, approvers: x.approvers, record: (t, d) => addEvent(file, { case: id, type: t, data: d }) });
  const ok = r.status === 'ROLLBACK_SUCCEEDED_VERIFIED';
  addEntry(file, { case: id, phase: 'PROVE', ts, cmd: shown, note: ok ? `ROLLED BACK: ${reason}` : `ROLLBACK FAILED: ${reason}. ${r.reason ?? ''} Restore by hand now.`, data: { kind: ok ? 'rollback' : 'rollback_failed', ok, reason, plan_id: plan.plan_id, read_back: true, status: r.status, per_feature: r.per_feature ?? null, verified: ok, ran_by: 'containment.mjs' } }, { internal: true });
  note(() => advanceAttempt(file, id, plan.attempt, ['RESTORE_STARTED', ok ? 'RESTORE_VERIFIED' : 'UNKNOWN_OUTCOME'], { feature: plan.binding.features.join(',') })); note(() => (ok ? rewindCase(file, id, 'CANDIDATES_READY') : C.moveCase(file, id, 'ESCALATED')));
  return ok;
}

// ---------- 3. after a crash ----------
const open = (x, id) => unsettled(epoch(load(x.file).filter((e) => e.case === id && e.phase !== 'EVENT')));
const planOf = (x, s) => { try { return s.data.plan_id ? C.loadPlan(x.plans, s.data.plan_id) : null; } catch { return null; } };
const legacy = (m, s) => { const { flag, segment } = s.data.restore; const now = enabledAt(m, flag, segment ? { segment } : {}); return now === undefined ? 'DIFFERENT' : now === true ? 'ORIGINAL' : 'CHANGED'; };
const statesOf = (x, m, s) => { const p = planOf(x, s); return p ? C.featureStates(p.plan, m) : s.data.restore ? { [s.data.restore.flag]: legacy(m, s) } : null; };
// A new attempt must not start on top of one that may have left a flag changed.
function assertFinished(x, id, m) {
  for (const s of open(x, id)) { const st = statesOf(x, m, s); if (st && Object.values(st).some((v) => v !== 'ORIGINAL')) fail(`an earlier containment of ${Object.keys(st).join(', ')} did not finish and it is not in its saved state; run \`blackbox.mjs recover --case ${id}\` first.`); }
}
// Puts back the unfinished attempt. The original approval covers that while it lasts; otherwise a restoration plan needs its own.
export async function recover(file, { case: id, plan: planId, ts, run = defaultRun, key, experimentWaiver } = {}) {
  const x = context(file, { run, ...(key ? { key } : {}) });
  const snaps = open(x, id); if (!snaps.length) return out('NOTHING_TO_RECOVER', 'no unfinished containment in this case');
  const s = snaps.at(-1); const byHand = s.data.rollback_cmd;
  let m; try { m = x.adapter.readState(); } catch { return out('STATE_UNKNOWN', 'the environment could not be read, so nothing was changed'); }
  const st = statesOf(x, m, s); if (!st) return out('MANUAL_RECOVERY_REQUIRED', `the saved state has no plan and no structured restore; run by hand: ${byHand}`);
  const settle = (ok, reason) => addEntry(file, { case: id, phase: 'PROVE', ts, cmd: byHand, note: ok ? `ROLLED BACK: ${reason}` : `ROLLBACK FAILED: ${reason}`, data: { kind: ok ? 'rollback' : 'rollback_failed', ok, reason, read_back: true, per_feature: st, verified: ok, ran_by: 'containment.mjs' } }, { internal: true });
  if (Object.values(st).includes('DIFFERENT')) { settle(false, 'somebody changed the flag after the snapshot'); return out('ROLLBACK_FAILED', `CONFLICT: ${Object.keys(st).filter((f) => st[f] === 'DIFFERENT').join(', ')} is neither as saved nor as this tool left it, so nothing was overwritten. Decide by hand: ${byHand}`, { per_feature: st }); }
  const p = planOf(x, s);
  // A legacy snapshot saved only on/off and the CLI output, so a restored value is checked against what it recorded.
  const same = () => { if (p) return true; const saved = s.data.state ?? {}; const f = M.own(m.features, s.data.restore.flag); return saved.value === undefined || s.data.restore.segment || canon(f?.value?.value ?? null) === canon(saved.value); };
  if (!same()) { settle(false, 'the value differs from the snapshot'); return out('ROLLBACK_FAILED', `the saved state could not be confirmed (someone may have changed it since). By hand: ${byHand}`); }
  if (Object.values(st).every((v) => v === 'ORIGINAL')) { if (p) advanceQuietly(x, p.plan); settle(true, 'recovering an unfinished containment: already in its saved state'); return out('RECOVERED', 'every flag of the unfinished attempt is in its saved state (read back); nothing had to be written'); }
  if (p && !C.checkApproval(p.plan, p.token, { key: x.key, approvers: x.approvers, live: true, forRollback: true })) {
    return restore(x, p.plan, p.token, 'recovering an unfinished containment', ts, byHand) ? out('RECOVERED', 'every flag of the unfinished attempt is in its saved state (read back)') : out('ROLLBACK_FAILED', `the saved state could not be confirmed. By hand: ${byHand}`);
  }
  if (planId) {
    const q = C.loadPlan(x.plans, planId); if (q.plan.kind !== 'RESTORATION' || q.plan.case !== id) return out('BLOCKED', `${planId} is not a restoration plan of this case.${UNTOUCHED}`);
    if (!q.token) return ask(x, q.plan);
    const r = executeTracked({ ledger: file, id, adapter: x.adapter, plan: q.plan, token: q.token, opts: { stateDir: x.stateDir, key: x.key, approvers: x.approvers, rules: x.rules } });
    if (r.status !== 'WRITE_SUCCEEDED_VERIFIED') return /^REFUSED|^NOT_STARTED/.test(r.status) ? out('BLOCKED', `${r.reason ?? r.blocks.join(', ')}.${UNTOUCHED}`, { blocks: r.blocks ?? [] }) : out('ROLLBACK_FAILED', `${r.status}. By hand: ${byHand}`);
    const after = statesOf(x, x.adapter.readState(), s); const ok = Object.values(after).every((v) => v === 'ORIGINAL'); settle(ok, 'recovering an unfinished containment'); if (p && ok) advanceQuietly(x, p.plan);
    return ok ? out('RECOVERED', 'every flag of the unfinished attempt is in its saved state (read back)') : out('ROLLBACK_FAILED', `RESTORE INCOMPLETE: ${JSON.stringify(after)}. By hand: ${byHand}`);
  }
  const ops = p ? M.opsOf(p.plan.rollback_plan.op).filter((y) => st[y.feature] === 'CHANGED') : [{ type: 'SET_ENABLED', feature: s.data.restore.flag, ...(s.data.restore.segment ? { segment: s.data.restore.segment } : {}), enabled: true }];
  const op = ops.length === 1 ? ops[0] : { type: 'ALL_OF', feature: ops[0].feature, ops }; const env = m.environment.name;
  const tw = C.rehearsePromotion(new C.OfflineAdapter({ [env]: m }), env, op); const rehearsal = { id: `REH-${sha(canon(tw)).slice(0, 10)}`, ...tw, op_hash: sha(canon(JSON.parse(JSON.stringify(op)))), source_fingerprint: M.fingerprint(m), uncovered: [], affected: 'NOT_APPLICABLE', healthy: 'NOT_APPLICABLE' };
  const plan = C.makePlan({ model: m, environment: env, op, rehearsal, kind: 'RESTORATION', caseId: id, healthWaiver: 'restores a saved state; health is checked afterwards by the next step', experimentWaiver: experimentWaiver ?? null });
  const blocks = C.policy(plan, m, { adapterMode: 'LIVE', rules: x.rules }); if (blocks.length) return out('BLOCKED', `${blocks.join(', ')}.${UNTOUCHED} By hand: ${byHand}`, { blocks });
  C.savePlan(x.plans, plan); addEvent(file, { case: id, type: 'APPROVAL_REQUESTED', data: { plan_id: plan.plan_id, plan_hash: plan.plan_hash, kind_of_plan: plan.kind, binding: plan.binding } });
  return { ...ask(x, plan), reason: `Nothing was changed. The approval of the original step no longer covers its restore. A person approves: ops.mjs approve --plan ${plan.plan_id} --approver <name>; then: blackbox.mjs recover --case ${id} --plan ${plan.plan_id}` };
}
const advanceQuietly = (x, plan) => { try { advanceAttempt(x.file, plan.case, plan.attempt, ['RESTORE_STARTED', 'RESTORE_VERIFIED']); rewindCase(x.file, plan.case, 'CANDIDATES_READY'); } catch { /* bookkeeping only */ } };
