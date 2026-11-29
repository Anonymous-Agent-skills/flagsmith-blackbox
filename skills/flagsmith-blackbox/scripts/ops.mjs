#!/usr/bin/env node
// Engines 01 (router), 13 (evidence export), 21 (compact output + metrics): one CLI over engine/*.mjs.
// Every command prints one JSON envelope. State comes from the CLI, or offline from --state <environment document>.
//   route --text "..."                         which workflow to load, and nothing else
//   trace --flag F --identity U [--traits JSON] | timeline --incident-at ISO [--audit file] | cohort --flag F
//   candidates | rehearse | plan   --flag F --affected U [--healthy U2] [--want JSON] [--candidate CAND-..] [--allow-default-scope]
//   approve --plan ID --approver NAME (terminal only) | execute --plan ID --case ID [--offline] | rollback --plan ID --case ID [--offline]
//   readiness --input JSON | case --case ID [--to S] | promote --source f --target f [--flags a,b] [--include enabled,value]
//   debt | graph --flag F | patch --flag F --keep true|false   [--root .]
//   remember|similar --input JSON | experiment --fn sampleSize|proportion|srm|decide|preflight|preregister|nextStage|... --input JSON
//   export --case ID --dir D | verify-export --dir D
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, verify as edVerify } from 'node:crypto';
import { homedir } from 'node:os';
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { dirname, join, relative } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import * as bb from './blackbox.mjs';
import { envelope, Gateway, Meter } from './engine/gateway.mjs';
import * as M from './engine/model.mjs';
import * as A from './engine/analysis.mjs';
import * as C from './engine/change.mjs';
import * as X from './engine/experiment.mjs';
import * as D from './engine/debt.mjs';
import { loadRules } from './engine/core.mjs';
import { conf } from './engine/config.mjs';
import { advanceAttempt, advanceCase, assertCase, executeTracked, nextAttempt } from './engine/workflow.mjs';
import { extra, resolveCommand } from './commands.mjs';

// ---------- 01 ----------
// [workflow, pattern, skill, references, information needed, first command, may lead to a write]
const ROUTES = [
  ['environment_promotion', /\bpromot|staging to prod|copy .*(env|flag)/i, 'flagsmith-blackbox', ['docs/ENGINES.md#14'], ['source', 'target', 'flags'], 'promote', true],
  ['flag_cleanup', /\bclean ?up|stale|debt|unused|orphan|remove .*flags?/i, 'flagsmith-blackbox', ['docs/ENGINES.md#16'], ['root'], 'debt', true],
  ['experimentation', /\bexperiment|a\/b|test whether|better than|variant|uplift/i, 'flagsmith-prove-it', ['references/api.md'], ['flag', 'primary metric'], 'experiment', true],
  ['evaluation_diagnosis', /\bwhy (is|does|do|did|are|isn)|not seeing|sees? the wrong|not getting/i, 'flagsmith-blackbox', ['docs/ENGINES.md#05'], ['flag', 'identity', 'environment'], 'trace', false],
  ['evidence_audit', /\b(audit|evidence|postmortem|export|verify the ledger)/i, 'flagsmith-blackbox', [], ['case'], 'export', false],
  ['causal_analysis', /root cause|which combination|interact|more than one flag|still (broken|failing) after/i, 'flagsmith-blackbox', ['docs/ENGINES.md#22'], ['good', 'identity', 'oracle'], 'multiverse explain', true],
  ['latent_risk', /before it breaks|latent|which flags .*together|sweep|combination/i, 'flagsmith-blackbox', ['docs/ENGINES.md#22'], ['identity', 'oracle'], 'multiverse explore', false],
  ['incident_response', /\bfail|broke|error|incident|down|outage|500s?\b|kill/i, 'flagsmith-blackbox', [], ['incident time', 'affected identity', 'health check'], 'timeline', true],
];
export function route(text, have = {}) {
  const custom = conf().router.routes.map((r) => [r.workflow, new RegExp(r.match, 'i'), r.skill ?? 'flagsmith-blackbox', r.references ?? [], r.needs ?? [], r.command, true]);
  const hit = [...custom, ...ROUTES].find((r) => r[1].test(text ?? ''));
  if (!hit) return { workflow: 'UNKNOWN', status: 'NEEDS_CLARIFICATION', next_action: 'ask which outcome is wanted', required_approval: false, unknowns: ['intent'], load: [] };
  const [workflow, , skill, refs, need, cmd, write] = hit;
  const unknowns = need.filter((n) => have[n] === undefined);
  return { workflow, status: unknowns.length ? 'NEEDS_INPUT' : 'READY', next_action: cmd, required_approval: false, writes_require_approval: write, unknowns, load: [`skills/${skill}/SKILL.md`, ...refs] };
}

// ---------- 13 ----------
const files = (dir, base = dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name), base) : [relative(base, join(dir, e.name)).replaceAll('\\', '/')]));
export function exportPackage(ledger, cpFile, id, dir, { privateKeyPem, extra: more = {} } = {}) {
  const all = bb.load(ledger); const es = all.filter((e) => e.case === id);
  if (!es.length) throw new Error(`no such case: ${id}`);
  if (existsSync(dir) && readdirSync(dir).length) throw new Error('export directory is not empty');
  for (const d of ['snapshots', 'rehearsal-results', 'approvals', 'verifier']) mkdirSync(join(dir, d), { recursive: true });
  const w = (f, o) => writeFileSync(join(dir, f), typeof o === 'string' ? o : JSON.stringify(o, null, 2));
  const ty = (...t) => es.filter((e) => t.includes(e.type)).map((e) => ({ seq: e.seq, ts: e.ts, type: e.type, ...e.data }));
  const ph = (p) => es.filter((e) => e.phase === p).map((e) => ({ seq: e.seq, ts: e.ts, ...e.data }));
  w('incident.json', ph('DETECT')[0] ?? {});
  w('timeline.json', es.map((e) => ({ seq: e.seq, ts: e.ts, phase: e.phase, type: e.type ?? null, note: e.note })));
  w('suspects.json', ph('SUSPECT').at(-1) ?? ty('SUSPECT_RANKED').at(-1) ?? {});
  w('evaluation-traces.json', ty('EVALUATION_TRACE')); w('cohort-results.json', ty('COHORT_CREATED')); w('candidates.json', ty('CANDIDATE_CREATED'));
  for (const s of [...ph('SNAPSHOT'), ...ty('SNAPSHOT_CAPTURED')]) w(`snapshots/${s.seq}.json`, s);
  for (const s of ty('REHEARSAL_RESULT')) w(`rehearsal-results/${s.seq}.json`, s);
  for (const s of ty('APPROVAL_REQUESTED', 'APPROVAL_GRANTED', 'APPROVAL_REFUSED')) w(`approvals/${s.seq}.json`, s);
  w('execution-results.json', ty('APPLY_STARTED', 'APPLY_RESULT', 'ATTEMPT_STATE', 'CASE_STATE')); w('verification.json', [...ph('PROVE'), ...ty('IDENTITY_VERIFIED', 'HEALTH_VERIFIED')]);
  w('rollback.json', ty('ROLLBACK_STARTED', 'ROLLBACK_RESULT')); w('experiment-report.json', ty('EXPERIMENT_CREATED', 'EXPERIMENT_RESULT'));
  w('postmortem.md', bb.report(ledger, id)); for (const [f, o] of Object.entries(more)) w(f, o);
  w('causal.json', ty('CAUSAL_CERTIFICATE').at(-1) ?? {}); w('latent-risk.json', ty('LATENT_RISK').at(-1) ?? {});
  copyFileSync(ledger, join(dir, 'ledger.jsonl')); // the whole chain: one case alone cannot be verified
  if (existsSync(cpFile)) copyFileSync(cpFile, join(dir, 'checkpoints.jsonl'));
  copyFileSync(fileURLToPath(new URL('./blackbox.mjs', import.meta.url)), join(dir, 'verifier', 'blackbox.mjs'));
  w('.gitattributes', '* -text\n'); // a checkout must not change line endings, or the hashes would no longer match
  w('VERIFY.txt', 'Offline, from this directory:\n  BLACKBOX_FILE=ledger.jsonl BLACKBOX_CHECKPOINTS=checkpoints.jsonl node verifier/blackbox.mjs verify\nFull package (hashes + signature), with the project checked out: node ops.mjs verify-export --dir .\nUse a verifier you obtained separately if you do not trust this package.\nPrivacy: identities are pseudonymised per case; credentials are redacted. ledger.jsonl holds every case in the chain. Retention: delete the package when the incident review closes.\n');
  const body = { case: id, created: new Date().toISOString(), ledger_head: all.at(-1).hash, files: Object.fromEntries(files(dir).sort().map((f) => [f, bb.sha(readFileSync(join(dir, f)))])) };
  const man = { body };
  if (privateKeyPem) { const k = createPrivateKey(privateKeyPem); man.signature = { alg: 'ed25519', public_key: createPublicKey(k).export({ type: 'spki', format: 'pem' }), sig: edSign(null, Buffer.from(bb.canon(body)), k).toString('base64') }; }
  w('manifest.json', man);
  return { dir, files: Object.keys(body.files).length + 1, signed: !!man.signature };
}
// `trustedKeyPem` must come from outside the package; a key shipped inside it proves nothing about who signed.
export function verifyExport(dir, { trustedKeyPem, hmacKey } = {}) {
  let man; try { man = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')); if (!man?.body?.files) throw new Error('no body'); } catch { return { ok: false, findings: [], problems: [`${dir} is not an export package (manifest.json is missing or malformed)`] }; }
  const findings = []; const problems = [];
  const present = files(dir).filter((f) => f !== 'manifest.json');
  for (const [f, h] of Object.entries(man.body.files)) if (!present.includes(f)) problems.push(`missing ${f}`); else if (bb.sha(readFileSync(join(dir, f))) !== h) problems.push(`changed ${f}`);
  for (const f of present) if (!(f in man.body.files)) problems.push(`unlisted ${f}`);
  let all = []; let v = { ok: false };
  try { all = bb.load(join(dir, 'ledger.jsonl')); v = bb.verifyChain(all); } catch (e) { problems.push(e.message); }
  if (v.ok && all.at(-1)?.hash === man.body.ledger_head) findings.push('HASH_CHAIN_VALID'); else problems.push('LEDGER_TAMPERED');
  const cp = join(dir, 'checkpoints.jsonl');
  if (existsSync(cp)) { const cps = readFileSync(cp, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)); const c = bb.verifyCheckpoints(all, cps, hmacKey); if (!c.ok) problems.push(`LEDGER_TAMPERED: ${c.reason}`); else { findings.push('CHECKPOINT_MATCHED'); if (c.signedVerified) findings.push('HMAC_AUTHENTICATED'); if (cps.some((x) => x.sig) && !hmacKey) findings.push('SIGNATURE_PRESENT_NOT_AUTHENTICATED'); } }
  if (man.signature) { if (!trustedKeyPem) findings.push('SIGNATURE_PRESENT_NOT_AUTHENTICATED'); else if (edVerify(null, Buffer.from(bb.canon(man.body)), createPublicKey(trustedKeyPem), Buffer.from(man.signature.sig, 'base64'))) findings.push('PUBLIC_SIGNATURE_VERIFIED'); else problems.push('public signature invalid'); } else if (trustedKeyPem) problems.push('a trusted key was given but the package is unsigned');
  findings.push('EXTERNAL_ANCHOR_UNAVAILABLE');
  return { ok: !problems.length, findings: [...new Set(findings)], problems };
}

// ---------- approver keys: made and used only at a terminal; the private key is stored encrypted, outside the project ----------
async function secret(q) { const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true }); const w = rl._writeToOutput; let on = false; rl._writeToOutput = (s) => { if (!on) w.call(rl, s); }; const p = rl.question(q); on = true; const v = await p; rl.close(); console.log(''); return v; }
const keyPath = (name) => { if (!/^[\w.-]{1,40}$/.test(name ?? '')) throw new Error('an approver name may contain letters, digits, dot, dash and underscore'); return process.env.BLACKBOX_APPROVER_KEY_FILE || join(homedir(), '.flagsmith-blackbox', `${name}.pem`); };
async function signerFor(name) { const pem = readFileSync(keyPath(name)); const k = createPrivateKey({ key: pem, passphrase: await secret('Passphrase: ') }); return (body) => edSign(null, Buffer.from(body), k).toString('base64'); }
export function enroll(base, name, passphrase, file = keyPath(name)) {
  if ((passphrase ?? '').length < 12) throw new Error('the passphrase needs at least 12 characters');
  if (existsSync(file)) throw new Error(`a key already exists at ${file}`);
  const list = bb.loadApprovers(base); if (list.some((a) => a.name === name)) throw new Error(`${name} is already enrolled`);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase } });
  mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, privateKey, { mode: 0o600, flag: 'wx' }); mkdirSync(base, { recursive: true });
  const text = JSON.stringify({ approvers: [...list, { name, public_key: publicKey }] }, null, 2); writeFileSync(join(base, 'approvers.json'), text); return { name, key_file: file, pin: bb.sha(text) };
}
export function giveConsent(base, { case: id, flags, segment, identity, approver, ttlMin = conf().plan.ttlMin, signer, now = Date.now() }) {
  const c = { case: id, flags: [...flags].sort(), segment: segment ?? null, identity: bb.pseudonym(id, identity), approver, nonce: randomBytes(16).toString('hex'), expires_at: new Date(now + ttlMin * 60000).toISOString() }; c.sig = signer(bb.consentBody(c));
  if (!bb.signedBy(bb.loadApprovers(base), approver, bb.consentBody(c), c.sig)) throw new Error('the signature does not match an enrolled approver');
  mkdirSync(join(base, 'plans'), { recursive: true }); writeFileSync(join(base, 'plans', '.gitignore'), '*\n'); appendFileSync(join(base, 'plans', 'consents.jsonl'), `${JSON.stringify(c)}\n`); return c;
}
// ---------- CLI ----------
const parse = (argv) => { const o = {}; for (let i = 0; i < argv.length; i++) if (/^--[\w-]+=/.test(argv[i])) { const k = argv[i].indexOf('='); o[argv[i].slice(2, k)] = argv[i].slice(k + 1); } else if (argv[i].startsWith('--')) o[argv[i].slice(2)] = argv[i + 1] === undefined || argv[i + 1].startsWith('--') ? true : argv[++i]; return o; };
const human = (o, pad = '') => Object.entries(o).map(([k, v]) => (v && typeof v === 'object' ? (Object.keys(v).length ? `${pad}${k}:\n${human(v, `${pad}  `)}` : `${pad}${k}: none`) : `${pad}${k}: ${v}`)).join('\n');
export const parseJson = (s, d) => json(s, d);
const json = (s, d) => {
  if (s === undefined) return d;
  if (typeof s !== 'string') throw new Error('this option needs a JSON value, or @file');
  let raw = s; if (s.startsWith('@')) { try { raw = readFileSync(s.slice(1), 'utf8'); } catch (e) { throw new Error(`cannot read ${s.slice(1)}: ${e.code === 'ENOENT' ? 'no such file' : e.code}`); } }
  const t = raw.replace(/^\uFEFF/, '');
  try { return JSON.parse(t); } catch { throw new Error(`not valid JSON: ${s.slice(0, 60)}`); }
};
const obj = (s) => { const o = json(s); if (!o || typeof o !== 'object' || Array.isArray(o)) throw new Error('--input must be a JSON object'); return o; };
// What each experiment function needs, checked before it runs.
const NEEDS = { sampleSize: 'baseline mde', detectableEffect: 'baseline perArm', proportion: 'c1 n1 c2 n2', srm: 'observed allocation', meanDiff: 'm1 s1 n1 m2 s2 n2', confidenceSequence: 'c1 n1 c2 n2', decide: 'arms allocation metrics', nextStage: 'current', completionPlan: 'decision', preflight: 'files flag event' };
async function main() {
  const picked = resolveCommand(process.argv.slice(2), parse); if (picked.exit !== undefined) { console.log(picked.text); process.exitCode = picked.exit; return; }
  const { cmd, a } = picked; const meter = new Meter();
  const ledger = process.env.BLACKBOX_FILE || '.flagsmith/blackbox.jsonl'; const base = dirname(ledger); const plans = join(base, 'plans'); const stateDir = join(base, 'exec'); const memory = join(base, 'memory.jsonl');
  const cps = process.env.BLACKBOX_CHECKPOINTS || join(base, 'checkpoints.jsonl'); const key = process.env.BLACKBOX_APPROVAL_KEY;
  const g = new Gateway({ meter }); const need = (...k) => { for (const x of k) if (a[x] === undefined || a[x] === true) throw new Error(`--${x} is required`); };
  const ev = (type, data) => { if (a.case) bb.addEvent(ledger, { case: a.case, type, data }); };
  // Live experiments are read from Flagsmith when the client-side environment key is available; anything unreadable stays unknown (and blocks writes).
  const liveExperiments = (doc) => { try { if (g.api('version/')?.experimentation_enabled === false) return []; } catch { /* older servers do not say */ } const k = process.env.FLAGSMITH_CLIENT_ENVIRONMENT_KEY ?? doc.api_key; if (!k || /^ser\./.test(k)) return null; try { const j = g.experiments(k); const rows = Array.isArray(j) ? j : j?.results; const names = new Map((doc.feature_states ?? []).map((s) => [s.feature?.id, s.feature?.name])); const out = rows.map((e) => ({ feature: typeof e.feature === 'string' ? e.feature : names.get(e.feature?.id ?? e.feature), status: e.status })); return j?.next || out.some((e) => !e.feature || typeof e.status !== 'string') ? null : out; } catch { return null; } };
  const model = (f = a.state) => { if (!f && a.experiments !== undefined) throw new Error('--experiments is for offline documents; live experiment state is read from Flagsmith, or waived in the plan with --experiment-waiver'); const doc = f ? json(`@${f}`) : g.environmentDocument(); return M.normalize(doc, { experiments: json(a.experiments, f ? doc.experiments ?? null : liveExperiments(doc)) }); };
  const adapter = (m, forceOffline) => { if (a.state || forceOffline) return new C.OfflineAdapter({ [m.environment.name]: m }, { production: [m.environment.name] }); const c = new C.CliAdapter(g); const read = c.readState.bind(c); c.readState = (e) => ({ ...read(e), experiments: m?.experiments ?? null }); return c; };
  const who = (id, traits) => ({ identifier: id, traits: json(traits, {}), key: a['identity-key'] });
  const people = (s, traits = a.traits) => (s ? String(s).split(',').map((identifier) => ({ identifier, traits: json(traits, {}) })) : []);
  const healthy = () => people(a.healthy, a['healthy-traits']); // a healthy user is usually healthy BECAUSE their traits differ
  const say = (o) => { const t = JSON.stringify(envelope(o)); meter.m.output_characters = t.length; if (a.human) { console.log(human(JSON.parse(t))); if (o.ok === false) process.exitCode = 1; return; } console.log(a.metrics ? JSON.stringify({ ...JSON.parse(t), metrics: meter.report() }) : t); if (o.ok === false) process.exitCode = 1; };
  const want = () => json(a.want, { enabled: false });
  const pick = (m) => { need('flag', 'affected'); const r = A.candidates(m, a.flag, { affected: people(a.affected), healthy: healthy(), want: want(), allowDefaultScope: !!a['allow-default-scope'] }); const c = a.candidate ? r.candidates.find((x) => x.id === a.candidate) : r.candidates.find((x) => !x.refusals.length); return { r, c }; };
  const priv = (id) => bb.pseudonym(a.case ?? 'adhoc', id);
  try {
    if (cmd === 'route') { const r = route(a.text, a); say({ status: r.status, summary: { ...r, case_id: a.case ?? null }, unknowns: r.unknowns, next_actions: [r.next_action] }); } else if (cmd === 'trace') {
      need('flag', 'identity'); const m = model(); const w = { ...who(a.identity, a.traits), key: a['identity-key'] ?? M.keyFor(m, a.identity) }; const obs = a.observed ? json(a.observed) : a.state ? undefined : g.evaluate(a.flag, a.identity, json(a.traits, {}));
      const t = M.trace(m, a.flag, w, obs); const dx = M.diagnose(m, a.flag, w, { want: json(a.want, {}) });
      ev('EVALUATION_TRACE', { flag: a.flag, identity: priv(a.identity), result: t.result, source: t.explanation.source, codes: dx.map((d) => d.code) });
      say({ ok: t.mutation_allowed, status: t.result, summary: { source: t.explanation.source, steps: t.explanation.steps, predicted: t.explanation.enabled ?? null, observed: t.observed, diagnosis: dx.map((d) => ({ code: d.code, fix: d.remediation })) }, unknowns: [...m.unknowns, ...t.explanation.unsupported] });
    } else if (cmd === 'timeline') {
      need('incident-at'); const since = new Date(Date.parse(a['incident-at']) - conf().ranking.windowH * 3.6e6).toISOString(); let source = 'FILE'; const live = () => { const x = g.changeEvidence({ since, maxPages: a['max-pages'] === undefined ? undefined : Number(a['max-pages']), environment: a.environment }); source = x.source; return { ...x.pages, entries: x.audit }; };
      const pg = a.audit ? { entries: json(`@${a.audit}`).results ?? json(`@${a.audit}`), complete: true, pages: 1 } : live();
      if (!pg.pages) throw new Error(`${pg.error.code}: ${pg.error.message}`);
      const flags = a.flags ? a.flags.split(',') : g.listFlags().map((f) => f.name); const tl = A.timeline({ audit: pg.entries, deployments: json(a.deployments, []), commits: json(a.commits, []), incidentAt: a['incident-at'], flags });
      const sc = a.root ? D.scan(a.root, flags) : null; const refs = sc ? Object.fromEntries(flags.map((f) => [f, sc.refs[f].length])) : undefined; const routeRefs = sc && a.route ? Object.fromEntries(flags.map((f) => [f, sc.refs[f].some((r) => r.route?.includes(a.route))])) : undefined;
      const s = A.rankSuspects({ tl, incidentAt: a['incident-at'], flags, refs, routeRefs, complete: pg.complete });
      ev('SUSPECT_RANKED', { suspects: s.slice(0, conf().ranking.top), audit_complete: pg.complete, pages: pg.pages });
      say({ status: pg.complete ? 'INVESTIGATION_COMPLETE' : 'INVESTIGATION_INCOMPLETE', summary: { suspects: s.slice(0, conf().ranking.top), events: tl.events.length, pages: pg.pages, evidence_source: source }, warnings: pg.complete ? [] : [`audit evidence truncated: ${pg.truncated_reason}`], next_actions: ['trace'] });
    } else if (cmd === 'cohort') { need('flag'); const c = A.generateCohort(model(), a.flag, { affected: people(a.affected), healthy: healthy() }); ev('COHORT_CREATED', { flag: a.flag, size: c.rows.length, categories: [...new Set(c.rows.map((r) => r.category))], uncovered: c.uncovered }); say({ summary: { size: c.rows.length, categories: [...new Set(c.rows.map((r) => r.category))] }, unknowns: c.uncovered }); } else if (cmd === 'candidates') {
      const { r } = pick(model()); for (const c of r.candidates) ev('CANDIDATE_CREATED', { id: c.id, operation: c.op.type, scope: c.scope, refusals: c.refusals, summary: c.summary });
      say({ ok: !r.refusal, status: r.refusal ?? 'SUCCESS', summary: { label: 'SIMULATED_PREDICTION', candidates: r.candidates.map((c) => ({ id: c.id, type: c.op.type, scope: c.scope, segment: c.op.segment ?? null, ...c.summary, refusals: c.refusals })) }, unknowns: r.uncovered ?? [], next_actions: ['rehearse'] });
    } else if (cmd === 'rehearse' || cmd === 'plan') {
      const m = model(); const { r, c } = pick(m); if (!c) throw new Error(`no acceptable candidate: ${r.refusal}`);
      if (!a.state) { const o = [...people(a.affected), ...healthy()].map((w) => M.trace(m, a.flag, { ...w, key: a['identity-key'] ?? M.keyFor(m, w.identifier) }, g.evaluate(a.flag, w.identifier, w.traits))).find((t) => !t.mutation_allowed); if (o) throw new Error(`recommendation blocked: ${o.result}`); }
      ev('REHEARSAL_STARTED', { candidate: c.id });
      const reh = C.rehearse(adapter(m, true), { source: m.environment.name, op: c.op, cohort: r.cohort.rows, want: want(), uncovered: r.uncovered, allowDefaultScope: !!a['allow-default-scope'] }); // always the offline double; live cloning is blocked
      ev('REHEARSAL_RESULT', { ...reh, matrix: undefined, op: undefined });
      const sum = { candidate: c.id, mode: reh.mode, affected: reh.affected, healthy: reh.healthy, bystanders: reh.bystanders, rollback: reh.rollback, cleanup: reh.cleanup, decision: reh.decision };
      if (cmd === 'rehearse') say({ ok: /^PASSED/.test(reh.decision), status: reh.decision, summary: sum, unknowns: r.uncovered, warnings: ['rehearsed on the offline double, not on Flagsmith'], next_actions: ['plan'] });
      else if (!/^PASSED/.test(reh.decision)) { if (a.case) { advanceCase(ledger, a.case, 'REHEARSING'); advanceAttempt(ledger, a.case, nextAttempt(ledger, a.case), ['CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', 'REHEARSAL_FAILED'], { candidate: c.id, state_hash: M.fingerprint(m) }); C.moveCase(ledger, a.case, 'CANDIDATES_READY'); } say({ ok: false, status: reh.decision, summary: { ...sum, error: reh.error }, unknowns: r.uncovered }); } else { const attempt = a.case ? nextAttempt(ledger, a.case) : null; if (attempt) { advanceCase(ledger, a.case, 'REHEARSING'); advanceAttempt(ledger, a.case, attempt, ['CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', /^PASSED/.test(reh.decision) ? 'REHEARSAL_PASSED' : 'REHEARSAL_FAILED'], { candidate: c.id, state_hash: M.fingerprint(m) }); if (/^PASSED/.test(reh.decision)) advanceCase(ledger, a.case, 'AWAITING_APPROVAL'); }
        const ad = adapter(m); const aff = people(a.affected); const everyone = [...aff, ...healthy()]; const keyed = (w) => ({ ...w, key: a['identity-key'] ?? M.keyFor(m, w.identifier) }); const isAff = new Set(aff.map((w) => w.identifier));
        // What verification will check is fixed now and bound to the plan by its hash. Keys are not stored.
        const cohort = JSON.parse(JSON.stringify({ affected: aff, want: want(), before: everyone.flatMap((w) => Object.keys(m.features).filter((n) => n !== a.flag || !isAff.has(w.identifier)).map((n) => ({ who: w, feature: n, result: ad.evaluate(m.environment.name, n, keyed(w)) }))) }));
        const p = C.makePlan({ attempt, model: m, environment: m.environment.name, op: c.op, rehearsal: reh, caseId: a.case ?? null, verification: { ...(a.health ? { health: a.health } : {}), cohort_sha256: bb.sha(bb.canon(cohort)) }, healthWaiver: a['waive-health'] ?? null, experimentWaiver: a['experiment-waiver'] ?? null, ttlMin: a['ttl-min'] === undefined ? undefined : Number(a['ttl-min']) }); const f = C.savePlan(plans, p); writeFileSync(join(plans, `${p.plan_id}.cohort.json`), JSON.stringify(cohort)); if (a.state) { const d = json(`@${a.state}`); if (/^ser\./.test(d.api_key ?? '')) delete d.api_key; writeFileSync(join(plans, `${p.plan_id}.state.json`), JSON.stringify(d)); } ev('APPROVAL_REQUESTED', { plan_id: p.plan_id, plan_hash: p.plan_hash, environment: p.environment, operation: p.operation }); say({ status: 'AWAITING_APPROVAL', summary: { ...sum, plan_id: p.plan_id, plan_hash: p.plan_hash, environment: p.environment, operation: p.operation, commands: p.commands, expires_at: p.expires_at }, evidence_ref: f, unknowns: r.uncovered, next_actions: ['a person runs: approve'] }); }
    } else if (cmd === 'approve') {
      need('plan', 'approver'); const { plan } = C.loadPlan(plans, a.plan); if (a.case) assertCase(plan, a.case); else if (plan.case) a.case = plan.case; const tty = process.stdin.isTTY === true && process.stdout.isTTY === true; let answers;
      if (tty) { console.log(JSON.stringify({ environment: plan.environment, operation: plan.operation, op: plan.op, commands: plan.commands, expected_impact: plan.expected_impact, rollback: plan.rollback_plan.commands, rehearsal: plan.rehearsal_reference, plan_hash: plan.plan_hash }, null, 2)); const rl = createInterface({ input: process.stdin, output: process.stdout }); answers = { environment: await rl.question('Type the environment name: '), operation: await rl.question('Type the operation: '), hash: await rl.question('Type the first 12 characters of plan_hash: ') }; rl.close(); }
      const approvers = bb.loadApprovers(base); const signer = tty && approvers.length ? await signerFor(a.approver) : undefined; const r = C.approve(plan, { approver: a.approver, answers, interactive: tty, key, signer, approvers }); if (r.granted) { C.savePlan(plans, plan, r.token); if (a.case && plan.attempt) advanceAttempt(ledger, a.case, plan.attempt, ['APPROVAL_GRANTED']); }
      ev(r.granted ? 'APPROVAL_GRANTED' : 'APPROVAL_REFUSED', { plan_id: plan.plan_id, plan_hash: plan.plan_hash, approver: a.approver, reason: r.reason ?? null, kind: r.token?.kind ?? null }); say({ ok: r.granted, status: r.granted ? 'APPROVED' : 'REFUSED', summary: { kind: r.token?.kind ?? null, reason: r.reason ?? null } });
    } else if (cmd === 'enroll' || cmd === 'consent') {
      if (process.stdin.isTTY !== true || process.stdout.isTTY !== true) { ev('APPROVAL_REFUSED', { kind: cmd, reason: 'not an interactive terminal' }); say({ ok: false, status: 'REFUSED', summary: { reason: 'a person runs this at a terminal' } }); } else if (cmd === 'enroll') { need('name'); const p = await secret('New passphrase (12+ characters): '); if (p !== await secret('Again: ')) throw new Error('the passphrases differ'); say({ status: 'ENROLLED', summary: enroll(base, a.name, p), warnings: ['from now on every change needs a signature; store the pin in BLACKBOX_APPROVERS_SHA256 where the agent cannot change it'] }); } else {
        need('case', 'flag', 'identity', 'approver'); console.log(JSON.stringify({ case: a.case, disable: a.flag.split(','), segment: a.segment ?? null, user: a.identity }, null, 2)); const c = giveConsent(base, { case: a.case, flags: a.flag.split(',').map((x) => x.trim()), segment: a.segment, identity: a.identity, approver: a.approver, signer: await signerFor(a.approver) }); ev('APPROVAL_GRANTED', { kind: 'CONTAIN_CONSENT', flags: c.flags, approver: c.approver, expires_at: c.expires_at }); say({ status: 'CONSENT_GIVEN', summary: { flags: c.flags, expires_at: c.expires_at } });
      }
    } else if (cmd === 'execute' || cmd === 'rollback') {
      need('plan', 'case'); const rules = loadRules(join(base, 'policy.json')); const { plan, token } = C.loadPlan(plans, a.plan); assertCase(plan, a.case); const sf = join(plans, `${plan.plan_id}.state.json`);
      if (a.offline && !existsSync(sf)) throw new Error('--offline needs a plan made with --state');
      const mf = join(plans, `${plan.plan_id}.model.json`); const m = a.offline ? (existsSync(mf) ? (model(sf), json(`@${mf}`)) : model(sf)) : model(); const ad = adapter(m, !!a.offline);
      const r = cmd === 'execute' ? executeTracked({ ledger, id: a.case, adapter: ad, plan, token, opts: { stateDir, key, approvers: bb.loadApprovers(base), allowGaps: !!a['allow-gaps'], rules } }) : C.rollback(ad, plan, { stateDir, record: ev });
      if (plan.attempt && cmd === 'rollback') { try { advanceAttempt(ledger, a.case, plan.attempt, ['RESTORE_STARTED', r.status === 'ROLLBACK_SUCCEEDED_VERIFIED' ? 'RESTORE_VERIFIED' : 'UNKNOWN_OUTCOME']); advanceCase(ledger, a.case, r.status === 'ROLLBACK_SUCCEEDED_VERIFIED' ? 'CANDIDATES_READY' : 'ESCALATED'); } catch (e) { r.evidence_error ??= `the restore is done, but the case state could not be updated: ${e.message}`; } }
      if (a.offline) writeFileSync(join(plans, `${plan.plan_id}.model.json`), JSON.stringify(ad.readState(plan.environment)));
      say({ ok: /VERIFIED$/.test(r.status), status: r.status, summary: r, warnings: r.evidence_error ? [r.evidence_error] : [], next_actions: cmd === 'execute' ? ['verify'] : [] });
    } else if (cmd === 'readiness') { const r = C.readiness(obj(a.input)); say({ ok: /^READY/.test(r.status), status: r.status, summary: r }); } else if (cmd === 'case') { need('case'); if (a.to) C.moveCase(ledger, a.case, a.to, a.note ?? ''); say({ summary: C.caseState(ledger, a.case) }); } else if (cmd === 'promote') { need('source', 'target'); const r = C.promotionManifest(model(a.source), model(a.target), { flags: a.flags?.split(','), tags: a.tags?.split(','), include: a.include?.split(',') }); say({ ok: !r.blocked.length, status: r.blocked.length ? 'BLOCKED_ITEMS' : 'MANIFEST_READY', summary: r, next_actions: ['rehearse each item'] }); } else if (['debt', 'graph', 'patch'].includes(cmd)) {
      const m = model(); const sc = D.scan(a.root ?? '.', Object.keys(m.features));
      if (cmd === 'debt') say({ summary: { files: sc.files, scope: sc.scope, flags: D.classifyDebt([m], sc, { reposTotal: a['repos-total'] ? Number(a['repos-total']) : undefined, lastChanged: json(a['last-changed'], {}) }) }, warnings: sc.dynamic.length ? [`${sc.dynamic.length} dynamic references unresolved`] : [] });
      else if (cmd === 'graph') { need('flag'); say({ summary: D.blastRadius(D.buildGraph({ model: m, sc }), a.flag) }); } else { need('flag', 'keep'); if (!['true', 'false'].includes(a.keep)) throw new Error('--keep must be true or false'); const p = D.cleanupPatch(a.root ?? '.', a.flag, a.keep === 'true', sc); if (a.out && p.patch) writeFileSync(a.out, p.patch); ev('CLEANUP_RESULT', { flag: a.flag, remaining: p.remaining_references.length }); say({ summary: p }); }
    } else if (cmd === 'remember' || cmd === 'similar') { const f = A.incidentFingerprint(obj(a.input)); say({ summary: cmd === 'remember' ? A.remember(memory, f) : A.similar(memory, f) }); } else if (cmd === 'experiment') {
      const ok = ['sampleSize', 'detectableEffect', 'proportion', 'srm', 'meanDiff', 'confidenceSequence', 'preregister', 'decide', 'nextStage', 'completionPlan']; const i = json(a.input); if (!i || typeof i !== 'object' || Array.isArray(i)) throw new Error('--input must be a JSON object'); if (a.fn !== 'preflight' && !ok.includes(a.fn)) throw new Error(`--fn must be one of preflight ${ok.join(' ')}`);
      const lack = (NEEDS[a.fn] ?? '').split(' ').filter((k) => k && i?.[k] === undefined); if (lack.length) throw new Error(`experiment ${a.fn} needs: ${lack.join(', ')}`);
      const r = a.fn === 'preflight' ? X.preflight(Object.fromEntries((i.files ?? []).map((f) => [f, readFileSync(f, 'utf8')])), i) : a.fn === 'srm' ? X.srm(i.observed, i.allocation) : X[a.fn](i); if (a.fn === 'preregister') ev('EXPERIMENT_CREATED', { hash: r.hash }); if (a.fn === 'decide') ev('EXPERIMENT_RESULT', { decision: r.decision, conflicts: r.conflicts, reasons: r.reasons }); say({ summary: typeof r === 'object' ? r : { value: r } });
    } else if (cmd === 'export') { need('case', 'dir'); say({ summary: exportPackage(ledger, cps, a.case, a.dir, { privateKeyPem: process.env.BLACKBOX_ED25519_KEY_FILE ? readFileSync(process.env.BLACKBOX_ED25519_KEY_FILE) : undefined }) }); } else if (cmd === 'verify-export') { need('dir'); const r = verifyExport(a.dir, { trustedKeyPem: a['public-key'] ? readFileSync(a['public-key']) : undefined, hmacKey: process.env.BLACKBOX_SIGNING_KEY }); say({ ok: r.ok, status: r.ok ? 'VERIFIED' : 'LEDGER_OR_PACKAGE_TAMPERED', summary: r }); } else if (!(await extra(cmd, { a, g, model, adapter, say, need, json, ev, people, ledger, base, cps, plans, stateDir, memory, meter }))) throw new Error('unknown command; run `ops.mjs help`');
  } catch (e) { process.exitCode = 1; say({ ok: false, status: e.code ?? 'ERROR', summary: { error: e.message } }); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main().catch((e) => { console.log(JSON.stringify({ ok: false, status: 'CONFIGURATION_OR_INTERNAL_ERROR', summary: { error: e.message }, evidence_ref: null, warnings: [], unknowns: [], next_actions: ['ops.mjs help'] })); process.exitCode = 1; });
