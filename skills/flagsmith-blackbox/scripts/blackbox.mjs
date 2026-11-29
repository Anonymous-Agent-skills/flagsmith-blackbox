#!/usr/bin/env node
// Flagsmith Black Box: a tamper-evident, hash-chained case file for flag incidents.
// Zero dependencies. Ledger default: .flagsmith/blackbox.jsonl (override: BLACKBOX_FILE).
//
//   open       --case ID --title T --incident-at ISO [--identity U]    (identity is stored pseudonymised)
//   log        --case ID --phase P --note N [--data JSON] [--cmd CMD]  (not for PROVE; see prove)
//   prove      --case ID --kind flag|health --expect pass|fail --sanity-cmd "<cmd>" -- <argv...>
//   prove      --case ID --kind health --waive "<reason>"
//   investigate --case ID --incident-at ISO [--flags a,b] [--root .]   rank suspects from the audit log, log SUSPECT
//   contain    --case ID --flag F[,G] --identity U (--health "<cmd>" | --waive-health "<why>") [--segment ID | --scope identity]
//                 first call: saves the state, rehearses, checks policy and prints the exact plan. NOTHING changes (exit 8).
//                 a person approves that plan in their own terminal (ops.mjs approve); the same call again then disables it,
//                 proves it off for the user, checks the app, and restores everything if this was not the cause.
//   status     --case ID        one-line JSON: where you are, what is missing
//   checkpoint                  anchor the current head (HMAC-signed if BLACKBOX_SIGNING_KEY is set)
//   verify                      exit 1 if the chain OR a checkpoint no longer matches
//   recover    --case ID [--plan ID]  after a crash mid-containment: restore every flag of the unfinished attempt, read back
//   repair                      after an interrupted write: move the incomplete last record aside
//   report     --case ID        markdown postmortem built ONLY from the ledger
//   export     --case ID --dir D   self-contained package a second developer can verify offline
//
// Phases, in order: DETECT SUSPECT SNAPSHOT CONTAIN PROVE FOLLOWUP CLOSE. Enforced in code:
//   SNAPSHOT needs the full flag state + rollback_cmd; the script hashes the state itself
//   CONTAIN  needs that SNAPSHOT (rollback is ready BEFORE the kill)
//   PROVE    is never typed in by the agent: `prove` RUNS the check and records its real exit code.
//            A "must fail" proof also needs a sanity command that must succeed, so an auth or network
//            error can't masquerade as "the flag is off".
//   CLOSE    needs a verified flag proof, a verified (or explicitly waived) health proof, and a FOLLOWUP
import { createHash, createHmac, createPublicKey, randomBytes, sign as edSign, timingSafeEqual, verify as edVerify } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, existsSync, statSync, rmSync, renameSync, readdirSync } from 'node:fs';
import { hostname } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const PHASES = ['DETECT', 'SUSPECT', 'SNAPSHOT', 'CONTAIN', 'PROVE', 'FOLLOWUP', 'CLOSE'];
export const GENESIS = '0'.repeat(64);

// Keys must never land in a committed evidence file.
// Patterns stop at quotes and backslashes, so redacting serialised JSON cannot break it.
const V = '[^\\s"\'\\\\&,;]';
const SECRETS = [
  [/ser\.[A-Za-z0-9]{10,}/g, '[REDACTED]'],
  [/\b(Basic|Bearer|Token|Api-Key)\s+[A-Za-z0-9._~+/=-]{6,}/gi, '$1 [REDACTED]'],
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^\s"'\\/@:]+:[^\s"'\\/@]+@/gi, '$1[REDACTED]@'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g, '[REDACTED]'],
  [/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|xox[abprs]-[\w-]{10,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{12,}|AIza[\w-]{30,})/g, '[REDACTED]'],
  [/(-{1,2}u(?:ser)?\s+)[^\s"':\\]+:[^\s"'\\]+/g, '$1[REDACTED]'],
  [new RegExp(`((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|signature|FLAGSMITH_\\w*KEY)\\s*(?:=|:)\\s*)(?!\\[REDACTED)${V}{6,}`, 'gi'), '$1[REDACTED]'],
  [/(-----BEGIN [A-Z ]*PRIVATE KEY-----)(?:\\n|[^"\\-]|-(?!----END))*/g, '$1[REDACTED]'],
];
export const redactText = (t) => SECRETS.reduce((x, [re, to]) => x.replace(re, to), String(t));
const SECRET_FIELD = /^(password|passwd|secret|client_secret|api_?key|access_?key|private_?key|authorization|cookie|set-cookie|session_?token|access_?token|refresh_?token)$/i;
export const redact = (v) => JSON.parse(redactText(JSON.stringify(v, (k, x) => (typeof x === 'string' && x && SECRET_FIELD.test(k) ? '[REDACTED]' : x))));

export const canon = (v) =>
  Array.isArray(v) ? `[${v.map(canon).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`
  : JSON.stringify(v);
export const sha = (s) => createHash('sha256').update(s).digest('hex');
export const entryHash = ({ hash, ...rest }) => sha(canon(rest));

// Real user identifiers never reach the repo; a stable pseudonym lets the case still be followed.
// With BLACKBOX_PSEUDONYM_KEY nobody without the key can confirm a guessed identity (a plain hash of an e-mail can be guessed).
export const pseudonym = (caseId, id) => { const k = process.env.BLACKBOX_PSEUDONYM_KEY; const m = `${caseId}:${id}`; return `id_${(k ? createHmac('sha256', k).update(m).digest('hex') : sha(m)).slice(0, 10)}`; };

export function load(file) {
  if (!existsSync(file)) return [];
  const text = readFileSync(file, 'utf8'); const lines = text.split('\n').filter((l) => l.trim());
  return lines.map((l, i) => {
    try { const e = JSON.parse(l); if (!e || typeof e !== 'object' || Array.isArray(e)) throw new Error('not a record'); return e; } catch {
      if (i === lines.length - 1 && !text.endsWith('\n')) throw new Error('INCOMPLETE_LAST_RECORD: the last write was interrupted. Nothing before it is affected; `blackbox.mjs repair` moves the fragment aside.');
      throw new Error(`ledger line ${i + 1} is not valid JSON (tampered?)`);
    }
  });
}
// Moves an interrupted last record to a side file. Complete records are never touched, and the chain before it must verify.
export function repair(file) {
  return withLock(file, () => {
    const text = readFileSync(file, 'utf8'); if (text.endsWith('\n') || !text) return { repaired: false, reason: 'the ledger does not end in an incomplete record' };
    const cut = text.lastIndexOf('\n') + 1; const tail = text.slice(cut); let whole = false; try { const e = JSON.parse(tail); whole = entryHash(e) === e.hash; } catch { /* a fragment */ }
    const keep = whole ? `${text}\n` : text.slice(0, cut); const tmp = `${file}.repair`; writeFileSync(tmp, keep); const v = verifyChain(load(tmp));
    if (!v.ok) { rmSync(tmp); throw new Error(`ledger tampered at seq ${v.firstBad}; not repaired`); }
    let aside = null; if (!whole) { aside = `${file}.fragment-${Date.now()}`; writeFileSync(aside, tail); }
    renameSync(tmp, file); return { repaired: true, records: v.entries, fragment: aside };
  });
}

// Re-verifying an unchanged prefix on every append is quadratic. The cache is used only if the bytes on disk are identical.
const verified = new Map();
function loadVerified(file) {
  const buf = existsSync(file) ? readFileSync(file) : Buffer.alloc(0); const hit = verified.get(file);
  if (hit && hit.buf.equals(buf)) return hit.entries;
  const entries = load(file); const v = verifyChain(entries);
  if (!v.ok) throw new Error(`ledger tampered at seq ${v.firstBad}; refusing to append`);
  verified.set(file, { buf, entries }); return entries;
}
function appendVerified(file, all, entry) {
  const hit = verified.get(file); const open = hit?.buf.length && hit.buf.at(-1) !== 10; // a complete record whose newline was lost
  const line = Buffer.from(`${open ? '\n' : ''}${JSON.stringify(entry)}\n`);
  appendFileSync(file, line);
  // The stored copy must be what a reader would parse back, never the caller's live object.
  if (hit && hit.entries === all) verified.set(file, { buf: Buffer.concat([hit.buf, line]), entries: [...all, JSON.parse(line)] });
}
export function verifyChain(entries) {
  let prev = GENESIS;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.seq !== i + 1 || e.prev !== prev || e.hash !== entryHash(e)) return { ok: false, entries: entries.length, firstBad: i + 1 };
    prev = e.hash;
  }
  return { ok: true, entries: entries.length, head: prev.slice(0, 12) };
}

const caseEntries = (all, id) => all.filter((e) => e.case === id);
const has = (es, phase, pred = () => true) => es.some((e) => e.phase === phase && pred(e.data));

// A containment attempt that was REFUTED (the app did not recover) ends in a verified rollback; a new
// attempt starts after it. Only the latest attempt counts toward closing the case.
const lastRollback = (es) => { for (let i = es.length - 1; i >= 0; i--) if (es[i].phase === 'PROVE' && es[i].data.kind === 'rollback') return i; return -1; };
export const epoch = (es) => es.slice(lastRollback(es) + 1);

export function missing(es) {
  const ep = epoch(es);
  const m = [];
  if (!has(ep, 'SNAPSHOT', (d) => d.state && d.rollback_cmd)) m.push('SNAPSHOT with full state and rollback_cmd (before CONTAIN)');
  if (!has(ep, 'CONTAIN')) m.push('CONTAIN');
  if (!has(ep, 'PROVE', (d) => d.kind === 'flag' && d.verified === true)) m.push('verified flag proof (prove --kind flag)');
  if (!has(ep, 'PROVE', (d) => d.kind === 'health' && (d.verified === true || d.waived === true))) m.push('verified health proof, or a recorded waiver (prove --kind health)');
  if (!has(es, 'FOLLOWUP')) m.push('FOLLOWUP (PR/issue link)');
  return m;
}

// Two writers appending at once would fork the hash chain, so every read-modify-write holds a lock.
const sleep = (ms) => { if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };
export function withLock(file, fn) {
  const lock = `${file}.lock`;
  const owner = join(lock, 'owner');
  const me = `${process.pid}:${randomBytes(6).toString('hex')}:${hostId()}`;
  mkdirSync(dirname(file), { recursive: true });
  const t0 = Date.now(); let lastDeep = -5000;
  for (;;) {
    try { mkdirSync(lock); writeFileSync(owner, me); break; } catch (e) {
      if (!['EEXIST', 'EPERM', 'ENOENT', 'EBUSY', 'EACCES'].includes(e.code)) throw e;
      const waited = Date.now() - t0; const deep = waited > 3000 && Math.floor(waited / 5000) !== Math.floor(lastDeep / 5000); if (deep) lastDeep = waited;
      if (abandoned(lock, owner, deep)) bury(lock, owner, me, deep);
      if (Date.now() - t0 > 20000) throw new Error(`locked by another writer (${lock}, owner ${(() => { try { return readFileSync(owner, 'utf8').split(':')[0]; } catch { return 'unknown'; } })()}); try again, or remove the lock if that process is not this tool`, { cause: e });
      sleep(15);
    }
  }
  try { return fn(); } finally {
    let mine = false; try { mine = readFileSync(owner, 'utf8') === me; } catch { /* gone */ }
    // Windows refuses to move or delete while a waiter has the owner file open, so releasing is retried.
    for (let i = 0; mine && i < 100; i++) { try { rmSync(lock, { recursive: true, force: true }); break; } catch { sleep(10); } }
  }
}
const hostId = () => (process.env.BLACKBOX_HOST_ID || hostname()).replace(/[^\w.-]/g, '_');
// One change at a time. Point BLACKBOX_LOCK_DIR at a directory every machine shares (NFS, SMB) to make that hold across machines.
export const mutationLock = (dir) => join(process.env.BLACKBOX_LOCK_DIR || dir, 'mutation');
// Judging and removing must be one step: between them the dead owner's lock may have been replaced by a live one.
// Removers are serialised and judge again inside; a dead owner cannot release, so the second answer cannot go stale.
function bury(lock, owner, me, deep) {
  const guard = `${lock}.steal`;
  try { mkdirSync(guard); } catch { try { if (Date.now() - statSync(guard).mtimeMs > 30000) rmSync(guard, { recursive: true, force: true }); } catch { /* gone */ } return; }
  try {
    if (!abandoned(lock, owner, deep)) return;
    const grave = `${lock}.${me.replaceAll(':', '-')}`;
    renameSync(lock, grave);
    rmSync(grave, { recursive: true, force: true });
  } catch { /* try again on the next round */ } finally { rmSync(guard, { recursive: true, force: true }); }
}
// A live owner is never robbed, however long it works. Only a dead process, or a lock that crashed before naming its owner, is abandoned.
// Process ids are reused: a process that started after the lock was taken is not its owner. Asked only after waiting a while (slow).
function startedAfter(pid, t) {
  const r = process.platform === 'win32' ? spawnSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', `(Get-Process -Id ${pid}).StartTime.ToUniversalTime().ToString('o')`], { encoding: 'utf8', timeout: 8000 }) : spawnSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', timeout: 8000, env: { ...process.env, LC_ALL: 'C', TZ: 'UTC' } });
  const at = Date.parse(process.platform === 'win32' ? r.stdout?.trim() : `${r.stdout?.trim()} UTC`); return Number.isFinite(at) && at > t + 1500;
}
function abandoned(lock, owner, deep = false) {
  try {
    const [p, , host] = readFileSync(owner, 'utf8').split(':'); const pid = Number(p);
    // Another machine's process cannot be probed, so its lock is a lease that runs out.
    if (host !== undefined && host !== hostId()) return Date.now() - statSync(lock).mtimeMs > 1000 * Number(process.env.BLACKBOX_LOCK_LEASE_S || 900);
    if (!pid) throw Object.assign(new Error(), { code: 'ENOENT' });
    try { process.kill(pid, 0); return deep && startedAfter(pid, statSync(lock).mtimeMs); } catch (e) { return e.code === 'ESRCH'; }
  } catch { try { return Date.now() - statSync(lock).mtimeMs > 15000; } catch { return false; } }
}

export function addEntry(file, fields, opts = {}) {
  return withLock(file, () => addEntryLocked(file, fields, opts));
}

// Structured forensic records. They sit in the same chain but never move the phase machine.
export const EVENT_TYPES = ['INCIDENT_OPENED', 'INVESTIGATION_STARTED', 'AUDIT_PAGE_RETRIEVED', 'TIMELINE_EVENT', 'SUSPECT_RANKED', 'EVALUATION_TRACE', 'COHORT_CREATED', 'CANDIDATE_CREATED', 'SNAPSHOT_CAPTURED', 'REHEARSAL_STARTED', 'REHEARSAL_RESULT', 'APPROVAL_REQUESTED', 'APPROVAL_GRANTED', 'APPROVAL_REFUSED', 'APPLY_STARTED', 'APPLY_RESULT', 'IDENTITY_VERIFIED', 'HEALTH_VERIFIED', 'ROLLBACK_STARTED', 'ROLLBACK_RESULT', 'EXPERIMENT_CREATED', 'EXPERIMENT_STATE', 'EXPERIMENT_RESULT', 'PROMOTION_RESULT', 'CLEANUP_RESULT', 'CHECKPOINT_CREATED', 'CASE_CLOSED', 'CASE_STATE', 'ATTEMPT_STATE', 'CAUSAL_CERTIFICATE', 'LATENT_RISK'];
// `check(caseEntries)` runs under the lock, so a state transition is validated against what is really on disk.
export function addEvent(file, { case: id, type, data = {}, note = '', ts, check }) {
  if (!id) throw new Error('--case is required');
  if (!EVENT_TYPES.includes(type)) throw new Error(`unknown event type ${type}`);
  return withLock(file, () => {
    const all = loadVerified(file);
    const mine = caseEntries(all, id);
    check?.(mine);
    const parent = mine.at(-1)?.hash ?? null; // previous record of the SAME case, beside the global prev
    const body = redact({ seq: all.length + 1, ts: ts ?? new Date().toISOString(), case: id, phase: 'EVENT', type, note, data, parent, prev: all.at(-1)?.hash ?? GENESIS });
    const entry = { ...body, hash: entryHash(body) };
    appendVerified(file, all, entry);
    return entry;
  });
}

function addEntryLocked(file, { case: id, phase, note = '', data = {}, cmd, ts }, { internal = false } = {}) {
  if (!id) throw new Error('--case is required');
  if (!PHASES.includes(phase)) throw new Error(`phase must be one of ${PHASES.join(' ')}`);
  if (phase === 'PROVE' && !internal) throw new Error('PROVE entries are produced by the prove command, which runs the check itself; they cannot be typed in');
  const all = loadVerified(file);
  const es = caseEntries(all, id).filter((e) => e.phase !== 'EVENT');
  if (phase === 'DETECT') {
    if (es.length) throw new Error(`case ${id} is already open`);
  } else {
    if (!es.length) throw new Error(`case ${id} is not open; run open first`);
    if (has(es, 'CLOSE')) throw new Error(`case ${id} is closed`);
    const ep = epoch(es);
    const cur = ep.length ? Math.max(...ep.map((e) => PHASES.indexOf(e.phase))) : 0;
    if (phase !== 'PROVE' && PHASES.indexOf(phase) < cur) throw new Error(`cannot go back from ${PHASES[cur]} to ${phase}`);
    if (phase === 'CONTAIN' && !has(ep, 'SNAPSHOT', (d) => d.state && d.rollback_cmd)) throw new Error('CONTAIN refused: log a SNAPSHOT with the full flag state and rollback_cmd first (rollback must be ready before the kill)');
    if (phase === 'PROVE' && !has(ep, 'CONTAIN') && !/^rollback/.test(data.kind)) throw new Error('PROVE refused: nothing contained yet');
    if (phase === 'CLOSE') {
      const m = missing(es);
      if (m.length) throw new Error(`CLOSE refused, missing: ${m.join('; ')}`);
    }
  }
  const d = redact(data);
  if (phase === 'SNAPSHOT') {
    if (!d.state || typeof d.state !== 'object' || !Object.keys(d.state).length) throw new Error('SNAPSHOT needs data.state: the full output of `flagsmith flag get <flag> --json` (plus overrides)');
    if (typeof d.rollback_cmd !== 'string' || !d.rollback_cmd) throw new Error('SNAPSHOT needs data.rollback_cmd');
    d.state_hash = sha(canon(d.state)); // computed here, never taken from the caller
  }
  const prev = all.length ? all[all.length - 1].hash : GENESIS;
  const body = redact({ seq: all.length + 1, ts: ts ?? new Date().toISOString(), case: id, phase, note, ...(cmd ? { cmd } : {}), data: d, prev });
  const entry = { ...body, hash: entryHash(body) };
  appendVerified(file, all, entry);
  return entry;
}

// npm installs a .cmd shim on Windows, which cannot be started without a shell. Run the script behind it with this Node instead.
export function resolveBin(name, env = process.env, platform = process.platform) {
  if (platform !== 'win32' || /[\\/]/.test(name) || /\.\w+$/.test(name)) return [name];
  for (const d of (env.PATH ?? env.Path ?? '').split(delimiter).filter(Boolean)) {
    if (existsSync(join(d, `${name}.exe`))) return [join(d, `${name}.exe`)];
    if (existsSync(join(d, `${name}.cmd`))) {
      const m = /"%(?:~dp0|dp0%)\\([^"%]+\.(?:c|m)?js)"/i.exec(readFileSync(join(d, `${name}.cmd`), 'utf8'));
      if (m) return [process.execPath, join(d, m[1])];
    }
  }
  return [name];
}
export function defaultRun(argv, { timeout = 60000, input, env } = {}) {
  // A JS entry point is run with this Node (Windows cannot spawn it directly). Never through a shell.
  argv = /\.[cm]?js$/.test(argv[0]) ? [process.execPath, ...argv] : [...resolveBin(argv[0]), ...argv.slice(1)];
  const p = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout, input, ...(env ? { env } : {}), maxBuffer: 32 * 1024 * 1024 });
  return { errorCode: p.error?.code ?? null, stderr: p.stderr ?? '', ran: !p.error && p.status !== null, status: p.status, stdout: p.stdout ?? '', out: `${p.stdout ?? ''}${p.stderr ?? ''}${p.error ? p.error.message : ''}` };
}

function scrubArgv(argv, caseId) {
  const out = [];
  const real = [];
  for (let i = 0; i < argv.length; i++) {
    const m = /^(--identity|--identifier|-i)=(.*)$/.exec(argv[i]);
    if (m) { real.push(m[2]); out.push(`${m[1]}=${pseudonym(caseId, m[2])}`); continue; }
    out.push(argv[i]);
    if (['--identity', '--identifier', '-i'].includes(argv[i]) && argv[i + 1] !== undefined) { real.push(argv[i + 1]); out.push(pseudonym(caseId, argv[++i])); }
  }
  for (let i = 1; i < out.length; i++) if (out[i - 1] === '--trait') { const k = out[i].indexOf('='); const v = out[i].slice(k + 1); if (v.length > 2) real.push(v); out[i] = `${out[i].slice(0, k)}=[trait]`; }
  return { argv: out, real };
}

export function prove(file, { case: id, kind, expect, argv, sanity, waive, ts, run = defaultRun }) {
  if (!['flag', 'health'].includes(kind)) throw new Error('--kind must be flag or health');
  if (waive) {
    if (kind !== 'health') throw new Error('only the health proof can be waived; the flag proof cannot be waived');
    return addEntry(file, { case: id, phase: 'PROVE', note: `health proof waived: ${waive}`, ts, data: { kind, waived: true, reason: waive, verified: false } }, { internal: true });
  }
  if (!['pass', 'fail'].includes(expect)) throw new Error('--expect must be pass or fail');
  if (!argv?.length) throw new Error('give the command after --');
  if (expect === 'fail' && !sanity) throw new Error('a must-fail proof needs --sanity-cmd (a command that must succeed with the same credentials), so an auth or network error cannot masquerade as proof');
  if (sanity) {
    const s = run(Array.isArray(sanity) ? sanity : words(sanity));
    if (!s.ran || s.status !== 0) throw new Error(`sanity command failed (exit ${s.status ?? 'did not run'}); nothing recorded. Is the CLI authenticated and online?`);
  }
  const r = run(argv);
  let verified = r.ran && (expect === 'pass' ? r.status === 0 : r.status !== 0);
  let evaluation = r.ran ? null : 'INCONCLUSIVE';
  if (kind === 'flag' && expect === 'fail' && argv.includes('--test') && r.ran) {
    // A non-zero exit can be any CLI failure. "Off" needs a successful evaluation that says enabled=false.
    const j = run(argv.map((x) => (x === '--test' ? '--json' : x)));
    const en = j.ran && j.status === 0 ? findKey(tryJson(j.stdout ?? j.out), 'enabled') : undefined;
    evaluation = en === false ? 'OFF' : en === true ? 'ON' : 'INCONCLUSIVE';
    // Environments can hide disabled flags: the flag exists (sanity check) but an otherwise successful evaluation of this user does not contain it.
    if (en === undefined && j.ran && /no flag named .* was resolved/.test(j.out ?? '')) {
      const at = argv.findIndex((x) => ['eval', 'evaluate'].includes(x)); const name = argv[at + 1];
      const all = run(argv.filter((x, i) => i !== at + 1 && x !== '--test').concat('--json')); const flags = all.ran && all.status === 0 ? tryJson(all.stdout ?? all.out)?.flags : undefined;
      if (flags && typeof flags === 'object' && !Object.keys(flags).some((k) => k.toLowerCase() === name.toLowerCase())) evaluation = 'NOT_SERVED';
    }
    if (['OFF', 'NOT_SERVED'].includes(evaluation)) { const again = run(Array.isArray(sanity) ? sanity : words(sanity)); if (!again.ran || again.status !== 0) evaluation = 'INCONCLUSIVE'; }
    verified = verified && ['OFF', 'NOT_SERVED'].includes(evaluation);
  }
  const { argv: scrubbed, real } = scrubArgv(argv, id);
  const shown = shownArgv(scrubbed);
  let output = r.out.slice(0, 300);
  for (const x of real) output = output.split(x).join(pseudonym(id, x));
  return addEntry(file, {
    case: id, phase: 'PROVE', ts, cmd: shown.join(' '),
    note: `${kind} check ${verified ? 'VERIFIED' : 'FAILED'}: expected ${expect === 'pass' ? 'exit 0' : 'non-zero exit'}, got ${r.ran ? `exit ${r.status}` : 'command did not run'}`,
    data: { kind, expect, exit: r.ran ? r.status : null, ran: r.ran, sanity_ok: sanity ? true : null, evaluation, verified, output, ran_by: 'blackbox.mjs' },
  }, { internal: true });
}

// Saved states with no final outcome: recovery proven (or waived on record), or a verified rollback (which starts a new epoch).
// A flag proof alone is not an outcome: the run may have died before it knew whether the app recovered.
export const unsettled = (ep) => { const done = ep.filter((e) => e.phase === 'PROVE' && e.data.kind === 'health' && (e.data.verified || e.data.waived)).at(-1)?.seq ?? 0; return ep.filter((e) => e.phase === 'SNAPSHOT' && e.seq > done); };
export function status(file, id) {
  const es = caseEntries(load(file), id).filter((e) => e.phase !== 'EVENT');
  if (!es.length) return { case: id, open: false };
  const closed = has(es, 'CLOSE');
  const ep = epoch(es);
  const cur = PHASES[Math.max(0, ...ep.map((e) => PHASES.indexOf(e.phase)))];
  // A run that died between saving the state and proving the result may have left a flag changed.
  const snap = unsettled(ep).at(-1);
  return { case: id, open: !closed, phase: cur, entries: es.length, missing: closed ? [] : missing(es), ...(snap && !closed ? { unresolved: { note: 'a containment did not finish, so a flag may still be off; run `blackbox.mjs recover`, or check and restore it by hand', rollback_cmd: snap.data.rollback_cmd } } : {}) };
}

// Anchors that a whole-file rewrite cannot reproduce: each records the head hash at a sequence number.
const gitHead = () => { const p = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }); return p.status === 0 ? p.stdout.trim() : null; };
const cpBody = (cp) => canon({ v: cp.v ?? null, seq: cp.seq, head: cp.head, git: cp.git, ts: cp.ts });
// v2 signs every field; checkpoints written before v2 keep verifying.
const sign = (key, cp) => createHmac('sha256', key).update(cp.v === 2 ? cpBody(cp) : `${cp.seq}:${cp.head}:${cp.git}`).digest('hex');
const same = (a, b) => { const [x, y] = [Buffer.from(String(a)), Buffer.from(String(b))]; return x.length === y.length && timingSafeEqual(x, y); };

export function checkpoint(file, cpFile, opts = {}) {
  return withLock(file, () => checkpointLocked(file, cpFile, opts));
}
function checkpointLocked(file, cpFile, { key, privateKeyPem, git = gitHead(), ts = new Date().toISOString() } = {}) {
  const all = load(file);
  const v = verifyChain(all);
  if (!v.ok) throw new Error(`ledger tampered at seq ${v.firstBad}; refusing to checkpoint`);
  if (!all.length) throw new Error('nothing to checkpoint');
  const last = all[all.length - 1];
  const cp = { v: 2, seq: last.seq, head: last.hash, git, ts };
  if (key) cp.sig = sign(key, cp);
  if (privateKeyPem) cp.pubsig = edSign(null, Buffer.from(cpBody(cp)), privateKeyPem).toString('base64');
  mkdirSync(dirname(cpFile), { recursive: true });
  appendFileSync(cpFile, JSON.stringify(cp) + '\n');
  return cp;
}

export function loadCheckpoints(cpFile) {
  if (!existsSync(cpFile)) return [];
  return readFileSync(cpFile, 'utf8').split('\n').filter(Boolean).map((l, i) => { try { return JSON.parse(l); } catch { throw new Error(`checkpoint line ${i + 1} is not valid JSON (tampered?)`); } });
}
export function verifyCheckpoints(entries, cps, key, publicKeyPem) {
  let signed = 0; let pub = 0;
  for (const cp of cps) {
    const e = entries[cp.seq - 1];
    if (!e || e.hash !== cp.head) return { ok: false, badCheckpoint: cp.seq, reason: 'ledger no longer matches this checkpoint (history was rewritten)' };
    if (cp.sig && key) {
      if (!same(sign(key, cp), cp.sig)) return { ok: false, badCheckpoint: cp.seq, reason: 'checkpoint signature invalid' };
      signed++;
    }
    if (cp.pubsig && publicKeyPem) {
      if (!edVerify(null, Buffer.from(cpBody(cp)), createPublicKey(publicKeyPem), Buffer.from(cp.pubsig, 'base64'))) return { ok: false, badCheckpoint: cp.seq, reason: 'checkpoint public signature invalid' };
      pub++;
    }
  }
  return { ok: true, checkpoints: cps.length, signedVerified: signed, ...(publicKeyPem ? { publicVerified: pub } : {}) };
}

const mins = (a, b) => Math.round((new Date(b) - new Date(a)) / 60000);

export function report(file, id) {
  const all = load(file);
  const es = caseEntries(all, id);
  if (!es.length) throw new Error(`no such case: ${id}`);
  const v = verifyChain(all);
  const open = es.find((e) => e.phase === 'DETECT');
  const contain = es.find((e) => e.phase === 'CONTAIN');
  const st = status(file, id);
  const at = open.data.incident_at;
  const L = [];
  L.push(`# Incident ${id}: ${open.data.title ?? open.note}`, '');
  L.push(`- **Status:** ${st.open ? `OPEN, at ${st.phase}; missing: ${st.missing.join('; ') || 'nothing'}` : 'CLOSED'}`);
  if (at) L.push(`- **Incident started:** ${at}`);
  if (at && contain) {
    const m = mins(at, contain.ts);
    L.push(`- **Time to contain:** ${m >= 0 ? `${m} min (incident start to CONTAIN entry)` : 'n/a (CONTAIN is stamped before the incident start; check clocks)'}`);
  }
  if (open.data.identity) L.push(`- **Affected identity probed:** \`${open.data.identity}\` (pseudonymised)`);
  L.push(`- **Ledger integrity:** ${v.ok ? `verified, ${v.entries} entries, head \`${v.head}\`` : `BROKEN at entry ${v.firstBad}; do not trust this report`}`, '');
  L.push('## Timeline', '', '| # | Time (UTC) | Phase | What happened | Command |', '|---|---|---|---|---|');
  for (const e of es.filter((x) => !['ATTEMPT_STATE', 'CASE_STATE'].includes(x.type))) L.push(`| ${e.seq} | ${e.ts} | ${e.phase} | ${(e.note || e.type || '').replace(/\|/g, '\\|')} | ${e.cmd ? `\`${e.cmd.replace(/\|/g, '\\|')}\`` : ''} |`);
  const sus = es.filter((e) => e.phase === 'SUSPECT').at(-1)?.data.suspects;
  if (sus?.length) {
    L.push('', '## Suspects (ranked)', '', '| Flag | Share | Why |', '|---|---|---|');
    for (const s of sus) L.push(`| \`${s.flag}\` | ${Math.round(s.share * 100)}% | ${(s.reasons ?? [`last change ${s.minutesBefore} min before the incident`]).join('; ')} |`);
  }
  const mv = es.filter((e) => e.type === 'CAUSAL_CERTIFICATE').at(-1)?.data;
  if (mv?.causes) {
    L.push('', '## Cause, by counterfactual', '', `- **Shape:** \`${mv.shape}\` (${mv.mode}, ${mv.complete ? 'complete' : 'INCOMPLETE'}; ${mv.universes_run} of ${mv.universes_possible} universes run, 0 production writes)`, `- **Minimal causes:** ${mv.causes.map((c) => c.map((f) => `\`${f}\``).join(' AND ')).join(' OR ')}`, `- **Smallest fix:** ${mv.smallest_fix ? mv.smallest_fix.map((f) => `\`${f}\``).join(' and ') : 'not established'}`, `- **Containing one flag at a time:** ${mv.one_at_a_time?.blind_spot ? 'cannot heal this incident' : `heals with ${mv.one_at_a_time?.can_heal?.join(', ')}`}`, `- **Certificate:** \`${mv.certificate_sha256}\``, '', '```mermaid', mv.diagram, '```');
  }
  const snaps = es.filter((e) => e.phase === 'SNAPSHOT');
  if (snaps.length) {
    L.push('', '## Rollback', '');
    for (const sn of snaps) L.push(`- Entry ${sn.seq}, saved before touching it: \`${sn.data.rollback_cmd}\`. Original state hash \`${sn.data.state_hash.slice(0, 16)}...\` (the full state is in that ledger entry).`);
  }
  const proof = es.filter((e) => e.phase === 'PROVE');
  if (proof.length) L.push('', '## Proof', '', ...proof.map((e) => `- **${e.data.kind}**: ${e.data.waived ? `WAIVED (${e.data.reason})` : e.data.verified ? 'VERIFIED' : 'NOT verified'}, ${e.note}${e.cmd ? ` (\`${e.cmd}\`)` : ''}`));
  const fu = es.filter((e) => e.phase === 'FOLLOWUP');
  if (fu.length) L.push('', '## Follow-ups', '', ...fu.map((e) => `- ${e.note}${e.data.url ? ` ${e.data.url}` : ''}`));
  return L.join('\n') + '\n';
}

export function exportCase(file, cpFile, id, dir) {
  const all = load(file);
  const es = caseEntries(all, id);
  if (!es.length) throw new Error(`no such case: ${id}`);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'blackbox.jsonl'), readFileSync(file)); // the whole chain, so it verifies standalone
  if (existsSync(cpFile)) writeFileSync(join(dir, 'checkpoints.jsonl'), readFileSync(cpFile));
  writeFileSync(join(dir, 'postmortem.md'), report(file, id));
  const pick = (phase) => es.filter((e) => e.phase === phase);
  writeFileSync(join(dir, 'suspects.json'), JSON.stringify(pick('SUSPECT').at(-1)?.data ?? {}, null, 2));
  writeFileSync(join(dir, 'rollback.json'), JSON.stringify(pick('SNAPSHOT').at(0)?.data ?? {}, null, 2));
  writeFileSync(join(dir, 'verification.json'), JSON.stringify(pick('PROVE').map((e) => ({ seq: e.seq, cmd: e.cmd, ...e.data })), null, 2));
  writeFileSync(join(dir, 'blackbox.mjs'), readFileSync(fileURLToPath(import.meta.url)));
  writeFileSync(join(dir, 'VERIFY.txt'), 'Verify without trusting whoever made this:\n  BLACKBOX_FILE=blackbox.jsonl BLACKBOX_CHECKPOINTS=checkpoints.jsonl node blackbox.mjs verify\nChange any byte of blackbox.jsonl and this fails.\n');
  return { dir, files: ['blackbox.jsonl', 'postmortem.md', 'suspects.json', 'rollback.json', 'verification.json', 'blackbox.mjs', 'VERIFY.txt'] };
}

const FLAGSMITH = () => process.env.FLAGSMITH_BIN || 'flagsmith';
// Evidence says `flagsmith`, never the absolute path of whatever binary actually ran.
const shownArgv = (argv) => argv.map((x, i) => (i === 0 && x === FLAGSMITH() ? 'flagsmith' : x));
// Splits on spaces; double quotes keep a path with spaces together. No shell is ever involved.
export const words = (str) => (str.match(/"[^"]*"|\S+/g) ?? []).map((w) => w.replace(/^"(.*)"$/, '$1'));
// Depth-first search for a key in whatever JSON shape the CLI prints (the exact shape is not assumed).
const findKey = (o, k) => {
  if (!o || typeof o !== 'object') return undefined;
  if (k in o) return o[k];
  for (const v of Object.values(o)) { const r = findKey(v, k); if (r !== undefined) return r; }
  return undefined;
};
const tryJson = (t) => { try { return JSON.parse(t); } catch { return undefined; } };

// ---------- enrolled approvers ----------
// Once somebody is enrolled, every production change needs an Ed25519 signature made with that person's passphrase-protected key.
// A program cannot imitate that by faking a terminal. Pin the list with BLACKBOX_APPROVERS_SHA256 where the agent cannot change it.
export function loadApprovers(base) {
  const f = join(base, 'approvers.json'); const raw = existsSync(f) ? readFileSync(f) : null; const pin = process.env.BLACKBOX_APPROVERS_SHA256;
  if (pin && (!raw || sha(raw) !== pin)) throw new Error('the approver list is missing or does not match BLACKBOX_APPROVERS_SHA256; refusing');
  if (!raw) return [];
  let j; try { j = JSON.parse(raw); } catch { j = null; }
  if (!Array.isArray(j?.approvers) || !j.approvers.length || j.approvers.some((a) => typeof a?.name !== 'string' || !/BEGIN PUBLIC KEY/.test(a.public_key ?? ''))) throw new Error('approvers.json is malformed; refusing'); // never treated as "nobody enrolled"
  return j.approvers;
}
export const signedBy = (approvers, name, body, sig) => { const a = approvers.find((x) => x.name === name); try { return !!a && edVerify(null, Buffer.from(body), createPublicKey(a.public_key), Buffer.from(String(sig), 'base64')); } catch { return false; } };
// Containment and its recovery live in engine/containment.mjs and go through the same plan, policy, approval, executor and rollback as a
// planned change. They are loaded on demand, so a copy of this file alone can still verify a ledger.
export const contain = async (file, opts) => (await import('./engine/containment.mjs')).contain(file, opts);
export const recover = async (file, opts) => (await import('./engine/containment.mjs')).recover(file, opts);

const REF_SKIP = new Set(['.git', 'node_modules', '.flagsmith', 'dist', 'build', 'coverage']);
function countRefs(root, flags) {
  const counts = Object.fromEntries(flags.map((f) => [f, 0]));
  const res = flags.map((f) => [f, new RegExp(`(?<![\\w-])${f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`)]);
  const walk = (dir) => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (REF_SKIP.has(ent.name)) continue;
      const full = join(dir, ent.name);
      if (ent.isDirectory()) { walk(full); continue; }
      let st; try { st = statSync(full); } catch { continue; }
      if (!ent.isFile() || st.size > 1_000_000) continue;
      let txt; try { txt = readFileSync(full, 'utf8'); } catch { continue; }
      if (txt.includes('\0')) continue;
      for (const [f, re] of res) if (re.test(txt)) counts[f]++;
    }
  };
  walk(root);
  return counts;
}

// Reads flags + audit log through the CLI, counts code references, ranks, and logs SUSPECT in one call.
export async function investigate(file, { case: id, incidentAt, flags, root = '.', windowHours, top, maxPages, environment, ts, run = defaultRun }) {
  const { conf } = await import('./engine/config.mjs');
  windowHours ??= conf().ranking.windowH; top ??= conf().suspects.top; maxPages ??= conf().gateway.maxPages;
  const fs = FLAGSMITH();
  if (!incidentAt) throw new Error('--incident-at is required');
  let names = flags;
  if (!names?.length) {
    const r = run([fs, 'feature', 'list', '--json']);
    const j = r.ran && r.status === 0 ? tryJson(r.stdout ?? r.out) : undefined;
    const arr = Array.isArray(j) ? j : j?.results;
    names = Array.isArray(arr) ? arr.map((f) => f?.name).filter(Boolean) : [];
    if (!names.length) throw new Error('could not list flags from `flagsmith feature list --json`; pass --flags a,b,c');
  }
  const { Gateway } = await import('./engine/gateway.mjs');
  const g = new Gateway({ run, bin: fs, retries: run === defaultRun ? undefined : 0 });
  const { pages, audit, source } = g.changeEvidence({ since: new Date(Date.parse(incidentAt) - windowHours * 3.6e6).toISOString(), maxPages, environment });
  const { rank } = await import('./suspects.mjs');
  const result = rank({ audit, incidentAt, flags: names, refs: countRefs(root, names), windowHours, top });
  if (!result.suspects.length) throw new Error(`no audit-log change touching ${names.length} known flags in the ${windowHours}h before the incident (${pages.pages} audit page(s) read, complete: ${pages.complete}; pass a larger --window-hours or check the environment)`);
  addEntry(file, { case: id, phase: 'SUSPECT', ts, note: `ranked ${result.suspects.length} suspects; top is ${result.suspects[0].flag}`, cmd: 'flagsmith api api/v1/audit/ | suspects', data: { suspects: result.suspects, audit_window: { source, pages: pages.pages, complete: pages.complete, truncated_reason: pages.truncated_reason } } });
  return { ...result, audit_complete: pages.complete, evidence_source: source };
}

function parse(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--') { o['--'] = argv.slice(i + 1); break; }
    if (argv[i].startsWith('--')) o[argv[i].slice(2)] = argv[i + 1] === undefined || argv[i + 1].startsWith('--') ? true : argv[++i];
  }
  return o;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const a = parse(rest);
  const file = process.env.BLACKBOX_FILE || '.flagsmith/blackbox.jsonl';
  const cpFile = process.env.BLACKBOX_CHECKPOINTS || join(dirname(file), 'checkpoints.jsonl');
  try {
    if (cmd === 'open') {
      const e = addEntry(file, { case: a.case, phase: 'DETECT', note: a.title ?? '', ts: a.ts, data: { title: a.title, incident_at: a['incident-at'], ...(a.identity ? { identity: pseudonym(a.case, a.identity) } : {}) } });
      console.log(JSON.stringify({ ok: true, seq: e.seq, hash: e.hash.slice(0, 12), identityRef: e.data.identity }));
    } else if (cmd === 'log') {
      const e = addEntry(file, { case: a.case, phase: a.phase, note: a.note, cmd: a.cmd, ts: a.ts, data: a.data ? JSON.parse(a.data) : {} });
      console.log(JSON.stringify({ ok: true, seq: e.seq, hash: e.hash.slice(0, 12) }));
    } else if (cmd === 'prove') {
      const e = prove(file, { case: a.case, kind: a.kind, expect: a.expect, argv: a['--'], sanity: a['sanity-cmd'], waive: a.waive, ts: a.ts });
      console.log(JSON.stringify({ ok: true, seq: e.seq, kind: e.data.kind, verified: e.data.verified, waived: e.data.waived ?? false, exit: e.data.exit }));
      process.exit(e.data.verified || e.data.waived ? 0 : 3);
    } else if (cmd === 'investigate') {
      const r = await investigate(file, { case: a.case, incidentAt: a['incident-at'], flags: a.flags ? a.flags.split(',').filter(Boolean) : undefined, root: a.root, environment: a.environment, windowHours: a['window-hours'] ? Number(a['window-hours']) : undefined, top: a.top ? Number(a.top) : undefined, ts: a.ts });
      console.log(JSON.stringify({ ok: true, audit_complete: r.audit_complete, evidence_source: r.evidence_source, suspects: r.suspects.map((x) => ({ flag: x.flag, share: x.share, reasons: x.reasons })) }));
    } else if (cmd === 'contain') {
      const j = (v, d) => (v === undefined ? d : JSON.parse(v)); const num = (v, d) => (v === undefined ? d : Number(v));
      const r = await contain(file, { case: a.case, flag: a.flag, identity: a.identity, traits: j(a.traits, undefined), healthy: a.healthy ? a.healthy.split(',') : undefined, healthyTraits: j(a['healthy-traits'], undefined), health: a.health, waive: a['waive-health'], segment: a.segment, scope: a.scope, plan: a.plan, experimentWaiver: a['experiment-waiver'], waiveRehearsal: a['waive-rehearsal'], rollbackCmd: a['rollback-cmd'], ttlMin: num(a['ttl-min']), retries: num(a.retries, 3), intervalMs: num(a['interval-ms'], 2000), ts: a.ts });
      const { exit, ...shown } = r; console.log(JSON.stringify({ ok: exit === 0, ...shown }));
      process.exit(exit);
    } else if (cmd === 'status') {
      console.log(JSON.stringify(status(file, a.case)));
    } else if (cmd === 'checkpoint') {
      const c = checkpoint(file, cpFile, { key: process.env.BLACKBOX_SIGNING_KEY, privateKeyPem: process.env.BLACKBOX_ED25519_KEY_FILE ? readFileSync(process.env.BLACKBOX_ED25519_KEY_FILE) : undefined });
      console.log(JSON.stringify({ ok: true, seq: c.seq, head: c.head.slice(0, 12), git: c.git?.slice(0, 10) ?? null, signed: !!(c.sig || c.pubsig) }));
    } else if (cmd === 'verify') {
      if (!existsSync(file)) { console.log(JSON.stringify({ ok: false, reason: `no ledger at ${file}`, findings: ['NO_LEDGER'] })); process.exit(1); }
      const entries = load(file);
      const v = verifyChain(entries);
      let out = v.ok ? { ...v, findings: ['HASH_CHAIN_VALID', 'NO_CHECKPOINT', 'EXTERNAL_ANCHOR_UNAVAILABLE'] } : { ...v, findings: ['LEDGER_TAMPERED'] };
      if (v.ok && existsSync(cpFile)) {
        const cps = loadCheckpoints(cpFile);
        const pubPem = process.env.BLACKBOX_ED25519_PUBLIC_KEY_FILE ? readFileSync(process.env.BLACKBOX_ED25519_PUBLIC_KEY_FILE) : undefined;
        const c = verifyCheckpoints(entries, cps, process.env.BLACKBOX_SIGNING_KEY, pubPem);
        const findings = !c.ok ? ['LEDGER_TAMPERED'] : ['HASH_CHAIN_VALID', 'CHECKPOINT_MATCHED', ...(c.signedVerified ? ['HMAC_AUTHENTICATED'] : []), ...(c.publicVerified ? ['PUBLIC_SIGNATURE_VERIFIED'] : []), ...(cps.some((x) => !x.sig && !x.pubsig) ? ['UNSIGNED_CHECKPOINT_PRESENT'] : []), ...(cps.some((x) => (x.sig && !process.env.BLACKBOX_SIGNING_KEY) || (x.pubsig && !pubPem)) ? ['SIGNATURE_PRESENT_NOT_AUTHENTICATED'] : []), 'EXTERNAL_ANCHOR_UNAVAILABLE'];
        out = { ...v, ...c, ok: v.ok && c.ok, findings };
      }
      console.log(JSON.stringify(out));
      process.exit(out.ok ? 0 : 1);
    } else if (cmd === 'recover') {
      const { exit, ...shown } = await recover(file, { case: a.case, plan: a.plan, experimentWaiver: a['experiment-waiver'], ts: a.ts }); console.log(JSON.stringify({ ok: exit === 0, ...shown })); process.exit(exit);
    } else if (cmd === 'repair') {
      const r = repair(file); console.log(JSON.stringify({ ok: true, ...r }));
    } else if (cmd === 'report') {
      process.stdout.write(report(file, a.case));
    } else if (cmd === 'export') {
      console.log(JSON.stringify(exportCase(file, cpFile, a.case, a.dir)));
    } else {
      console.error('usage: blackbox.mjs open|investigate|contain|log|prove|status|recover|checkpoint|verify|repair|report|export (see header)');
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ error: e.message }));
    process.exit(1);
  }
}
