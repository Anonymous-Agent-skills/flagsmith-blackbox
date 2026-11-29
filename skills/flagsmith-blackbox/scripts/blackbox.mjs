#!/usr/bin/env node
// Flagsmith Black Box: a tamper-evident, hash-chained case file for flag incidents.
// Zero dependencies. Ledger default: .flagsmith/blackbox.jsonl (override: BLACKBOX_FILE).
//
//   open       --case ID --title T --incident-at ISO [--identity U]    (identity is stored pseudonymised)
//   log        --case ID --phase P --note N [--data JSON] [--cmd CMD]  (not for PROVE; see prove)
//   prove      --case ID --kind flag|health --expect pass|fail --sanity-cmd "<cmd>" -- <argv...>
//   prove      --case ID --kind health --waive "<reason>"
//   investigate --case ID --incident-at ISO [--flags a,b] [--root .]   rank suspects from the audit log, log SUSPECT
//   contain    --case ID --flag F --identity U (--health "<cmd>" | --waive-health "<why>") [--segment ID]
//                 one atomic, ledgered step: save full state -> disable -> prove the flag is off -> prove the
//                 app recovered. If the app did NOT recover, the flag was not the cause: it is restored.
//   status     --case ID        one-line JSON: where you are, what is missing
//   checkpoint                  anchor the current head (HMAC-signed if BLACKBOX_SIGNING_KEY is set)
//   verify                      exit 1 if the chain OR a checkpoint no longer matches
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
import { createHash, createHmac } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, existsSync, statSync, rmSync, readdirSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const PHASES = ['DETECT', 'SUSPECT', 'SNAPSHOT', 'CONTAIN', 'PROVE', 'FOLLOWUP', 'CLOSE'];
export const GENESIS = '0'.repeat(64);

// Keys must never land in a committed evidence file.
const SECRET = /(ser\.[A-Za-z0-9]{10,}|(?:Api-Key|Bearer|Token)\s+[A-Za-z0-9._-]{8,}|FLAGSMITH_(?:API|ENVIRONMENT)_KEY=\S+)/g;
export const redact = (v) => JSON.parse(JSON.stringify(v).replace(SECRET, '[REDACTED]'));

const canon = (v) =>
  Array.isArray(v) ? `[${v.map(canon).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`
  : JSON.stringify(v);
const sha = (s) => createHash('sha256').update(s).digest('hex');
export const entryHash = ({ hash, ...rest }) => sha(canon(rest));

// Real user identifiers never reach the repo; a stable pseudonym lets the case still be followed.
export const pseudonym = (caseId, id) => `id_${sha(`${caseId}:${id}`).slice(0, 10)}`;

export function load(file) {
  if (!existsSync(file)) return [];
  return readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l, i) => {
    try { return JSON.parse(l); } catch { throw new Error(`ledger line ${i + 1} is not valid JSON (tampered?)`); }
  });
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
function withLock(file, fn) {
  const lock = `${file}.lock`;
  mkdirSync(dirname(file), { recursive: true });
  const t0 = Date.now();
  for (;;) {
    try { mkdirSync(lock); break; } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      try { if (Date.now() - statSync(lock).mtimeMs > 15000) rmSync(lock, { recursive: true, force: true }); } catch { /* raced with the owner */ }
      if (Date.now() - t0 > 20000) throw new Error('ledger is locked by another writer; try again');
      sleep(15);
    }
  }
  try { return fn(); } finally { rmSync(lock, { recursive: true, force: true }); }
}

export function addEntry(file, fields, opts = {}) {
  return withLock(file, () => addEntryLocked(file, fields, opts));
}

function addEntryLocked(file, { case: id, phase, note = '', data = {}, cmd, ts }, { internal = false } = {}) {
  if (!id) throw new Error('--case is required');
  if (!PHASES.includes(phase)) throw new Error(`phase must be one of ${PHASES.join(' ')}`);
  if (phase === 'PROVE' && !internal) throw new Error('PROVE entries are produced by the prove command, which runs the check itself; they cannot be typed in');
  const all = load(file);
  const v = verifyChain(all);
  if (!v.ok) throw new Error(`ledger tampered at seq ${v.firstBad}; refusing to append`);
  const es = caseEntries(all, id);
  if (phase === 'DETECT') {
    if (es.length) throw new Error(`case ${id} is already open`);
  } else {
    if (!es.length) throw new Error(`case ${id} is not open; run open first`);
    if (has(es, 'CLOSE')) throw new Error(`case ${id} is closed`);
    const ep = epoch(es);
    const cur = ep.length ? Math.max(...ep.map((e) => PHASES.indexOf(e.phase))) : 0;
    if (phase !== 'PROVE' && PHASES.indexOf(phase) < cur) throw new Error(`cannot go back from ${PHASES[cur]} to ${phase}`);
    if (phase === 'CONTAIN' && !has(ep, 'SNAPSHOT', (d) => d.state && d.rollback_cmd)) throw new Error('CONTAIN refused: log a SNAPSHOT with the full flag state and rollback_cmd first (rollback must be ready before the kill)');
    if (phase === 'PROVE' && !has(ep, 'CONTAIN')) throw new Error('PROVE refused: nothing contained yet');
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
  appendFileSync(file, JSON.stringify(entry) + '\n');
  return entry;
}

function defaultRun(argv) {
  const p = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout: 60000 });
  return { ran: !p.error && p.status !== null, status: p.status, stdout: p.stdout ?? '', out: `${p.stdout ?? ''}${p.stderr ?? ''}` };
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
    const s = run(sanity.split(/\s+/).filter(Boolean));
    if (!s.ran || s.status !== 0) throw new Error(`sanity command failed (exit ${s.status ?? 'did not run'}); nothing recorded. Is the CLI authenticated and online?`);
  }
  const r = run(argv);
  const verified = r.ran && (expect === 'pass' ? r.status === 0 : r.status !== 0);
  const { argv: scrubbed, real } = scrubArgv(argv, id);
  const shown = shownArgv(scrubbed);
  let output = r.out.slice(0, 300);
  for (const x of real) output = output.split(x).join(pseudonym(id, x));
  return addEntry(file, {
    case: id, phase: 'PROVE', ts, cmd: shown.join(' '),
    note: `${kind} check ${verified ? 'VERIFIED' : 'FAILED'}: expected ${expect === 'pass' ? 'exit 0' : 'non-zero exit'}, got ${r.ran ? `exit ${r.status}` : 'command did not run'}`,
    data: { kind, expect, exit: r.ran ? r.status : null, ran: r.ran, sanity_ok: sanity ? true : null, verified, output, ran_by: 'blackbox.mjs' },
  }, { internal: true });
}

export function status(file, id) {
  const es = caseEntries(load(file), id);
  if (!es.length) return { case: id, open: false };
  const closed = has(es, 'CLOSE');
  const ep = epoch(es);
  const cur = PHASES[Math.max(0, ...ep.map((e) => PHASES.indexOf(e.phase)))];
  return { case: id, open: !closed, phase: cur, entries: es.length, missing: closed ? [] : missing(es) };
}

// Anchors that a whole-file rewrite cannot reproduce: each records the head hash at a sequence number.
const gitHead = () => { const p = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }); return p.status === 0 ? p.stdout.trim() : null; };
const sign = (key, cp) => createHmac('sha256', key).update(`${cp.seq}:${cp.head}:${cp.git}`).digest('hex');

export function checkpoint(file, cpFile, opts = {}) {
  return withLock(file, () => checkpointLocked(file, cpFile, opts));
}
function checkpointLocked(file, cpFile, { key, git = gitHead(), ts = new Date().toISOString() } = {}) {
  const all = load(file);
  const v = verifyChain(all);
  if (!v.ok) throw new Error(`ledger tampered at seq ${v.firstBad}; refusing to checkpoint`);
  if (!all.length) throw new Error('nothing to checkpoint');
  const last = all[all.length - 1];
  const cp = { seq: last.seq, head: last.hash, git, ts };
  if (key) cp.sig = sign(key, cp);
  mkdirSync(dirname(cpFile), { recursive: true });
  appendFileSync(cpFile, JSON.stringify(cp) + '\n');
  return cp;
}

export function verifyCheckpoints(entries, cps, key) {
  let signed = 0;
  for (const cp of cps) {
    const e = entries[cp.seq - 1];
    if (!e || e.hash !== cp.head) return { ok: false, badCheckpoint: cp.seq, reason: 'ledger no longer matches this checkpoint (history was rewritten)' };
    if (cp.sig && key) {
      if (sign(key, cp) !== cp.sig) return { ok: false, badCheckpoint: cp.seq, reason: 'checkpoint signature invalid' };
      signed++;
    }
  }
  return { ok: true, checkpoints: cps.length, signedVerified: signed };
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
  for (const e of es) L.push(`| ${e.seq} | ${e.ts} | ${e.phase} | ${e.note.replace(/\|/g, '\\|')} | ${e.cmd ? `\`${e.cmd.replace(/\|/g, '\\|')}\`` : ''} |`);
  const sus = es.filter((e) => e.phase === 'SUSPECT').at(-1)?.data.suspects;
  if (sus?.length) {
    L.push('', '## Suspects (ranked)', '', '| Flag | Share | Why |', '|---|---|---|');
    for (const s of sus) L.push(`| \`${s.flag}\` | ${Math.round(s.share * 100)}% | ${(s.reasons ?? [`last change ${s.minutesBefore} min before the incident`]).join('; ')} |`);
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
const words = (str) => str.split(/\s+/).filter(Boolean);
// Depth-first search for a key in whatever JSON shape the CLI prints (the exact shape is not assumed).
const findKey = (o, k) => {
  if (!o || typeof o !== 'object') return undefined;
  if (k in o) return o[k];
  for (const v of Object.values(o)) { const r = findKey(v, k); if (r !== undefined) return r; }
  return undefined;
};
const tryJson = (t) => { try { return JSON.parse(t); } catch { return undefined; } };

// Restores the original state after a REFUTED containment. Only a verified rollback starts a new attempt.
function recordRollback(file, { case: id, argvs, reason, run, ts }) {
  const exits = argvs.map((a) => run(a));
  const ok = exits.every((r) => r.ran && r.status === 0);
  addEntry(file, {
    case: id, phase: 'PROVE', ts, cmd: argvs.map((a) => shownArgv(a).join(' ')).join(' && '),
    note: ok ? `ROLLED BACK: ${reason}` : `ROLLBACK FAILED: ${reason}. Run the rollback command by hand now.`,
    data: { kind: ok ? 'rollback' : 'rollback_failed', ok, reason, exits: exits.map((r) => (r.ran ? r.status : null)), verified: ok, ran_by: 'blackbox.mjs' },
  }, { internal: true });
  return ok;
}

// One atomic, ledgered containment. Every argument is validated BEFORE anything in production changes.
export function contain(file, { case: id, flag, identity, health, waive, segment, rollbackCmd, retries = 3, intervalMs = 2000, ts, run = defaultRun }) {
  if (!id || !flag || !identity) throw new Error('--case, --flag and --identity are required');
  if (!health && !waive) throw new Error('decide the recovery check first: --health "<command that exits 0 when the app is healthy>" or --waive-health "<reason>". Nothing was changed.');
  if (!status(file, id).open) throw new Error(`case ${id} is not open`);
  const fs = FLAGSMITH();
  const scope = segment ? ['--segment', String(segment)] : [];
  const getArgv = [fs, 'flag', 'get', flag, ...scope, '--json'];

  const before = run(getArgv); // also the sanity check: a logged-out or offline CLI stops us here, changing nothing
  if (!before.ran || before.status !== 0) throw new Error(`cannot read the flag (exit ${before.status ?? 'did not run'}); is the CLI authenticated and online? Nothing was changed.`);
  const state = tryJson(before.stdout ?? before.out);
  if (!state || typeof state !== 'object') throw new Error('`flag get --json` did not print JSON; nothing was changed.');
  const enabled = findKey(state, 'enabled');
  if (enabled === false) throw new Error(`${flag} is already disabled${segment ? ' for that segment' : ''}, so it is not what is serving the failure (check segment and identity overrides). Nothing was changed.`);
  if (enabled !== true && !rollbackCmd) throw new Error('cannot find "enabled" in the flag state; pass --rollback-cmd explicitly. Nothing was changed.');
  const rollbackArgv = rollbackCmd ? words(rollbackCmd) : [fs, 'flag', segment ? 'update' : 'enable', flag, ...(segment ? ['--segment', String(segment), '--enable'] : [])];
  const rollbackHuman = shownArgv(rollbackArgv).join(' ');

  addEntry(file, { case: id, phase: 'SNAPSHOT', ts, note: `full state of ${flag} saved before touching it`, cmd: `flagsmith flag get ${flag}${segment ? ` --segment ${segment}` : ''} --json`, data: { state, rollback_cmd: rollbackHuman } });

  const killArgv = segment ? [fs, 'flag', 'update', flag, '--segment', String(segment), '--disable'] : [fs, 'flag', 'disable', flag];
  const kill = run(killArgv);
  if (!kill.ran || kill.status !== 0) throw new Error(`disable failed (exit ${kill.status ?? 'did not run'}): ${String(kill.out).slice(0, 200)}. The state is saved in the ledger; nothing is known to have changed.`);
  addEntry(file, { case: id, phase: 'CONTAIN', ts, note: `disabled ${flag}${segment ? ` for segment ${segment}` : ''}`, cmd: shownArgv(killArgv).join(' '), data: { segment: segment ?? null } });

  const flagProof = prove(file, { case: id, kind: 'flag', expect: 'fail', ts, run, sanity: `${fs} flag get ${flag}`, argv: [fs, 'eval', flag, '--identity', identity, '--test'] });
  if (!flagProof.data.verified) return { outcome: 'NOT_CONTAINED', exit: 3, reason: `${flag} is disabled but the affected identity still gets it enabled: an override is serving it (check segment and identity overrides). The flag was left disabled.` };

  if (waive) {
    prove(file, { case: id, kind: 'health', waive, ts });
    return { outcome: 'CONTAINED_HEALTH_WAIVED', exit: 0, reason: `flag proof verified; health proof waived (${waive})` };
  }
  const hArgv = words(health);
  let ok = false;
  for (let i = 0; i <= retries && !ok; i++) { const r = run(hArgv); ok = r.ran && r.status === 0; if (!ok && i < retries) sleep(intervalMs); }
  const hp = prove(file, { case: id, kind: 'health', expect: 'pass', argv: hArgv, ts, run }); // the authoritative, recorded run
  if (hp.data.verified) return { outcome: 'CONTAINED_AND_HEALTHY', exit: 0, reason: 'flag is off for the affected identity and the health check passes' };

  // The flag is off and the app is still unhealthy: this flag was not the cause. Do not leave an unrelated change in production.
  const restored = recordRollback(file, { case: id, argvs: [rollbackArgv], reason: `${flag} was not the cause: the app is still unhealthy with it disabled`, run, ts });
  return restored
    ? { outcome: 'REFUTED_RESTORED', exit: 4, reason: `${flag} restored to its original state. Contain the next suspect.` }
    : { outcome: 'ROLLBACK_FAILED', exit: 5, reason: `RESTORE ${flag} BY HAND NOW: ${rollbackHuman}` };
}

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
export async function investigate(file, { case: id, incidentAt, flags, root = '.', windowHours = 48, top = 3, ts, run = defaultRun }) {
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
  const a = run([fs, 'api', 'api/v1/audit/', '--json']);
  if (!a.ran || a.status !== 0) throw new Error(`audit log request failed (exit ${a.status ?? 'did not run'}): ${String(a.out).slice(0, 300)}`);
  const audit = tryJson(a.stdout ?? a.out);
  if (!audit) throw new Error('audit log response was not JSON');
  const { rank } = await import('./suspects.mjs');
  const result = rank({ audit, incidentAt, flags: names, refs: countRefs(root, names), windowHours, top });
  if (!result.suspects.length) throw new Error(`no audit-log change touching ${names.length} known flags in the ${windowHours}h before the incident (only the first page of the audit log is read; pass a larger --window-hours or check the environment)`);
  addEntry(file, { case: id, phase: 'SUSPECT', ts, note: `ranked ${result.suspects.length} suspects; top is ${result.suspects[0].flag}`, cmd: 'flagsmith api api/v1/audit/ | suspects', data: { suspects: result.suspects } });
  return result;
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
  await main();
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
      const r = await investigate(file, { case: a.case, incidentAt: a['incident-at'], flags: a.flags ? a.flags.split(',').filter(Boolean) : undefined, root: a.root, windowHours: a['window-hours'] ? Number(a['window-hours']) : 48, top: a.top ? Number(a.top) : 3, ts: a.ts });
      console.log(JSON.stringify({ ok: true, suspects: r.suspects.map((x) => ({ flag: x.flag, share: x.share, reasons: x.reasons })) }));
    } else if (cmd === 'contain') {
      const r = contain(file, { case: a.case, flag: a.flag, identity: a.identity, health: a.health, waive: a['waive-health'], segment: a.segment, rollbackCmd: a['rollback-cmd'], retries: a.retries === undefined ? 3 : Number(a.retries), intervalMs: a['interval-ms'] === undefined ? 2000 : Number(a['interval-ms']), ts: a.ts });
      console.log(JSON.stringify({ ok: r.exit === 0, outcome: r.outcome, reason: r.reason }));
      process.exit(r.exit);
    } else if (cmd === 'status') {
      console.log(JSON.stringify(status(file, a.case)));
    } else if (cmd === 'checkpoint') {
      const c = checkpoint(file, cpFile, { key: process.env.BLACKBOX_SIGNING_KEY });
      console.log(JSON.stringify({ ok: true, seq: c.seq, head: c.head.slice(0, 12), git: c.git?.slice(0, 10) ?? null, signed: !!c.sig }));
    } else if (cmd === 'verify') {
      const entries = load(file);
      const v = verifyChain(entries);
      let out = v;
      if (v.ok && existsSync(cpFile)) {
        const cps = readFileSync(cpFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
        const c = verifyCheckpoints(entries, cps, process.env.BLACKBOX_SIGNING_KEY);
        out = { ...v, ...c, ok: v.ok && c.ok };
      }
      console.log(JSON.stringify(out));
      process.exit(out.ok ? 0 : 1);
    } else if (cmd === 'report') {
      process.stdout.write(report(file, a.case));
    } else if (cmd === 'export') {
      console.log(JSON.stringify(exportCase(file, cpFile, a.case, a.dir)));
    } else {
      console.error('usage: blackbox.mjs open|investigate|contain|log|prove|status|checkpoint|verify|report|export (see header)');
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ error: e.message }));
    process.exit(1);
  }
}
