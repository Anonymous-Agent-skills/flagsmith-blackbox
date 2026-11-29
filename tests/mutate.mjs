// Mutation check: weakens one guard at a time in a throwaway COPY and expects the tests to fail. node tests/mutate.mjs
import { cpSync, existsSync, mkdtempSync, symlinkSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url)); const E = 'skills/flagsmith-blackbox/scripts/engine/'; const B = 'skills/flagsmith-blackbox/scripts/blackbox.mjs';
const MUTANTS = [
  ['approval enforcement', `${E}change.mjs`, "if (!t) return 'no approval';", "return null;"],
  ['self-approval', `${E}change.mjs`, 'if (interactive !== true)', 'if (false)'],
  ['approval replay', `${E}change.mjs`, 'if (existsSync(nonceFile))', 'if (false)'],
  ['rollback conflict check', `${E}change.mjs`, 'if (cur !== plan.after_feature_hash)', 'if (false)'],
  ['rollback verification', `${E}change.mjs`, "done(h() === plan.before_feature_hash ? ", 'done(true ? '],
  ['rehearsal cleanup', `${E}change.mjs`, 'adapter.remove(name); }', '}'],
  ['identity verification', `${E}change.mjs`, "affected.every((w) => match(adapter.evaluate(plan.environment, plan.resource, w))) ? 'PASS'", "true ? 'PASS'"],
  ['cohort verification', `${E}change.mjs`, "canon(adapter.evaluate(plan.environment, c.feature, c.who)) === canon(c.result)) ? 'PASS'", "true) ? 'PASS'"],
  ['attempt safety', `${E}change.mjs`, 'const open = Object.entries(s.attempts).find', 'const open = [].find'],
  ['one change in flight', `${E}change.mjs`, 'if (busy) throw', 'if (false) throw'],
  ['set containment is all or nothing', B, "return undo('REFUTED_RESTORED', 4, 'the app is still unhealthy with the whole set disabled');", "return { outcome: 'REFUTED_RESTORED', exit: 4 };"],
  ['certificate replay', `${E}multiverse.mjs`, 'const wrong = rows.filter((r) => r.got !== r.expect);', 'const wrong = [];'],
  ['certificate integrity', `${E}multiverse.mjs`, "cert.schema === 'CausalCertificate/1' && sha(canon(body)) === sha256", 'true'],
  ['flaky oracle', `${E}multiverse.mjs`, "if (i && v !== first) return 'UNKNOWN';", ''],
  ['restore after a crash mid-containment', B, "  } catch (e) { return salvage(rollback, e, rollbackHuman); }", '  } catch (e) { throw e; }'],
  ['plan bound to its case', `${E}workflow.mjs`, 'if (plan.case !== null && plan.case !== id) throw', 'if (false) throw'],
  ['secret redaction', B, 'SECRETS.reduce((x, [re, to]) => x.replace(re, to), String(t))', 'String(t)'],
  ['verified-prefix cache', B, 'if (hit && hit.buf.equals(buf)) return hit.entries;', 'if (hit) return hit.entries;'],
  ['consent is never assumed', B, "const consent = (yes) => (yes ? ['--yes'] : []);", "const consent = (yes) => ['--yes'];"],
  ['approver signature', `${E}change.mjs`, "t.kind === 'ED25519' && signedBy(approvers, t.approver, tokenBody(plan, t.approver, t.at), t.sig) ? null", "true ? null"],
  ['contain consent signature', B, 'if (!signedBy(approvers, c.approver, consentBody(c), c.sig)) continue;', ''],
  ['consent used once', B, "{ flag: 'wx' }); } catch { continue; } // one use", "{}); } catch { continue; } // one use"],
  ['full configuration read-back', B, '(config ? configOf(s, config)?.hash : stateHash(s)) === hash', '(config ? hash : stateHash(s)) === hash'],
  ['empty audit log is not proof', `${E}gateway.mjs`, 'if (since && !truncated && oldest0 > Date.parse(since))', 'if (false)'],
  ['another machine lock lease', B, 'if (host !== undefined && host !== hostId()) return', 'if (false) return'],
  ['nested rule semantics', `${E}model.mjs`, "type === 'NONE' ? not3(any3(xs))", "type === 'NONE' ? all3(xs)"],
  ['cohort bound to the plan', 'skills/flagsmith-blackbox/scripts/commands.mjs', '!== plan.verification_plan.cohort_sha256)', '=== null)'],
  ['health bound to the plan', 'skills/flagsmith-blackbox/scripts/commands.mjs', 'if (given !== undefined && given !== vp.health) throw', 'if (false) throw'],
  ['bucketing key', `${E}model.mjs`, 'return k === undefined ? undefined : `${k}_${identifier}`;', 'return `${m.environment.id}_${identifier}`;'],
  ['unfinished containment stays visible', B, "e.data.kind === 'health' && (e.data.verified || e.data.waived)", "e.data.verified"],
  ['no attempt on top of an unfinished one', B, 'if (j === undefined || stateHash(j) !== stateHash(s.data.state)) throw', 'if (false) throw'],
  ['trace gate', `${E}model.mjs`, "mutation_allowed: res === 'TRACE_MATCHES_OBSERVED_RESULT'", 'mutation_allowed: true'],
  ['snapshot completeness', `${E}model.mjs`, "complete: Object.values(fields).every((x) => x === 'COVERED')", 'complete: true'],
  ['policy unknowns', `${E}core.mjs`, 'c[k] !== true', 'c[k] === false'],
  ['sanity check', B, 'if (!s.ran || s.status !== 0) throw', 'if (false) throw'],
  ['structured evaluation proof', B, "verified = verified && ['OFF', 'NOT_SERVED'].includes(evaluation);", ''],
  ['locking', B, 'mkdirSync(lock); writeFileSync(owner, me); break;', 'break;'],
  ['live lock owner', B, 'process.kill(pid, 0); return deep && startedAfter(pid, statSync(lock).mtimeMs);', 'return true;'],
  ['checkpoint checking', B, 'if (!e || e.hash !== cp.head)', 'if (false)'],
  ['checkpoint public signature', B, "if (!edVerify(null, Buffer.from(cpBody(cp))", "if (false && !edVerify(null, Buffer.from(cpBody(cp))"],
  ['rollback read-back', B, 'ok = ok && s !== undefined && (config ? configOf(s, config)?.hash : stateHash(s)) === hash;', 'ok = ok;'],
];
// node tests/mutate.mjs [part of a name] runs only the matching guards.
const PICKED = MUTANTS.filter(([n]) => !process.argv[2] || n.includes(process.argv[2]));
let survived = 0; const dir = mkdtempSync(join(tmpdir(), 'mut ')); const env = { ...process.env }; delete env.NODE_TEST_CONTEXT;
cpSync(ROOT, dir, { recursive: true, filter: (s) => !/[\\/]node_modules([\\/]|$)/.test(s) });
if (existsSync(join(ROOT, 'node_modules'))) symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'), 'junction'); // without it the differential test would silently skip
// One file at a time, quickest first, stopping at the first failure.
const suites = readdirSync(join(dir, 'tests')).filter((f) => f.endsWith('.test.js')).map((f) => `tests/${f}`).sort((a, b) => Number(a.includes('integration')) - Number(b.includes('integration')));
const run = () => { for (const f of suites) { const r = spawnSync(process.execPath, ['--test', '--test-timeout=120000', f], { cwd: dir, env, encoding: 'utf8' }); run.out = r.stdout; if (r.status !== 0) return r.status; } return 0; };
try {
  const b = run(); if (b !== 0) { console.log('BASELINE_FAILS', run.out.slice(-3000)); process.exitCode = 2; } else for (const [name, f, from, to] of PICKED) {
    const p = join(dir, f); const src = readFileSync(p, 'utf8'); if (src.split(from).length !== 2) { console.log(`NOT_APPLICABLE ${name}`); survived++; continue; }
    writeFileSync(p, src.replace(from, () => to)); const killed = run() !== 0; writeFileSync(p, src); console.log(`${killed ? 'KILLED  ' : 'SURVIVED'} ${name}`); if (!killed) survived++;
  }
  if (!process.exitCode) { console.log(`${PICKED.length - survived}/${PICKED.length} killed`); process.exitCode = survived ? 1 : 0; }
} finally { rmSync(dir, { recursive: true, force: true }); }
