// TEST DOUBLE for a person at a terminal: enrols a throw-away key in a throw-away workspace and approves plans with it. Never use outside
// tests, demos and the benchmark. It exercises the real signature path (Ed25519 over the exact plan), only the human is missing.
import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { loadApprovers } from '../../skills/flagsmith-blackbox/scripts/blackbox.mjs';
import * as C from '../../skills/flagsmith-blackbox/scripts/engine/change.mjs';
import { recordApproval } from '../../skills/flagsmith-blackbox/scripts/engine/workflow.mjs';

const NAME = 'TEST_APPROVER';
export function enrollTest(base) {
  const kf = join(base, 'test-approver.pem'); mkdirSync(base, { recursive: true });
  if (!existsSync(kf)) { const k = generateKeyPairSync('ed25519'); writeFileSync(kf, k.privateKey.export({ type: 'pkcs8', format: 'pem' })); writeFileSync(join(base, 'approvers.json'), JSON.stringify({ approvers: [{ name: NAME, public_key: k.publicKey.export({ type: 'spki', format: 'pem' }) }] })); }
  return (body) => sign(null, Buffer.from(body), createPrivateKey(readFileSync(kf))).toString('base64');
}
export function approveTest(ledger, planId, over = {}) {
  const base = dirname(ledger); const signer = enrollTest(base); const plans = join(base, 'plans'); const { plan } = C.loadPlan(plans, planId);
  const r = C.approve(plan, { approver: NAME, interactive: true, answers: { environment: plan.environment, operation: plan.operation, hash: plan.plan_hash.slice(0, 12) }, signer, approvers: loadApprovers(base), ...over });
  if (r.granted) C.savePlan(plans, plan, r.token); recordApproval({ ledger, plan, result: r, approver: NAME }); return r;
}
// `run()` is one contain (or recover) call returning { j, ... }. If it only needs an approval, the stand-in gives it and the same call is made again.
export function withApproval(ledger, run) { enrollTest(dirname(ledger)); const first = run(); return first.j?.outcome === 'APPROVAL_REQUIRED' && approveTest(ledger, first.j.plan_id).granted ? { ...run(first.j.plan_id), first } : first; }
