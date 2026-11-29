import test from 'node:test';
import assert from 'node:assert/strict';
import { verdict, planSampleSize, guard } from '../skills/flagsmith-prove-it/scripts/verdict.mjs';

test('plan: 10% baseline, +2pt MDE needs roughly 3.8k per arm', () => {
  const n = planSampleSize({ baseline: 0.1, mde: 0.02 });
  assert.ok(n > 3500 && n < 4100, String(n));
});

test('clear winner ships the variant', () => {
  const v = verdict({ controlN: 2000, controlC: 200, variantN: 2000, variantC: 280, minN: 1000 });
  assert.equal(v.verdict, 'SHIP_VARIANT');
  assert.ok(v.p < 0.001);
});

test('clear loser keeps control', () => {
  const v = verdict({ controlN: 2000, controlC: 280, variantN: 2000, variantC: 200, minN: 1000 });
  assert.equal(v.verdict, 'KEEP_CONTROL');
});

test('noise is inconclusive', () => {
  const v = verdict({ controlN: 2000, controlC: 200, variantN: 2000, variantC: 203, minN: 1000 });
  assert.equal(v.verdict, 'INCONCLUSIVE');
});

test('lopsided traffic is flagged invalid even if the variant looks great', () => {
  const v = verdict({ controlN: 3000, controlC: 300, variantN: 1000, variantC: 200, split: 0.5, minN: 500 });
  assert.equal(v.verdict, 'INVALID');
});

test('below the pre-declared sample size: keep running, never ship', () => {
  const v = verdict({ controlN: 50, controlC: 5, variantN: 52, variantC: 20, minN: 1000 });
  assert.equal(v.verdict, 'KEEP_RUNNING');
});

test('rejects impossible input', () => {
  assert.throws(() => verdict({ controlN: 10, controlC: 11, variantN: 10, variantC: 1 }));
});

test('guard: a fix that fails more than control triggers RESTORE', () => {
  assert.equal(guard({ controlN: 400, controlF: 4, variantN: 400, variantF: 19 }).action, 'RESTORE');
});

test('guard: comparable failure rates continue; small samples never restore', () => {
  assert.equal(guard({ controlN: 400, controlF: 4, variantN: 400, variantF: 5 }).action, 'CONTINUE');
  assert.equal(guard({ controlN: 20, controlF: 0, variantN: 20, variantF: 9 }).action, 'CONTINUE');
});
