import test from 'node:test';
import assert from 'node:assert/strict';
import { rank } from '../skills/flagsmith-blackbox/scripts/suspects.mjs';

const at = (m) => `2026-11-29T${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}:00Z`;
const e = (m, log, type = 'FEATURE_STATE', by = 'dev@x.io') => ({ created_date: at(m), log, related_object_type: type, author: { email: by } });
const INCIDENT = at(14 * 60 + 2);
const flags = ['new_pricing', 'dark_mode', 'checkout_v2'];

test('the change minutes before the incident outranks an older one', () => {
  const audit = [e(14 * 60 - 4, 'Flag state / Remote Config value updated for feature: new_pricing'), e(8 * 60, 'Flag state updated for feature: dark_mode')];
  const r = rank({ audit, incidentAt: INCIDENT, flags });
  assert.equal(r.suspects[0].flag, 'new_pricing');
  assert.equal(r.suspects[0].minutesBefore, 6);
  assert.ok(r.suspects[0].share > 0.75 && r.suspects[0].share < 0.85, String(r.suspects[0].share));
});

test('changes after the incident are remediation, not cause', () => {
  const audit = [e(14 * 60 + 10, 'Flag state updated for feature: dark_mode'), e(13 * 60, 'Flag state updated for feature: checkout_v2')];
  const r = rank({ audit, incidentAt: INCIDENT, flags });
  assert.deepEqual(r.suspects.map((s) => s.flag), ['checkout_v2']);
  assert.equal(r.ignoredAfterIncident, 1);
});

test('flag names match whole words only', () => {
  const audit = [e(14 * 60, 'Flag state updated for feature: checkout_v2_legacy')];
  assert.equal(rank({ audit, incidentAt: INCIDENT, flags }).suspects.length, 0);
});

test('accepts the {results: []} envelope and respects the window', () => {
  const audit = { results: [e(60, 'updated feature: new_pricing')] };
  assert.equal(rank({ audit, incidentAt: INCIDENT, flags, windowHours: 6 }).suspects.length, 0);
  assert.equal(rank({ audit, incidentAt: INCIDENT, flags, windowHours: 48 }).suspects.length, 1);
});

test('more code references raise the blast-surface bonus', () => {
  const audit = [e(14 * 60, 'updated feature: new_pricing'), e(14 * 60, 'updated feature: checkout_v2')];
  const r = rank({ audit, incidentAt: INCIDENT, flags, refs: { checkout_v2: 30, new_pricing: 1 } });
  assert.equal(r.suspects[0].flag, 'checkout_v2');
});

test('bad incident timestamp is rejected', () => {
  assert.throws(() => rank({ audit: [], incidentAt: 'nope', flags }), /ISO/);
});

test('each suspect carries human-readable reasons, including a brand-new flag', () => {
  const audit = [e(13 * 60 + 20, 'New Flag / Remote Config created: new_pricing', 'FEATURE'), e(13 * 60 + 56, 'Flag state updated for feature: new_pricing')];
  const r = rank({ audit, incidentAt: INCIDENT, flags, refs: { new_pricing: 9 } });
  const why = r.suspects[0].reasons.join(' | ');
  assert.match(why, /6 min before the incident by dev@x.io/);
  assert.match(why, /brand new/);
  assert.match(why, /referenced by 9 files/);
});
