// Synthetic traffic for a Flagsmith experiment, using the Node server SDK.
// The identities and their conversion odds are SIMULATED so results appear in minutes;
// the exposures and events themselves go to real Flagsmith.
//
//   FLAGSMITH_ENVIRONMENT_KEY=... node demo/simulate.mjs
//   env: FLAG=checkout_cta EVENT=purchase USERS=600 SIM_VALUE=99.5 SIM_RATES=control=0.10,urgency=0.14
//        variations come from Flagsmith; any without a rate in SIM_RATES uses SIM_BASE_RATE (0.10)
//        FLAGSMITH_API_URL / FLAGSMITH_EVENTS_URL for a local instance.
import { Flagsmith } from '@flagsmith/nodejs';

const key = process.env.FLAGSMITH_ENVIRONMENT_KEY;
if (!key) { console.error('Set FLAGSMITH_ENVIRONMENT_KEY (never commit it).'); process.exit(1); }

const flag = process.env.FLAG || 'checkout_cta';
const event = process.env.EVENT || 'purchase';
const number = (name, d, max) => { const v = Number(process.env[name] ?? d); if (!Number.isFinite(v) || v < 0 || v > max) { console.error(`${name} must be a number from 0 to ${max}`); process.exit(1); } return v; };
const base = number('SIM_BASE_RATE', 0.1, 1); const value = number('SIM_VALUE', 99.5, 1e9);
const rates = new Map((process.env.SIM_RATES ?? '').split(',').filter(Boolean).map((p) => p.split('=')).map(([k, v]) => [k, Number(v)]));
for (const [k, v] of rates) if (!(v >= 0 && v <= 1)) { console.error(`SIM_RATES: ${k} must be from 0 to 1`); process.exit(1); }

const flagsmith = new Flagsmith({
  environmentKey: key,
  enableEvents: true,
  ...(process.env.FLAGSMITH_API_URL && { apiUrl: process.env.FLAGSMITH_API_URL }),
  ...(process.env.FLAGSMITH_EVENTS_URL && { eventProcessorConfig: { eventsApiUrl: process.env.FLAGSMITH_EVENTS_URL } }),
});

const users = number('USERS', 600, 1e6);
const seen = {}; let sent = 0;
try {
for (let i = 0; i < users; i++) {
  const id = `sim_${Date.now()}_${i}`;               // unique identity per simulated user
  const f = await flagsmith.getExperimentFlag(flag, id); // records the exposure
  const v = String(f.value ?? 'control');
  seen[v] = seen[v] || { n: 0, c: 0 };
  seen[v].n++; sent++;
  if (Math.random() < (rates.get(v) ?? base)) {
    flagsmith.trackEvent(event, { identifier: id, value });
    seen[v].c++;
  }
}
await flagsmith.close(); // flush buffered events before exit
} catch (e) {
  console.error(JSON.stringify({ error: `stopped after ${sent} of ${users} users: ${e.message}` }));
  process.exit(1);
}
console.log(JSON.stringify({ sentExposures: sent, byVariation: seen }));
