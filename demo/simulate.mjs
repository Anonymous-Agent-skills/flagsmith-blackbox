// Synthetic traffic for a Flagsmith experiment, using the Node server SDK.
// The identities and their conversion odds are SIMULATED so results appear in minutes;
// the exposures and events themselves go to real Flagsmith.
//
//   FLAGSMITH_ENVIRONMENT_KEY=... node demo/simulate.mjs
//   env: FLAG=checkout_cta EVENT=purchase USERS=600 SIM_RATES=control=0.10,urgency=0.14
//        FLAGSMITH_API_URL / FLAGSMITH_EVENTS_URL for a local instance.
import { Flagsmith } from '@flagsmith/nodejs';

const key = process.env.FLAGSMITH_ENVIRONMENT_KEY;
if (!key) { console.error('Set FLAGSMITH_ENVIRONMENT_KEY (never commit it).'); process.exit(1); }

const flag = process.env.FLAG || 'checkout_cta';
const event = process.env.EVENT || 'purchase';
const users = Number(process.env.USERS || 600);
const rates = Object.fromEntries((process.env.SIM_RATES || 'control=0.10,urgency=0.14')
  .split(',').map((p) => p.split('=')).map(([k, v]) => [k, Number(v)]));

const flagsmith = new Flagsmith({
  environmentKey: key,
  enableEvents: true,
  ...(process.env.FLAGSMITH_API_URL && { apiUrl: process.env.FLAGSMITH_API_URL }),
  ...(process.env.FLAGSMITH_EVENTS_URL && { eventProcessorConfig: { eventsApiUrl: process.env.FLAGSMITH_EVENTS_URL } }),
});

const seen = {};
for (let i = 0; i < users; i++) {
  const id = `sim_${Date.now()}_${i}`;               // unique identity per simulated user
  const f = await flagsmith.getExperimentFlag(flag, id); // records the exposure
  const v = String(f.value ?? 'control');
  seen[v] = seen[v] || { n: 0, c: 0 };
  seen[v].n++;
  if (Math.random() < (rates[v] ?? rates.control ?? 0.1)) {
    flagsmith.trackEvent(event, { identifier: id, value: 99.5 });
    seen[v].c++;
  }
}
await flagsmith.close(); // flush buffered events before exit
console.log(JSON.stringify({ sentExposures: users, byVariation: seen }));
