// Copy to demo/config.js (gitignored) and fill in. Client-side environment key only.
export default {
  environmentID: 'YOUR_CLIENT_SIDE_ENVIRONMENT_KEY',
  flag: 'checkout_cta',
  event: 'purchase',
  product: 'Trail Shoes',
  description: 'Lightweight, grippy.',
  price: 99.5,
  currency: 'USD',
  copy: { control: 'Checkout', urgency: 'Get yours before it sells out' }, // one label per variation
  // sdkUrl: 'https://cdn.jsdelivr.net/npm/@flagsmith/flagsmith@<version>/+esm',
  // Local instance:
  // api: 'http://localhost:8000/api/v1/',
  // eventsApiUrl: 'http://localhost:8000/api/',
};
