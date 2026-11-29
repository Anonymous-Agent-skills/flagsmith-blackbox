// Engine 02, evaluation side: the official SDK endpoints, read only. Core API, Edge API and Edge Proxy are different systems and are never
// treated as one another: each target says what it is, what it can do, and how old its data may be. Documented at docs.flagsmith.com/performance.
import { GatewayError } from './gateway.mjs';

export const TARGETS = {
  CORE: { path: 'api/v1', document: true, persists_identities: true, freshness: 'server cache (seconds)', unsupported: [] },
  EDGE_API: { path: 'api/v1', document: true, persists_identities: true, freshness: 'asynchronous replication; no figure is documented', unsupported: ['trait increment/decrement', 'bulk traits', 'management operations'] },
  EDGE_PROXY: { path: 'api/v1', document: true, persists_identities: false, freshness: 'polls the API (api_poll_frequency_seconds, default 10); serves the last document when the API fails', unsupported: ['persisting identities or traits', 'stored traits: send all of them every time', 'management operations'] },
};
const code = (status) => (status === 401 ? 'AUTHENTICATION_ERROR' : status === 403 ? 'AUTHORIZATION_ERROR' : status === 404 ? 'RESOURCE_NOT_FOUND' : status === 429 ? 'RATE_LIMITED' : status >= 500 ? 'NETWORK_ERROR' : 'VALIDATION_ERROR');
const flag = (f) => { if (typeof f?.feature?.name !== 'string' || typeof f.enabled !== 'boolean' || !('feature_state_value' in f)) throw new GatewayError('MALFORMED_RESPONSE', 'a flag has no name, enabled or value'); return [f.feature.name, { enabled: f.enabled, value: f.feature_state_value ?? null }]; };

export class SdkReader {
  constructor({ target, base, key, timeoutMs = 5000, fetchImpl = fetch }) {
    if (!Object.hasOwn(TARGETS, target)) throw new Error(`target must be one of ${Object.keys(TARGETS).join(', ')}`); if (!/^https?:\/\//.test(base ?? '')) throw new Error('base must be http(s)');
    Object.assign(this, { target, base: base.replace(/\/+$/, ''), timeoutMs, fetchImpl, caps: TARGETS[target] }); Object.defineProperty(this, 'key', { value: key, enumerable: false }); // never printed
  }
  describe() { return { adapter: 'OFFICIAL_SDK_API', target: this.target, host: new URL(this.base).host, freshness: this.caps.freshness, unsupported: this.caps.unsupported }; }
  async #get(path, init = {}) {
    let r; try { r = await this.fetchImpl(`${this.base}/${path}`, { redirect: 'error', signal: AbortSignal.timeout(this.timeoutMs), ...init, headers: { 'content-type': 'application/json', 'x-environment-key': this.key ?? '' } }); } catch (e) { throw new GatewayError(/Timeout|Abort/.test(e.name) ? 'TIMEOUT' : 'NETWORK_ERROR', `${this.target} unreachable: ${e.name}`); }
    if (!r.ok) throw new GatewayError(code(r.status), `${this.target} answered ${r.status}`);
    try { return await r.json(); } catch { throw new GatewayError('MALFORMED_RESPONSE', `${this.target} did not answer JSON`); }
  }
  async flags() { const j = await this.#get(`${this.caps.path}/flags/`); if (!Array.isArray(j)) throw new GatewayError('MALFORMED_RESPONSE', 'flags is not a list'); return Object.fromEntries(j.map(flag)); }
  async identify(identifier, traits = {}, { transient = true } = {}) {
    if (!identifier) throw new GatewayError('VALIDATION_ERROR', 'identifier is empty'); if (!transient && !this.caps.persists_identities) throw new GatewayError('VALIDATION_ERROR', `UNSUPPORTED_BY_${this.target}: persisting identities`);
    const j = await this.#get(`${this.caps.path}/identities/`, { method: 'POST', body: JSON.stringify({ identifier, transient, traits: Object.entries(traits).map(([trait_key, trait_value]) => ({ trait_key, trait_value })) }) });
    if (!Array.isArray(j?.flags)) throw new GatewayError('MALFORMED_RESPONSE', 'identity response has no flags'); return Object.fromEntries(j.flags.map(flag));
  }
  async document() { if (!/^ser\./.test(this.key ?? '')) throw new GatewayError('AUTHORIZATION_ERROR', 'the environment document needs a server-side key'); const j = await this.#get(`${this.caps.path}/environment-document/`); if (!Array.isArray(j?.feature_states)) throw new GatewayError('MALFORMED_RESPONSE', 'environment document has no feature_states'); return j; }
  async health() { if (this.target !== 'EDGE_PROXY') throw new GatewayError('VALIDATION_ERROR', `UNSUPPORTED_BY_${this.target}: proxy health`); try { const r = await this.fetchImpl(`${this.base}/proxy/health/readiness`, { signal: AbortSignal.timeout(this.timeoutMs) }); return { ready: r.ok, status: r.status }; } catch (e) { return { ready: false, status: null, reason: e.name }; } }
  write() { throw new GatewayError('AUTHORIZATION_ERROR', 'the SDK adapter is read only; changes go through the approved executor'); }
}
