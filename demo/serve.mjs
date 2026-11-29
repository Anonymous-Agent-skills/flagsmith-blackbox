// Tiny static server for the demo page. No dependencies.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('.', import.meta.url));
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
const port = Number(process.env.PORT || 5173);

// Without demo/config.js the page is configured from the environment, read on every request.
function fromEnvironment(e = process.env) {
  if (!e.FLAGSMITH_CLIENT_ENVIRONMENT_KEY) return null;
  if (/^ser\./.test(e.FLAGSMITH_CLIENT_ENVIRONMENT_KEY)) { console.error('refusing to send a server-side key to the browser'); return null; }
  let copy; try { copy = e.DEMO_COPY ? JSON.parse(e.DEMO_COPY) : undefined; } catch { console.error('DEMO_COPY is not valid JSON; ignored'); }
  return { environmentID: e.FLAGSMITH_CLIENT_ENVIRONMENT_KEY, flag: e.FLAG, event: e.EVENT, api: e.FLAGSMITH_API_URL, eventsApiUrl: e.FLAGSMITH_EVENTS_URL, product: e.DEMO_PRODUCT, description: e.DEMO_DESCRIPTION, price: e.DEMO_PRICE ? Number(e.DEMO_PRICE) : undefined, currency: e.DEMO_CURRENCY, copy, sdkUrl: e.FLAGSMITH_SDK_URL };
}

http.createServer(async (req, res) => {
  let path;
  try { path = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch { res.writeHead(400).end('bad request'); return; }
  if (!['GET', 'HEAD'].includes(req.method)) { res.writeHead(405, { allow: 'GET, HEAD' }).end(); return; }
  const file = resolve(join(root, path === '/' ? 'index.html' : path));
  if (!file.startsWith(resolve(root) + sep) || path.includes('\0')) { res.writeHead(404).end('not found'); return; }
  const send = (body) => res.writeHead(200, { 'content-type': types[extname(file)] || 'application/octet-stream', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }).end(req.method === 'HEAD' ? undefined : body);
  try { send(await readFile(file)); } catch {
    const env = fromEnvironment();
    if (path === '/config.js') send(`export default ${JSON.stringify(env)};\n`);
    else res.writeHead(404).end('not found');
  }
}).on('error', (e) => { console.error(e.code === 'EADDRINUSE' ? `port ${port} is in use; set PORT` : e.message); process.exit(1); }).listen(port, process.env.HOST ?? '127.0.0.1', () => console.log(`demo on http://127.0.0.1:${port}`));
