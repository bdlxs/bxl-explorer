// Sert les pages et relie le navigateur au backend et au pont, sans dépendance.
// node serveur.mjs PAGES [port=3392] [backend=3391] [pont=3390]
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const root = fs.realpathSync(process.argv[2]);
const [port, backend, pont] = [process.argv[3] ?? 3392, process.argv[4] ?? 3391, process.argv[5] ?? 3390].map(Number);
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.ico': 'image/x-icon',
  '.woff2': 'font/woff2', '.woff': 'font/woff', '.ttf': 'font/ttf', '.txt': 'text/plain; charset=utf-8', '.webmanifest': 'application/manifest+json',
  '.mp3': 'audio/mpeg', '.wasm': 'application/wasm' };
const SAFE = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'SAMEORIGIN',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'" };

// Seuls ces fichiers peuvent être servis ; lus une fois, compressés une fois.
const files = new Map();
for (const e of fs.readdirSync(root, { recursive: true, withFileTypes: true })) {
  const full = path.join(e.parentPath, e.name), type = TYPES[path.extname(e.name).toLowerCase()];
  if (e.isFile() && type) files.set('/' + path.relative(root, full), { full, type });
}

for (const asset of ['monitoring.html', 'monitoring.js']) {
  files.set('/' + asset, { full: fileURLToPath(new URL(asset, import.meta.url)), type: TYPES[path.extname(asset)] });
}

// Fichier agrégé uniquement. Le répertoire SQLite reste hors de la racine web.
function monitoring(req, res) {
  if (!process.env.BXL_MONITOR_FILE) return end(res, 503, 'Monitor disabled');
  fs.readFile(process.env.BXL_MONITOR_FILE, (err, body) => {
    if (err) return end(res, 503, 'Monitor unavailable');
    res.writeHead(200, { ...SAFE, 'Content-Type': TYPES['.json'], 'Cache-Control': 'no-store',
      'Content-Length': body.length });
    res.end(req.method === 'HEAD' ? undefined : body);
  });
}

function page(req, res, name) {
  const file = files.get(name) ?? (path.extname(name) ? null : files.get(name.startsWith('/fr/') ? '/fr/index.html' : '/index.html'));
  if (!file) return end(res, 404, 'Not found');
  file.body ??= fs.readFileSync(file.full);
  const zip = /text|json|svg|wasm|manifest/.test(file.type) && /\bgzip\b/.test(req.headers['accept-encoding'] ?? '');
  if (zip) file.gz ??= zlib.gzipSync(file.body);
  const body = zip ? file.gz : file.body, fixed = /\.[0-9a-f]{16}\.(js|css)$/.test(name);
  res.writeHead(200, { ...SAFE, 'Content-Type': file.type, 'Content-Length': body.length, Vary: 'Accept-Encoding',
    'Cache-Control': fixed ? 'public, max-age=31536000, immutable' : file.type.startsWith('text/html') ? 'no-cache' : 'public, max-age=3600',
    ...(zip && { 'Content-Encoding': 'gzip' }) });
  res.end(req.method === 'HEAD' ? undefined : body);
}

function end(res, status, text) {
  if (res.headersSent) return res.destroy();
  res.writeHead(status, { ...SAFE, 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
}

function relay(req, res, target, url) {
  const ask = http.request({ host: '127.0.0.1', port: target, path: url, method: req.method, timeout: 30000,
    headers: { ...req.headers, host: '127.0.0.1', connection: 'close' } }, answer => {
    res.writeHead(answer.statusCode, { ...answer.headers, connection: 'keep-alive', 'X-Content-Type-Options': 'nosniff' });
    answer.pipe(res);
    answer.on('error', () => res.destroy());
  });
  ask.on('timeout', () => ask.destroy());
  ask.on('error', () => end(res, 502, 'Unavailable'));
  res.on('close', () => ask.destroy());
  req.pipe(ask);
}

const server = http.createServer((req, res) => {
  let name;
  try { name = decodeURIComponent(req.url.split('?')[0]); } catch { return end(res, 400, 'Bad request'); }
  const read = req.method === 'GET' || req.method === 'HEAD';
  if (name.includes('..') || name.includes('//') || name.includes('\0')) return end(res, 400, 'Bad request');
  if (!name.startsWith('/api/')) {
    if (!read) return end(res, 405, 'Method not allowed');
    if (name === '/monitoring.json') return monitoring(req, res);
    if (name === '/fr') { res.writeHead(308, { Location: '/fr/', 'Content-Length': 0 }); return res.end(); }
    return page(req, res, name.endsWith('/') ? name + 'index.html' : name);
  }
  // Jamais les commandes internes du backend ni le RPC du pont
  if (/^\/api\/(v1\/)?internal/i.test(name) || !(read || (req.method === 'POST' && /^\/api\/(v1\/)?tx$/.test(name)))) return end(res, 403, 'Forbidden');
  if (Number(req.headers['content-length'] ?? 0) > 2_000_000 || req.headers['transfer-encoding']) return end(res, 413, 'Too large');
  if (name.startsWith('/api/v1/')) return relay(req, res, backend, req.url);
  if (/^\/api\/(blocks(\/\d+)?\/?|block\/[0-9a-f]{64})$/i.test(name)) return relay(req, res, backend, req.url.replace('/api/', '/api/v1/'));
  if (name === '/api/') return end(res, 404, 'Not found');
  relay(req, res, pont, req.url.slice(4));
});

server.on('upgrade', (req, socket, head) => {
  if (!/^(\/fr)?\/(api\/v1\/)?ws$/.test(req.url.split('?')[0])) return socket.destroy();
  const link = net.connect(backend, '127.0.0.1', () => {
    const lines = Object.entries(req.headers).filter(([k]) => k !== 'host').map(([k, v]) => `${k}: ${v}`);
    link.write(`GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n${lines.join('\r\n')}\r\n\r\n`);
    link.write(head); link.pipe(socket); socket.pipe(link);
  });
  for (const [a, b] of [[link, socket], [socket, link]]) { a.on('error', () => b.destroy()); a.on('close', () => b.destroy()); }
});
server.maxConnections = 500;
server.requestTimeout = 30000;
server.listen(port, '127.0.0.1', () => console.log(`Explorateur sur http://127.0.0.1:${port}, ${files.size} fichiers`));
