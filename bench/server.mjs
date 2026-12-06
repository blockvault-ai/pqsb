/*
 * Minimal bench server: serves bench/webgpu and collects POST /result.
 * Usage: node bench/server.mjs [port] [resultsToWaitFor]
 * Exits after receiving the requested number of results.
 */
import { appendFileSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, 'webgpu');
const port = Number(process.argv[2] ?? 8787);
const wanted = Number(process.argv[3] ?? 1);
const types = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8' };
let received = 0;

function serveStatic(req, res) {
  const path = req.url.split('?')[0];
  const name = path === '/' ? 'index.html' : path.slice(1);
  if (!/^[a-z0-9-]+\.(html|js)$/.test(name)) {
    res.writeHead(404).end();
    return;
  }
  try {
    const body = readFileSync(join(root, name));
    res.writeHead(200, { 'content-type': types[name.split('.').pop()], 'cache-control': 'no-store' }).end(body);
  } catch {
    res.writeHead(404).end();
  }
}

function collectResult(req, res) {
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
  });
  req.on('end', () => {
    appendFileSync(join(here, 'results.jsonl'), `${body}\n`);
    console.log(body);
    res.writeHead(200).end('ok');
    received++;
    if (received >= wanted) {
      setTimeout(() => process.exit(0), 200);
    }
  });
}

createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/result') {
    collectResult(req, res);
    return;
  }
  serveStatic(req, res);
}).listen(port, '127.0.0.1', () => console.log(`bench server on http://127.0.0.1:${port}/`));
