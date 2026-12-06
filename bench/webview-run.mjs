/*
 * Runs the WebGPU bench inside the app's Android WebView through the
 * DevTools protocol, so the measurement uses the real Capacitor WebView.
 *
 * Prerequisites (debug build, webContentsDebuggingEnabled):
 *   adb forward tcp:9333 localabstract:webview_devtools_remote_<pid>
 * Usage:
 *   node bench/webview-run.mjs [durationMs] [devtoolsPort]
 */
import { appendFileSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const durationMs = Number(process.argv[2] ?? 300000);
const port = Number(process.argv[3] ?? 9333);
const POLL_MS = 5000;

function bundle() {
  const lib = readFileSync(join(here, 'webgpu', 'sha256-wgsl.js'), 'utf8').replace(/^export /gm, '');
  const bench = readFileSync(join(here, 'webgpu', 'bench.js'), 'utf8').replace(/^import .*$/m, '');
  return `(() => { globalThis.__pqsbBenchMs = ${durationMs};\n${lib}\n${bench}\n})(); 'started'`;
}

async function pageSocketUrl() {
  const res = await fetch(`http://127.0.0.1:${port}/json`);
  const pages = (await res.json()).filter((p) => p.type === 'page');
  if (pages.length === 0) {
    throw new Error('no debuggable page');
  }
  return pages[0].webSocketDebuggerUrl;
}

function connect(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    let nextId = 1;
    const pending = new Map();
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    };
    ws.onerror = reject;
    ws.onopen = () =>
      resolve({
        evaluate(expression) {
          const id = nextId++;
          ws.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression, returnByValue: true, awaitPromise: true } }));
          return new Promise((done) => pending.set(id, (m) => done(m.result?.result?.value ?? m.result?.exceptionDetails ?? m.error)));
        },
        close() {
          ws.close();
        },
      });
  });
}

const cdp = await connect(await pageSocketUrl());
console.log('page gpu:', await cdp.evaluate('JSON.stringify({ gpu: !!navigator.gpu, ua: navigator.userAgent, href: location.href })'));
console.log(await cdp.evaluate(bundle()));
const deadline = Date.now() + durationMs + 120000;
let report = null;
while (Date.now() < deadline) {
  await new Promise((r) => setTimeout(r, POLL_MS));
  const raw = await cdp.evaluate('JSON.stringify(globalThis.__pqsbReport ?? null)');
  report = raw ? JSON.parse(raw) : null;
  if (report?.done) {
    break;
  }
  const w = report?.liveWindows ?? [];
  process.stdout.write(`\rwaiting... ${w.length ? JSON.stringify(w[w.length - 1]) : ''}   `);
}
cdp.close();
report = { ...report, runner: 'webview-cdp' };
appendFileSync(join(here, 'results.jsonl'), `${JSON.stringify(report)}\n`);
console.log(`\n${JSON.stringify(report, null, 1)}`);
