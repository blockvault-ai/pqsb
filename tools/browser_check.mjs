/*
 * Runs ts/tests/browser.html in a browser reachable over the Chrome
 * DevTools protocol and prints its report. Used for the test phone:
 *
 *   adb reverse tcp:5199 tcp:5199                       # dev server on the phone
 *   adb forward tcp:9334 localabstract:chrome_devtools_remote
 *   node tools/browser_check.mjs 9334 "http://localhost:5199/pqsb-core/ts/tests/browser.html?level=80" 900
 *
 * Arguments: DevTools port, page URL, timeout in seconds, and optionally the
 * name of the page's report global (the bench page uses __pqsbReport).
 */
const [portText, url, timeoutText, reportName = '__pqsbBrowserTest'] = process.argv.slice(2);
const port = Number(portText);
const timeoutMs = Number(timeoutText ?? 300) * 1000;
const POLL_MS = 2000;
const FIND_TAB_ATTEMPTS = 8;

if (!port || !url) {
  process.stderr.write('usage: browser_check.mjs <devtools port> <url> [timeout seconds]\n');
  process.exit(2);
}

function delay(ms) {
  return new Promise((done) => {
    setTimeout(done, ms);
  });
}

/* One DevTools session on a page target: send a command, await its result. */
function openSession(webSocketUrl) {
  const socket = new WebSocket(webSocketUrl);
  const waiting = new Map();
  let nextId = 1;

  socket.addEventListener('message', (event) => {
    const message = JSON.parse(event.data);
    const entry = waiting.get(message.id);
    if (entry !== undefined) {
      waiting.delete(message.id);
      entry(message);
    }
  });

  function send(method, params = {}) {
    const id = nextId;
    nextId += 1;
    return new Promise((done) => {
      waiting.set(id, done);
      socket.send(JSON.stringify({ id, method, params }));
    });
  }

  const ready = new Promise((done, fail) => {
    socket.addEventListener('open', done);
    socket.addEventListener('error', () => fail(new Error('DevTools socket error')));
  });

  return { ready, send, close: () => socket.close() };
}

async function evaluate(session, expression) {
  const reply = await session.send('Runtime.evaluate', { expression, returnByValue: true });
  return reply.result?.result?.value;
}

/*
 * A new tab on the page URL (DevTools wants it unescaped after the `?`).
 * Chrome on Android refuses to create tabs this way; there, open the URL on
 * the phone first (adb shell am start -a android.intent.action.VIEW -d <url>
 * com.android.chrome) and the tab already showing it is reused.
 */
async function openTarget(base) {
  const created = await fetch(`${base}/json/new?${url}`, { method: 'PUT' });
  const text = await created.text();
  if (created.ok && text.startsWith('{')) {
    return { target: JSON.parse(text), created: true };
  }
  /* The phone needs a moment to open the tab after the intent. */
  const origin = new URL(url).origin;
  let sameOrigin;
  for (let attempt = 0; attempt < FIND_TAB_ATTEMPTS; attempt += 1) {
    const pages = (await (await fetch(`${base}/json`)).json()).filter((entry) => entry.type === 'page');
    const existing = pages.find((entry) => entry.url === url);
    if (existing !== undefined) {
      return { target: existing, created: false };
    }
    sameOrigin = pages.find((entry) => entry.url.startsWith(origin));
    await delay(POLL_MS);
  }
  /* A tab left on this dev server by an earlier run is navigated instead. */
  if (sameOrigin !== undefined) {
    return { target: sameOrigin, created: false };
  }
  throw new Error(`no tab could be created and none shows ${origin}`);
}

async function main() {
  const base = `http://localhost:${port}`;
  const { target, created } = await openTarget(base);
  const session = openSession(target.webSocketDebuggerUrl);
  await session.ready;
  if (!created) {
    await session.send('Page.navigate', { url: 'about:blank' });
    await session.send('Page.navigate', { url });
    await delay(POLL_MS);
  }

  const started = Date.now();
  let report = null;
  let lastTries = '';
  while (Date.now() - started < timeoutMs) {
    const text = await evaluate(session, `JSON.stringify(window.${reportName} ?? null)`);
    report = JSON.parse(text ?? 'null');
    if (report?.done) {
      break;
    }
    const tries = report?.progress?.tries ?? '';
    if (tries !== lastTries) {
      lastTries = tries;
      process.stderr.write(`  ${Math.round((Date.now() - started) / 1000)} s: ${tries} tries, ${((report.progress.ratePerSec ?? 0) / 1e6).toFixed(1)} M/s (${report.progress.backend})\n`);
    }
    await delay(POLL_MS);
  }
  session.close();
  if (created) {
    await fetch(`${base}/json/close/${target.id}`).catch(() => undefined);
  }

  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  process.exit(report?.done && report.ok ? 0 : 1);
}

main().catch((error) => {
  process.stderr.write(`${error.stack ?? error}\n`);
  process.exit(1);
});
