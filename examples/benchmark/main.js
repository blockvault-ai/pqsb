/*
 * Signs `spends` regtest spends of fresh vaults with the published package and
 * reports the search rate and the time per spend. Every spend is parsed with
 * bitcoinjs-lib and its txid compared. The report is also left in
 * window.__pqsbReport for tools/browser_check.mjs (phones over DevTools).
 */
import { createPqsbClient } from '@blockvault-ai/pqsb';
import { Transaction, payments } from 'bitcoinjs-lib';

const EXPECTED_LOG2_TRIES = { 64: 11.46, 72: 19.46, 80: 27.46, 88: 35.46 };

const params = new URLSearchParams(location.search);
const backend = params.get('backend') ?? 'gpu';
const level = Number(params.get('level') ?? '80');
const spends = Number(params.get('spends') ?? '5');
const workers = Number(params.get('workers') ?? String(navigator.hardwareConcurrency ?? 4));

const out = document.getElementById('log');
const report = { done: false, ok: false, backend, level, spends, workers, progress: null, runs: [] };
window.__pqsbReport = report;

function log(line) {
  out.textContent = out.textContent === 'running…' ? line : `${out.textContent}\n${line}`;
}

function random(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function spawn() {
  if (backend === 'cpu') {
    return new Worker(new URL('./cpu.worker.js', import.meta.url), { type: 'module' });
  }
  return new Worker(new URL('./gpu.worker.js', import.meta.url), { type: 'module' });
}

async function describeDevice() {
  const adapter = await navigator.gpu?.requestAdapter();
  const info = adapter?.info ?? {};
  return {
    userAgent: navigator.userAgent,
    cores: navigator.hardwareConcurrency,
    gpu: [info.vendor, info.architecture, info.description].filter(Boolean).join(' / ') || 'none',
  };
}

function fundingFor(scriptPubKey) {
  const funding = new Transaction();
  funding.version = 2;
  funding.addInput(random(32), 0);
  funding.addOutput(scriptPubKey, 100000n);
  return funding.toBuffer();
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

async function run() {
  report.device = await describeDevice();
  log(`device: ${report.device.gpu}, ${report.device.cores} cores`);
  const client = createPqsbClient(spawn, { cpuWorkers: workers });
  const outputs = [{ scriptPubKey: payments.p2wpkh({ hash: random(20) }).output, value: 98000n }];

  const warmupStarted = performance.now();
  const selftest = await client.selftest(outputs);
  report.warmupMs = Math.round(performance.now() - warmupStarted);
  report.gpuAvailable = selftest.gpu.available;
  log(`selftest ok=${selftest.ok}, gpu=${selftest.gpu.available}, warm-up ${report.warmupMs} ms`);

  for (let i = 0; i < spends; i += 1) {
    const vaultKey = random(32);
    const vault = await client.createVault({ vaultKey: vaultKey.slice(), level, network: 'regtest' });
    let peakRate = 0;
    const started = performance.now();
    const spent = await client.spendVault(
      { vaultKey, level, network: 'regtest', fundingTx: fundingFor(vault.scriptPubKey), vout: 0, outputs, maxFee: 2000n },
      (progress) => {
        peakRate = Math.max(peakRate, progress.ratePerSec);
        report.progress = { tries: String(progress.tries), ratePerSec: progress.ratePerSec, backend: progress.backend };
      },
    );
    const ms = performance.now() - started;
    const tries = Number(spent.tries);
    const verified = Transaction.fromBuffer(spent.tx).getId() === spent.txid;
    const entry = { ms: Math.round(ms), tries, ratePerSec: Math.round(tries / (ms / 1000)), peakRate: Math.round(peakRate), backend: spent.backend, verified };
    report.runs.push(entry);
    log(`#${i + 1} ${spent.backend}: ${(ms / 1000).toFixed(2)} s, 2^${Math.log2(tries).toFixed(2)} tries, ${(entry.ratePerSec / 1e6).toFixed(2)} M/s, verified=${verified}`);
  }
  client.dispose();

  const times = report.runs.map((entry) => entry.ms);
  const totalTries = report.runs.reduce((sum, entry) => sum + entry.tries, 0);
  const totalSec = times.reduce((sum, ms) => sum + ms, 0) / 1000;
  const rate = totalTries / totalSec;
  report.summary = {
    meanMs: Math.round((totalSec * 1000) / times.length),
    medianMs: median(times),
    minMs: Math.min(...times),
    maxMs: Math.max(...times),
    ratePerSec: Math.round(rate),
    peakRatePerSec: Math.max(...report.runs.map((entry) => entry.peakRate)),
    expectedSec: Number((2 ** EXPECTED_LOG2_TRIES[level] / rate).toFixed(2)),
  };
  report.ok = report.runs.every((entry) => entry.verified);
  const s = report.summary;
  log(`rate ${(s.ratePerSec / 1e6).toFixed(2)} M/s (peak ${(s.peakRatePerSec / 1e6).toFixed(2)}), spend mean ${s.meanMs} ms, median ${s.medianMs}, range ${s.minMs}–${s.maxMs}, expected ${s.expectedSec} s`);
  log('DONE');
}

run()
  .catch((error) => {
    report.error = `${error?.code ?? ''} ${error?.message ?? error}`;
    log(`ERROR ${report.error}`);
  })
  .finally(() => {
    report.done = true;
  });
