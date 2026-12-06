/*
 * PQSB WebGPU throughput bench (SPEC.md 7).
 *
 * 1. KAT: SHA-256("abc") on the GPU.
 * 2. End-to-end check: for 64 nonces, GPU hashOutputs, z0, z1 and d must equal
 *    an independent reference (WebCrypto SHA-256 + BigInt) on full messages.
 * 3. Search: measure nonces per second of the position-1 filter, and verify
 *    sampled hits against the reference.
 * Results are POSTed to /result (bench/server.mjs).
 */
import { IV, compressJs, generateKernel, wordsFromBytes } from './sha256-wgsl.js';

const Q = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const ITER = 16;
const NI = 316;
const MAX_HITS = 1024;
const CHECK_COUNT = 64;
const BENCH_MS = Number(globalThis.__pqsbBenchMs ?? new URLSearchParams(globalThis.location?.search ?? '').get('ms') ?? 15000);
const WINDOW_MS = 10000;
const TARGET_DISPATCH_MS = 80;
const HIT_RATE_LOG2 = -16;
const LEVELS = [
  [64, 15.79],
  [72, 23.79],
  [80, 31.79],
  [88, 39.79],
];

const logEl = globalThis.document?.getElementById('log') ?? { textContent: '' };
const report = { ua: navigator.userAgent, href: globalThis.location?.href, benchMs: BENCH_MS, startedAt: new Date().toISOString(), done: false };
globalThis.__pqsbReport = report;

function log(msg) {
  logEl.textContent += `${msg}\n`;
}

function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

async function sha256d(bytes) {
  return sha256(await sha256(bytes));
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function bytesToBig(bytes) {
  let x = 0n;
  for (const v of bytes) {
    x = (x << 8n) | BigInt(v);
  }
  return x;
}

function wordsToBig(words) {
  let x = 0n;
  for (const w of words) {
    x = (x << 32n) | BigInt(w >>> 0);
  }
  return x;
}

function bigToWords(x) {
  const out = [];
  for (let i = 7; i >= 0; i--) {
    out.push(Number((x >> BigInt(32 * i)) & 0xffffffffn));
  }
  return out;
}

function writeBe32(bytes, offset, v) {
  bytes[offset] = (v >>> 24) & 0xff;
  bytes[offset + 1] = (v >>> 16) & 0xff;
  bytes[offset + 2] = (v >>> 8) & 0xff;
  bytes[offset + 3] = v & 0xff;
}

function hexWords(words) {
  return Array.from(words, (w) => (w >>> 0).toString(16).padStart(8, '0')).join('');
}

function hexBytes(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/*
 * Outputs message (74 bytes): P2WPKH payment (31) + OP_RETURN nonce output (43).
 * The nonce occupies bytes 42..73; the 64-bit counter is placed at bytes 64..71,
 * i.e. words 0..1 of the final SHA-256 block, so block 1 is a constant midstate.
 */
function buildOutputs() {
  const out = new Uint8Array(74);
  out[0] = 0x50;
  out[1] = 0xc3;
  out[8] = 0x16;
  out[9] = 0x00;
  out[10] = 0x14;
  out.set(randomBytes(20), 11);
  out[39] = 0x22;
  out[40] = 0x6a;
  out[41] = 0x20;
  out.set(randomBytes(32), 42);
  return out;
}

function outputsBlock2(out) {
  const w2 = ((out[72] << 24) | (out[73] << 16) | (0x80 << 8)) >>> 0;
  return ['hi', 'lo', w2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, out.length * 8];
}

/*
 * A BIP143-like preimage: prefix || hashOutputs || trailer(20).
 * prefix length mod 64 is chosen so the tail spans two blocks, as in real spends.
 */
function buildPreimageSpec(fullBlocks, remBytes) {
  const prefix = randomBytes(fullBlocks * 64 + remBytes);
  const trailer = randomBytes(20);
  let mid = IV.slice();
  for (let b = 0; b < fullBlocks; b++) {
    mid = compressJs(mid, wordsFromBytes(prefix, b * 64));
  }
  const tail = [...wordsFromBytes(prefix, fullBlocks * 64, remBytes / 4)];
  for (let i = 0; i < 8; i++) {
    tail.push(`ho[${i}]`);
  }
  tail.push(...wordsFromBytes(trailer, 0, 5));
  tail.push(0x80000000);
  while (tail.length % 16 !== 14) {
    tail.push(0);
  }
  tail.push(0, (prefix.length + 52) * 8);
  const blocks = [];
  for (let i = 0; i < tail.length; i += 16) {
    blocks.push(tail.slice(i, i + 16));
  }
  return { prefix, trailer, mid, blocks };
}

function buildJob() {
  const out = buildOutputs();
  const z = [buildPreimageSpec(30, 20), buildPreimageSpec(28, 40)];
  return {
    out,
    outMid: compressJs(IV, wordsFromBytes(out, 0)),
    outBlock2: outputsBlock2(out),
    z,
  };
}

async function referenceChallenge(job, hi, lo) {
  const out = job.out.slice();
  writeBe32(out, 64, hi);
  writeBe32(out, 68, lo);
  const ho = await sha256d(out);
  const zs = [];
  for (const spec of job.z) {
    zs.push(bytesToBig(await sha256d(concat(spec.prefix, ho, spec.trailer))));
  }
  const a = zs[0] % Q;
  const b = zs[1] % Q;
  const d = (2n * ((b - a + Q) % Q)) % Q;
  return { ho, z0: zs[0], z1: zs[1], d };
}

function buildTable() {
  const width = Q / (BigInt(NI) * (1n << BigInt(-HIT_RATE_LOG2)));
  const lows = [];
  for (let i = 0; i < NI; i++) {
    lows.push(bytesToBig(randomBytes(32)) % (Q - width));
  }
  lows.sort((x, y) => (x < y ? -1 : 1));
  const highs = lows.map((x) => x + width);
  const words = new Uint32Array(2 * NI * 8);
  lows.forEach((x, k) => words.set(bigToWords(x), k * 8));
  highs.forEach((x, k) => words.set(bigToWords(x), (NI + k) * 8));
  return { lows, highs, words };
}

async function setupGpu() {
  if (!navigator.gpu) {
    throw new Error('navigator.gpu is not available');
  }
  const adapter = await navigator.gpu.requestAdapter({ powerPreference: 'high-performance' });
  if (!adapter) {
    throw new Error('no WebGPU adapter');
  }
  const info = adapter.info ?? {};
  report.adapter = { vendor: info.vendor, architecture: info.architecture, device: info.device, description: info.description };
  log(`adapter: ${JSON.stringify(report.adapter)}`);
  const device = await adapter.requestDevice();
  device.lost.then((i) => log(`device lost: ${i.message}`));
  device.addEventListener('uncapturederror', (e) => log(`gpu error: ${e.error.message}`));
  return device;
}

async function compile(device, code) {
  const t0 = performance.now();
  const module = device.createShaderModule({ code });
  const ci = await module.getCompilationInfo();
  const errors = ci.messages.filter((m) => m.type === 'error');
  if (errors.length > 0) {
    throw new Error(`WGSL errors:\n${errors.map((m) => `${m.lineNum}:${m.linePos} ${m.message}`).join('\n')}`);
  }
  const bgl = device.createBindGroupLayout({
    entries: [
      { binding: 0, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'uniform' } },
      { binding: 1, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'read-only-storage' } },
      { binding: 2, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
      { binding: 3, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
    ],
  });
  const layout = device.createPipelineLayout({ bindGroupLayouts: [bgl] });
  const make = (entryPoint) => device.createComputePipelineAsync({ layout, compute: { module, entryPoint } });
  const [search, check, kat] = await Promise.all([make('search'), make('check'), make('kat')]);
  report.compileMs = Math.round(performance.now() - t0);
  log(`shader compiled in ${report.compileMs} ms (${code.length} chars)`);
  return { bgl, search, check, kat };
}

function createGpuState(device, pipes, table) {
  const usage = GPUBufferUsage;
  const disp = device.createBuffer({ size: 16, usage: usage.UNIFORM | usage.COPY_DST });
  const tbl = device.createBuffer({ size: table.words.byteLength, usage: usage.STORAGE | usage.COPY_DST });
  const hits = device.createBuffer({ size: 4 * (1 + 2 * MAX_HITS), usage: usage.STORAGE | usage.COPY_SRC | usage.COPY_DST });
  const dump = device.createBuffer({ size: 4 * 32 * CHECK_COUNT, usage: usage.STORAGE | usage.COPY_SRC });
  device.queue.writeBuffer(tbl, 0, table.words);
  const bindGroup = device.createBindGroup({
    layout: pipes.bgl,
    entries: [
      { binding: 0, resource: { buffer: disp } },
      { binding: 1, resource: { buffer: tbl } },
      { binding: 2, resource: { buffer: hits } },
      { binding: 3, resource: { buffer: dump } },
    ],
  });
  return { disp, tbl, hits, dump, bindGroup };
}

function dispatch(device, state, pipeline, groups) {
  const enc = device.createCommandEncoder();
  const pass = enc.beginComputePass();
  pass.setPipeline(pipeline);
  pass.setBindGroup(0, state.bindGroup);
  pass.dispatchWorkgroups(groups);
  pass.end();
  device.queue.submit([enc.finish()]);
}

async function readBuffer(device, src, size) {
  const rb = device.createBuffer({ size, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
  const enc = device.createCommandEncoder();
  enc.copyBufferToBuffer(src, 0, rb, 0, size);
  device.queue.submit([enc.finish()]);
  await rb.mapAsync(GPUMapMode.READ);
  const out = new Uint32Array(rb.getMappedRange().slice(0));
  rb.unmap();
  rb.destroy();
  return out;
}

async function runKat(device, state, pipes) {
  dispatch(device, state, pipes.kat, 1);
  const words = await readBuffer(device, state.dump, 32);
  const got = hexWords(words);
  const ok = got === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
  report.kat = ok;
  log(`KAT sha256("abc"): ${ok ? 'PASS' : `FAIL ${got}`}`);
  return ok;
}

async function runCheck(device, state, pipes, job) {
  dispatch(device, state, pipes.check, 1);
  const words = await readBuffer(device, state.dump, 4 * 32 * CHECK_COUNT);
  let mismatches = 0;
  for (let i = 0; i < CHECK_COUNT; i++) {
    const ref = await referenceChallenge(job, 0, i);
    const g = words.subarray(i * 32, i * 32 + 32);
    const okHo = hexWords(g.subarray(0, 8)) === hexBytes(ref.ho);
    const okZ0 = wordsToBig(g.subarray(8, 16)) === ref.z0;
    const okZ1 = wordsToBig(g.subarray(16, 24)) === ref.z1;
    const okD = wordsToBig(g.subarray(24, 32)) === ref.d;
    if (!(okHo && okZ0 && okZ1 && okD)) {
      mismatches++;
      if (mismatches <= 3) {
        log(`check #${i} mismatch ho=${okHo} z0=${okZ0} z1=${okZ1} d=${okD}`);
      }
    }
  }
  report.check = { nonces: CHECK_COUNT, mismatches };
  log(`end-to-end check vs WebCrypto: ${mismatches === 0 ? 'PASS' : `FAIL (${mismatches})`}`);
  return mismatches === 0;
}

async function runSearch(device, state, pipes, job, table) {
  let groups = 64;
  let hi = 1;
  let warmNonces = 0;
  let warmMs = 0;
  let totalNonces = 0;
  let totalHits = 0;
  let batches = 0;
  const samples = [];
  const windows = [];
  let winNonces = 0;
  let winMs = 0;
  report.liveWindows = windows;
  const zero = new Uint32Array(1);
  const t0 = performance.now();
  while (performance.now() - t0 < BENCH_MS) {
    const perBatch = 4;
    device.queue.writeBuffer(state.hits, 0, zero);
    const b0 = performance.now();
    for (let b = 0; b < perBatch; b++) {
      device.queue.writeBuffer(state.disp, 0, new Uint32Array([hi++, 0, 0, 0]));
      dispatch(device, state, pipes.search, groups);
    }
    const h = await readBuffer(device, state.hits, 4 * (1 + 2 * MAX_HITS));
    const ms = performance.now() - b0;
    const nonces = perBatch * groups * 64 * ITER;
    totalNonces += nonces;
    totalHits += h[0];
    for (let s = 0; s < Math.min(h[0], MAX_HITS) && samples.length < 8; s++) {
      samples.push([h[1 + 2 * s], h[2 + 2 * s]]);
    }
    if (batches > 0) {
      warmNonces += nonces;
      warmMs += ms;
      winNonces += nonces;
      winMs += ms;
      if (winMs >= WINDOW_MS) {
        windows.push({ atSec: Math.round((performance.now() - t0) / 1000), mPerSec: Number(((winNonces / winMs) / 1000).toFixed(2)) });
        winNonces = 0;
        winMs = 0;
      }
    }
    batches++;
    const perDispatchRate = nonces / perBatch / ms;
    groups = Math.max(64, Math.min(65535, Math.floor((perDispatchRate * TARGET_DISPATCH_MS) / (64 * ITER))));
  }
  const rate = (warmNonces / warmMs) * 1000;
  const expectedHits = totalNonces * 2 ** HIT_RATE_LOG2;
  let verified = 0;
  for (const [shi, slo] of samples) {
    const ref = await referenceChallenge(job, shi, slo);
    const inside = table.lows.some((low, k) => ref.d >= low && ref.d <= table.highs[k]);
    if (inside) {
      verified++;
    }
  }
  report.search = {
    nonces: totalNonces,
    rateNoncesPerSec: Math.round(rate),
    finalWorkgroups: groups,
    hits: totalHits,
    expectedHits: Math.round(expectedHits),
    sampledHits: samples.length,
    sampledHitsVerified: verified,
    windows,
  };
  report.levels = LEVELS.map(([level, log2]) => ({ level, expectedNonces: 2 ** log2, expectedSeconds: Math.round(2 ** log2 / rate) }));
  log(`rate: ${(rate / 1e6).toFixed(2)} M nonces/s (workgroups ${groups})`);
  log(`hits: ${totalHits} (expected ~${Math.round(expectedHits)}), sampled ${verified}/${samples.length} verified`);
  for (const l of report.levels) {
    log(`level ${l.level}: expected ${l.expectedSeconds} s`);
  }
}

async function post() {
  report.finishedAt = new Date().toISOString();
  report.done = true;
  try {
    await fetch('/result', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report) });
    log('result posted');
  } catch (err) {
    log(`post failed: ${err}`);
  }
}

async function main() {
  try {
    const device = await setupGpu();
    const job = buildJob();
    const table = buildTable();
    const code = generateKernel(job, { iters: ITER, numIntervals: NI, maxHits: MAX_HITS });
    const pipes = await compile(device, code);
    const state = createGpuState(device, pipes, table);
    const katOk = await runKat(device, state, pipes);
    const checkOk = await runCheck(device, state, pipes, job);
    if (katOk && checkOk) {
      log(`benchmarking for ${BENCH_MS / 1000} s...`);
      await runSearch(device, state, pipes, job, table);
    }
  } catch (err) {
    report.error = String(err?.message ?? err);
    log(`ERROR: ${report.error}`);
  }
  await post();
}

main();
