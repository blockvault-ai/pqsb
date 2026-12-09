/**
 * The worker stack end to end under node: client -> service -> WASM core,
 * with the GPU filter on Dawn when it is available. Every spend is verified
 * by tests/spend-verifier.mjs (bitcoinjs-lib + tiny-secp256k1).
 *
 * Usage:
 *   node --experimental-strip-types ts/tests/service.test.ts [build/wasm/pqsb.mjs]
 * Without a path the inline tests use dist/ as well (the published build);
 * the worker_threads client always does.
 * Set PQSB_WEBGPU_NODE to a directory whose node_modules has the `webgpu`
 * package (Dawn bindings) to run the GPU tests; they are skipped otherwise.
 */
import { randomBytes } from 'node:crypto';

import { address, networks } from 'bitcoinjs-lib';

import { makeFunding, spendProblems } from '../../tests/spend-verifier.mjs';
import type { SpendRequest } from '../client.ts';
import { createPqsbClient } from '../client.ts';
import type { PqsbModule } from '../core.ts';
import type { GpuFilter, SearchOutcome } from '../gpu.ts';
import { createGpuFilter } from '../gpu.ts';
import type { KernelShape } from '../kernel.ts';
import type { PqsbErrorCode, PqsbNetwork, PqsbOutput, PqsbProgress, PqsbResponse, SpendVaultResult } from '../messages.ts';
import { PqsbError } from '../messages.ts';
import type { ServiceDeps } from '../service.ts';
import { createService } from '../service.ts';
import { inlinePort } from '../inline.ts';
import { createNodeClient, loadPqsbModule } from '../node.ts';
import { loadDawn, moduleLoader } from './loopback.ts';

type FilterFault = 'bogus-hit-in-selftest' | 'no-hits-in-search' | 'bogus-hit-in-search';

const FUNDED = 100000n;
const PAID = 98000n;
const FEE = FUNDED - PAID;
const CPU_WORKERS = 2;

let failures = 0;
let loadModule: () => Promise<PqsbModule>;

function check(condition: boolean, label: string): void {
  if (!condition) {
    failures += 1;
    process.stderr.write(`FAIL ${label}\n`);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((done) => {
    setTimeout(done, ms);
  });
}

async function errorCode(work: Promise<unknown>): Promise<PqsbErrorCode | 'none' | 'other'> {
  try {
    await work;
    return 'none';
  } catch (error: unknown) {
    if (error instanceof PqsbError) {
      return error.code;
    }
    return 'other';
  }
}

function isZero(bytes: Uint8Array): boolean {
  return bytes.every((byte) => byte === 0);
}

function payment(): PqsbOutput {
  return { scriptPubKey: new Uint8Array([0x00, 0x14, ...randomBytes(20)]), value: PAID };
}

function clientFor(deps: ServiceDeps, cpuWorkers = CPU_WORKERS) {
  return createPqsbClient(() => inlinePort(deps), { cpuWorkers });
}

/** Wraps the real filter and corrupts its hit lists in one specific way. */
function faultyFilterFactory(fault: FilterFault) {
  return async function create(gpu: GPU, shape: KernelShape): Promise<GpuFilter> {
    const real = await createGpuFilter(gpu, shape);
    let searches = 0;

    async function search(start: bigint, groups: number): Promise<SearchOutcome> {
      const outcome = await real.search(start, groups);
      searches += 1;
      const inSelftest = searches === 1;
      if (fault === 'bogus-hit-in-selftest' && inSelftest) {
        return { reported: outcome.reported + 1, counters: [...outcome.counters, start + 4095n] };
      }
      if (fault === 'no-hits-in-search' && !inSelftest) {
        return { reported: 0, counters: [] };
      }
      if (fault === 'bogus-hit-in-search' && !inSelftest) {
        return { reported: 2, counters: [start, start + 1n] };
      }
      return outcome;
    }

    return { ...real, search };
  };
}

async function fundedVault(deps: ServiceDeps, level: number, network: PqsbNetwork) {
  const client = clientFor(deps);
  const vaultKey = new Uint8Array(randomBytes(32));
  const vault = await client.createVault({ vaultKey: vaultKey.slice(), level, network });
  client.dispose();
  const funding = makeFunding(vault.scriptPubKey, FUNDED);
  const output = payment();
  const request: SpendRequest = {
    vaultKey,
    level,
    network,
    fundingTx: funding.bytes,
    vout: funding.vout,
    outputs: [output],
    maxFee: FEE,
  };
  return { vault, funding, output, request };
}

function verify(
  label: string,
  result: SpendVaultResult,
  vault: Awaited<ReturnType<typeof fundedVault>>,
  paid: PqsbOutput = vault.output,
  change?: PqsbOutput,
): void {
  const problems = spendProblems({
    txBytes: result.tx,
    txid: result.txid,
    weight: result.weight,
    funding: vault.funding,
    scriptPubKey: vault.vault.scriptPubKey,
    payment: paid,
    change,
  });
  for (const problem of problems) {
    check(false, `${label}: ${problem}`);
  }
  check(result.vsize === Math.ceil(result.weight / 4), `${label}: vsize`);
}

async function testBasics(deps: ServiceDeps, gpuExpected: boolean): Promise<void> {
  const client = clientFor(deps);
  const selftest = await client.selftest();
  check(selftest.ok && selftest.gpu.available === gpuExpected, 'selftest reports the GPU state');

  const vaultKey = new Uint8Array(randomBytes(32));
  const copy = vaultKey.slice();
  const vault = await client.createVault({ vaultKey, level: 80, network: 'mainnet' });
  check(isZero(vaultKey), 'createVault wipes the caller key');
  check(vault.address.startsWith('bc1q') && vault.address.length === 62, 'mainnet P2WSH address');
  check(Buffer.from(address.toOutputScript(vault.address, networks.bitcoin)).equals(Buffer.from(vault.scriptPubKey)), 'address encodes the script');

  const again = await client.createVault({ vaultKey: copy.slice(), level: 80, network: 'mainnet' });
  const other = await client.createVault({ vaultKey: copy.slice(), level: 88, network: 'mainnet' });
  check(again.address === vault.address && other.address !== vault.address, 'one vault per key and level');
  check((await errorCode(client.createVault({ vaultKey: copy.slice(), level: 64, network: 'mainnet' }))) === 'LEVEL', 'level 64 refused on mainnet');

  const estimate = await client.estimateSpend(80, [payment()]);
  check(estimate.weight === 4889 && estimate.vsize === 1223, 'estimate at level 80');
  client.dispose();
}

async function testSpend(label: string, deps: ServiceDeps, level: number, backend: 'webgpu' | 'wasm'): Promise<void> {
  const vault = await fundedVault(deps, level, 'regtest');
  const client = clientFor(deps);
  const events: PqsbProgress[] = [];
  const started = performance.now();
  const result = await client.spendVault(vault.request, (progress) => events.push(progress));
  const seconds = (performance.now() - started) / 1000;
  client.dispose();

  check(isZero(vault.request.vaultKey), `${label}: spendVault wipes the caller key`);
  check(result.backend === backend, `${label}: backend is ${backend}`);
  check(events.length > 0 && events.every((event) => event.backend === backend), `${label}: progress events`);
  verify(label, result, vault);
  process.stdout.write(
    `${label}: ${result.tries} tries in ${seconds.toFixed(2)} s (${Math.round(Number(result.tries) / seconds)} tries/s), ` +
    `${result.tx.length} bytes, weight ${result.weight}, verified\n`,
  );
}

/**
 * Payment plus change. The nonce then sits elsewhere in the hashed outputs:
 * another job shape, so on the GPU another kernel, compiled and self-tested
 * for this spend.
 */
async function testSpendWithChange(deps: ServiceDeps, backend: 'webgpu' | 'wasm'): Promise<void> {
  const label = `${backend}, payment + change`;
  const vault = await fundedVault(deps, 64, 'regtest');
  const change: PqsbOutput = { scriptPubKey: payment().scriptPubKey, value: 38000n };
  const paid: PqsbOutput = { scriptPubKey: vault.output.scriptPubKey, value: PAID - change.value };
  const client = clientFor(deps);
  const result = await client.spendVault({ ...vault.request, outputs: [paid, change] });
  client.dispose();
  check(result.backend === backend, `${label}: backend is ${backend}`);
  verify(label, result, vault, paid, change);
}

async function testRefusals(deps: ServiceDeps): Promise<void> {
  const vault = await fundedVault(deps, 64, 'regtest');
  const client = clientFor(deps);
  const key = vault.request.vaultKey.slice();

  function attempt(change: Partial<SpendRequest>): Promise<SpendVaultResult> {
    return client.spendVault({ ...vault.request, vaultKey: key.slice(), ...change });
  }

  const strangerFunding = makeFunding(new Uint8Array([0x00, 0x20, ...randomBytes(32)]), FUNDED);
  check((await errorCode(attempt({ fundingTx: strangerFunding.bytes }))) === 'FUNDING', 'funding that pays another script');
  check((await errorCode(attempt({ vout: 0 }))) === 'FEE', 'another output of the funding: its value does not cover the payment');
  check((await errorCode(attempt({ fundingTx: vault.funding.bytes.subarray(0, 60) }))) === 'FUNDING', 'truncated funding');
  check((await errorCode(attempt({ maxFee: FEE - 1n }))) === 'FEE', 'fee above the caller cap');
  check((await errorCode(attempt({ network: 'mainnet' }))) === 'LEVEL', 'level 64 on mainnet');
  check((await errorCode(attempt({ outputs: [{ scriptPubKey: vault.vault.scriptPubKey, value: PAID }] }))) === 'OUTPUT', 'change back to the vault');
  check((await errorCode(attempt({ outputs: [{ ...vault.output, value: 100n }] }))) === 'OUTPUT', 'dust output');

  const result = await attempt({});
  verify('spend after refusals', result, vault);
  client.dispose();
}

async function testBusyAndCancel(deps: ServiceDeps): Promise<void> {
  const vault = await fundedVault(deps, 80, 'mainnet');
  const service = createService(deps);
  const responses: PqsbResponse[] = [];

  function emit(response: PqsbResponse): void {
    responses.push(response);
  }

  function spendMessage(id: number) {
    return {
      v: 1 as const,
      id,
      type: 'spendVault' as const,
      payload: { ...vault.request, vaultKey: vault.request.vaultKey.slice(), backend: 'wasm' as const },
    };
  }

  function codeOf(id: number): string {
    const response = responses.find((entry) => entry.id === id && !('progress' in entry));
    if (response !== undefined && 'error' in response) {
      return response.error.code;
    }
    return 'none';
  }

  /* A level-80 search on one CPU thread does not finish during this test. */
  const running = service.handle(spendMessage(1), emit);
  await sleep(700);
  await service.handle(spendMessage(2), emit);
  check(codeOf(2) === 'BUSY', 'a second spend is refused while one runs');
  check(responses.some((entry) => entry.id === 1 && 'progress' in entry), 'progress while searching');
  await service.handle({ v: 1, id: 3, type: 'cancel' }, emit);
  await running;
  check(codeOf(1) === 'CANCELLED', 'cancel ends the spend');
  await service.handle({ v: 1, id: 4, type: 'cancel' }, emit);
  const idle = responses.find((entry) => entry.id === 4);
  check(idle !== undefined && 'result' in idle && 'cancelled' in idle.result && !idle.result.cancelled, 'cancel with nothing running');
  await service.dispose();

  const client = clientFor(deps);
  const pending = client.spendVault({ ...vault.request, vaultKey: vault.request.vaultKey.slice() });
  await sleep(1500);
  check(await client.cancel(), 'client cancel reports a stopped spend');
  check((await errorCode(pending)) === 'CANCELLED', 'client spend rejects with CANCELLED');
  client.dispose();
}

async function testGpuFault(gpu: GPU, fault: FilterFault): Promise<void> {
  const deps: ServiceDeps = { loadModule, gpu, createFilter: faultyFilterFactory(fault) };
  const vault = await fundedVault(deps, 64, 'regtest');

  const strict = clientFor(deps, 0);
  check((await errorCode(strict.spendVault({ ...vault.request, vaultKey: vault.request.vaultKey.slice() }))) === 'GPU_FAULT', `${fault}: reported as GPU_FAULT`);
  strict.dispose();

  const client = clientFor(deps);
  const result = await client.spendVault(vault.request);
  client.dispose();
  check(result.backend === 'wasm', `${fault}: the spend restarts on the CPU`);
  verify(fault, result, vault);
}

/** The package's Node entry: dist/pqsb.wasm loaded from disk, CPU searches on worker threads. */
async function testNodeClient(): Promise<void> {
  const vault = await fundedVault({ loadModule: loadPqsbModule }, 64, 'regtest');
  const client = createNodeClient({ cpuWorkers: CPU_WORKERS });
  const selftest = await client.selftest();
  check(selftest.ok && !selftest.gpu.available, 'node client: selftest without a GPU');
  const result = await client.spendVault(vault.request);
  client.dispose();
  check(result.backend === 'wasm', 'node client: the spend runs on worker threads');
  verify('node client', result, vault);
}

async function main(): Promise<void> {
  const modulePath = process.argv[2];
  if (modulePath === undefined) {
    loadModule = loadPqsbModule;
  } else {
    loadModule = await moduleLoader(modulePath);
  }

  await testNodeClient();
  const cpuOnly: ServiceDeps = { loadModule };
  await testBasics(cpuOnly, false);
  await testSpend('cpu fallback, level 64', cpuOnly, 64, 'wasm');
  await testSpendWithChange(cpuOnly, 'wasm');
  await testRefusals(cpuOnly);
  await testBusyAndCancel(cpuOnly);

  const gpu = await loadDawn(process.env.PQSB_WEBGPU_NODE);
  if (gpu === undefined) {
    process.stdout.write('gpu tests skipped: set PQSB_WEBGPU_NODE to run them\n');
  } else {
    const withGpu: ServiceDeps = { loadModule, gpu };
    await testBasics(withGpu, true);
    await testSpend('webgpu, level 64', withGpu, 64, 'webgpu');
    await testSpend('webgpu, level 72', withGpu, 72, 'webgpu');
    await testSpendWithChange(withGpu, 'webgpu');
    await testRefusals(withGpu);
    await testGpuFault(gpu, 'bogus-hit-in-selftest');
    await testGpuFault(gpu, 'no-hits-in-search');
    await testGpuFault(gpu, 'bogus-hit-in-search');
  }

  if (failures > 0) {
    process.stderr.write(`${failures} failure(s)\n`);
    process.exit(1);
  }
  process.stdout.write('worker stack: all checks passed\n');
  process.exit(0);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exit(1);
});
