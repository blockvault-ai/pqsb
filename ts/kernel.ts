/**
 * WGSL source of the position-1 filter (SPEC.md 7).
 *
 * For a nonce counter c the kernel computes, exactly as the C core does:
 *   nonce       = SHA256(key || c)                        (1 compression)
 *   hashOutputs = SHA256d(outputs with the nonce)
 *   z_0, z_1    = SHA256d(BIP143 preimage with hashOutputs)
 *   d_1         = 2 (z_1 - z_0) mod q
 * and reports c when d_1 falls in one of the secret intervals.
 *
 * All job data, public and secret, arrives in one storage buffer whose
 * layout is src/gpujob.h. The source depends only on the job's shape: the
 * byte offset of the hashed value in each message and the number of blocks
 * after it. That shape follows from the sizes of the spend's outputs, so
 * the source never holds a secret, a script, or anything else that a
 * browser's shader cache should not see. The self-test runs on a job of the
 * same shape, so it exercises the same module as the real search.
 *
 * The GPU is untrusted. The core re-checks every reported counter, so a
 * wrong kernel can waste time but never produce or weaken a spend.
 */
import { PqsbError } from './messages.ts';

/** Offsets in u32 words; they mirror src/gpujob.h and include/pqsb.h. */
export const GPU_LAYOUT = {
  version: 1,
  intervals: 452,
  nonceKey: 2,
  outputs: 10,
  z0: 54,
  z1: 98,
  table: 142,
  hashBlocks: 8,
  hashInsert: 9,
  hashTail: 12,
  tailWords: 32,
  jobWords: 7374,
  probeWords: 10,
  probeMax: 64,
} as const;

/** One hash of the job: where its 32-byte value goes, and the blocks after the midstate. */
export interface HashShape {
  /** Byte offset of the value in the tail, 0..63. */
  insert: number;
  /** Tail blocks, 1 or 2. */
  blocks: number;
}

/** The public structure of a job. It depends only on the sizes of the spend's outputs. */
export interface KernelShape {
  outputs: HashShape;
  z0: HashShape;
  z1: HashShape;
}

const VALUE_BYTES = 32;
const BLOCK_BYTES = 64;
/** The 0x80 byte and the 8-byte length that end a SHA-256 message. */
const PADDING_MIN = 9;

function hashShape(job: Uint32Array, base: number): HashShape {
  const blocks = job[base + GPU_LAYOUT.hashBlocks];
  const insert = job[base + GPU_LAYOUT.hashInsert];
  const fits = insert + VALUE_BYTES + PADDING_MIN <= BLOCK_BYTES * blocks;
  if ((blocks !== 1 && blocks !== 2) || insert >= BLOCK_BYTES || !fits) {
    throw new PqsbError('INTERNAL', 'GPU job has an impossible hash shape');
  }
  return { insert, blocks };
}

/** Reads the shape from a job buffer (src/gpujob.h). */
export function shapeOfJob(job: Uint32Array): KernelShape {
  if (job.length !== GPU_LAYOUT.jobWords || job[0] !== GPU_LAYOUT.version) {
    throw new PqsbError('INTERNAL', 'GPU job layout mismatch');
  }
  return {
    outputs: hashShape(job, GPU_LAYOUT.outputs),
    z0: hashShape(job, GPU_LAYOUT.z0),
    z1: hashShape(job, GPU_LAYOUT.z1),
  };
}

/** Two jobs with the same key run on the same kernel source. */
export function shapeKey(shape: KernelShape): string {
  return [shape.outputs, shape.z0, shape.z1].map((hash) => `${hash.insert}/${hash.blocks}`).join(' ');
}

/**
 * Shape of one dispatch. Each invocation tries one counter: there is no
 * loop over counters inside the shader. A dispatch is `groups` rows of
 * `rowGroups` workgroups, so one "group" of the search API is one row of
 * 1,024 counters.
 */
export const GPU_DISPATCH = {
  workgroupSize: 64,
  rowGroups: 16,
  countersPerGroup: 1024,
  maxGroups: 65535,
  maxHits: 1024,
} as const;

const K256 = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/** secp256k1 group order as 8 big-endian words. */
const Q_WORDS = [0xffffffff, 0xffffffff, 0xffffffff, 0xfffffffe, 0xbaaedce6, 0xaf48a03b, 0xbfd25e8c, 0xd0364141];

const FNV_OFFSET = 2166136261;
const FNV_PRIME = 16777619;

function literal(value: number): string {
  return `0x${(value >>> 0).toString(16).padStart(8, '0')}u`;
}

function words8(values: readonly number[]): string {
  return `array<u32, 8>(${values.map(literal).join(', ')})`;
}

function indexed(name: string, from: number, count: number): string[] {
  const out: string[] = [];
  for (let i = 0; i < count; i += 1) {
    out.push(`${name}[${from + i}]`);
  }
  return out;
}

const HELPERS = `
fn rotr(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32u - n)); }
fn bsig0(x: u32) -> u32 { return rotr(x, 2u) ^ rotr(x, 13u) ^ rotr(x, 22u); }
fn bsig1(x: u32) -> u32 { return rotr(x, 6u) ^ rotr(x, 11u) ^ rotr(x, 25u); }
fn ssig0(x: u32) -> u32 { return rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u); }
fn ssig1(x: u32) -> u32 { return rotr(x, 17u) ^ rotr(x, 19u) ^ (x >> 10u); }
fn chf(e: u32, f: u32, g: u32) -> u32 { return (e & f) ^ (~e & g); }
fn majf(a: u32, b: u32, c: u32) -> u32 { return (a & b) ^ (a & c) ^ (b & c); }
`;

/** SHA-256 compression, fully unrolled in SSA form: no loop, no dynamic index. */
function compressSource(): string {
  const lines = ['fn compress(st: array<u32, 8>, m: array<u32, 16>) -> array<u32, 8> {'];
  for (let i = 0; i < 16; i += 1) {
    lines.push(`  let w${i} = m[${i}];`);
  }
  for (let i = 16; i < 64; i += 1) {
    lines.push(`  let w${i} = ssig1(w${i - 2}) + w${i - 7} + ssig0(w${i - 15}) + w${i - 16};`);
  }
  let names = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
  names.forEach((name, i) => lines.push(`  let ${name} = st[${i}];`));
  for (let i = 0; i < 64; i += 1) {
    const [a, b, c, d, e, f, g, h] = names;
    lines.push(`  let x${i} = ${h} + bsig1(${e}) + chf(${e}, ${f}, ${g}) + ${literal(K256[i])} + w${i};`);
    lines.push(`  let y${i} = bsig0(${a}) + majf(${a}, ${b}, ${c});`);
    lines.push(`  let na${i} = x${i} + y${i};`);
    lines.push(`  let ne${i} = ${d} + x${i};`);
    names = [`na${i}`, a, b, c, `ne${i}`, e, f, g];
  }
  lines.push(`  return array<u32, 8>(${names.map((name, i) => `st[${i}] + ${name}`).join(', ')});`);
  lines.push('}');
  return lines.join('\n');
}

/** 256-bit big-endian limb arithmetic and the challenge d_1 (SPEC.md 5.2). */
function arithmeticSource(): string {
  const sub = [
    'struct U256C { v: array<u32, 8>, c: u32 }',
    'fn sub256(a: array<u32, 8>, b: array<u32, 8>) -> U256C {',
    '  var r: array<u32, 8>;',
    '  var br = 0u;',
  ];
  const add = ['fn add256(a: array<u32, 8>, b: array<u32, 8>) -> array<u32, 8> {', '  var r: array<u32, 8>;', '  var cr = 0u;'];
  for (let i = 7; i >= 0; i -= 1) {
    sub.push(
      `  { let d = a[${i}] - b[${i}]; let b1 = select(0u, 1u, a[${i}] < b[${i}]); r[${i}] = d - br; let b2 = select(0u, 1u, d < br); br = b1 | b2; }`,
    );
    add.push(
      `  { let s = a[${i}] + b[${i}]; let c1 = select(0u, 1u, s < a[${i}]); let s2 = s + cr; let c2 = select(0u, 1u, s2 < s); r[${i}] = s2; cr = c1 | c2; }`,
    );
  }
  sub.push('  return U256C(r, br);', '}');
  add.push('  return r;', '}');

  const doubled: string[] = [];
  for (let i = 0; i < 7; i += 1) {
    doubled.push(`(x[${i}] << 1u) | (x[${i + 1}] >> 31u)`);
  }
  doubled.push('x[7] << 1u');

  const tableWords: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    tableWords.push(`job[b + ${i}u]`);
  }

  return `
${sub.join('\n')}
${add.join('\n')}

fn modq(z: array<u32, 8>) -> array<u32, 8> {
  let s = sub256(z, Q_W);
  if (s.c == 0u) { return s.v; }
  return z;
}

fn challengeD(z0: array<u32, 8>, z1: array<u32, 8>) -> array<u32, 8> {
  let a = modq(z0);
  let b = modq(z1);
  let s = sub256(b, a);
  var x = s.v;
  if (s.c == 1u) { x = add256(s.v, Q_W); }
  let carry = x[0] >> 31u;
  let y = array<u32, 8>(${doubled.join(', ')});
  let t = sub256(y, Q_W);
  if (carry == 1u || t.c == 0u) { return t.v; }
  return y;
}

fn loadBound(k: u32) -> array<u32, 8> {
  let b = TABLE + k * 8u;
  return array<u32, 8>(${tableWords.join(', ')});
}

fn inWindow(d: array<u32, 8>) -> bool {
  var first = 0u;
  var len = NI;
  while (len > 0u) {
    let half = len >> 1u;
    let mid = first + half;
    if (sub256(d, loadBound(mid)).c == 0u) {
      first = mid + 1u;
      len = len - half - 1u;
    } else {
      len = half;
    }
  }
  if (first == 0u) { return false; }
  return sub256(loadBound(NI + first - 1u), d).c == 0u;
}
`;
}

/**
 * Tail word `index - firstWord` of a hash, as a WGSL expression. The value
 * v[0..7] starts `shift` bits into word 0 of its span: a word of the span
 * takes the low part of one value word and the high part of the next. The
 * template (the job's tail word) is zero under the value, so it is read
 * only where the value does not cover the whole word.
 */
function tailWord(template: string, part: number, shift: number): string {
  if (shift === 0) {
    if (part >= 0 && part < 8) {
      return `v[${part}]`;
    }
    return template;
  }
  const back = 32 - shift;
  if (part === 0) {
    return `(${template} | (v[0] >> ${shift}u))`;
  }
  if (part >= 1 && part <= 7) {
    return `((v[${part}] >> ${shift}u) | (v[${part - 1}] << ${back}u))`;
  }
  if (part === 8) {
    return `(${template} | (v[7] << ${back}u))`;
  }
  return template;
}

/**
 * SHA256d of one message of the job with the 32-byte value `v` in place
 * (hash descriptor of src/gpujob.h at word `base`).
 *
 * Style rules, both learned on the Adreno 8xx:
 * - Only constant array indices and `let` values: no module-scope variable,
 *   no mutable array, no dynamic index into a local array. A version with
 *   those computed wrong hashes in the `search` entry point (and right ones
 *   in `probe`); the core's self-test caught it.
 * - Job words are read from the buffer where they are used, and the place
 *   of the value is fixed in the source. A version that loaded the three
 *   descriptors into structs and placed the value with run-time selects was
 *   correct but ran at 6.5 M tries/s where this one is measured in
 *   ts/tests/gpu-rate.html; on a desktop GPU the two differ by a few percent.
 */
function hashSource(name: string, base: number, shape: HashShape): string {
  const firstWord = shape.insert >> 2;
  const shift = (shape.insert & 3) * 8;
  const words: string[] = [];
  for (let j = 0; j < GPU_LAYOUT.tailWords; j += 1) {
    words.push(tailWord(`job[${base + GPU_LAYOUT.hashTail + j}]`, j - firstWord, shift));
  }
  /*
   * The second block is compressed under a condition read from the job, so
   * the compiler cannot fold it: true for a two-block shape, false for a
   * one-block shape, where the branch never runs. Either way it splits the
   * chain of additions. With seven compressions depending on each other in
   * a straight line, the Adreno 8xx shader compiler overflows its stack and
   * takes the browser's GPU process down with it; with this branch in every
   * hash no shape has more than two in a row.
   */
  const outer = [...indexed('st', 0, 8), literal(0x80000000), '0u', '0u', '0u', '0u', '0u', '0u', '256u'].join(', ');
  return [
    `fn ${name}(v: array<u32, 8>) -> array<u32, 8> {`,
    `  var st = compress(array<u32, 8>(${indexed('job', base, 8).join(', ')}), array<u32, 16>(${words.slice(0, 16).join(', ')}));`,
    `  if (job[${base + GPU_LAYOUT.hashBlocks}] == 2u) { st = compress(st, array<u32, 16>(${words.slice(16).join(', ')})); }`,
    `  return compress(IV_W, array<u32, 16>(${outer}));`,
    '}',
  ].join('\n');
}

function entryPointsSource(): string {
  const key = indexed('job', GPU_LAYOUT.nonceKey, 8).join(', ');
  const dumpChallenge: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    dumpChallenge.push(`  dump[b + ${i}u] = d[${i}];`);
  }
  const dumpKat: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    dumpKat.push(`  dump[${i}u] = h[${i}];`);
  }
  return `
fn counterAt(index: u32) -> vec2<u32> {
  let lo = disp.start_lo + index;
  let hi = disp.start_hi + select(0u, 1u, lo < disp.start_lo);
  return vec2<u32>(hi, lo);
}

fn challenge(c: vec2<u32>) -> array<u32, 8> {
  let nonce = compress(IV_W, array<u32, 16>(${key}, c.x, c.y, ${literal(0x80000000)}, 0u, 0u, 0u, 0u, 320u));
  let ho = hashOutputs(nonce);
  return challengeD(digest0(ho), digest1(ho));
}

@compute @workgroup_size(${GPU_DISPATCH.workgroupSize})
fn search(@builtin(global_invocation_id) gid: vec3<u32>) {
  let c = counterAt(gid.y * ROW + gid.x);
  if (inWindow(challenge(c))) {
    let slot = atomicAdd(&hits[0], 1u);
    if (slot < MAX_HITS) {
      atomicStore(&hits[1u + 2u * slot], c.x);
      atomicStore(&hits[2u + 2u * slot], c.y);
    }
  }
}

fn tableDigest() -> u32 {
  var acc = ${literal(FNV_OFFSET)};
  for (var i = TABLE; i < JOB_WORDS; i = i + 1u) {
    acc = (acc ^ job[i]) * ${literal(FNV_PRIME)};
  }
  return acc;
}

@compute @workgroup_size(1)
fn probe(@builtin(global_invocation_id) gid: vec3<u32>) {
  let d = challenge(counterAt(gid.x));
  let b = gid.x * ${GPU_LAYOUT.probeWords}u;
${dumpChallenge.join('\n')}
  dump[b + 8u] = select(0u, 1u, inWindow(d));
  dump[b + 9u] = 0u;
  if (gid.x == 0u) { dump[9u] = tableDigest(); }
}

@compute @workgroup_size(1)
fn kat() {
  let h = compress(IV_W, array<u32, 16>(0x61626380u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 24u));
${dumpKat.join('\n')}
}
`;
}

/** SHA-256("abc"), the expected output of the `kat` entry point. */
export const KAT_SHA256_ABC = [
  0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad,
] as const;

export function kernelSource(shape: KernelShape): string {
  return [
    'struct Dispatch { start_hi: u32, start_lo: u32, pad0: u32, pad1: u32 }',
    '@group(0) @binding(0) var<uniform> disp: Dispatch;',
    '@group(0) @binding(1) var<storage, read> job: array<u32>;',
    '@group(0) @binding(2) var<storage, read_write> hits: array<atomic<u32>>;',
    '@group(0) @binding(3) var<storage, read_write> dump: array<u32>;',
    `const IV_W = ${words8(IV)};`,
    `const Q_W = ${words8(Q_WORDS)};`,
    `const ROW: u32 = ${GPU_DISPATCH.countersPerGroup}u;`,
    `const NI: u32 = ${GPU_LAYOUT.intervals}u;`,
    `const TABLE: u32 = ${GPU_LAYOUT.table}u;`,
    `const JOB_WORDS: u32 = ${GPU_LAYOUT.jobWords}u;`,
    `const MAX_HITS: u32 = ${GPU_DISPATCH.maxHits}u;`,
    HELPERS,
    compressSource(),
    arithmeticSource(),
    hashSource('hashOutputs', GPU_LAYOUT.outputs, shape.outputs),
    hashSource('digest0', GPU_LAYOUT.z0, shape.z0),
    hashSource('digest1', GPU_LAYOUT.z1, shape.z1),
    entryPointsSource(),
  ].join('\n');
}
