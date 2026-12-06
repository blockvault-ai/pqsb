/*
 * WGSL code generator for the PQSB position-1 filter (SPEC.md 7).
 *
 * The kernel is generated per job: public transaction data (midstates,
 * template words, nonce positions) is baked in as constants, so every array
 * index is a compile-time constant. Secret scalars never enter the source;
 * they are bound as a storage buffer.
 *
 * This file is bench/prototype code. The GPU result is untrusted: the C core
 * re-checks every candidate with audited primitives.
 */

export const K256 = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

export const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/* secp256k1 group order, 8 big-endian u32 limbs */
export const Q_WORDS = [0xffffffff, 0xffffffff, 0xffffffff, 0xfffffffe, 0xbaaedce6, 0xaf48a03b, 0xbfd25e8c, 0xd0364141];

function rotr(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

/* Reference compression in JS, used only to build midstates for the bench job. */
export function compressJs(state, words) {
  const w = new Uint32Array(64);
  for (let i = 0; i < 16; i++) {
    w[i] = words[i];
  }
  for (let i = 16; i < 64; i++) {
    const x = w[i - 15];
    const y = w[i - 2];
    const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
    const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
  }
  let [a, b, c, d, e, f, g, h] = state;
  for (let i = 0; i < 64; i++) {
    const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + s1 + ch + K256[i] + w[i]) >>> 0;
    const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (s0 + maj) >>> 0;
    h = g;
    g = f;
    f = e;
    e = (d + t1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) >>> 0;
  }
  return [a, b, c, d, e, f, g, h].map((v, i) => (state[i] + v) >>> 0);
}

export function wordsFromBytes(bytes, offset, count = 16) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const p = offset + 4 * i;
    out.push(((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0);
  }
  return out;
}

function hex(x) {
  return `0x${(x >>> 0).toString(16).padStart(8, '0')}u`;
}

function wordExpr(w) {
  if (typeof w === 'number') {
    return hex(w);
  }
  return w;
}

function arr8(words) {
  return `array<u32, 8>(${words.map(hex).join(', ')})`;
}

function block(words) {
  if (words.length !== 16) {
    throw new Error(`block needs 16 words, got ${words.length}`);
  }
  return `array<u32, 16>(${words.map(wordExpr).join(', ')})`;
}

function outerBlock(name) {
  const words = [];
  for (let i = 0; i < 8; i++) {
    words.push(`${name}[${i}]`);
  }
  words.push(0x80000000, 0, 0, 0, 0, 0, 0, 256);
  return block(words);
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

/* Fully unrolled SHA-256 compression in SSA form: no dynamic indexing. */
function genCompress() {
  const L = ['fn compress(st: array<u32, 8>, m: array<u32, 16>) -> array<u32, 8> {'];
  for (let i = 0; i < 16; i++) {
    L.push(`  let w${i} = m[${i}];`);
  }
  for (let i = 16; i < 64; i++) {
    L.push(`  let w${i} = ssig1(w${i - 2}) + w${i - 7} + ssig0(w${i - 15}) + w${i - 16};`);
  }
  let n = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
  n.forEach((v, i) => L.push(`  let ${v} = st[${i}];`));
  for (let i = 0; i < 64; i++) {
    const [a, b, c, d, e, f, g, h] = n;
    L.push(`  let x${i} = ${h} + bsig1(${e}) + chf(${e}, ${f}, ${g}) + ${hex(K256[i])} + w${i};`);
    L.push(`  let y${i} = bsig0(${a}) + majf(${a}, ${b}, ${c});`);
    L.push(`  let na${i} = x${i} + y${i};`);
    L.push(`  let ne${i} = ${d} + x${i};`);
    n = [`na${i}`, a, b, c, `ne${i}`, e, f, g];
  }
  L.push(`  return array<u32, 8>(${n.map((v, i) => `st[${i}] + ${v}`).join(', ')});`);
  L.push('}');
  return L.join('\n');
}

/* 256-bit big-endian limb arithmetic, unrolled. */
function genArith() {
  const sub = ['struct U256C { v: array<u32, 8>, c: u32 }', 'fn sub256(a: array<u32, 8>, b: array<u32, 8>) -> U256C {', '  var r: array<u32, 8>;', '  var br = 0u;'];
  const add = ['fn add256(a: array<u32, 8>, b: array<u32, 8>) -> array<u32, 8> {', '  var r: array<u32, 8>;', '  var cr = 0u;'];
  for (let i = 7; i >= 0; i--) {
    sub.push(`  { let d = a[${i}] - b[${i}]; let b1 = select(0u, 1u, a[${i}] < b[${i}]); r[${i}] = d - br; let b2 = select(0u, 1u, d < br); br = b1 | b2; }`);
    add.push(`  { let s = a[${i}] + b[${i}]; let c1 = select(0u, 1u, s < a[${i}]); let s2 = s + cr; let c2 = select(0u, 1u, s2 < s); r[${i}] = s2; cr = c1 | c2; }`);
  }
  sub.push('  return U256C(r, br);', '}');
  add.push('  return r;', '}');

  const dbl = [];
  for (let i = 0; i < 7; i++) {
    dbl.push(`(x[${i}] << 1u) | (x[${i + 1}] >> 31u)`);
  }
  dbl.push('x[7] << 1u');

  const load = [];
  for (let i = 0; i < 8; i++) {
    load.push(`tbl[b + ${i}u]`);
  }

  return `
${sub.join('\n')}
${add.join('\n')}

fn modq(z: array<u32, 8>) -> array<u32, 8> {
  let s = sub256(z, Q_W);
  if (s.c == 0u) { return s.v; }
  return z;
}

/* d = 2 (z1 - z0) mod q  (SPEC.md 5.2) */
fn challengeD(z0: array<u32, 8>, z1: array<u32, 8>) -> array<u32, 8> {
  let a = modq(z0);
  let b = modq(z1);
  let s = sub256(b, a);
  var x = s.v;
  if (s.c == 1u) { x = add256(s.v, Q_W); }
  let carry = x[0] >> 31u;
  let y = array<u32, 8>(${dbl.join(', ')});
  let t = sub256(y, Q_W);
  if (carry == 1u || t.c == 0u) { return t.v; }
  return y;
}

fn loadTbl(k: u32) -> array<u32, 8> {
  let b = k * 8u;
  return array<u32, 8>(${load.join(', ')});
}

/* Sorted disjoint intervals [low_k, high_k]: lows at 0..NI, highs at NI..2NI. */
fn inWindow(d: array<u32, 8>) -> bool {
  var first = 0u;
  var len = NI;
  while (len > 0u) {
    let half = len >> 1u;
    let mid = first + half;
    if (sub256(d, loadTbl(mid)).c == 0u) {
      first = mid + 1u;
      len = len - half - 1u;
    } else {
      len = half;
    }
  }
  if (first == 0u) { return false; }
  return sub256(loadTbl(NI + first - 1u), d).c == 0u;
}
`;
}

function genChallenge(job) {
  const L = ['struct Challenge { ho: array<u32, 8>, z0: array<u32, 8>, z1: array<u32, 8>, d: array<u32, 8> }', 'fn challenge(hi: u32, lo: u32) -> Challenge {'];
  L.push(`  let o1 = compress(OUT_MID, ${block(job.outBlock2)});`);
  L.push(`  let ho = compress(IV_W, ${outerBlock('o1')});`);
  job.z.forEach((spec, zi) => {
    let prev = `Z${zi}_MID`;
    spec.blocks.forEach((words, bi) => {
      L.push(`  let z${zi}s${bi} = compress(${prev}, ${block(words)});`);
      prev = `z${zi}s${bi}`;
    });
    L.push(`  let z${zi} = compress(IV_W, ${outerBlock(prev)});`);
  });
  L.push('  return Challenge(ho, z0, z1, challengeD(z0, z1));', '}');
  return L.join('\n');
}

function genKernels() {
  const dumps = [];
  ['ho', 'z0', 'z1', 'd'].forEach((field, f) => {
    for (let i = 0; i < 8; i++) {
      dumps.push(`  dump[b + ${f * 8 + i}u] = c.${field}[${i}];`);
    }
  });
  const kat = [];
  for (let i = 0; i < 8; i++) {
    kat.push(`  dump[${i}u] = h[${i}];`);
  }
  return `
struct Dispatch { hi: u32, lo: u32, pad0: u32, pad1: u32 }
@group(0) @binding(0) var<uniform> disp: Dispatch;
@group(0) @binding(1) var<storage, read> tbl: array<u32>;
@group(0) @binding(2) var<storage, read_write> hits: array<atomic<u32>>;
@group(0) @binding(3) var<storage, read_write> dump: array<u32>;

@compute @workgroup_size(64)
fn search(@builtin(global_invocation_id) gid: vec3<u32>) {
  for (var k = 0u; k < ITER; k = k + 1u) {
    let lo = disp.lo + gid.x * ITER + k;
    let c = challenge(disp.hi, lo);
    if (inWindow(c.d)) {
      let slot = atomicAdd(&hits[0], 1u);
      if (slot < MAX_HITS) {
        atomicStore(&hits[1u + 2u * slot], disp.hi);
        atomicStore(&hits[2u + 2u * slot], lo);
      }
    }
  }
}

@compute @workgroup_size(64)
fn check(@builtin(global_invocation_id) gid: vec3<u32>) {
  let c = challenge(0u, gid.x);
  let b = gid.x * 32u;
${dumps.join('\n')}
}

@compute @workgroup_size(1)
fn kat() {
  let h = compress(IV_W, array<u32, 16>(0x61626380u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 24u));
${kat.join('\n')}
}
`;
}

/*
 * job = {
 *   outMid: number[8], outBlock2: (number|string)[16],
 *   z: [{ mid: number[8], blocks: (number|string)[16][] }, ...]   // exactly 2
 * }
 * String words are WGSL expressions: 'hi', 'lo', 'ho[i]'.
 */
export function generateKernel(job, opts) {
  return [
    HELPERS,
    `const IV_W = ${arr8(IV)};`,
    `const Q_W = ${arr8(Q_WORDS)};`,
    `const OUT_MID = ${arr8(job.outMid)};`,
    ...job.z.map((spec, i) => `const Z${i}_MID = ${arr8(spec.mid)};`),
    `const ITER: u32 = ${opts.iters}u;`,
    `const NI: u32 = ${opts.numIntervals}u;`,
    `const MAX_HITS: u32 = ${opts.maxHits}u;`,
    genCompress(),
    genArith(),
    genChallenge(job),
    genKernels(),
  ].join('\n');
}
