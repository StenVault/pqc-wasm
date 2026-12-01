// FIPS 203 input checks for ML-KEM-768 and ML-KEM-1024, cross-checked against
// @noble/post-quantum, which enforces them:
//   §7.2 encapsulation key: every 12-bit coefficient of ek[0..384k] is below q = 3329
//   §7.3 decapsulation key: SHA3-256 of the ek copy inside dk equals the H(ek) stored there
// wasm also runs the §7.2 check on that ek copy, as ml-kem 0.3 does and noble does not.
// Every check runs at both parameter sets.
//
// Run with: npx tsx tests/fips203.ts
//   FIPS203_SEED=<uint32>  replays the seeded runs (each prints its seed)
//   --full-scan            checks every single-byte change of one key per parameter set
//                          (301,920 and 399,840 variants)

import { createHash } from 'node:crypto'
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { mlKem768, mlKem1024, type Kem } from '../src/index.node.js'

const Q = 3329
const NOT_CANONICAL = 'rejected: encapsulation key is not canonical'
const HASH_MISMATCH = 'rejected: decapsulation key hash check failed'
const EMBEDDED_NOT_CANONICAL = 'rejected: decapsulation key embeds a non-canonical encapsulation key'

interface Level {
  name: string
  kem: Kem
  noble: typeof ml_kem768
  ekLen: number
  dkLen: number
  ctLen: number
  tHatLen: number // ek without its 32-byte seed rho
  coefficients: number // 12-bit coefficients in t̂, two per 3 bytes
  zones: readonly { zone: 'dk_PKE' | 'ek' | 'H(ek)' | 'z'; start: number; end: number }[]
}

function level(name: string, kem: Kem, noble: typeof ml_kem768, ekLen: number, dkLen: number, ctLen: number): Level {
  const tHatLen = ekLen - 32
  return {
    name, kem, noble, ekLen, dkLen, ctLen, tHatLen,
    coefficients: (tHatLen / 3) * 2,
    // dk = dk_PKE ‖ ek ‖ H(ek) ‖ z (FIPS 203 Algorithm 16)
    zones: [
      { zone: 'dk_PKE', start: 0, end: tHatLen },
      { zone: 'ek', start: tHatLen, end: tHatLen + ekLen },
      { zone: 'H(ek)', start: tHatLen + ekLen, end: tHatLen + ekLen + 32 },
      { zone: 'z', start: dkLen - 32, end: dkLen },
    ],
  }
}

const LEVELS = [
  level('ML-KEM-768', mlKem768, ml_kem768, 1184, 2400, 1088),
  level('ML-KEM-1024', mlKem1024, ml_kem1024, 1568, 3168, 1568),
]

// ── Helpers ─────────────────────────────────────────────────────────────────

let failures = 0

function check(condition: boolean, message: string): void {
  if (condition) {
    console.log(`PASS: ${message}`)
  } else {
    failures++
    console.error(`FAIL: ${message}`)
  }
}

function arraysEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i])
}

// Callers assert on the message, so a rejection for the wrong reason
// (a length error, a crash) does not count as the check firing.
async function outcome(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn()
    return 'accepted'
  } catch (err) {
    return `rejected: ${(err as Error).message}`
  }
}

// A valid key that gets rejected must show up as a FAIL line, not as a crash
// that stops the remaining checks.
async function attempt<T>(fn: () => Promise<T>): Promise<T | string> {
  try {
    return await fn()
  } catch (err) {
    return `rejected: ${(err as Error).message}`
  }
}

function sampleSeed(): number {
  const raw = process.env.FIPS203_SEED
  if (raw === undefined) return crypto.getRandomValues(new Uint32Array(1))[0]
  if (!/^\d+$/.test(raw) || Number(raw) > 0xffffffff) {
    throw new Error(`FIPS203_SEED must be an unsigned 32-bit integer, got "${raw}"`)
  }
  return Number(raw)
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function bytesFrom(next: () => number, length: number): Uint8Array {
  return Uint8Array.from({ length }, () => Math.floor(next() * 256))
}

// t̂ packs its coefficients as 12-bit values, two per 3-byte group:
// c0 = b0 | (b1 & 0x0f) << 8, c1 = b1 >> 4 | b2 << 4.
function coefficient(ek: Uint8Array, index: number): number {
  const o = 3 * (index >> 1)
  return index % 2 === 0 ? ek[o] | ((ek[o + 1] & 0x0f) << 8) : (ek[o + 1] >> 4) | (ek[o + 2] << 4)
}

function withCoefficient(ek: Uint8Array, index: number, value: number): Uint8Array {
  const out = Uint8Array.from(ek)
  const o = 3 * (index >> 1)
  if (index % 2 === 0) {
    out[o] = value & 0xff
    out[o + 1] = (out[o + 1] & 0xf0) | (value >> 8)
  } else {
    out[o + 1] = (out[o + 1] & 0x0f) | ((value & 0x0f) << 4)
    out[o + 2] = value >> 4
  }
  return out
}

// wasm draws the 32-byte encapsulation seed m through crypto.getRandomValues;
// pinning it lets the output be compared with noble's encapsulate(ek, m).
async function encapsulateWithSeed(L: Level, publicKey: Uint8Array, m: Uint8Array) {
  const webCrypto = globalThis.crypto
  const own = Object.getOwnPropertyDescriptor(webCrypto, 'getRandomValues')
  const requests: number[] = []
  webCrypto.getRandomValues = (<T extends ArrayBufferView | null>(array: T): T => {
    const view = array as unknown as Uint8Array
    requests.push(view.length)
    view.set(m.subarray(0, view.length))
    return array
  }) as typeof webCrypto.getRandomValues
  try {
    return { result: await attempt(() => L.kem.encapsulate(publicKey)), requests }
  } finally {
    if (own) Object.defineProperty(webCrypto, 'getRandomValues', own)
    else delete (webCrypto as { getRandomValues?: unknown }).getRandomValues
  }
}

function nobleAccepts(L: Level, publicKey: Uint8Array): boolean {
  try {
    L.noble.encapsulate(publicKey)
    return true
  } catch {
    return false
  }
}

function nobleDecapsulate(L: Level, ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array | string {
  try {
    return L.noble.decapsulate(ciphertext, secretKey)
  } catch (err) {
    return `rejected: ${(err as Error).message}`
  }
}

function sha3_256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha3-256').update(bytes).digest())
}

function resized(bytes: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length)
  out.set(bytes.subarray(0, length))
  return out
}

// ── Encapsulation key modulus check (FIPS 203 §7.2) ────────────────────────

async function testGeneratedKeysAccepted(L: Level): Promise<void> {
  for (let i = 0; i < 8; i++) {
    const kp = await L.kem.generateKeyPair()
    const r = await attempt(() => L.kem.encapsulate(kp.publicKey))
    const ss = typeof r === 'string' ? r : await attempt(() => L.kem.decapsulate(r.ciphertext, kp.secretKey))
    check(
      typeof r !== 'string' && typeof ss !== 'string' && arraysEqual(ss, r.sharedSecret),
      `wasm-generated key #${i} is accepted and round-trips${typeof ss === 'string' ? ` (${ss})` : ''}`,
    )
  }
  for (let i = 0; i < 8; i++) {
    const kp = L.noble.keygen(new Uint8Array(64).fill(i))
    const r = await attempt(() => L.kem.encapsulate(kp.publicKey))
    check(
      typeof r !== 'string' && arraysEqual(L.noble.decapsulate(r.ciphertext, kp.secretKey), r.sharedSecret),
      `noble key from seed ${i} is accepted and noble decapsulates to the same secret${typeof r === 'string' ? ` (${r})` : ''}`,
    )
  }
}

async function testCoefficientBoundary(L: Level): Promise<void> {
  const { publicKey } = L.noble.keygen(new Uint8Array(64).fill(0x33))
  for (const [value, expected] of [[Q - 1, 'accepted'], [Q, NOT_CANONICAL], [4095, NOT_CANONICAL]] as const) {
    const wrong: string[] = []
    for (let index = 0; index < L.coefficients; index++) {
      const got = await outcome(() => L.kem.encapsulate(withCoefficient(publicKey, index, value)))
      if (got !== expected) wrong.push(`#${index}: ${got}`)
    }
    check(wrong.length === 0, `coefficient = ${value} at each of the ${L.coefficients} positions → ${expected}${wrong.length ? ` (${wrong.length} wrong, first ${wrong.slice(0, 3).join('; ')})` : ''}`)
  }
}

async function testAliasRejected(L: Level): Promise<void> {
  // c and c + q are the same field element: without the check this second
  // encoding of a real key encapsulates to that key's holder.
  const { publicKey } = await L.kem.generateKeyPair()
  let index = 0
  while (coefficient(publicKey, index) + Q > 4095) index++
  const alias = withCoefficient(publicKey, index, coefficient(publicKey, index) + Q)
  check(!nobleAccepts(L, alias), `premise: noble rejects the alias (coefficient ${index}: ${coefficient(publicKey, index)} → ${coefficient(alias, index)})`)
  check((await outcome(() => L.kem.encapsulate(alias))) === NOT_CANONICAL, 'wasm rejects the alias of a real key (c → c + 3329)')
}

async function testRhoNotChecked(L: Level): Promise<void> {
  const { publicKey } = await L.kem.generateKeyPair()
  const rhos: [string, Uint8Array][] = [
    ['all 0x00', new Uint8Array(32)],
    ['all 0xff', new Uint8Array(32).fill(0xff)],
    ['random', crypto.getRandomValues(new Uint8Array(32))],
  ]
  for (const [label, rho] of rhos) {
    const key = Uint8Array.from(publicKey)
    key.set(rho, L.tHatLen)
    check((await outcome(() => L.kem.encapsulate(key))) === 'accepted', `rho ${label} is accepted (§7.2 does not check the last 32 bytes)`)
  }
}

async function testSameOutputForSameRandomness(L: Level): Promise<void> {
  for (let i = 0; i < 4; i++) {
    const { publicKey } = L.noble.keygen(new Uint8Array(64).fill(0x40 + i))
    const m = new Uint8Array(32).fill(0x80 + i)
    const { result, requests } = await encapsulateWithSeed(L, publicKey, m)
    const expected = L.noble.encapsulate(publicKey, m)
    check(
      typeof result !== 'string' && requests.length === 1 && requests[0] === 32 &&
        arraysEqual(result.ciphertext, expected.cipherText) &&
        arraysEqual(result.sharedSecret, expected.sharedSecret),
      `valid key #${i}: same ciphertext and secret as noble for the same m (randomness requests: ${JSON.stringify(requests)})${typeof result === 'string' ? ` (${result})` : ''}`,
    )
  }
}

async function testWrongLengthStillRejected(L: Level): Promise<void> {
  const { publicKey } = await L.kem.generateKeyPair()
  for (const length of [0, L.ekLen - 1, L.ekLen + 1]) {
    const got = await outcome(() => L.kem.encapsulate(resized(publicKey, length)))
    check(got === `rejected: invalid encapsulation key length: expected ${L.ekLen} bytes`, `encapsulation key of ${length} bytes → ${got}`)
  }
}

// wasm must accept exactly the single-byte changes noble accepts. The key and
// every (position, value) pair derive from the seed, so a failure replays.
async function testDifferentialWithNoble(L: Level, fullScan: boolean): Promise<void> {
  const seed = sampleSeed()
  const next = mulberry32(seed)
  const { publicKey } = L.noble.keygen(bytesFrom(next, 64))
  const variants: [number, number][] = []
  if (fullScan) {
    for (let position = 0; position < L.ekLen; position++) for (let mask = 1; mask <= 255; mask++) variants.push([position, mask])
  } else {
    for (let i = 0; i < 4000; i++) variants.push([Math.floor(next() * L.ekLen), 1 + Math.floor(next() * 255)])
  }

  const counts = { accepted: 0, rejected: 0, disagreements: [] as string[] }
  for (const [position, mask] of variants) {
    const variant = Uint8Array.from(publicKey)
    variant[position] ^= mask
    const wasm = await outcome(() => L.kem.encapsulate(variant))
    const noble = nobleAccepts(L, variant)
    const agree = noble ? wasm === 'accepted' : wasm === NOT_CANONICAL
    if (!agree) {
      counts.disagreements.push(`position ${position}: 0x${publicKey[position].toString(16)} → 0x${variant[position].toString(16)}, noble ${noble ? 'accepts' : 'rejects'}, wasm ${wasm}`)
    }
    noble ? counts.accepted++ : counts.rejected++
  }
  const label = `${fullScan ? 'full scan' : 'sample'} of ${variants.length} single-byte changes (FIPS203_SEED=${seed}): noble accepts ${counts.accepted}, rejects ${counts.rejected}`
  check(counts.accepted > 0 && counts.rejected > 0, `${label}; both outcomes present`)
  check(counts.disagreements.length === 0, `wasm agrees with noble on every change${counts.disagreements.length ? ` — ${counts.disagreements.length} disagreements, first: ${counts.disagreements.slice(0, 5).join(' | ')}` : ''}`)
}

// ── Decapsulation key hash check (FIPS 203 §7.3) ───────────────────────────

async function testDkLayout(L: Level): Promise<void> {
  const keys = [
    ['wasm', await L.kem.generateKeyPair()],
    ['noble', L.noble.keygen(new Uint8Array(64).fill(0x51))],
  ] as const
  for (const [who, { publicKey, secretKey }] of keys) {
    check(
      secretKey.length === L.dkLen &&
        arraysEqual(secretKey.subarray(L.tHatLen, L.tHatLen + L.ekLen), publicKey) &&
        arraysEqual(secretKey.subarray(L.tHatLen + L.ekLen, L.tHatLen + L.ekLen + 32), sha3_256(publicKey)),
      `${who} dk holds ek at [${L.tHatLen}, ${L.tHatLen + L.ekLen}) and SHA3-256(ek) after it`,
    )
  }
}

async function testValidKeysDecapsulate(L: Level): Promise<void> {
  for (let i = 0; i < 4; i++) {
    const who = i % 2 === 0 ? 'wasm' : 'noble'
    const kp = who === 'wasm' ? await L.kem.generateKeyPair() : L.noble.keygen(new Uint8Array(64).fill(0x60 + i))
    const { cipherText, sharedSecret } = L.noble.encapsulate(kp.publicKey)
    const got = await attempt(() => L.kem.decapsulate(cipherText, kp.secretKey))
    check(
      typeof got !== 'string' && arraysEqual(got, sharedSecret),
      `valid ${who} key #${i} decapsulates to the sender's secret${typeof got === 'string' ? ` (${got})` : ''}`,
    )
  }
}

// One change per dk byte, compared with noble. ek and H(ek) must fail the hash
// check. §7.3 does not check dk_PKE or z, so those must still decapsulate: z only
// feeds implicit rejection (sender's secret), a changed dk_PKE decrypts to another
// message (implicit-rejection key, the same one noble returns).
async function testDkChangesAgainstNoble(L: Level): Promise<void> {
  const seed = sampleSeed()
  const next = mulberry32(seed)
  const { publicKey, secretKey } = L.noble.keygen(bytesFrom(next, 64))
  const { cipherText, sharedSecret } = L.noble.encapsulate(publicKey, bytesFrom(next, 32))
  const expectations: Record<string, string> = {
    'dk_PKE': 'no error, same implicit-rejection key as noble',
    'ek': 'hash check fails in wasm and noble',
    'H(ek)': 'hash check fails in wasm and noble',
    'z': "no error, sender's secret",
  }
  for (const { zone, start, end } of L.zones) {
    const wrong: string[] = []
    for (let position = start; position < end; position++) {
      const key = Uint8Array.from(secretKey)
      key[position] ^= 1 + Math.floor(next() * 255)
      const wasm = await attempt(() => L.kem.decapsulate(cipherText, key))
      const noble = nobleDecapsulate(L, cipherText, key)
      const ok = zone === 'ek' || zone === 'H(ek)'
        ? wasm === HASH_MISMATCH && typeof noble === 'string'
        : typeof wasm !== 'string' && typeof noble !== 'string' && arraysEqual(wasm, noble) &&
          arraysEqual(wasm, sharedSecret) === (zone === 'z')
      if (!ok) wrong.push(`${position}: wasm ${typeof wasm === 'string' ? wasm : 'secret'}, noble ${typeof noble === 'string' ? noble : 'secret'}`)
    }
    check(
      wrong.length === 0,
      `dk ${zone} [${start}, ${end}), one change per byte (FIPS203_SEED=${seed}): ${expectations[zone]}${wrong.length ? ` — ${wrong.length} wrong, first ${wrong.slice(0, 3).join('; ')}` : ''}`,
    )
  }
}

// A corrupted ciphertext is not an input-check failure: decapsulation returns
// the implicit-rejection key, without an error, and noble returns the same one.
async function testCiphertextCorruptionRegression(L: Level): Promise<void> {
  const seed = sampleSeed()
  const next = mulberry32(seed)
  const { publicKey, secretKey } = L.noble.keygen(bytesFrom(next, 64))
  const { cipherText, sharedSecret } = L.noble.encapsulate(publicKey, bytesFrom(next, 32))
  const counts = { threw: 0, senderSecret: 0, differsFromNoble: 0 }
  const examples: string[] = []
  for (let i = 0; i < 2000; i++) {
    const position = Math.floor(next() * L.ctLen)
    const ct = Uint8Array.from(cipherText)
    ct[position] ^= 1 + Math.floor(next() * 255)
    const wasm = await attempt(() => L.kem.decapsulate(ct, secretKey))
    if (typeof wasm === 'string') counts.threw++
    else if (arraysEqual(wasm, sharedSecret)) counts.senderSecret++
    else if (!arraysEqual(wasm, L.noble.decapsulate(ct, secretKey))) counts.differsFromNoble++
    else continue
    examples.push(`position ${position}: ${typeof wasm === 'string' ? wasm : 'unexpected secret'}`)
  }
  check(
    examples.length === 0,
    `2000 single-byte ciphertext changes (FIPS203_SEED=${seed}): no error, never the sender's secret, same key as noble ${JSON.stringify(counts)}${examples.length ? ` — first ${examples.slice(0, 3).join('; ')}` : ''}`,
  )
}

// With H(ek) recomputed over an aliased embedded ek, the key passes the §7.3 hash check,
// which is all FIPS 203 asks for and all noble checks. KeyGen never produces such a key
// and ml-kem 0.3 refuses to load it, so wasm rejects it. noble still decapsulates it, to
// an implicit-rejection key rather than the sender's secret: its H(ek) is not the one the
// sender hashed. Before 0.4.0 wasm did the same.
async function testAliasedEmbeddedEkRejected(L: Level): Promise<void> {
  const { publicKey, secretKey } = L.noble.keygen(new Uint8Array(64).fill(0x47))
  const { cipherText, sharedSecret } = L.noble.encapsulate(publicKey, new Uint8Array(32).fill(0x48))
  let index = 0
  while (coefficient(publicKey, index) + Q > 4095) index++
  const aliasedEk = withCoefficient(publicKey, index, coefficient(publicKey, index) + Q)
  const dk = Uint8Array.from(secretKey)
  dk.set(aliasedEk, L.tHatLen)
  dk.set(sha3_256(aliasedEk), L.tHatLen + L.ekLen)

  const noble = nobleDecapsulate(L, cipherText, dk)
  check(
    typeof noble !== 'string' && !arraysEqual(noble, sharedSecret),
    `premise: noble decapsulates the dk whose embedded ek is an alias (coefficient ${index}: ${coefficient(publicKey, index)} → ${coefficient(aliasedEk, index)}), with H(ek) recomputed, without an error and not to the sender's secret`,
  )
  const wasm = await outcome(() => L.kem.decapsulate(cipherText, dk))
  check(wasm === EMBEDDED_NOT_CANONICAL, `wasm rejects that dk → ${wasm}`)
}

async function testDecapsulateWrongLength(L: Level): Promise<void> {
  const kp = await L.kem.generateKeyPair()
  const { cipherText } = L.noble.encapsulate(kp.publicKey)
  for (const length of [0, L.dkLen - 1, L.dkLen + 1]) {
    const got = await outcome(() => L.kem.decapsulate(cipherText, resized(kp.secretKey, length)))
    check(got === `rejected: invalid decapsulation key length: expected ${L.dkLen} bytes`, `decapsulation key of ${length} bytes → ${got}`)
  }
  for (const length of [0, L.ctLen - 1, L.ctLen + 1]) {
    const got = await outcome(() => L.kem.decapsulate(resized(cipherText, length), kp.secretKey))
    check(got === `rejected: invalid ciphertext length: expected ${L.ctLen} bytes`, `ciphertext of ${length} bytes → ${got}`)
  }
}

// ── Runner ──────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const fullScan = process.argv.includes('--full-scan')
  console.log('=== FIPS 203 input checks (ML-KEM-768, ML-KEM-1024) ===')

  for (const L of LEVELS) {
    console.log(`\n--- ${L.name}: §7.2 encapsulation key modulus check ---`)
    await testGeneratedKeysAccepted(L)
    await testCoefficientBoundary(L)
    await testAliasRejected(L)
    await testRhoNotChecked(L)
    await testSameOutputForSameRandomness(L)
    await testWrongLengthStillRejected(L)
    await testDifferentialWithNoble(L, fullScan)

    console.log(`\n--- ${L.name}: §7.3 decapsulation key hash check ---`)
    await testDkLayout(L)
    await testValidKeysDecapsulate(L)
    await testDkChangesAgainstNoble(L)
    await testCiphertextCorruptionRegression(L)
    await testAliasedEmbeddedEkRejected(L)
    await testDecapsulateWrongLength(L)
  }

  if (failures > 0) {
    console.error(`\n=== ${failures} check(s) failed ===`)
    process.exit(1)
  }
  console.log('\n=== All checks passed ===')
}

main().catch((err) => {
  console.error('Test suite failed:', err)
  process.exit(1)
})
