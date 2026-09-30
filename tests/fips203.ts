// FIPS 203 input checks for ML-KEM-768, cross-checked against @noble/post-quantum,
// which enforces them:
//   §7.2 encapsulation key: every 12-bit coefficient of ek[0..1152] is below q = 3329
//
// Run with: npx tsx tests/fips203.ts
//   FIPS203_SEED=<uint32>  replays the sampled differential run (the seed is printed)
//   --full-scan            checks every single-byte change of one key (~300k variants)

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { generateKemKeyPair, encapsulate, decapsulate } from '../src/index.node.js'

const Q = 3329
const EK_LEN = 1184
const T_HAT_LEN = 1152
const NOT_CANONICAL = 'rejected: encapsulation key is not canonical'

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

// t̂ packs 768 coefficients as 12-bit values, two per 3-byte group:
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
async function encapsulateWithSeed(publicKey: Uint8Array, m: Uint8Array) {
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
    return { result: await attempt(() => encapsulate(publicKey)), requests }
  } finally {
    if (own) Object.defineProperty(webCrypto, 'getRandomValues', own)
    else delete (webCrypto as { getRandomValues?: unknown }).getRandomValues
  }
}

function nobleAccepts(publicKey: Uint8Array): boolean {
  try {
    ml_kem768.encapsulate(publicKey)
    return true
  } catch {
    return false
  }
}

// ── Encapsulation key modulus check (FIPS 203 §7.2) ────────────────────────

async function testGeneratedKeysAccepted(): Promise<void> {
  for (let i = 0; i < 8; i++) {
    const kp = await generateKemKeyPair()
    const r = await attempt(() => encapsulate(kp.publicKey))
    const ss = typeof r === 'string' ? r : await attempt(() => decapsulate(r.ciphertext, kp.secretKey))
    check(
      typeof r !== 'string' && typeof ss !== 'string' && arraysEqual(ss, r.sharedSecret),
      `wasm-generated key #${i} is accepted and round-trips${typeof ss === 'string' ? ` (${ss})` : ''}`,
    )
  }
  for (let i = 0; i < 8; i++) {
    const kp = ml_kem768.keygen(new Uint8Array(64).fill(i))
    const r = await attempt(() => encapsulate(kp.publicKey))
    check(
      typeof r !== 'string' && arraysEqual(ml_kem768.decapsulate(r.ciphertext, kp.secretKey), r.sharedSecret),
      `noble key from seed ${i} is accepted and noble decapsulates to the same secret${typeof r === 'string' ? ` (${r})` : ''}`,
    )
  }
}

async function testCoefficientBoundary(): Promise<void> {
  const { publicKey } = ml_kem768.keygen(new Uint8Array(64).fill(0x33))
  for (const [value, expected] of [[Q - 1, 'accepted'], [Q, NOT_CANONICAL], [4095, NOT_CANONICAL]] as const) {
    const wrong: string[] = []
    for (let index = 0; index < 768; index++) {
      const got = await outcome(() => encapsulate(withCoefficient(publicKey, index, value)))
      if (got !== expected) wrong.push(`#${index}: ${got}`)
    }
    check(wrong.length === 0, `coefficient = ${value} at each of the 768 positions → ${expected}${wrong.length ? ` (${wrong.length} wrong, first ${wrong.slice(0, 3).join('; ')})` : ''}`)
  }
}

async function testAliasRejected(): Promise<void> {
  // c and c + q are the same field element: without the check this second
  // encoding of a real key encapsulates to that key's holder.
  const { publicKey } = await generateKemKeyPair()
  let index = 0
  while (coefficient(publicKey, index) + Q > 4095) index++
  const alias = withCoefficient(publicKey, index, coefficient(publicKey, index) + Q)
  check(!nobleAccepts(alias), `premise: noble rejects the alias (coefficient ${index}: ${coefficient(publicKey, index)} → ${coefficient(alias, index)})`)
  check((await outcome(() => encapsulate(alias))) === NOT_CANONICAL, 'wasm rejects the alias of a real key (c → c + 3329)')
}

async function testRhoNotChecked(): Promise<void> {
  const { publicKey } = await generateKemKeyPair()
  const rhos: [string, Uint8Array][] = [
    ['all 0x00', new Uint8Array(32)],
    ['all 0xff', new Uint8Array(32).fill(0xff)],
    ['random', crypto.getRandomValues(new Uint8Array(32))],
  ]
  for (const [label, rho] of rhos) {
    const key = Uint8Array.from(publicKey)
    key.set(rho, T_HAT_LEN)
    check((await outcome(() => encapsulate(key))) === 'accepted', `rho ${label} is accepted (§7.2 does not check the last 32 bytes)`)
  }
}

async function testSameOutputForSameRandomness(): Promise<void> {
  for (let i = 0; i < 4; i++) {
    const { publicKey } = ml_kem768.keygen(new Uint8Array(64).fill(0x40 + i))
    const m = new Uint8Array(32).fill(0x80 + i)
    const { result, requests } = await encapsulateWithSeed(publicKey, m)
    const expected = ml_kem768.encapsulate(publicKey, m)
    check(
      typeof result !== 'string' && requests.length === 1 && requests[0] === 32 &&
        arraysEqual(result.ciphertext, expected.cipherText) &&
        arraysEqual(result.sharedSecret, expected.sharedSecret),
      `valid key #${i}: same ciphertext and secret as noble for the same m (randomness requests: ${JSON.stringify(requests)})${typeof result === 'string' ? ` (${result})` : ''}`,
    )
  }
}

async function testWrongLengthStillRejected(): Promise<void> {
  const { publicKey } = await generateKemKeyPair()
  for (const length of [0, EK_LEN - 1, EK_LEN + 1]) {
    const key = new Uint8Array(length)
    key.set(publicKey.subarray(0, length))
    const got = await outcome(() => encapsulate(key))
    check(got === 'rejected: invalid encapsulation key length: expected 1184 bytes', `encapsulation key of ${length} bytes → ${got}`)
  }
}

// wasm must accept exactly the single-byte changes noble accepts. The key and
// every (position, value) pair derive from the seed, so a failure replays.
async function testDifferentialWithNoble(fullScan: boolean): Promise<void> {
  const seed = sampleSeed()
  const next = mulberry32(seed)
  const { publicKey } = ml_kem768.keygen(bytesFrom(next, 64))
  const variants: [number, number][] = []
  if (fullScan) {
    for (let position = 0; position < EK_LEN; position++) for (let mask = 1; mask <= 255; mask++) variants.push([position, mask])
  } else {
    for (let i = 0; i < 4000; i++) variants.push([Math.floor(next() * EK_LEN), 1 + Math.floor(next() * 255)])
  }

  const counts = { accepted: 0, rejected: 0, disagreements: [] as string[] }
  for (const [position, mask] of variants) {
    const variant = Uint8Array.from(publicKey)
    variant[position] ^= mask
    const wasm = await outcome(() => encapsulate(variant))
    const noble = nobleAccepts(variant)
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

// ── Runner ──────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const fullScan = process.argv.includes('--full-scan')
  console.log('=== FIPS 203 input checks (ML-KEM-768) ===\n')

  console.log('--- §7.2 encapsulation key modulus check ---')
  await testGeneratedKeysAccepted()
  await testCoefficientBoundary()
  await testAliasRejected()
  await testRhoNotChecked()
  await testSameOutputForSameRandomness()
  await testWrongLengthStillRejected()
  await testDifferentialWithNoble(fullScan)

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
