// Wycheproof ML-KEM and ML-DSA vectors run against the wasm build, at both
// parameter sets of each.
//
// Source: https://github.com/C2SP/wycheproof, testvectors_v1/. Apache-2.0, see
// tests/vectors/wycheproof/LICENSE. The files are byte-for-byte copies (.gitattributes
// turns off line-ending conversion); their sha256 is checked before any vector runs.
//   ML-KEM files: commit 3fa63dd0344abb611f1fb1d77e119938603ea230 (2026-09-02)
//   ML-DSA files: commit 7a325932231bd7a724c791c8b0d65ea4d6d2f435 (2026-10-12),
//                 which regenerated some ML-DSA vectors after 3fa63dd
//
// Every vector in the ML-KEM files runs, and the count is checked against the
// file's numberOfTests. An invalid vector that fits none of the expected rejection
// reasons is a FAIL, never skipped. In the ML-DSA files, only vectors the bindings
// cannot express are skipped (a non-empty context, a precomputed mu); each skip is
// counted by reason, and ran + skipped must equal numberOfTests.
//
// Signing is hedged: wasm draws 32 bytes of rnd through crypto.getRandomValues for
// every signature. Pinning them to zero gives FIPS 204's deterministic variant, so
// the deterministic vectors are compared byte for byte that way.
//
// Wycheproof files deliberately not run, and why:
//   mlkem_*_test.json               decapsulation from a 64-byte seed (d || z); this
//                                   package takes the expanded key, not a seed
//   mlkem_*_keygen_seed_test.json   key generation from a seed; this package only
//                                   generates keys from OS randomness
//   mldsa_*_sign_noseed_test.json   signing from the expanded private key; this package
//                                   signs from the 32-byte seed
//   mlkem_512_*, mldsa_44_*         parameter sets this package does not expose
//
// Run with: npx tsx tests/wycheproof.ts

import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { mlKem768, mlKem1024, mlDsa65, mlDsa87, type Kem, type SignatureScheme } from '../src/index.node.js'

interface VectorSource { file: string; sha256: string }

interface KemLevel {
  kem: Kem
  ekLen: number
  dkLen: number
  ctLen: number
  encaps: VectorSource
  decaps: VectorSource
}

interface DsaLevel {
  dsa: SignatureScheme
  vkLen: number
  sigLen: number
  sign: VectorSource
  verify: VectorSource
}

const KEM_LEVELS: KemLevel[] = [
  {
    kem: mlKem768, ekLen: 1184, dkLen: 2400, ctLen: 1088,
    encaps: { file: 'mlkem_768_encaps_test.json', sha256: '9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713' },
    decaps: { file: 'mlkem_768_semi_expanded_decaps_test.json', sha256: 'e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a' },
  },
  {
    kem: mlKem1024, ekLen: 1568, dkLen: 3168, ctLen: 1568,
    encaps: { file: 'mlkem_1024_encaps_test.json', sha256: 'da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e' },
    decaps: { file: 'mlkem_1024_semi_expanded_decaps_test.json', sha256: 'a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c' },
  },
]

const DSA_LEVELS: DsaLevel[] = [
  {
    dsa: mlDsa65, vkLen: 1952, sigLen: 3309,
    sign: { file: 'mldsa_65_sign_seed_test.json', sha256: 'e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0' },
    verify: { file: 'mldsa_65_verify_test.json', sha256: '1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034' },
  },
  {
    dsa: mlDsa87, vkLen: 2592, sigLen: 4627,
    sign: { file: 'mldsa_87_sign_seed_test.json', sha256: '6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e' },
    verify: { file: 'mldsa_87_verify_test.json', sha256: '54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14' },
  },
]

const NOT_CANONICAL = 'rejected: encapsulation key is not canonical'
const HASH_MISMATCH = 'rejected: decapsulation key hash check failed'
const SK_LENGTH = 'rejected: invalid signing key length: expected 32 bytes'
const SIG_ENCODING = 'rejected: invalid signature encoding'

interface EncapsTest { tcId: number; comment?: string; flags: string[]; ek: string; m: string; c: string; K: string; result: string }
interface DecapsTest { tcId: number; comment?: string; flags: string[]; dk: string; c: string; K: string; result: string }
interface VectorFile<T> { numberOfTests: number; testGroups: { parameterSet: string; source?: { name: string }; tests: T[] }[] }
interface DsaTest { tcId: number; comment?: string; flags: string[]; msg: string; ctx?: string; sig?: string; result: string }
interface DsaFile { numberOfTests: number; testGroups: { privateSeed?: string | null; publicKey: string | null; tests: DsaTest[] }[] }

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

const hex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'hex'))
const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex')

function load<F>({ file, sha256 }: VectorSource): F {
  const bytes = readFileSync(new URL(`./vectors/wycheproof/${file}`, import.meta.url))
  const actual = createHash('sha256').update(bytes).digest('hex')
  if (actual !== sha256) throw new Error(`${file}: sha256 ${actual}, expected ${sha256}`)
  return JSON.parse(bytes.toString('utf8')) as F
}

// The result as a string, or "rejected: <message>" when it throws.
async function outcome(fn: () => Promise<string>): Promise<string> {
  try {
    return await fn()
  } catch (err) {
    return `rejected: ${(err as Error).message}`
  }
}

// Runs fn with crypto.getRandomValues filled from `bytes`, and records the size of
// each request: wasm draws encapsulation's m and signing's rnd that way.
async function withRandomness(bytes: Uint8Array, fn: () => Promise<string>): Promise<{ got: string; requests: number[] }> {
  const webCrypto = globalThis.crypto
  const own = Object.getOwnPropertyDescriptor(webCrypto, 'getRandomValues')
  const requests: number[] = []
  webCrypto.getRandomValues = (<T extends ArrayBufferView | null>(array: T): T => {
    const view = array as unknown as Uint8Array
    requests.push(view.length)
    view.set(bytes.subarray(0, view.length))
    return array
  }) as typeof webCrypto.getRandomValues
  try {
    return { got: await outcome(fn), requests }
  } finally {
    if (own) Object.defineProperty(webCrypto, 'getRandomValues', own)
    else delete (webCrypto as { getRandomValues?: unknown }).getRandomValues
  }
}

// ── Encapsulation (FIPS 203 §7.2) ──────────────────────────────────────────

function expectedEncaps(L: KemLevel, t: EncapsTest): string | null {
  if (t.result === 'valid') return `c=${t.c} K=${t.K}`
  if (t.result !== 'invalid') return null
  if (t.ek.length / 2 !== L.ekLen) return `rejected: invalid encapsulation key length: expected ${L.ekLen} bytes`
  // ModulusOverflow (CCTV) and "Public key not reduced": a coefficient ≥ q.
  return NOT_CANONICAL
}

async function testEncapsVectors(L: KemLevel): Promise<void> {
  const data = load<VectorFile<EncapsTest>>(L.encaps)
  let ran = 0
  const tally: Record<string, number> = {}
  const wrong: string[] = []
  for (const group of data.testGroups) {
    check(group.parameterSet === L.kem.name, `encaps group ${group.source?.name}: parameter set ${group.parameterSet}`)
    for (const t of group.tests) {
      ran++
      const expected = expectedEncaps(L, t)
      // The vector's message m is the 32 bytes wasm draws through crypto.getRandomValues.
      const { got, requests } = await withRandomness(hex(t.m), async () => {
        const r = await L.kem.encapsulate(hex(t.ek))
        return `c=${toHex(r.ciphertext)} K=${toHex(r.sharedSecret)}`
      })
      const seedPinned = t.result !== 'valid' || (requests.length === 1 && requests[0] === 32)
      const kind = (t.comment ?? group.source?.name ?? '').replace(/\d+$/, 'N')
      const label = `${t.result}${t.flags.length ? ` ${t.flags.join('+')}` : ''} (${kind})`
      tally[label] = (tally[label] ?? 0) + 1
      if (expected === null || got !== expected || !seedPinned) {
        wrong.push(`tcId ${t.tcId} ${label}: expected ${expected ?? 'an unclassified result'}, got ${got.slice(0, 80)}, randomness requests ${JSON.stringify(requests)}`)
      }
    }
  }
  check(ran === data.numberOfTests, `encaps: ran ${ran} of ${data.numberOfTests} vectors`)
  for (const [label, n] of Object.entries(tally)) console.log(`      ${n} × ${label}`)
  check(wrong.length === 0, `encaps: every vector gives the expected ciphertext and key, or the expected rejection${wrong.length ? ` — ${wrong.length} wrong:\n        ${wrong.slice(0, 10).join('\n        ')}` : ''}`)
}

// ── Decapsulation (FIPS 203 §7.3) ──────────────────────────────────────────

function expectedDecaps(L: KemLevel, t: DecapsTest): string | null {
  if (t.result === 'valid') return `K=${t.K}`
  if (t.result !== 'invalid') return null
  if (t.flags.includes('IncorrectDecapsulationKeyLength')) return `rejected: invalid decapsulation key length: expected ${L.dkLen} bytes`
  if (t.flags.includes('IncorrectCiphertextLength')) return `rejected: invalid ciphertext length: expected ${L.ctLen} bytes`
  if (t.flags.includes('InvalidDecapsulationKey')) return HASH_MISMATCH
  return null
}

async function testDecapsVectors(L: KemLevel): Promise<void> {
  const data = load<VectorFile<DecapsTest>>(L.decaps)
  let ran = 0
  for (const group of data.testGroups) {
    check(group.parameterSet === L.kem.name, `decaps group ${group.source?.name}: parameter set ${group.parameterSet}`)
    for (const t of group.tests) {
      ran++
      const expected = expectedDecaps(L, t)
      const got = await outcome(async () => `K=${toHex(await L.kem.decapsulate(hex(t.c), hex(t.dk)))}`)
      const ok = expected !== null && got === expected
      check(ok, `decaps tcId ${t.tcId} ${t.result}${t.flags.length ? ` ${t.flags.join('+')}` : ''} (${t.comment}): ${ok ? got.slice(0, 40) : `expected ${expected ?? 'an unclassified result'}, got ${got.slice(0, 80)}`}`)
    }
  }
  check(ran === data.numberOfTests, `decaps: ran ${ran} of ${data.numberOfTests} vectors`)
}

// ── ML-DSA signing from the seed (FIPS 204) ────────────────────────────────

function skipReason(t: DsaTest): string | null {
  if (t.ctx) return 'non-empty context; the bindings use the empty one'
  if (t.flags.includes('Internal')) return 'signs a precomputed mu; the bindings have no counterpart'
  return null
}

function reportSkips(what: string, ran: number, skipped: Record<string, number>, total: number): void {
  const nSkipped = Object.values(skipped).reduce((a, b) => a + b, 0)
  check(ran + nSkipped === total, `${what}: ran ${ran}, skipped ${nSkipped}, of ${total} vectors`)
  for (const [reason, n] of Object.entries(skipped)) console.log(`      skipped ${n}: ${reason}`)
}

async function testDsaSignVectors(L: DsaLevel): Promise<void> {
  const { dsa } = L
  const data = load<DsaFile>(L.sign)
  let ran = 0
  const skipped: Record<string, number> = {}
  const tally: Record<string, number> = {}
  const wrong: string[] = []
  for (const group of data.testGroups) {
    const seed = hex(group.privateSeed ?? '')
    // Null in the groups with a malformed seed, whose vectors never use it.
    const publicKey = hex(group.publicKey ?? '')
    for (const t of group.tests) {
      const reason = skipReason(t)
      if (reason) {
        skipped[reason] = (skipped[reason] ?? 0) + 1
        continue
      }
      ran++
      const msg = hex(t.msg)
      const label = `${t.result} ${t.flags.join('+')}`
      tally[label] = (tally[label] ?? 0) + 1
      const where = `tcId ${t.tcId} ${label}`

      if (t.result !== 'valid') {
        const got = await outcome(async () => toHex(await dsa.sign(msg, seed)))
        const expected = t.flags.includes('IncorrectPrivateKeyLength') ? SK_LENGTH : null
        if (got !== expected) wrong.push(`${where}: expected ${expected ?? 'an unclassified rejection'}, got ${got.slice(0, 80)}`)
        continue
      }

      // With OS randomness: a signature that verifies, and is not the deterministic one.
      const hedged = await dsa.sign(msg, seed)
      if (!(await dsa.verify(msg, hedged, publicKey))) wrong.push(`${where}: the hedged signature does not verify`)
      if (t.flags.includes('Randomized')) {
        if (!(await dsa.verify(msg, hex(t.sig ?? ''), publicKey))) wrong.push(`${where}: the vector's signature does not verify`)
        continue
      }
      if (toHex(hedged) === t.sig) wrong.push(`${where}: OS randomness gave the deterministic signature`)

      const { got, requests } = await withRandomness(new Uint8Array(32), async () => toHex(await dsa.sign(msg, seed)))
      if (got !== t.sig || requests.length !== 1 || requests[0] !== 32) {
        wrong.push(`${where}: with rnd = 0 expected the vector's signature, got ${got.slice(0, 40)}..., randomness requests ${JSON.stringify(requests)}`)
      }
    }
  }
  reportSkips('sign', ran, skipped, data.numberOfTests)
  for (const [label, n] of Object.entries(tally)) console.log(`      ${n} × ${label}`)
  check(wrong.length === 0, `sign: with rnd = 0 every deterministic vector gives its signature byte for byte; with OS randomness every signature differs from it and verifies; malformed seeds are rejected${wrong.length ? ` — ${wrong.length} wrong:\n        ${wrong.slice(0, 10).join('\n        ')}` : ''}`)
}

// ── ML-DSA verification (FIPS 204) ─────────────────────────────────────────

// A bad signature may be refused with false or with an encoding error, as long as
// it is refused; wrong lengths must give their own messages.
function dsaVerifyAccepted(L: DsaLevel, t: DsaTest, got: string): boolean {
  if (t.result === 'valid') return got === 'true'
  if (t.flags.includes('IncorrectPublicKeyLength')) return got === `rejected: invalid verifying key length: expected ${L.vkLen} bytes`
  if (t.flags.includes('IncorrectSignatureLength')) return got === `rejected: invalid signature length: expected ${L.sigLen} bytes`
  return got === 'false' || got === SIG_ENCODING
}

async function testDsaVerifyVectors(L: DsaLevel): Promise<void> {
  const data = load<DsaFile>(L.verify)
  let ran = 0
  const skipped: Record<string, number> = {}
  const tally: Record<string, number> = {}
  const wrong: string[] = []
  for (const group of data.testGroups) {
    const publicKey = hex(group.publicKey ?? '')
    for (const t of group.tests) {
      const reason = skipReason(t)
      if (reason) {
        skipped[reason] = (skipped[reason] ?? 0) + 1
        continue
      }
      ran++
      const got = await outcome(async () => String(await L.dsa.verify(hex(t.msg), hex(t.sig ?? ''), publicKey)))
      const label = `${t.result} ${t.flags.join('+') || '(no flags)'} → ${got}`
      tally[label] = (tally[label] ?? 0) + 1
      if (!dsaVerifyAccepted(L, t, got)) wrong.push(`tcId ${t.tcId} ${t.result} ${t.flags.join('+')}: got ${got}`)
    }
  }
  reportSkips('verify', ran, skipped, data.numberOfTests)
  for (const [label, n] of Object.entries(tally)) console.log(`      ${n} × ${label}`)
  check(wrong.length === 0, `verify: valid signatures verify, invalid ones are refused for the expected reason${wrong.length ? ` — ${wrong.length} wrong:\n        ${wrong.slice(0, 10).join('\n        ')}` : ''}`)
}

// ── Runner ──────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  console.log('=== Wycheproof ML-KEM (C2SP/wycheproof@3fa63dd) and ML-DSA (@7a32593) ===')
  for (const L of KEM_LEVELS) {
    console.log(`\n--- ${L.encaps.file} ---`)
    await testEncapsVectors(L)
    console.log(`\n--- ${L.decaps.file} ---`)
    await testDecapsVectors(L)
  }
  for (const L of DSA_LEVELS) {
    console.log(`\n--- ${L.sign.file} ---`)
    await testDsaSignVectors(L)
    console.log(`\n--- ${L.verify.file} ---`)
    await testDsaVerifyVectors(L)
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
