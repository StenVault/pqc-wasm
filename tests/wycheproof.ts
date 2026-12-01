// Wycheproof ML-KEM-768 and ML-DSA-65 vectors run against the wasm build.
//
// Source: https://github.com/C2SP/wycheproof, testvectors_v1/. Apache-2.0, see
// tests/vectors/wycheproof/LICENSE. The files are byte-for-byte copies (.gitattributes
// turns off line-ending conversion); their sha256 is checked before any vector runs.
//   ML-KEM-768 files: commit 3fa63dd0344abb611f1fb1d77e119938603ea230 (2026-09-02)
//   ML-DSA-65 files:  commit 7a325932231bd7a724c791c8b0d65ea4d6d2f435 (2026-10-12),
//                     which regenerated nine ML-DSA vectors after 3fa63dd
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
// Wycheproof ML-KEM-768 files deliberately not run, and why:
//   mlkem_768_test.json             decapsulation from a 64-byte seed (d || z); this
//                                   package takes the 2400-byte expanded key, not a seed
//   mlkem_768_keygen_seed_test.json key generation from a seed; this package only
//                                   generates keys from OS randomness
//   mlkem_512_*, mlkem_1024_*       other parameter sets; this package is ML-KEM-768 only
//
// Wycheproof ML-DSA-65 files deliberately not run, and why:
//   mldsa_65_sign_noseed_test.json  signing from the expanded private key; this package
//                                   signs from the 32-byte seed
//   mldsa_44_*, mldsa_87_*          other parameter sets
//
// Run with: npx tsx tests/wycheproof.ts

import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { encapsulate, decapsulate, sign, verify } from '../src/index.node.js'

const VECTORS = {
  encaps: {
    file: 'mlkem_768_encaps_test.json',
    sha256: '9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713',
  },
  decaps: {
    file: 'mlkem_768_semi_expanded_decaps_test.json',
    sha256: 'e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a',
  },
  dsaSign: {
    file: 'mldsa_65_sign_seed_test.json',
    sha256: 'e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0',
  },
  dsaVerify: {
    file: 'mldsa_65_verify_test.json',
    sha256: '1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034',
  },
} as const

const EK_LENGTH = 'rejected: invalid encapsulation key length: expected 1184 bytes'
const NOT_CANONICAL = 'rejected: encapsulation key is not canonical'
const DK_LENGTH = 'rejected: invalid decapsulation key length: expected 2400 bytes'
const CT_LENGTH = 'rejected: invalid ciphertext length: expected 1088 bytes'
const HASH_MISMATCH = 'rejected: decapsulation key hash check failed'
const SK_LENGTH = 'rejected: invalid signing key length: expected 32 bytes'
const VK_LENGTH = 'rejected: invalid verifying key length: expected 1952 bytes'
const SIG_LENGTH = 'rejected: invalid signature length: expected 3309 bytes'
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

function load<F>(name: keyof typeof VECTORS): F {
  const { file, sha256 } = VECTORS[name]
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

// The vector's message m is the 32 bytes wasm draws through crypto.getRandomValues.
async function encapsulateWithM(ek: Uint8Array, m: Uint8Array): Promise<{ got: string; requests: number[] }> {
  return withRandomness(m, async () => {
    const r = await encapsulate(ek)
    return `c=${toHex(r.ciphertext)} K=${toHex(r.sharedSecret)}`
  })
}

async function decapsulateOutcome(c: Uint8Array, dk: Uint8Array): Promise<string> {
  try {
    return `K=${toHex(await decapsulate(c, dk))}`
  } catch (err) {
    return `rejected: ${(err as Error).message}`
  }
}

// ── Encapsulation (FIPS 203 §7.2) ──────────────────────────────────────────

function expectedEncaps(t: EncapsTest): string | null {
  if (t.result === 'valid') return `c=${t.c} K=${t.K}`
  if (t.result !== 'invalid') return null
  if (t.ek.length / 2 !== 1184) return EK_LENGTH
  // ModulusOverflow (CCTV) and "Public key not reduced": a coefficient ≥ q.
  return NOT_CANONICAL
}

async function testEncapsVectors(): Promise<void> {
  const data = load<VectorFile<EncapsTest>>('encaps')
  let ran = 0
  const tally: Record<string, number> = {}
  const wrong: string[] = []
  for (const group of data.testGroups) {
    check(group.parameterSet === 'ML-KEM-768', `encaps group ${group.source?.name}: parameter set ${group.parameterSet}`)
    for (const t of group.tests) {
      ran++
      const expected = expectedEncaps(t)
      const { got, requests } = await encapsulateWithM(hex(t.ek), hex(t.m))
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

function expectedDecaps(t: DecapsTest): string | null {
  if (t.result === 'valid') return `K=${t.K}`
  if (t.result !== 'invalid') return null
  if (t.flags.includes('IncorrectDecapsulationKeyLength')) return DK_LENGTH
  if (t.flags.includes('IncorrectCiphertextLength')) return CT_LENGTH
  if (t.flags.includes('InvalidDecapsulationKey')) return HASH_MISMATCH
  return null
}

async function testDecapsVectors(): Promise<void> {
  const data = load<VectorFile<DecapsTest>>('decaps')
  let ran = 0
  for (const group of data.testGroups) {
    check(group.parameterSet === 'ML-KEM-768', `decaps group ${group.source?.name}: parameter set ${group.parameterSet}`)
    for (const t of group.tests) {
      ran++
      const expected = expectedDecaps(t)
      const got = await decapsulateOutcome(hex(t.c), hex(t.dk))
      const ok = expected !== null && got === expected
      check(ok, `decaps tcId ${t.tcId} ${t.result}${t.flags.length ? ` ${t.flags.join('+')}` : ''} (${t.comment}): ${ok ? got.slice(0, 40) : `expected ${expected ?? 'an unclassified result'}, got ${got.slice(0, 80)}`}`)
    }
  }
  check(ran === data.numberOfTests, `decaps: ran ${ran} of ${data.numberOfTests} vectors`)
}

// ── ML-DSA-65 signing from the seed (FIPS 204) ─────────────────────────────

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

async function testDsaSignVectors(): Promise<void> {
  const data = load<DsaFile>('dsaSign')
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
        const got = await outcome(async () => toHex(await sign(msg, seed)))
        const expected = t.flags.includes('IncorrectPrivateKeyLength') ? SK_LENGTH : null
        if (got !== expected) wrong.push(`${where}: expected ${expected ?? 'an unclassified rejection'}, got ${got.slice(0, 80)}`)
        continue
      }

      // With OS randomness: a signature that verifies, and is not the deterministic one.
      const hedged = await sign(msg, seed)
      if (!(await verify(msg, hedged, publicKey))) wrong.push(`${where}: the hedged signature does not verify`)
      if (t.flags.includes('Randomized')) {
        if (!(await verify(msg, hex(t.sig ?? ''), publicKey))) wrong.push(`${where}: the vector's signature does not verify`)
        continue
      }
      if (toHex(hedged) === t.sig) wrong.push(`${where}: OS randomness gave the deterministic signature`)

      const { got, requests } = await withRandomness(new Uint8Array(32), async () => toHex(await sign(msg, seed)))
      if (got !== t.sig || requests.length !== 1 || requests[0] !== 32) {
        wrong.push(`${where}: with rnd = 0 expected the vector's signature, got ${got.slice(0, 40)}..., randomness requests ${JSON.stringify(requests)}`)
      }
    }
  }
  reportSkips('sign', ran, skipped, data.numberOfTests)
  for (const [label, n] of Object.entries(tally)) console.log(`      ${n} × ${label}`)
  check(wrong.length === 0, `sign: with rnd = 0 every deterministic vector gives its signature byte for byte; with OS randomness every signature differs from it and verifies; malformed seeds are rejected${wrong.length ? ` — ${wrong.length} wrong:\n        ${wrong.slice(0, 10).join('\n        ')}` : ''}`)
}

// ── ML-DSA-65 verification (FIPS 204) ──────────────────────────────────────

// A bad signature may be refused with false or with an encoding error, as long as
// it is refused; wrong lengths must give their own messages.
function dsaVerifyAccepted(t: DsaTest, got: string): boolean {
  if (t.result === 'valid') return got === 'true'
  if (t.flags.includes('IncorrectPublicKeyLength')) return got === VK_LENGTH
  if (t.flags.includes('IncorrectSignatureLength')) return got === SIG_LENGTH
  return got === 'false' || got === SIG_ENCODING
}

async function testDsaVerifyVectors(): Promise<void> {
  const data = load<DsaFile>('dsaVerify')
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
      const got = await outcome(async () => String(await verify(hex(t.msg), hex(t.sig ?? ''), publicKey)))
      const label = `${t.result} ${t.flags.join('+') || '(no flags)'} → ${got}`
      tally[label] = (tally[label] ?? 0) + 1
      if (!dsaVerifyAccepted(t, got)) wrong.push(`tcId ${t.tcId} ${t.result} ${t.flags.join('+')}: got ${got}`)
    }
  }
  reportSkips('verify', ran, skipped, data.numberOfTests)
  for (const [label, n] of Object.entries(tally)) console.log(`      ${n} × ${label}`)
  check(wrong.length === 0, `verify: valid signatures verify, invalid ones are refused for the expected reason${wrong.length ? ` — ${wrong.length} wrong:\n        ${wrong.slice(0, 10).join('\n        ')}` : ''}`)
}

// ── Runner ──────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  console.log('=== Wycheproof ML-KEM-768 (C2SP/wycheproof@3fa63dd) and ML-DSA-65 (@7a32593) ===\n')
  console.log(`--- ${VECTORS.encaps.file} ---`)
  await testEncapsVectors()
  console.log(`\n--- ${VECTORS.decaps.file} ---`)
  await testDecapsVectors()
  console.log(`\n--- ${VECTORS.dsaSign.file} ---`)
  await testDsaSignVectors()
  console.log(`\n--- ${VECTORS.dsaVerify.file} ---`)
  await testDsaVerifyVectors()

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
