// Wycheproof ML-KEM-768 vectors run against the wasm build.
//
// Source: https://github.com/C2SP/wycheproof, testvectors_v1/, at commit
// 3fa63dd0344abb611f1fb1d77e119938603ea230 (2026-09-02). Apache-2.0, see
// tests/vectors/wycheproof/LICENSE. The files are byte-for-byte copies (.gitattributes
// turns off line-ending conversion); their sha256 is checked before any vector runs.
//
// Every vector in the two files below runs, and the count is checked against the
// file's numberOfTests. An invalid vector that fits none of the expected rejection
// reasons is a FAIL, never skipped.
//
// Wycheproof ML-KEM-768 files deliberately not run, and why:
//   mlkem_768_test.json             decapsulation from a 64-byte seed (d || z); this
//                                   package takes the 2400-byte expanded key, not a seed
//   mlkem_768_keygen_seed_test.json key generation from a seed; this package only
//                                   generates keys from OS randomness
//   mlkem_512_*, mlkem_1024_*       other parameter sets; this package is ML-KEM-768 only
//
// Run with: npx tsx tests/wycheproof.ts

import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { encapsulate, decapsulate } from '../src/index.node.js'

const VECTORS = {
  encaps: {
    file: 'mlkem_768_encaps_test.json',
    sha256: '9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713',
  },
  decaps: {
    file: 'mlkem_768_semi_expanded_decaps_test.json',
    sha256: 'e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a',
  },
} as const

const EK_LENGTH = 'rejected: invalid encapsulation key length: expected 1184 bytes'
const NOT_CANONICAL = 'rejected: encapsulation key is not canonical'
const DK_LENGTH = 'rejected: invalid decapsulation key length: expected 2400 bytes'
const CT_LENGTH = 'rejected: invalid ciphertext length: expected 1088 bytes'
const HASH_MISMATCH = 'rejected: decapsulation key hash check failed'

interface EncapsTest { tcId: number; comment?: string; flags: string[]; ek: string; m: string; c: string; K: string; result: string }
interface DecapsTest { tcId: number; comment?: string; flags: string[]; dk: string; c: string; K: string; result: string }
interface VectorFile<T> { numberOfTests: number; testGroups: { parameterSet: string; source?: { name: string }; tests: T[] }[] }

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

function load<T>(name: keyof typeof VECTORS): VectorFile<T> {
  const { file, sha256 } = VECTORS[name]
  const bytes = readFileSync(new URL(`./vectors/wycheproof/${file}`, import.meta.url))
  const actual = createHash('sha256').update(bytes).digest('hex')
  if (actual !== sha256) throw new Error(`${file}: sha256 ${actual}, expected ${sha256}`)
  return JSON.parse(bytes.toString('utf8')) as VectorFile<T>
}

// The vector's message m is the 32 bytes wasm draws through crypto.getRandomValues.
async function encapsulateWithM(ek: Uint8Array, m: Uint8Array): Promise<{ got: string; requests: number[] }> {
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
    const r = await encapsulate(ek)
    return { got: `c=${toHex(r.ciphertext)} K=${toHex(r.sharedSecret)}`, requests }
  } catch (err) {
    return { got: `rejected: ${(err as Error).message}`, requests }
  } finally {
    if (own) Object.defineProperty(webCrypto, 'getRandomValues', own)
    else delete (webCrypto as { getRandomValues?: unknown }).getRandomValues
  }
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
  const data = load<EncapsTest>('encaps')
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
  const data = load<DecapsTest>('decaps')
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

// ── Runner ──────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  console.log('=== Wycheproof ML-KEM-768 (C2SP/wycheproof@3fa63dd) ===\n')
  console.log(`--- ${VECTORS.encaps.file} ---`)
  await testEncapsVectors()
  console.log(`\n--- ${VECTORS.decaps.file} ---`)
  await testDecapsVectors()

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
