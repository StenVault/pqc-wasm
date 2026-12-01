// Interoperability tests for @stenvault/pqc-wasm
//
// These tests validate:
// 1. Self-roundtrip: generate → encapsulate → decapsulate returns same shared secret
// 2. Self-roundtrip: generate → sign → verify returns true
// 3. Cross-library interop with @openforge-sh/liboqs (4 directions), at both
//    parameter sets of ML-KEM and ML-DSA
//
// Run with: npx tsx tests/interop.ts
// Requires both @stenvault/pqc-wasm (built) and @openforge-sh/liboqs installed

import {
  generateKemKeyPair,
  encapsulate,
  decapsulate,
  generateSignatureKeyPair,
  sign,
  verify,
  mlKem768,
  mlKem1024,
  mlDsa65,
  mlDsa87,
  type Kem,
  type SignatureScheme,
} from '../src/index.node.js'
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'

// ── Helpers ─────────────────────────────────────────────────────────────────

function arraysEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

function assert(condition: boolean, message: string): void {
  if (!condition) {
    console.error(`FAIL: ${message}`)
    process.exit(1)
  }
  console.log(`PASS: ${message}`)
}

// ── Self-roundtrip tests ────────────────────────────────────────────────────

async function testKemSelfRoundtrip(): Promise<void> {
  const kp = await generateKemKeyPair()
  assert(kp.publicKey.length === 1184, 'ML-KEM-768 public key is 1184 bytes')
  assert(kp.secretKey.length === 2400, 'ML-KEM-768 secret key is 2400 bytes')

  const { ciphertext, sharedSecret } = await encapsulate(kp.publicKey)
  assert(ciphertext.length === 1088, 'ML-KEM-768 ciphertext is 1088 bytes')
  assert(sharedSecret.length === 32, 'ML-KEM-768 shared secret is 32 bytes')

  const decrypted = await decapsulate(ciphertext, kp.secretKey)
  assert(decrypted.length === 32, 'Decapsulated shared secret is 32 bytes')
  assert(arraysEqual(sharedSecret, decrypted), 'KEM self-roundtrip: shared secrets match')
}

async function testDsaSelfRoundtrip(): Promise<void> {
  const kp = await generateSignatureKeyPair()
  assert(kp.publicKey.length === 1952, 'ML-DSA-65 public key is 1952 bytes')
  assert(kp.secretKey.length === 32, 'ML-DSA-65 secret key seed is 32 bytes (FIPS 204 canonical)')

  const message = new TextEncoder().encode('StenVault interop test message')
  const signature = await sign(message, kp.secretKey)
  assert(signature.length === 3309, 'ML-DSA-65 signature is 3309 bytes')

  const valid = await verify(message, signature, kp.publicKey)
  assert(valid, 'DSA self-roundtrip: signature verifies')

  // Tampered message should fail
  const tampered = new TextEncoder().encode('StenVault interop test message!')
  const invalid = await verify(tampered, signature, kp.publicKey)
  assert(!invalid, 'DSA self-roundtrip: tampered message rejects')

  // Hedged signing, FIPS 204's default: every signature draws fresh randomness.
  const again = await sign(message, kp.secretKey)
  assert(!arraysEqual(signature, again), 'DSA hedged: two signatures of the same message differ')
  assert(await verify(message, again, kp.publicKey), 'DSA hedged: the second signature verifies too')
  assert(
    ml_dsa65.verify(signature, message, kp.publicKey) && ml_dsa65.verify(again, message, kp.publicKey),
    'DSA hedged: @noble/post-quantum verifies both signatures',
  )
}

async function testLevel5SelfRoundtrip(): Promise<void> {
  const kp = await mlKem1024.generateKeyPair()
  assert(kp.publicKey.length === 1568, 'ML-KEM-1024 public key is 1568 bytes')
  assert(kp.secretKey.length === 3168, 'ML-KEM-1024 secret key is 3168 bytes')
  const { ciphertext, sharedSecret } = await mlKem1024.encapsulate(kp.publicKey)
  assert(ciphertext.length === 1568, 'ML-KEM-1024 ciphertext is 1568 bytes')
  assert(sharedSecret.length === 32, 'ML-KEM-1024 shared secret is 32 bytes')
  assert(arraysEqual(sharedSecret, await mlKem1024.decapsulate(ciphertext, kp.secretKey)), 'ML-KEM-1024 self-roundtrip: shared secrets match')

  const sigKp = await mlDsa87.generateKeyPair()
  assert(sigKp.publicKey.length === 2592, 'ML-DSA-87 public key is 2592 bytes')
  assert(sigKp.secretKey.length === 32, 'ML-DSA-87 secret key seed is 32 bytes')
  const message = new TextEncoder().encode('StenVault interop test message')
  const signature = await mlDsa87.sign(message, sigKp.secretKey)
  assert(signature.length === 4627, 'ML-DSA-87 signature is 4627 bytes')
  assert(await mlDsa87.verify(message, signature, sigKp.publicKey), 'ML-DSA-87 self-roundtrip: signature verifies')
  const tampered = new TextEncoder().encode('StenVault interop test message!')
  assert(!(await mlDsa87.verify(tampered, signature, sigKp.publicKey)), 'ML-DSA-87 self-roundtrip: tampered message rejects')
  const again = await mlDsa87.sign(message, sigKp.secretKey)
  assert(!arraysEqual(signature, again), 'ML-DSA-87 hedged: two signatures of the same message differ')
  assert(
    ml_dsa87.verify(signature, message, sigKp.publicKey) && ml_dsa87.verify(again, message, sigKp.publicKey),
    'ML-DSA-87 hedged: @noble/post-quantum verifies both signatures',
  )
}

// ── Input validation tests ─────────────────────────────────────────────────
// These guard the length checks added in src/lib.rs so they don't regress
// silently. Every wasm-exported entry point that takes a byte slice rejects
// wrong-sized input with a JsError — we assert the Promise rejects.

async function expectReject(label: string, fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn()
  } catch {
    console.log(`PASS: ${label}`)
    return
  }
  console.error(`FAIL: ${label} — expected rejection, got success`)
  process.exit(1)
}

async function testInputValidation(): Promise<void> {
  const kemKp = await generateKemKeyPair()
  const sigKp = await generateSignatureKeyPair()
  const msg = new TextEncoder().encode('validation probe')
  const goodSig = await sign(msg, sigKp.secretKey)

  await expectReject(
    'encapsulate rejects wrong-size public key',
    () => encapsulate(new Uint8Array(1183)),
  )
  await expectReject(
    'decapsulate rejects wrong-size secret key',
    () => decapsulate(new Uint8Array(1088), new Uint8Array(2399)),
  )
  await expectReject(
    'decapsulate rejects wrong-size ciphertext',
    () => decapsulate(new Uint8Array(1087), kemKp.secretKey),
  )
  await expectReject(
    'sign rejects wrong-size signing key seed',
    () => sign(msg, new Uint8Array(31)),
  )
  await expectReject(
    'verify rejects wrong-size verifying key',
    () => verify(msg, goodSig, new Uint8Array(1951)),
  )
  await expectReject(
    'verify rejects wrong-size signature',
    () => verify(msg, new Uint8Array(3308), sigKp.publicKey),
  )
}

// ── Cross-library interop tests (requires @openforge-sh/liboqs) ────────────
// These tests cover 4 directions, at each parameter set:
//
// ML-KEM:
// 1. Generate with openforge → encapsulate with RustCrypto → decapsulate with openforge
// 2. Generate with RustCrypto → encapsulate with openforge → decapsulate with RustCrypto
//
// ML-DSA:
// 3. Sign with openforge → verify with RustCrypto
// 4. Sign with RustCrypto → verify with openforge

async function testCrossLibraryKem(kem: Kem, factory: string): Promise<void> {
  let liboqs: any
  try {
    liboqs = await import('@openforge-sh/liboqs')
  } catch {
    console.log('SKIP: @openforge-sh/liboqs not installed — cross-library KEM tests skipped')
    return
  }

  // Direction 1: openforge keygen → RustCrypto encap → openforge decap
  {
    const instance = await liboqs[factory]()
    try {
      const kp = instance.generateKeyPair()
      const { ciphertext, sharedSecret } = await kem.encapsulate(kp.publicKey)
      const decrypted = instance.decapsulate(ciphertext, kp.secretKey)
      assert(
        arraysEqual(sharedSecret, new Uint8Array(decrypted)),
        `Cross ${kem.name} direction 1: openforge keygen → RustCrypto encap → openforge decap`
      )
    } finally {
      instance.destroy()
    }
  }

  // Direction 2: RustCrypto keygen → openforge encap → RustCrypto decap
  {
    const kp = await kem.generateKeyPair()
    const instance = await liboqs[factory]()
    try {
      const { ciphertext, sharedSecret } = instance.encapsulate(kp.publicKey)
      const decrypted = await kem.decapsulate(new Uint8Array(ciphertext), kp.secretKey)
      assert(
        arraysEqual(new Uint8Array(sharedSecret), decrypted),
        `Cross ${kem.name} direction 2: RustCrypto keygen → openforge encap → RustCrypto decap`
      )
    } finally {
      instance.destroy()
    }
  }
}

async function testCrossLibraryDsa(dsa: SignatureScheme, factory: string): Promise<void> {
  let liboqs: any
  try {
    liboqs = await import('@openforge-sh/liboqs')
  } catch {
    console.log('SKIP: @openforge-sh/liboqs not installed — cross-library DSA tests skipped')
    return
  }

  const message = new TextEncoder().encode('Cross-library signature interop test')

  // Direction 3: openforge sign → RustCrypto verify
  {
    const instance = await liboqs[factory]()
    try {
      const kp = instance.generateKeyPair()
      const signature = instance.sign(message, kp.secretKey)
      const valid = await dsa.verify(message, new Uint8Array(signature), new Uint8Array(kp.publicKey))
      assert(valid, `Cross ${dsa.name} direction 3: openforge sign → RustCrypto verify`)
    } finally {
      instance.destroy()
    }
  }

  // Direction 4: RustCrypto sign → openforge verify
  {
    const kp = await dsa.generateKeyPair()
    const signature = await dsa.sign(message, kp.secretKey)
    const instance = await liboqs[factory]()
    try {
      const valid = instance.verify(message, signature, kp.publicKey)
      assert(valid, `Cross ${dsa.name} direction 4: RustCrypto sign → openforge verify`)
    } finally {
      instance.destroy()
    }
  }
}

// ── Runner ──────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  console.log('=== @stenvault/pqc-wasm interop tests ===\n')

  console.log('--- ML-KEM-768 self-roundtrip ---')
  await testKemSelfRoundtrip()

  console.log('\n--- ML-DSA-65 self-roundtrip ---')
  await testDsaSelfRoundtrip()

  console.log('\n--- ML-KEM-1024 and ML-DSA-87 self-roundtrip ---')
  await testLevel5SelfRoundtrip()

  console.log('\n--- Input validation (negative tests) ---')
  await testInputValidation()

  for (const [kem, factory] of [[mlKem768, 'createMLKEM768'], [mlKem1024, 'createMLKEM1024']] as const) {
    console.log(`\n--- ${kem.name} cross-library ---`)
    await testCrossLibraryKem(kem, factory)
  }

  for (const [dsa, factory] of [[mlDsa65, 'createMLDSA65'], [mlDsa87, 'createMLDSA87']] as const) {
    console.log(`\n--- ${dsa.name} cross-library ---`)
    await testCrossLibraryDsa(dsa, factory)
  }

  console.log('\n=== All tests passed ===')
}

main().catch((err) => {
  console.error('Test suite failed:', err)
  process.exit(1)
})
