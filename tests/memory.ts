// After each operation, no copy of a secret may be left in the module's linear
// memory: not in freed heap blocks (input copies, getter clones, the crates'
// boxed keys) and not on the shadow stack the Rust code ran on.
//
// The secrets searched for are byte strings that exist as such in memory:
//   ML-KEM-768: windows of dk_PKE and z from the 2400-byte secret key, and the
//               32-byte shared secret
//   ML-DSA-65:  the 32-byte signing seed, and K, the 32-byte secret key part
//               (FIPS 204 skEncode: rho ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0) that signing
//               keeps as bytes
// Values the crates hold in other forms (decoded polynomials, NTT vectors) are
// not searched for. Copies on the JavaScript side are the caller's to manage.
//
// Run with: npx tsx tests/memory.ts

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

// The nodejs glue keeps its instance private; capture it as it is created.
let memory: WebAssembly.Memory | undefined
const Instance = WebAssembly.Instance
WebAssembly.Instance = function (module: WebAssembly.Module, imports?: WebAssembly.Imports) {
  const instance = new Instance(module, imports)
  memory = instance.exports.memory as WebAssembly.Memory
  return instance
} as unknown as typeof WebAssembly.Instance
const pqc = await import('../src/index.node.js')
WebAssembly.Instance = Instance
if (!memory) throw new Error('the wasm instance was not captured')
const wasmMemory = memory

let failures = 0

function check(condition: boolean, message: string): void {
  if (condition) {
    console.log(`PASS: ${message}`)
  } else {
    failures++
    console.error(`FAIL: ${message}`)
  }
}

// Offsets of every occurrence of `needle` in linear memory.
function occurrences(needle: Uint8Array): number[] {
  const haystack = Buffer.from(wasmMemory.buffer)
  const found: number[] = []
  for (let at = haystack.indexOf(needle); at !== -1; at = haystack.indexOf(needle, at + 1)) found.push(at)
  return found
}

function expectWiped(operation: string, secrets: Record<string, Uint8Array>): void {
  const left = Object.entries(secrets)
    .map(([name, bytes]) => [name, occurrences(bytes)] as const)
    .filter(([, at]) => at.length > 0)
  const where = left.map(([name, at]) => `${name} at ${at.map((a) => `0x${a.toString(16)}`).join(', ')}`).join('; ')
  check(left.length === 0, `${operation}: no copy of ${Object.keys(secrets).join(', ')} left in wasm memory${left.length ? ` — found ${where} (memory is ${wasmMemory.buffer.byteLength} bytes)` : ''}`)
}

function dkSecrets(dk: Uint8Array): Record<string, Uint8Array> {
  return {
    'dk_PKE[0..32]': dk.slice(0, 32),
    'dk_PKE[560..592]': dk.slice(560, 592),
    'dk_PKE[1120..1152]': dk.slice(1120, 1152),
    z: dk.slice(2368, 2400),
  }
}

// K is at [32, 64) of the expanded signing key (FIPS 204 Algorithm 24).
function signingSecrets(seed: Uint8Array): Record<string, Uint8Array> {
  return { seed: seed.slice(), K: ml_dsa65.keygen(seed).secretKey.slice(32, 64) }
}

async function main(): Promise<void> {
  console.log('=== Secrets left in wasm memory ===\n')
  const message = new TextEncoder().encode('memory scan')

  for (let round = 0; round < 3; round++) {
    console.log(`--- round ${round + 1} ---`)
    const kem = await pqc.generateKemKeyPair()
    expectWiped('generateKemKeyPair', dkSecrets(kem.secretKey))

    const sent = await pqc.encapsulate(kem.publicKey)
    expectWiped('encapsulate', { 'shared secret': sent.sharedSecret })

    const received = await pqc.decapsulate(sent.ciphertext, kem.secretKey)
    expectWiped('decapsulate', { ...dkSecrets(kem.secretKey), 'shared secret': received })

    const dsa = await pqc.generateSignatureKeyPair()
    expectWiped('generateSignatureKeyPair', signingSecrets(dsa.secretKey))

    const signature = await pqc.sign(message, dsa.secretKey)
    expectWiped('sign', signingSecrets(dsa.secretKey))

    check(await pqc.verify(message, signature, dsa.publicKey), 'the signature verifies (verify handles no secret)')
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
