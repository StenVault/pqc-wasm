// The core layer must hand each value the bindings return straight to the
// caller. A wasm-bindgen getter already returns a standalone copy of the bytes
// (a fresh Uint8Array that owns its buffer), and every read of a getter makes
// another one. Wrapping that copy again, or reading a getter twice, would leave
// an extra copy of every secret in the JavaScript heap that nobody can zero.
//
// Fake bindings, injected through setWasmBindings, keep every array their
// getters hand out and count the reads. For each operation at every parameter
// set, each secret returned must be the getter's own array (or that array must
// have been zeroed), and each secret getter must be read exactly once.
//
// Run with: npx tsx tests/core.ts

import {
  setWasmBindings,
  generateKemKeyPairCore,
  encapsulateCore,
  decapsulateCore,
  generateSignatureKeyPairCore,
} from '../src/core.js'

let failures = 0

function check(condition: boolean, message: string): void {
  if (condition) {
    console.log(`PASS: ${message}`)
  } else {
    failures++
    console.error(`FAIL: ${message}`)
  }
}

// Every array a getter handed out, and how often each getter was read.
const handed = new Map<string, Uint8Array[]>()
let freed = 0

function reset(): void {
  handed.clear()
  freed = 0
}

// A stand-in for a wasm-bindgen result object: each read of a field returns a
// new array of nonzero bytes, as the generated getters do.
function result(fields: Record<string, number>): object {
  const object = { free: () => void freed++ }
  for (const [field, length] of Object.entries(fields)) {
    Object.defineProperty(object, field, {
      get() {
        const bytes = new Uint8Array(length).fill(0xa5)
        handed.set(field, [...(handed.get(field) ?? []), bytes])
        return bytes
      },
    })
  }
  return object
}

const kem = (ek: number, dk: number, ct: number) => ({
  generate: () => result({ encapsulation_key: ek, decapsulation_key: dk }),
  encapsulate: () => result({ ciphertext: ct, shared_secret: 32 }),
  decapsulate: () => result({ shared_secret: 32 }),
})
const dsa = (vk: number) => ({
  generate: () => result({ verifying_key: vk, signing_key: 32 }),
})
const kem768 = kem(1184, 2400, 1088)
const kem1024 = kem(1568, 3168, 1568)
const dsa65 = dsa(1952)
const dsa87 = dsa(2592)

setWasmBindings({
  ml_kem_768_generate: kem768.generate,
  ml_kem_768_encapsulate: kem768.encapsulate,
  ml_kem_768_decapsulate: kem768.decapsulate,
  ml_kem_1024_generate: kem1024.generate,
  ml_kem_1024_encapsulate: kem1024.encapsulate,
  ml_kem_1024_decapsulate: kem1024.decapsulate,
  ml_dsa_65_generate: dsa65.generate,
  ml_dsa_87_generate: dsa87.generate,
} as unknown as Parameters<typeof setWasmBindings>[0])

// The secret returned must be the only copy: the getter's own array, read once.
function expectSingleCopy(operation: string, field: string, returned: Uint8Array): void {
  const arrays = handed.get(field) ?? []
  check(arrays.length === 1, `${operation}: ${field} is read once (read ${arrays.length} times)`)
  const extra = arrays.filter((bytes) => bytes !== returned && bytes.some((b) => b !== 0))
  check(
    arrays.includes(returned) || extra.length === 0,
    `${operation}: ${field} is returned without leaving an unzeroed copy behind`,
  )
}

function main(): void {
  console.log('=== Copies of secrets left by the core layer ===\n')

  for (const name of ['ML-KEM-768', 'ML-KEM-1024'] as const) {
    reset()
    const kp = generateKemKeyPairCore(name)
    expectSingleCopy(`${name} generateKeyPair`, 'decapsulation_key', kp.secretKey)
    check(freed === 1, `${name} generateKeyPair: the result object is freed`)

    reset()
    const sent = encapsulateCore(kp.publicKey, name)
    expectSingleCopy(`${name} encapsulate`, 'shared_secret', sent.sharedSecret)
    check(freed === 1, `${name} encapsulate: the result object is freed`)

    reset()
    const received = decapsulateCore(sent.ciphertext, kp.secretKey, name)
    expectSingleCopy(`${name} decapsulate`, 'shared_secret', received)
    check(freed === 1, `${name} decapsulate: the result object is freed`)
  }

  for (const name of ['ML-DSA-65', 'ML-DSA-87'] as const) {
    reset()
    const kp = generateSignatureKeyPairCore(name)
    expectSingleCopy(`${name} generateKeyPair`, 'signing_key', kp.secretKey)
    check(freed === 1, `${name} generateKeyPair: the result object is freed`)
  }

  if (failures > 0) {
    console.error(`\n=== ${failures} check(s) failed ===`)
    process.exit(1)
  }
  console.log('\n=== All checks passed ===')
}

main()
