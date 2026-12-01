// After each operation, no copy of a secret may be left in the module's linear
// memory: not in freed heap blocks (input copies, getter clones, the crates'
// boxed keys) and not on the shadow stack the Rust code ran on.
//
// The secrets searched for are byte strings that exist as such in memory:
//   ML-KEM: windows of dk_PKE and z from the expanded secret key, and the
//           32-byte shared secret
//   ML-DSA: the 32-byte signing seed, and K, the 32-byte secret key part
//           (FIPS 204 skEncode: rho ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0) that signing
//           keeps as bytes
// Every operation runs at every parameter set.
// Values the crates hold in other forms (decoded polynomials, NTT vectors) are
// not searched for by value. Instead, every operation must keep its stack use
// within the area its export wipes afterwards, which covers them whatever
// their form.
//
// On the JavaScript side the core layer returns each getter's array as is
// (tests/core.ts). That is safe only while the array is a standalone copy, not
// a view of linear memory that a later call would overwrite, so every secret
// returned must own its buffer. That one array is the caller's to zero.
//
// Run with: npx tsx tests/memory.ts

import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'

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

function expectOwnBuffer(operation: string, name: string, bytes: Uint8Array): void {
  check(
    bytes.buffer !== wasmMemory.buffer && bytes.byteOffset === 0 && bytes.buffer.byteLength === bytes.length,
    `${operation}: the ${name} returned owns its buffer, not a view of wasm memory`,
  )
}

// The shadow stack is the first 1 MiB of linear memory (wasm-ld's stack-first
// layout) and grows down from its top, so between calls nothing lives below
// the top. Filled with a marker before a call, it shows the deepest byte the
// call wrote: its own frames, or the wipe that follows them. A write deeper
// than the wiped area means part of the call's stack was left as it was.
const STACK_TOP = 0x100000
const MARKER = 0xa5
// Must match each parameter set's STACK_WIPE_WORDS in src/lib.rs.
const WIPE: Record<string, number> = {
  'ML-KEM-768': 64 * 1024,
  'ML-KEM-1024': 96 * 1024,
  'ML-DSA-65': 256 * 1024,
  'ML-DSA-87': 384 * 1024,
}
// The export's and the generated shim's frames sit above the wiped area.
const FRAMES_ABOVE = 4 * 1024

function markStack(): void {
  new Uint8Array(wasmMemory.buffer, 0, STACK_TOP).fill(MARKER)
}

function deepestStackWrite(): number {
  const stack = new Uint8Array(wasmMemory.buffer, 0, STACK_TOP)
  let lowest = 0
  while (lowest < STACK_TOP && stack[lowest] === MARKER) lowest++
  return STACK_TOP - lowest
}

async function withinWipe<T>(scheme: string, operation: string, run: () => Promise<T>): Promise<T> {
  const wipe = WIPE[scheme]
  markStack()
  const result = await run()
  const deepest = deepestStackWrite()
  check(
    deepest >= wipe && deepest <= wipe + FRAMES_ABOVE,
    `${scheme} ${operation}: stack use stays within the ${wipe / 1024} KiB it wipes (deepest write ${(deepest / 1024).toFixed(1)} KiB below the top)`,
  )
  return result
}

// dk = dk_PKE ‖ ek ‖ H(ek) ‖ z, with dk_PKE 384k bytes (FIPS 203 Algorithm 16).
function dkSecrets(dk: Uint8Array): Record<string, Uint8Array> {
  const pke = (dk.length - 96) / 2
  return {
    'dk_PKE start': dk.slice(0, 32),
    'dk_PKE middle': dk.slice(pke / 2, pke / 2 + 32),
    'dk_PKE end': dk.slice(pke - 32, pke),
    z: dk.slice(dk.length - 32),
  }
}

// K is at [32, 64) of the expanded signing key (FIPS 204 Algorithm 24).
function signingSecrets(seed: Uint8Array, noble: typeof ml_dsa65): Record<string, Uint8Array> {
  return { seed: seed.slice(), K: noble.keygen(seed).secretKey.slice(32, 64) }
}

async function main(): Promise<void> {
  console.log('=== Secrets left in wasm memory ===\n')
  const message = new TextEncoder().encode('memory scan')

  const schemes = [
    [pqc.mlKem768, pqc.mlDsa65, ml_dsa65],
    [pqc.mlKem1024, pqc.mlDsa87, ml_dsa87],
  ] as const
  for (const [kemScheme, dsaScheme, noble] of schemes) {
    for (let round = 0; round < 3; round++) {
      console.log(`--- ${kemScheme.name} and ${dsaScheme.name}, round ${round + 1} ---`)
      const kem = await withinWipe(kemScheme.name, 'generateKeyPair', () => kemScheme.generateKeyPair())
      expectWiped(`${kemScheme.name} generateKeyPair`, dkSecrets(kem.secretKey))

      const sent = await withinWipe(kemScheme.name, 'encapsulate', () => kemScheme.encapsulate(kem.publicKey))
      expectWiped(`${kemScheme.name} encapsulate`, { 'shared secret': sent.sharedSecret })

      const received = await withinWipe(kemScheme.name, 'decapsulate', () => kemScheme.decapsulate(sent.ciphertext, kem.secretKey))
      expectWiped(`${kemScheme.name} decapsulate`, { ...dkSecrets(kem.secretKey), 'shared secret': received })

      const dsa = await withinWipe(dsaScheme.name, 'generateKeyPair', () => dsaScheme.generateKeyPair())
      expectWiped(`${dsaScheme.name} generateKeyPair`, signingSecrets(dsa.secretKey, noble))

      const signature = await withinWipe(dsaScheme.name, 'sign', () => dsaScheme.sign(message, dsa.secretKey))
      expectWiped(`${dsaScheme.name} sign`, signingSecrets(dsa.secretKey, noble))

      check(await dsaScheme.verify(message, signature, dsa.publicKey), `${dsaScheme.name}: the signature verifies (verify handles no secret)`)

      if (round === 0) {
        expectOwnBuffer(`${kemScheme.name} generateKeyPair`, 'secret key', kem.secretKey)
        expectOwnBuffer(`${kemScheme.name} encapsulate`, 'shared secret', sent.sharedSecret)
        expectOwnBuffer(`${kemScheme.name} decapsulate`, 'shared secret', received)
        expectOwnBuffer(`${dsaScheme.name} generateKeyPair`, 'signing seed', dsa.secretKey)
      }
    }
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
