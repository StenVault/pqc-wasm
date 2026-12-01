// Statistical timing test of the final wasm build, after dudect (Reparaz,
// Balasch, Verbauwhede, "Dude, is my code constant time?", 2017): time one
// operation on two classes of input, interleaved at random, and compare the
// two distributions with Welch's t-test, after cropping the slowest samples
// at several percentiles. |t| above 10 is a timing difference beyond doubt;
// above 4.5 it is worth a closer look.
//
//   decapsulate: valid ciphertexts against random, invalid ones. FIPS 203
//                implicit rejection must take the same time either way, or
//                a chosen-ciphertext attacker learns which ones decrypted.
//                Both classes cycle through 256 buffers: one fixed buffer
//                stays in cache and is faster on its own (|t| near 5 against
//                varying invalid ciphertexts, measured on this harness).
//   sign:        one fixed seed against random seeds, same message.
//
// What this cannot see: differences smaller than the timer's resolution and
// the noise of the JIT, the garbage collector and the OS, and leaks through
// the cache or other channels than total time. A pass bounds large leaks on
// this engine and machine; it is not a proof of constant time.
//
// Run with: npm run test:timing
//   TIMING_SAMPLES=<n>  samples per class for decapsulate (default 20000);
//                       sign takes a tenth as many

import { createRequire } from 'node:module'
import { randomBytes } from 'node:crypto'

const require = createRequire(import.meta.url)
const w = require('../pkg-nodejs/stenvault_pqc.js')

const SAMPLES = Number(process.env.TIMING_SAMPLES ?? 20000)
const THRESHOLD = 4.5
const CROPS = [1, 0.99, 0.95, 0.9, 0.75, 0.5]

let failures = 0

function check(condition: boolean, message: string): void {
  if (condition) {
    console.log(`PASS: ${message}`)
  } else {
    failures++
    console.error(`FAIL: ${message}`)
  }
}

// Welch's t statistic for two samples. A crop that empties one class has
// separated them completely.
function welch(a: number[], b: number[]): number {
  if (a.length < 2 || b.length < 2) return Infinity
  const mean = (x: number[]) => x.reduce((s, v) => s + v, 0) / x.length
  const variance = (x: number[], m: number) => x.reduce((s, v) => s + (v - m) ** 2, 0) / (x.length - 1)
  const ma = mean(a)
  const mb = mean(b)
  return (ma - mb) / Math.sqrt(variance(a, ma) / a.length + variance(b, mb) / b.length)
}

// Keeps the samples at or below the given percentile of both classes together.
function crop(a: number[], b: number[], percentile: number): [number[], number[]] {
  if (percentile >= 1) return [a, b]
  const sorted = [...a, ...b].sort((x, y) => x - y)
  const limit = sorted[Math.floor(percentile * (sorted.length - 1))]
  return [a.filter((v) => v <= limit), b.filter((v) => v <= limit)]
}

// Times `run(0)` and `run(1)` `samples` times each, in a random order.
function measure(samples: number, run: (cls: number) => void): [number[], number[]] {
  const order = new Uint8Array(2 * samples)
  for (let i = 0; i < samples; i++) order[i] = 1
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1))
    ;[order[i], order[j]] = [order[j], order[i]]
  }
  for (let i = 0; i < Math.min(2000, samples); i++) run(i % 2)
  const times: [number[], number[]] = [[], []]
  for (const cls of order) {
    const start = process.hrtime.bigint()
    run(cls)
    times[cls].push(Number(process.hrtime.bigint() - start))
  }
  return times
}

function report(label: string, [first, second]: [number[], number[]], names: [string, string]): void {
  const stats = CROPS.map((p) => {
    const [a, b] = crop(first, second, p)
    return { p, t: welch(a, b) }
  })
  const worst = Math.max(...stats.map((s) => Math.abs(s.t)))
  const median = (x: number[]) => [...x].sort((m, n) => m - n)[x.length >> 1] / 1000
  console.log(`      ${label}: median ${median(first).toFixed(1)} µs (${names[0]}), ${median(second).toFixed(1)} µs (${names[1]})`)
  console.log(`      t by crop: ${stats.map((s) => `${s.p === 1 ? 'none' : `p${s.p * 100}`} ${s.t.toFixed(2)}`).join(', ')}`)
  check(worst < THRESHOLD, `${label}: |t| ${worst.toFixed(2)} < ${THRESHOLD} at every crop (${first.length} + ${second.length} samples)`)
}

function testDecapsulate(name: string, generate: () => any, encapsulate: (ek: Uint8Array) => any, decapsulate: (dk: Uint8Array, ct: Uint8Array) => any): void {
  const kp = generate()
  const ek = kp.encapsulation_key
  const dk = kp.decapsulation_key
  kp.free()
  const valid = Array.from({ length: 256 }, () => {
    const sent = encapsulate(ek)
    const ct = sent.ciphertext
    sent.free()
    return ct
  })
  const invalid = Array.from({ length: 256 }, () => new Uint8Array(randomBytes(valid[0].length)))
  let next = 0
  const times = measure(SAMPLES, (cls) => {
    const i = next++ & 255
    decapsulate(dk, cls === 0 ? valid[i] : invalid[i]).free()
  })
  report(`${name} decapsulate, valid vs invalid ciphertexts`, times, ['valid', 'invalid'])
}

function testSign(name: string, sign: (sk: Uint8Array, msg: Uint8Array) => Uint8Array): void {
  const fixed = new Uint8Array(randomBytes(32))
  const seeds = Array.from({ length: 64 }, () => new Uint8Array(randomBytes(32)))
  const message = new Uint8Array(randomBytes(64))
  let next = 0
  const times = measure(Math.max(200, Math.floor(SAMPLES / 10)), (cls) => {
    sign(cls === 0 ? fixed : seeds[next++ & 63], message)
  })
  report(`${name} sign, fixed vs random seeds`, times, ['fixed', 'random'])
}

// A known difference must show, or a pass would mean nothing: a ciphertext of
// the wrong length is rejected before any work is done.
function testControl(): void {
  const kp = w.ml_kem_768_generate()
  const ek = kp.encapsulation_key
  const dk = kp.decapsulation_key
  kp.free()
  const sent = w.ml_kem_768_encapsulate(ek)
  const valid = sent.ciphertext
  sent.free()
  const short = valid.slice(1)
  const [a, b] = measure(2000, (cls) => {
    try {
      w.ml_kem_768_decapsulate(dk, cls === 0 ? valid : short).free()
    } catch {}
  })
  const t = Math.min(...CROPS.map((p) => Math.abs(welch(...crop(a, b, p)))))
  check(t > 10, `control: valid vs wrong-length ciphertexts are told apart, |t| ≥ ${t.toFixed(1)} at every crop`)
}

console.log('=== Timing (dudect-style Welch t-test) ===\n')
testControl()
testDecapsulate('ML-KEM-768', w.ml_kem_768_generate, w.ml_kem_768_encapsulate, w.ml_kem_768_decapsulate)
testDecapsulate('ML-KEM-1024', w.ml_kem_1024_generate, w.ml_kem_1024_encapsulate, w.ml_kem_1024_decapsulate)
testSign('ML-DSA-65', w.ml_dsa_65_sign)
testSign('ML-DSA-87', w.ml_dsa_87_sign)

if (failures > 0) {
  console.error(`\n=== ${failures} check(s) failed ===`)
  process.exit(1)
}
console.log('\n=== All checks passed ===')
