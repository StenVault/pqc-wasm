// Core implementation — wraps the Rust WASM API.
// All free() calls happen here in try/finally — never exposed to the consumer.
// Parameter order is normalized here: StenVault convention (ct, sk), (msg, sk)
// maps to Rust convention (dk, ct), (sk, msg) internally.
//
// This file is imported by index.browser.ts and index.node.ts, which each
// provide their own ensurePqcInit() before delegating here.
//
// Each wasm-bindgen getter returns a new Uint8Array that owns a copy of the
// bytes, and each read makes another copy. Read every getter once and return
// its array as is: wrapping it again would leave a second copy of each secret
// in the JavaScript heap, one the caller cannot zero.

import type {
  KemKeyPair,
  EncapsulateResult,
  SignatureKeyPair,
  Kem,
  KemName,
  SignatureScheme,
  SignatureName,
} from './types.js'

// The WASM bindings — injected by the index files after init
type WasmBindings = typeof import('../pkg-bundler/stenvault_pqc.js')

let wasm: WasmBindings | null = null

export function setWasmBindings(bindings: WasmBindings): void {
  wasm = bindings
}

function getWasm(): WasmBindings {
  if (!wasm) throw new Error('@stenvault/pqc-wasm: WASM not initialized. This is a bug.')
  return wasm
}

// ── ML-KEM ──────────────────────────────────────────────────────────────────

function kemBindings(name: KemName) {
  const w = getWasm()
  switch (name) {
    case 'ML-KEM-768':
      return { generate: w.ml_kem_768_generate, encapsulate: w.ml_kem_768_encapsulate, decapsulate: w.ml_kem_768_decapsulate }
    case 'ML-KEM-1024':
      return { generate: w.ml_kem_1024_generate, encapsulate: w.ml_kem_1024_encapsulate, decapsulate: w.ml_kem_1024_decapsulate }
  }
}

export function generateKemKeyPairCore(name: KemName): KemKeyPair {
  const kp = kemBindings(name).generate()
  try {
    return { publicKey: kp.encapsulation_key, secretKey: kp.decapsulation_key }
  } finally {
    kp.free()
  }
}

export function encapsulateCore(publicKey: Uint8Array, name: KemName): EncapsulateResult {
  const result = kemBindings(name).encapsulate(publicKey)
  try {
    return { ciphertext: result.ciphertext, sharedSecret: result.shared_secret }
  } finally {
    result.free()
  }
}

export function decapsulateCore(ciphertext: Uint8Array, secretKey: Uint8Array, name: KemName): Uint8Array {
  // Rust API: (dk, ct) — we receive (ct, sk) from StenVault convention
  const result = kemBindings(name).decapsulate(secretKey, ciphertext)
  try {
    return result.shared_secret
  } finally {
    result.free()
  }
}

// ── ML-DSA ──────────────────────────────────────────────────────────────────

function dsaBindings(name: SignatureName) {
  const w = getWasm()
  switch (name) {
    case 'ML-DSA-65':
      return { generate: w.ml_dsa_65_generate, sign: w.ml_dsa_65_sign, verify: w.ml_dsa_65_verify }
    case 'ML-DSA-87':
      return { generate: w.ml_dsa_87_generate, sign: w.ml_dsa_87_sign, verify: w.ml_dsa_87_verify }
  }
}

export function generateSignatureKeyPairCore(name: SignatureName): SignatureKeyPair {
  const kp = dsaBindings(name).generate()
  try {
    return { publicKey: kp.verifying_key, secretKey: kp.signing_key }
  } finally {
    kp.free()
  }
}

export function signCore(message: Uint8Array, secretKey: Uint8Array, name: SignatureName): Uint8Array {
  // Rust API: (sk, msg) — we receive (msg, sk) from StenVault convention
  return dsaBindings(name).sign(secretKey, message)
}

export function verifyCore(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array, name: SignatureName): boolean {
  // Rust API: (vk, msg, sig) — we receive (msg, sig, pk) from StenVault convention
  return dsaBindings(name).verify(publicKey, message, signature)
}

// ── Per-level objects ───────────────────────────────────────────────────────

export function kemFor(name: KemName, ready: () => void): Kem {
  return Object.freeze({
    name,
    async generateKeyPair() {
      ready()
      return generateKemKeyPairCore(name)
    },
    async encapsulate(publicKey: Uint8Array) {
      ready()
      return encapsulateCore(publicKey, name)
    },
    async decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array) {
      ready()
      return decapsulateCore(ciphertext, secretKey, name)
    },
  })
}

export function signatureSchemeFor(name: SignatureName, ready: () => void): SignatureScheme {
  return Object.freeze({
    name,
    async generateKeyPair() {
      ready()
      return generateSignatureKeyPairCore(name)
    },
    async sign(message: Uint8Array, secretKey: Uint8Array) {
      ready()
      return signCore(message, secretKey, name)
    },
    async verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array) {
      ready()
      return verifyCore(message, signature, publicKey, name)
    },
  })
}
