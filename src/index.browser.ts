// Browser entry point — uses pkg-bundler (Vite/webpack ESM)
// ensurePqcInit() is internal, never exposed to the consumer.
//
// wasm-bindgen bundler target auto-initializes via:
//   import * as wasm from "./stenvault_pqc_bg.wasm"
// The bundler (Vite/webpack) resolves the .wasm import at build time.
// No explicit init() call is needed — bindings are ready after import.

import * as wasmBindings from '../pkg-bundler/stenvault_pqc.js'
import {
  setWasmBindings,
  generateKemKeyPairCore,
  encapsulateCore,
  decapsulateCore,
  generateSignatureKeyPairCore,
  signCore,
  verifyCore,
  kemFor,
  signatureSchemeFor,
} from './core.js'
import type { KemKeyPair, EncapsulateResult, SignatureKeyPair } from './types.js'

export type {
  KemKeyPair,
  EncapsulateResult,
  SignatureKeyPair,
  PqcApi,
  Kem,
  KemName,
  SignatureScheme,
  SignatureName,
} from './types.js'

// ── WASM init — invisible to consumer ───────────────────────────────────────

let initialized = false

function ensurePqcInit(): void {
  if (!initialized) {
    setWasmBindings(wasmBindings as any)
    initialized = true
  }
}

// ── ML-KEM-768 — public stable API ─────────────────────────────────────────

export async function generateKemKeyPair(): Promise<KemKeyPair> {
  await ensurePqcInit()
  return generateKemKeyPairCore('ML-KEM-768')
}

export async function encapsulate(publicKey: Uint8Array): Promise<EncapsulateResult> {
  await ensurePqcInit()
  return encapsulateCore(publicKey, 'ML-KEM-768')
}

export async function decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array> {
  await ensurePqcInit()
  return decapsulateCore(ciphertext, secretKey, 'ML-KEM-768')
}

// ── ML-DSA-65 — public stable API ──────────────────────────────────────────

export async function generateSignatureKeyPair(): Promise<SignatureKeyPair> {
  await ensurePqcInit()
  return generateSignatureKeyPairCore('ML-DSA-65')
}

export async function sign(message: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array> {
  await ensurePqcInit()
  return signCore(message, secretKey, 'ML-DSA-65')
}

export async function verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
  await ensurePqcInit()
  return verifyCore(message, signature, publicKey, 'ML-DSA-65')
}

// ── Every parameter set, one object each ────────────────────────────────────

export const mlKem768 = kemFor('ML-KEM-768', ensurePqcInit)
export const mlKem1024 = kemFor('ML-KEM-1024', ensurePqcInit)
export const mlDsa65 = signatureSchemeFor('ML-DSA-65', ensurePqcInit)
export const mlDsa87 = signatureSchemeFor('ML-DSA-87', ensurePqcInit)
