// Public API types for @stenvault/pqc-wasm
// These types define the stable contract that StenVault imports.
// Changing the underlying implementation (RustCrypto, liboqs, etc.)
// must NOT change these types.

export interface KemKeyPair {
  publicKey: Uint8Array   // encapsulation key: 1,184 bytes (ML-KEM-768), 1,568 (ML-KEM-1024)
  secretKey: Uint8Array   // decapsulation key: 2,400 bytes (ML-KEM-768), 3,168 (ML-KEM-1024)
}

export interface EncapsulateResult {
  ciphertext: Uint8Array   // 1,088 bytes (ML-KEM-768), 1,568 (ML-KEM-1024)
  sharedSecret: Uint8Array // 32 bytes
}

export interface SignatureKeyPair {
  publicKey: Uint8Array   // verifying key: 1,952 bytes (ML-DSA-65), 2,592 (ML-DSA-87)
  secretKey: Uint8Array   // signing key seed (FIPS 204 canonical), 32 bytes
}

// The top-level functions: ML-KEM-768 and ML-DSA-65.
export interface PqcApi {
  generateKemKeyPair(): Promise<KemKeyPair>
  encapsulate(publicKey: Uint8Array): Promise<EncapsulateResult>
  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>
  generateSignatureKeyPair(): Promise<SignatureKeyPair>
  sign(message: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>
  verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): Promise<boolean>
}

// Every parameter set is also an object with the same methods, so a caller
// moves to another security level by passing another object.

export type KemName = 'ML-KEM-768' | 'ML-KEM-1024'
export type SignatureName = 'ML-DSA-65' | 'ML-DSA-87'

/** An ML-KEM parameter set (FIPS 203). */
export interface Kem {
  readonly name: KemName
  generateKeyPair(): Promise<KemKeyPair>
  encapsulate(publicKey: Uint8Array): Promise<EncapsulateResult>
  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>
}

/** An ML-DSA parameter set (FIPS 204). */
export interface SignatureScheme {
  readonly name: SignatureName
  generateKeyPair(): Promise<SignatureKeyPair>
  sign(message: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>
  verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): Promise<boolean>
}
