//! Post-quantum WebAssembly bindings for ML-KEM-768 (FIPS 203) and
//! ML-DSA-65 (FIPS 204), wrapping the RustCrypto `ml-kem` and `ml-dsa` crates.

#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ── ML-KEM-768 (FIPS 203) ──────────────────────────────────────────────────

/// ML-KEM-768 key pair (encapsulation + decapsulation key).
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem768KeyPair {
    encapsulation_key: Vec<u8>,
    #[zeroize]
    decapsulation_key: Vec<u8>,
}

#[wasm_bindgen]
impl MlKem768KeyPair {
    /// Encapsulation (public) key, 1184 bytes.
    #[wasm_bindgen(getter)]
    pub fn encapsulation_key(&self) -> Vec<u8> {
        self.encapsulation_key.clone()
    }

    /// Decapsulation (private) key, 2400 bytes.
    #[wasm_bindgen(getter)]
    pub fn decapsulation_key(&self) -> Vec<u8> {
        self.decapsulation_key.clone()
    }
}

/// Output of ML-KEM-768 encapsulation: ciphertext + shared secret.
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem768EncapResult {
    ciphertext: Vec<u8>,
    #[zeroize]
    shared_secret: Vec<u8>,
}

#[wasm_bindgen]
impl MlKem768EncapResult {
    /// Ciphertext to send to the decapsulator, 1088 bytes.
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }

    /// Shared secret derived from encapsulation, 32 bytes.
    #[wasm_bindgen(getter)]
    pub fn shared_secret(&self) -> Vec<u8> {
        self.shared_secret.clone()
    }
}

/// Generate a fresh ML-KEM-768 key pair using OS randomness.
#[wasm_bindgen]
pub fn ml_kem_768_generate() -> MlKem768KeyPair {
    use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

    let mut rng = rand_core::OsRng;
    let (dk, ek) = MlKem768::generate(&mut rng);

    MlKem768KeyPair {
        encapsulation_key: ek.as_bytes()[..].to_vec(),
        decapsulation_key: dk.as_bytes()[..].to_vec(),
    }
}

/// Encapsulate a fresh shared secret to a 1184-byte encapsulation key.
#[wasm_bindgen]
pub fn ml_kem_768_encapsulate(ek_bytes: &[u8]) -> Result<MlKem768EncapResult, JsError> {
    encapsulate_768(ek_bytes, &mut rand_core::OsRng).map_err(JsError::new)
}

// Split from the export so native tests can pin the randomness and read the
// error: JsError cannot be constructed outside wasm32.
fn encapsulate_768(
    ek_bytes: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<MlKem768EncapResult, &'static str> {
    use ml_kem::kem::Encapsulate;
    use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

    type EK = <MlKem768 as KemCore>::EncapsulationKey;

    if ek_bytes.len() != 1184 {
        return Err("invalid encapsulation key length: expected 1184 bytes");
    }
    if !ek_is_canonical(ek_bytes) {
        return Err("encapsulation key is not canonical");
    }

    let ek_enc = ml_kem::Encoded::<EK>::from_fn(|i| ek_bytes[i]);
    let ek = EK::from_bytes(&ek_enc);

    let (ct, ss) = ek
        .encapsulate(rng)
        .map_err(|_| "encapsulation failed")?;

    Ok(MlKem768EncapResult {
        ciphertext: ct[..].to_vec(),
        shared_secret: ss[..].to_vec(),
    })
}

/// FIPS 203 §7.2 modulus check: every 12-bit coefficient of t̂ = ek[..1152]
/// must be below q. ml-kem 0.2 reduces them mod q while decoding instead, so
/// without this one key would have several accepted encodings. The last 32
/// bytes (rho) are a seed and are not checked. `ek` is public, so the
/// early exit leaks nothing.
fn ek_is_canonical(ek_bytes: &[u8]) -> bool {
    const Q: u16 = 3329;
    ek_bytes[..1152].chunks_exact(3).all(|b| {
        let c0 = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
        let c1 = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
        c0 < Q && c1 < Q
    })
}

/// Output of ML-KEM-768 decapsulation: the recovered shared secret.
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem768DecapResult {
    #[zeroize]
    shared_secret: Vec<u8>,
}

#[wasm_bindgen]
impl MlKem768DecapResult {
    /// Shared secret recovered from the ciphertext, 32 bytes.
    #[wasm_bindgen(getter)]
    pub fn shared_secret(&self) -> Vec<u8> {
        self.shared_secret.clone()
    }
}

/// Decapsulate a 1088-byte ciphertext with a 2400-byte decapsulation key.
#[wasm_bindgen]
pub fn ml_kem_768_decapsulate(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<MlKem768DecapResult, JsError> {
    decapsulate_768(dk_bytes, ct_bytes).map_err(JsError::new)
}

// Split from the export so native tests can read the error.
fn decapsulate_768(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<MlKem768DecapResult, &'static str> {
    use ml_kem::kem::Decapsulate;
    use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

    type DK = <MlKem768 as KemCore>::DecapsulationKey;
    type CT = ml_kem::Ciphertext<MlKem768>;

    if dk_bytes.len() != 2400 {
        return Err("invalid decapsulation key length: expected 2400 bytes");
    }
    if ct_bytes.len() != 1088 {
        return Err("invalid ciphertext length: expected 1088 bytes");
    }
    if !dk_hash_matches(dk_bytes) {
        return Err("decapsulation key hash check failed");
    }

    let dk_enc = ml_kem::Encoded::<DK>::from_fn(|i| dk_bytes[i]);
    let dk = DK::from_bytes(&dk_enc);

    let ct = CT::from_fn(|i| ct_bytes[i]);

    let ss = dk
        .decapsulate(&ct)
        .map_err(|_| "decapsulation failed")?;

    Ok(MlKem768DecapResult {
        shared_secret: ss[..].to_vec(),
    })
}

/// FIPS 203 §7.3 hash check. dk = dk_PKE (1152) ‖ ek (1184) ‖ H(ek) (32) ‖ z (32),
/// and SHA3-256 of the embedded ek must equal the stored H(ek); ml-kem 0.2 trusts
/// the stored value. The spec has no check for dk_PKE or z. Both compared values
/// derive from the public ek, so the variable-time comparison leaks nothing secret.
fn dk_hash_matches(dk_bytes: &[u8]) -> bool {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(&dk_bytes[1152..2336]).as_slice() == &dk_bytes[2336..2368]
}

// ── ML-DSA-65 (FIPS 204) ───────────────────────────────────────────────────

/// ML-DSA-65 key pair (verifying key + 32-byte signing seed).
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65KeyPair {
    verifying_key: Vec<u8>,
    #[zeroize]
    signing_key: Vec<u8>,
}

#[wasm_bindgen]
impl MlDsa65KeyPair {
    /// Verifying (public) key, 1952 bytes.
    #[wasm_bindgen(getter)]
    pub fn verifying_key(&self) -> Vec<u8> {
        self.verifying_key.clone()
    }

    /// Signing key as a 32-byte seed; expanded on demand during signing.
    #[wasm_bindgen(getter)]
    pub fn signing_key(&self) -> Vec<u8> {
        self.signing_key.clone()
    }
}

/// Generate a fresh ML-DSA-65 key pair from 32 random seed bytes.
#[wasm_bindgen]
pub fn ml_dsa_65_generate() -> MlDsa65KeyPair {
    use ml_dsa::{B32, MlDsa65, SigningKey};
    use ml_dsa::signature::Keypair;

    // getrandom with the `js` feature routes to crypto.getRandomValues under wasm32
    let mut seed_bytes = [0u8; 32];
    getrandom::getrandom(&mut seed_bytes).expect("getrandom failed");
    let mut seed = B32::from(seed_bytes);
    seed_bytes.zeroize();

    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let verifying_key = sk.verifying_key().encode()[..].to_vec();
    let signing_key = seed.as_slice().to_vec();
    seed.zeroize();

    MlDsa65KeyPair {
        verifying_key,
        signing_key,
    }
}

/// Sign `message` with a 32-byte ML-DSA-65 seed, returning a 3309-byte signature.
#[wasm_bindgen]
pub fn ml_dsa_65_sign(sk_bytes: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    use ml_dsa::{B32, MlDsa65, SigningKey};
    use ml_dsa::signature::Signer;

    if sk_bytes.len() != 32 {
        return Err(JsError::new("invalid signing key length: expected 32 bytes"));
    }

    let seed_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| JsError::new("invalid signing key seed encoding"))?;
    let seed = B32::from(seed_arr);

    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let sig = sk.try_sign(message)
        .map_err(|e| JsError::new(&format!("signing failed: {}", e)))?;

    Ok(sig.encode()[..].to_vec())
}

/// Verify a 3309-byte ML-DSA-65 signature over `message` against a 1952-byte verifying key.
#[wasm_bindgen]
pub fn ml_dsa_65_verify(vk_bytes: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, JsError> {
    use ml_dsa::{MlDsa65, Signature, VerifyingKey, EncodedVerifyingKey};
    use ml_dsa::signature::Verifier;

    if vk_bytes.len() != 1952 {
        return Err(JsError::new("invalid verifying key length: expected 1952 bytes"));
    }
    if signature.len() != 3309 {
        return Err(JsError::new("invalid signature length: expected 3309 bytes"));
    }

    let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(vk_bytes)
        .map_err(|_| JsError::new("invalid verifying key encoding"))?;
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_enc);

    let sig = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| JsError::new("invalid signature encoding"))?;

    Ok(vk.verify(message, &sig).is_ok())
}

#[cfg(test)]
mod tests;
