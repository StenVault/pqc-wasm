//! Post-quantum WebAssembly bindings for ML-KEM-768 (FIPS 203) and
//! ML-DSA-65 (FIPS 204), wrapping the RustCrypto `ml-kem` and `ml-dsa` crates.

// The allocator below is the only unsafe code, and it stays in its own module.
#![deny(unsafe_code)]

use getrandom::SysRng;
use rand_core::{CryptoRng, TryCryptoRng, UnwrapErr};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ── Memory wiping ──────────────────────────────────────────────────────────

// JavaScript can read the module's linear memory at any time, and freed
// memory keeps its bytes until reused. Secrets pass through freed heap blocks
// (input copies, getter clones, the crates' boxed keys), so every block is
// wiped before it goes back to the allocator.
#[allow(unsafe_code)]
mod wiping_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use std::alloc::System;
    use zeroize::Zeroize;

    pub struct WipingAlloc;

    // SAFETY: each method forwards to System with the layout it was given.
    // The only addition is zeroing a block its owner is about to free.
    unsafe impl GlobalAlloc for WipingAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: same contract as the caller's.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: same contract as the caller's.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the caller owns `layout.size()` bytes at `ptr` until the
            // block is freed. zeroize's volatile writes are not optimized out.
            unsafe { core::slice::from_raw_parts_mut(ptr, layout.size()) }.zeroize();
            // SAFETY: same contract as the caller's.
            unsafe { System.dealloc(ptr, layout) }
        }

        // System's realloc can move the block and free the old one unwiped,
        // or shrink in place and leave the tail, so: allocate, copy, wipe, free.
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: realloc's contract makes `new_size` a valid size for
            // `layout.align()`.
            let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
            // SAFETY: `new_layout` has a non-zero size, as realloc requires.
            let new_ptr = unsafe { self.alloc(new_layout) };
            if !new_ptr.is_null() {
                // SAFETY: both blocks are live, distinct, and at least this long.
                unsafe { core::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size)) };
                // SAFETY: `ptr` was allocated with `layout` and is not used again.
                unsafe { self.dealloc(ptr, layout) };
            }
            new_ptr
        }
    }
}

#[global_allocator]
static ALLOCATOR: wiping_alloc::WipingAlloc = wiping_alloc::WipingAlloc;

// The Rust code runs on a shadow stack in linear memory too, and a returned
// call leaves its frames there: keys, seeds, intermediate values. So each
// export runs its operation in a function that is never inlined, then calls
// this at the same depth to overwrite the stack that operation used. The sizes
// leave room over what the operations use (about 26 KB for ML-KEM, 138 KB for
// ML-DSA signing); tests/memory.ts fails if a secret is left behind.
const KEM_STACK_WIPE_WORDS: usize = 64 * 1024 / 8;
const DSA_STACK_WIPE_WORDS: usize = 256 * 1024 / 8;

#[inline(never)]
fn wipe_stack<const WORDS: usize>() {
    let mut area = [0u64; WORDS];
    area.zeroize();
    core::hint::black_box(&area);
}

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
    let key_pair = generate_768();
    wipe_stack::<KEM_STACK_WIPE_WORDS>();
    key_pair
}

// ml-kem 0.3 deprecates the 2400-byte expanded decapsulation key in favour of
// the 64-byte seed, but callers store expanded keys, so this API keeps them.
#[allow(deprecated)]
#[inline(never)]
fn generate_768() -> MlKem768KeyPair {
    use ml_kem::{ExpandedKeyEncoding, Kem, KeyExport, MlKem768};

    // A getrandom failure panics, as it did with rand_core 0.6's OsRng.
    let (dk, ek) = MlKem768::generate_keypair_from_rng(&mut UnwrapErr(SysRng));

    MlKem768KeyPair {
        encapsulation_key: ek.to_bytes().to_vec(),
        decapsulation_key: dk.to_expanded_bytes().to_vec(),
    }
}

/// Encapsulate a fresh shared secret to a 1184-byte encapsulation key.
#[wasm_bindgen]
pub fn ml_kem_768_encapsulate(ek_bytes: &[u8]) -> Result<MlKem768EncapResult, JsError> {
    let result = encapsulate_768(ek_bytes, &mut UnwrapErr(SysRng));
    wipe_stack::<KEM_STACK_WIPE_WORDS>();
    result.map_err(JsError::new)
}

// Split from the export so native tests can pin the randomness and read the
// error: JsError cannot be constructed outside wasm32.
#[inline(never)]
fn encapsulate_768(
    ek_bytes: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<MlKem768EncapResult, &'static str> {
    use ml_kem::{Encapsulate, EncapsulationKey768, Key};

    const WRONG_LENGTH: &str = "invalid encapsulation key length: expected 1184 bytes";
    const NOT_CANONICAL: &str = "encapsulation key is not canonical";

    if ek_bytes.len() != 1184 {
        return Err(WRONG_LENGTH);
    }
    // ml-kem 0.3 runs the same check while decoding. Ours runs first so the
    // error stays the same if the crate's checks or messages change.
    if !ek_is_canonical(ek_bytes) {
        return Err(NOT_CANONICAL);
    }

    let ek_enc: &Key<EncapsulationKey768> = ek_bytes.try_into().map_err(|_| WRONG_LENGTH)?;
    let ek = EncapsulationKey768::new(ek_enc).map_err(|_| NOT_CANONICAL)?;

    let (ct, ss) = ek.encapsulate_with_rng(rng);

    Ok(MlKem768EncapResult {
        ciphertext: ct[..].to_vec(),
        shared_secret: ss[..].to_vec(),
    })
}

/// FIPS 203 §7.2 modulus check: every 12-bit coefficient of t̂ = ek[..1152]
/// must be below q, so one key has exactly one accepted encoding. ml-kem 0.2
/// reduced them mod q while decoding instead. The last 32 bytes (rho) are a
/// seed and are not checked. `ek` is public, so the early exit leaks nothing.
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
    let result = decapsulate_768(dk_bytes, ct_bytes);
    wipe_stack::<KEM_STACK_WIPE_WORDS>();
    result.map_err(JsError::new)
}

// Split from the export so native tests can read the error. Expanded keys are
// deprecated in ml-kem 0.3; see generate_768.
#[allow(deprecated)]
#[inline(never)]
fn decapsulate_768(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<MlKem768DecapResult, &'static str> {
    use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey768, ExpandedDecapsulationKey, MlKem768};

    const WRONG_DK_LENGTH: &str = "invalid decapsulation key length: expected 2400 bytes";
    const WRONG_CT_LENGTH: &str = "invalid ciphertext length: expected 1088 bytes";

    if dk_bytes.len() != 2400 {
        return Err(WRONG_DK_LENGTH);
    }
    if ct_bytes.len() != 1088 {
        return Err(WRONG_CT_LENGTH);
    }
    if !dk_hash_matches(dk_bytes) {
        return Err("decapsulation key hash check failed");
    }
    // Recomputing H(ek) over an aliased ek gets past the hash check, which is
    // all FIPS 203 §7.3 asks for. KeyGen never produces such a key and ml-kem
    // 0.3 refuses to load one. Checked after the hash, so a key that fails both
    // gives the same error as before this check existed.
    if !ek_is_canonical(&dk_bytes[1152..2336]) {
        return Err("decapsulation key embeds a non-canonical encapsulation key");
    }

    // Borrowed, not copied: a stack copy of the secret key would outlive this
    // call without being wiped.
    let dk_enc: &ExpandedDecapsulationKey<MlKem768> =
        dk_bytes.try_into().map_err(|_| WRONG_DK_LENGTH)?;
    let ct: &Ciphertext<MlKem768> = ct_bytes.try_into().map_err(|_| WRONG_CT_LENGTH)?;

    // Runs the §7.2 and §7.3 checks again; ours above already passed.
    let dk = DecapsulationKey768::from_expanded(dk_enc)
        .map_err(|_| "decapsulation key check failed")?;

    let ss = dk.decapsulate(ct);

    Ok(MlKem768DecapResult {
        shared_secret: ss[..].to_vec(),
    })
}

/// FIPS 203 §7.3 hash check. dk = dk_PKE (1152) ‖ ek (1184) ‖ H(ek) (32) ‖ z (32),
/// and SHA3-256 of the embedded ek must equal the stored H(ek); ml-kem 0.2 trusted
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
    let key_pair = generate_65();
    wipe_stack::<DSA_STACK_WIPE_WORDS>();
    key_pair
}

#[inline(never)]
fn generate_65() -> MlDsa65KeyPair {
    use ml_dsa::{B32, MlDsa65, SigningKey};
    use ml_dsa::signature::Keypair;

    // getrandom with the `wasm_js` feature routes to crypto.getRandomValues under wasm32
    let mut seed_bytes = [0u8; 32];
    getrandom::fill(&mut seed_bytes).expect("getrandom failed");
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
    let result = sign_65(sk_bytes, message, &mut SysRng);
    wipe_stack::<DSA_STACK_WIPE_WORDS>();
    result.map_err(|e| JsError::new(&e))
}

// Split from the export so native tests can pin the randomness and read the
// error. Hedged signing, FIPS 204's default: 32 fresh random bytes go into
// every signature, so a fault or a side channel cannot be lined up across two
// signings of the same message. With all-zero bytes it is the deterministic
// variant this package used before 0.4.0. A getrandom failure is an error.
#[inline(never)]
fn sign_65(
    sk_bytes: &[u8],
    message: &[u8],
    rng: &mut impl TryCryptoRng,
) -> Result<Vec<u8>, String> {
    use ml_dsa::{B32, MlDsa65, SigningKey};

    if sk_bytes.len() != 32 {
        return Err("invalid signing key length: expected 32 bytes".into());
    }

    let mut seed_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| "invalid signing key seed encoding")?;
    let mut seed = B32::from(seed_arr);
    seed_arr.zeroize();

    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    seed.zeroize();
    let sig = sk
        .expanded_key()
        .sign_randomized(message, &[], rng)
        .map_err(|e| format!("signing failed: {}", e))?;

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
