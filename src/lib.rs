//! Post-quantum WebAssembly bindings for ML-KEM-768 and ML-KEM-1024 (FIPS 203)
//! and ML-DSA-65 and ML-DSA-87 (FIPS 204), wrapping the RustCrypto `ml-kem` and
//! `ml-dsa` crates.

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
// this at the same depth to overwrite the stack that operation used. Each
// parameter set's size (STACK_WIPE_WORDS) leaves room over the deepest stack
// use of its operations, which with Rust 1.100 is about 35 KiB (ML-KEM-768),
// 50 KiB (ML-KEM-1024), 180 KiB (ML-DSA-65) and 240 KiB (ML-DSA-87).
// tests/memory.ts fails if an operation writes deeper than its wipe reaches.
#[inline(never)]
fn wipe_stack<const WORDS: usize>() {
    let mut area = [0u64; WORDS];
    area.zeroize();
    core::hint::black_box(&area);
}

// ── ML-KEM (FIPS 203) ──────────────────────────────────────────────────────

use ml_kem::{MlKem1024, MlKem768};

const EK_NOT_CANONICAL: &str = "encapsulation key is not canonical";
const DK_HASH_MISMATCH: &str = "decapsulation key hash check failed";
const DK_EK_NOT_CANONICAL: &str = "decapsulation key embeds a non-canonical encapsulation key";

/// An ML-KEM parameter set this package exposes, with its byte lengths
/// (FIPS 203 Table 3). The decapsulation key is the 2400- or 3168-byte
/// expanded form, which ml-kem 0.3 deprecates in favour of the 64-byte seed;
/// callers store expanded keys, so this API keeps them.
#[allow(deprecated)]
trait KemLevel:
    ml_kem::Kem<DecapsulationKey: ml_kem::Decapsulate + ml_kem::ExpandedKeyEncoding>
{
    const EK_LEN: usize;
    const DK_LEN: usize;
    const CT_LEN: usize;
    const STACK_WIPE_WORDS: usize;
}

impl KemLevel for MlKem768 {
    const EK_LEN: usize = 1184;
    const DK_LEN: usize = 2400;
    const CT_LEN: usize = 1088;
    const STACK_WIPE_WORDS: usize = 64 * 1024 / 8;
}

impl KemLevel for MlKem1024 {
    const EK_LEN: usize = 1568;
    const DK_LEN: usize = 3168;
    const CT_LEN: usize = 1568;
    const STACK_WIPE_WORDS: usize = 96 * 1024 / 8;
}

// The three operations, for either parameter set. Each export calls one and
// then wipe_stack. They return `String` errors because JsError cannot be built
// outside wasm32, and native tests read them.

#[allow(deprecated)]
#[inline(never)]
fn kem_generate<K: KemLevel>() -> (Vec<u8>, Vec<u8>) {
    use ml_kem::{ExpandedKeyEncoding, KeyExport};

    // A getrandom failure panics, as it did with rand_core 0.6's OsRng.
    let (dk, ek) = K::generate_keypair_from_rng(&mut UnwrapErr(SysRng));
    (ek.to_bytes().to_vec(), dk.to_expanded_bytes().to_vec())
}

#[inline(never)]
fn kem_encapsulate<K: KemLevel>(
    ek_bytes: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    use ml_kem::{Encapsulate, Key, TryKeyInit};

    let wrong_length = || format!("invalid encapsulation key length: expected {} bytes", K::EK_LEN);

    if ek_bytes.len() != K::EK_LEN {
        return Err(wrong_length());
    }
    // ml-kem 0.3 runs the same check while decoding. Ours runs first so the
    // error stays the same if the crate's checks or messages change.
    if !ek_is_canonical(ek_bytes) {
        return Err(EK_NOT_CANONICAL.into());
    }

    let ek_enc: &Key<K::EncapsulationKey> = ek_bytes.try_into().map_err(|_| wrong_length())?;
    let ek = <K::EncapsulationKey as TryKeyInit>::new(ek_enc).map_err(|_| EK_NOT_CANONICAL)?;

    let (ct, ss) = ek.encapsulate_with_rng(rng);
    Ok((ct.to_vec(), ss.to_vec()))
}

#[allow(deprecated)]
#[inline(never)]
fn kem_decapsulate<K: KemLevel>(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<Vec<u8>, String> {
    use ml_kem::array::Array;
    use ml_kem::{Ciphertext, Decapsulate, ExpandedKeyEncoding};

    let wrong_dk_length = || format!("invalid decapsulation key length: expected {} bytes", K::DK_LEN);
    let wrong_ct_length = || format!("invalid ciphertext length: expected {} bytes", K::CT_LEN);

    if dk_bytes.len() != K::DK_LEN {
        return Err(wrong_dk_length());
    }
    if ct_bytes.len() != K::CT_LEN {
        return Err(wrong_ct_length());
    }

    // dk = dk_PKE ‖ ek ‖ H(ek) ‖ z (FIPS 203 Algorithm 16), and dk_PKE is as
    // long as ek without its 32-byte rho.
    let ek = K::EK_LEN - 32..2 * K::EK_LEN - 32;
    if !hash_matches(&dk_bytes[ek.clone()], &dk_bytes[ek.end..ek.end + 32]) {
        return Err(DK_HASH_MISMATCH.into());
    }
    // Recomputing H(ek) over an aliased ek gets past the hash check, which is
    // all FIPS 203 §7.3 asks for. KeyGen never produces such a key and ml-kem
    // 0.3 refuses to load one. Checked after the hash, so a key that fails both
    // gives the same error as before this check existed.
    if !ek_is_canonical(&dk_bytes[ek]) {
        return Err(DK_EK_NOT_CANONICAL.into());
    }

    // Borrowed, not copied: a stack copy of the secret key would outlive this
    // call without being wiped.
    let dk_enc: &Array<u8, <K::DecapsulationKey as ExpandedKeyEncoding>::EncodedSize> =
        dk_bytes.try_into().map_err(|_| wrong_dk_length())?;
    let ct: &Ciphertext<K> = ct_bytes.try_into().map_err(|_| wrong_ct_length())?;

    // Runs the §7.2 and §7.3 checks again; ours above already passed.
    let dk = K::DecapsulationKey::from_expanded_bytes(dk_enc)
        .map_err(|_| "decapsulation key check failed")?;

    Ok(dk.decapsulate(ct).to_vec())
}

/// FIPS 203 §7.2 modulus check: every 12-bit coefficient of t̂ (all of `ek`
/// but its last 32 bytes, the seed rho) must be below q, so one key has
/// exactly one accepted encoding. ml-kem 0.2 reduced them mod q while decoding
/// instead. `ek` is public, so the early exit leaks nothing.
fn ek_is_canonical(ek_bytes: &[u8]) -> bool {
    const Q: u16 = 3329;
    ek_bytes[..ek_bytes.len() - 32].chunks_exact(3).all(|b| {
        let c0 = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
        let c1 = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
        c0 < Q && c1 < Q
    })
}

/// FIPS 203 §7.3 hash check: SHA3-256 of the ek embedded in dk must equal the
/// H(ek) stored after it; ml-kem 0.2 trusted the stored value. The spec has no
/// check for dk_PKE or z. Both compared values derive from the public ek, so
/// the variable-time comparison leaks nothing secret.
fn hash_matches(ek: &[u8], stored: &[u8]) -> bool {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(ek).as_slice() == stored
}

// ── ML-KEM-768 ─────────────────────────────────────────────────────────────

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

/// Generate a fresh ML-KEM-768 key pair using OS randomness.
#[wasm_bindgen]
pub fn ml_kem_768_generate() -> MlKem768KeyPair {
    let (encapsulation_key, decapsulation_key) = kem_generate::<MlKem768>();
    wipe_stack::<{ <MlKem768 as KemLevel>::STACK_WIPE_WORDS }>();
    MlKem768KeyPair { encapsulation_key, decapsulation_key }
}

/// Encapsulate a fresh shared secret to a 1184-byte encapsulation key.
#[wasm_bindgen]
pub fn ml_kem_768_encapsulate(ek_bytes: &[u8]) -> Result<MlKem768EncapResult, JsError> {
    let result = kem_encapsulate::<MlKem768>(ek_bytes, &mut UnwrapErr(SysRng));
    wipe_stack::<{ <MlKem768 as KemLevel>::STACK_WIPE_WORDS }>();
    let (ciphertext, shared_secret) = result.map_err(|e| JsError::new(&e))?;
    Ok(MlKem768EncapResult { ciphertext, shared_secret })
}

/// Decapsulate a 1088-byte ciphertext with a 2400-byte decapsulation key.
#[wasm_bindgen]
pub fn ml_kem_768_decapsulate(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<MlKem768DecapResult, JsError> {
    let result = kem_decapsulate::<MlKem768>(dk_bytes, ct_bytes);
    wipe_stack::<{ <MlKem768 as KemLevel>::STACK_WIPE_WORDS }>();
    let shared_secret = result.map_err(|e| JsError::new(&e))?;
    Ok(MlKem768DecapResult { shared_secret })
}

// ── ML-KEM-1024 ────────────────────────────────────────────────────────────

/// ML-KEM-1024 key pair (encapsulation + decapsulation key).
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024KeyPair {
    encapsulation_key: Vec<u8>,
    #[zeroize]
    decapsulation_key: Vec<u8>,
}

#[wasm_bindgen]
impl MlKem1024KeyPair {
    /// Encapsulation (public) key, 1568 bytes.
    #[wasm_bindgen(getter)]
    pub fn encapsulation_key(&self) -> Vec<u8> {
        self.encapsulation_key.clone()
    }

    /// Decapsulation (private) key, 3168 bytes.
    #[wasm_bindgen(getter)]
    pub fn decapsulation_key(&self) -> Vec<u8> {
        self.decapsulation_key.clone()
    }
}

/// Output of ML-KEM-1024 encapsulation: ciphertext + shared secret.
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024EncapResult {
    ciphertext: Vec<u8>,
    #[zeroize]
    shared_secret: Vec<u8>,
}

#[wasm_bindgen]
impl MlKem1024EncapResult {
    /// Ciphertext to send to the decapsulator, 1568 bytes.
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

/// Output of ML-KEM-1024 decapsulation: the recovered shared secret.
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024DecapResult {
    #[zeroize]
    shared_secret: Vec<u8>,
}

#[wasm_bindgen]
impl MlKem1024DecapResult {
    /// Shared secret recovered from the ciphertext, 32 bytes.
    #[wasm_bindgen(getter)]
    pub fn shared_secret(&self) -> Vec<u8> {
        self.shared_secret.clone()
    }
}

/// Generate a fresh ML-KEM-1024 key pair using OS randomness.
#[wasm_bindgen]
pub fn ml_kem_1024_generate() -> MlKem1024KeyPair {
    let (encapsulation_key, decapsulation_key) = kem_generate::<MlKem1024>();
    wipe_stack::<{ <MlKem1024 as KemLevel>::STACK_WIPE_WORDS }>();
    MlKem1024KeyPair { encapsulation_key, decapsulation_key }
}

/// Encapsulate a fresh shared secret to a 1568-byte encapsulation key.
#[wasm_bindgen]
pub fn ml_kem_1024_encapsulate(ek_bytes: &[u8]) -> Result<MlKem1024EncapResult, JsError> {
    let result = kem_encapsulate::<MlKem1024>(ek_bytes, &mut UnwrapErr(SysRng));
    wipe_stack::<{ <MlKem1024 as KemLevel>::STACK_WIPE_WORDS }>();
    let (ciphertext, shared_secret) = result.map_err(|e| JsError::new(&e))?;
    Ok(MlKem1024EncapResult { ciphertext, shared_secret })
}

/// Decapsulate a 1568-byte ciphertext with a 3168-byte decapsulation key.
#[wasm_bindgen]
pub fn ml_kem_1024_decapsulate(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<MlKem1024DecapResult, JsError> {
    let result = kem_decapsulate::<MlKem1024>(dk_bytes, ct_bytes);
    wipe_stack::<{ <MlKem1024 as KemLevel>::STACK_WIPE_WORDS }>();
    let shared_secret = result.map_err(|e| JsError::new(&e))?;
    Ok(MlKem1024DecapResult { shared_secret })
}

// ── ML-DSA (FIPS 204) ──────────────────────────────────────────────────────

use ml_dsa::{MlDsa65, MlDsa87};

/// An ML-DSA parameter set this package exposes, with its byte lengths
/// (FIPS 204 Table 2). The signing key is the 32-byte seed at every level.
trait DsaLevel: ml_dsa::MlDsaParams {
    const VK_LEN: usize;
    const SIG_LEN: usize;
    const STACK_WIPE_WORDS: usize;
}

impl DsaLevel for MlDsa65 {
    const VK_LEN: usize = 1952;
    const SIG_LEN: usize = 3309;
    const STACK_WIPE_WORDS: usize = 256 * 1024 / 8;
}

impl DsaLevel for MlDsa87 {
    const VK_LEN: usize = 2592;
    const SIG_LEN: usize = 4627;
    const STACK_WIPE_WORDS: usize = 384 * 1024 / 8;
}

#[inline(never)]
fn dsa_generate<P: DsaLevel>() -> (Vec<u8>, Vec<u8>) {
    use ml_dsa::signature::Keypair;
    use ml_dsa::{B32, SigningKey};

    // getrandom with the `wasm_js` feature routes to crypto.getRandomValues under wasm32
    let mut seed_bytes = [0u8; 32];
    getrandom::fill(&mut seed_bytes).expect("getrandom failed");
    let mut seed = B32::from(seed_bytes);
    seed_bytes.zeroize();

    let sk = SigningKey::<P>::from_seed(&seed);
    let verifying_key = sk.verifying_key().encode().to_vec();
    let signing_key = seed.to_vec();
    seed.zeroize();

    (verifying_key, signing_key)
}

// Hedged signing, FIPS 204's default: 32 fresh random bytes go into every
// signature, so a fault or a side channel cannot be lined up across two
// signings of the same message. With all-zero bytes it is the deterministic
// variant this package used before 0.4.0. A getrandom failure is an error.
#[inline(never)]
fn dsa_sign<P: DsaLevel>(
    sk_bytes: &[u8],
    message: &[u8],
    rng: &mut impl TryCryptoRng,
) -> Result<Vec<u8>, String> {
    use ml_dsa::{B32, SigningKey};

    if sk_bytes.len() != 32 {
        return Err("invalid signing key length: expected 32 bytes".into());
    }

    let mut seed_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| "invalid signing key seed encoding")?;
    let mut seed = B32::from(seed_arr);
    seed_arr.zeroize();

    let sk = SigningKey::<P>::from_seed(&seed);
    seed.zeroize();
    let sig = sk
        .expanded_key()
        .sign_randomized(message, &[], rng)
        .map_err(|e| format!("signing failed: {}", e))?;

    Ok(sig.encode().to_vec())
}

fn dsa_verify<P: DsaLevel>(vk_bytes: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, String> {
    use ml_dsa::signature::Verifier;
    use ml_dsa::{EncodedVerifyingKey, Signature, VerifyingKey};

    if vk_bytes.len() != P::VK_LEN {
        return Err(format!("invalid verifying key length: expected {} bytes", P::VK_LEN));
    }
    if signature.len() != P::SIG_LEN {
        return Err(format!("invalid signature length: expected {} bytes", P::SIG_LEN));
    }

    let vk_enc = EncodedVerifyingKey::<P>::try_from(vk_bytes)
        .map_err(|_| "invalid verifying key encoding")?;
    let vk = VerifyingKey::<P>::decode(&vk_enc);

    let sig = Signature::<P>::try_from(signature).map_err(|_| "invalid signature encoding")?;

    Ok(vk.verify(message, &sig).is_ok())
}

// ── ML-DSA-65 ──────────────────────────────────────────────────────────────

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
    let (verifying_key, signing_key) = dsa_generate::<MlDsa65>();
    wipe_stack::<{ <MlDsa65 as DsaLevel>::STACK_WIPE_WORDS }>();
    MlDsa65KeyPair { verifying_key, signing_key }
}

/// Sign `message` with a 32-byte ML-DSA-65 seed, returning a 3309-byte signature.
#[wasm_bindgen]
pub fn ml_dsa_65_sign(sk_bytes: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    let result = dsa_sign::<MlDsa65>(sk_bytes, message, &mut SysRng);
    wipe_stack::<{ <MlDsa65 as DsaLevel>::STACK_WIPE_WORDS }>();
    result.map_err(|e| JsError::new(&e))
}

/// Verify a 3309-byte ML-DSA-65 signature over `message` against a 1952-byte verifying key.
#[wasm_bindgen]
pub fn ml_dsa_65_verify(vk_bytes: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, JsError> {
    dsa_verify::<MlDsa65>(vk_bytes, message, signature).map_err(|e| JsError::new(&e))
}

// ── ML-DSA-87 ──────────────────────────────────────────────────────────────

/// ML-DSA-87 key pair (verifying key + 32-byte signing seed).
#[wasm_bindgen]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa87KeyPair {
    verifying_key: Vec<u8>,
    #[zeroize]
    signing_key: Vec<u8>,
}

#[wasm_bindgen]
impl MlDsa87KeyPair {
    /// Verifying (public) key, 2592 bytes.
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

/// Generate a fresh ML-DSA-87 key pair from 32 random seed bytes.
#[wasm_bindgen]
pub fn ml_dsa_87_generate() -> MlDsa87KeyPair {
    let (verifying_key, signing_key) = dsa_generate::<MlDsa87>();
    wipe_stack::<{ <MlDsa87 as DsaLevel>::STACK_WIPE_WORDS }>();
    MlDsa87KeyPair { verifying_key, signing_key }
}

/// Sign `message` with a 32-byte ML-DSA-87 seed, returning a 4627-byte signature.
#[wasm_bindgen]
pub fn ml_dsa_87_sign(sk_bytes: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    let result = dsa_sign::<MlDsa87>(sk_bytes, message, &mut SysRng);
    wipe_stack::<{ <MlDsa87 as DsaLevel>::STACK_WIPE_WORDS }>();
    result.map_err(|e| JsError::new(&e))
}

/// Verify a 4627-byte ML-DSA-87 signature over `message` against a 2592-byte verifying key.
#[wasm_bindgen]
pub fn ml_dsa_87_verify(vk_bytes: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, JsError> {
    dsa_verify::<MlDsa87>(vk_bytes, message, signature).map_err(|e| JsError::new(&e))
}

#[cfg(test)]
mod tests;
