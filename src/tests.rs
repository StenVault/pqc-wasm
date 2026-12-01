// Native unit tests for the ML-KEM input checks (FIPS 203 §7.2, §7.3) and
// for hedged ML-DSA signing (FIPS 204), at both parameter sets of each. They
// drive the inner functions behind the wasm exports, because JsError cannot
// be built outside wasm32. Run: cargo test

// The API exposes the expanded decapsulation key, which ml-kem 0.3 deprecates.
#![allow(deprecated)]

use super::*;
use core::convert::Infallible;
use core::ops::Range;
use ml_kem::{
    Ciphertext, Decapsulate, ExpandedKeyEncoding, InvalidKey, Key, KeyExport, TryKeyInit,
};

const Q: u16 = 3329;

/// SplitMix64, so key generation and encapsulation randomness can be pinned.
struct TestRng(u64);

impl TestRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.next())
    }

    // Written out rather than taken from rand_core's helpers, so the byte
    // stream, and with it every pinned output below, survives a rand_core
    // upgrade. Same bytes as rand_core 0.6's fill_bytes_via_next, because
    // next_u32 is the low half of next_u64.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dest.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for TestRng {}

const SEEDS: [u64; 8] = [0, 1, 2, 3, 0x5eed, 0xdead_beef, u64::MAX, 0x0123_4567_89ab_cdef];

/// Runs each generic ML-KEM test once per parameter set.
macro_rules! for_each_kem_level {
    ($($test:ident),* $(,)?) => {
        mod ml_kem_768 {
            $(#[test] fn $test() { super::$test::<ml_kem::MlKem768>() })*
        }
        mod ml_kem_1024 {
            $(#[test] fn $test() { super::$test::<ml_kem::MlKem1024>() })*
        }
    };
}

/// Runs each generic ML-DSA test once per parameter set.
macro_rules! for_each_dsa_level {
    ($($test:ident),* $(,)?) => {
        mod ml_dsa_65 {
            $(#[test] fn $test() { super::$test::<ml_dsa::MlDsa65>() })*
        }
        mod ml_dsa_87 {
            $(#[test] fn $test() { super::$test::<ml_dsa::MlDsa87>() })*
        }
    };
}

fn keypair<K: KemLevel>(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let (dk, ek) = K::generate_keypair_from_rng(&mut TestRng(seed));
    (ek.to_bytes().to_vec(), dk.to_expanded_bytes().to_vec())
}

// The crate's own decoding, to check it accepts and rejects what the wrapper does.
fn crate_ek<K: KemLevel>(ek: &[u8]) -> Result<K::EncapsulationKey, InvalidKey> {
    <K::EncapsulationKey as TryKeyInit>::new(ek.try_into().unwrap())
}

fn crate_dk<K: KemLevel>(dk: &[u8]) -> Result<K::DecapsulationKey, InvalidKey> {
    K::DecapsulationKey::from_expanded_bytes(dk.try_into().unwrap())
}

fn crate_ct<K: KemLevel>(ct: &[u8]) -> Ciphertext<K> {
    ct.try_into().unwrap()
}

/// Number of 12-bit coefficients in t̂: 256 per module rank, 384 bytes each.
fn coefficients<K: KemLevel>() -> usize {
    (K::EK_LEN - 32) / 384 * 256
}

// t̂ packs its coefficients as 12-bit values, two per 3-byte group:
// c0 = b0 | (b1 & 0x0f) << 8, c1 = b1 >> 4 | b2 << 4.
fn coefficient(ek: &[u8], index: usize) -> u16 {
    let b = &ek[3 * (index / 2)..][..3];
    if index % 2 == 0 {
        u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8)
    } else {
        u16::from(b[1] >> 4) | (u16::from(b[2]) << 4)
    }
}

fn set_coefficient(ek: &mut [u8], index: usize, value: u16) {
    assert!(value < 4096);
    let b = &mut ek[3 * (index / 2)..][..3];
    if index % 2 == 0 {
        b[0] = value as u8;
        b[1] = (b[1] & 0xf0) | (value >> 8) as u8;
    } else {
        b[1] = (b[1] & 0x0f) | ((value & 0x0f) << 4) as u8;
        b[2] = (value >> 4) as u8;
    }
}

fn encapsulate<K: KemLevel>(ek: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    kem_encapsulate::<K>(ek, &mut TestRng(42))
}

/// Encapsulates to `ek` with pinned randomness; returns (ciphertext, secret).
fn encapsulated<K: KemLevel>(ek: &[u8], seed: u64) -> (Vec<u8>, Vec<u8>) {
    kem_encapsulate::<K>(ek, &mut TestRng(seed)).unwrap()
}

fn decapsulate<K: KemLevel>(dk: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    kem_decapsulate::<K>(dk, ct)
}

// ── Byte lengths ───────────────────────────────────────────────────────────

fn lengths_match_the_crate<K: KemLevel>() {
    assert_eq!(size_of::<Key<K::EncapsulationKey>>(), K::EK_LEN);
    assert_eq!(
        size_of::<ml_kem::array::Array<u8, <K::DecapsulationKey as ExpandedKeyEncoding>::EncodedSize>>(),
        K::DK_LEN
    );
    assert_eq!(size_of::<Ciphertext<K>>(), K::CT_LEN);
}

// ── Encapsulation key modulus check (FIPS 203 §7.2) ────────────────────────

fn generated_keys_are_accepted<K: KemLevel>() {
    for seed in SEEDS {
        let (ek, dk) = keypair::<K>(seed);
        let (ct, ss) = encapsulate::<K>(&ek).unwrap_or_else(|e| panic!("seed {seed}: {e}"));

        let dk = crate_dk::<K>(&dk).unwrap_or_else(|_| panic!("seed {seed}: crate rejected dk"));
        assert_eq!(dk.decapsulate(&crate_ct::<K>(&ct))[..], ss[..], "seed {seed}");
    }
}

fn os_randomness_round_trips<K: KemLevel>() {
    // The exports draw from the OS RNG, which the other tests replace with TestRng.
    for _ in 0..4 {
        let (ek, dk) = kem_generate::<K>();
        assert_eq!((ek.len(), dk.len()), (K::EK_LEN, K::DK_LEN));
        let (ct, ss) = kem_encapsulate::<K>(&ek, &mut UnwrapErr(SysRng)).unwrap();
        assert_eq!(kem_decapsulate::<K>(&dk, &ct), Ok(ss));
    }
}

fn largest_reduced_coefficient_is_accepted_everywhere<K: KemLevel>() {
    let (ek, _) = keypair::<K>(7);
    for index in 0..coefficients::<K>() {
        let mut key = ek.clone();
        set_coefficient(&mut key, index, Q - 1);
        assert!(encapsulate::<K>(&key).is_ok(), "coefficient {index} = 3328 was rejected");
        assert!(crate_ek::<K>(&key).is_ok(), "coefficient {index} = 3328: crate disagrees");
    }
}

fn unreduced_coefficients_are_rejected_everywhere<K: KemLevel>() {
    let (ek, _) = keypair::<K>(7);
    for index in 0..coefficients::<K>() {
        for value in [Q, 4095] {
            let mut key = ek.clone();
            set_coefficient(&mut key, index, value);
            assert_eq!(
                encapsulate::<K>(&key).unwrap_err(),
                EK_NOT_CANONICAL,
                "coefficient {index} = {value} was accepted"
            );
            assert!(crate_ek::<K>(&key).is_err(), "coefficient {index} = {value}: crate disagrees");
        }
    }
}

fn alias_of_a_real_key_is_rejected<K: KemLevel>() {
    // c and c + q are the same field element: ml-kem 0.2 decoded both byte
    // strings to one key, a second encoding of it. ml-kem 0.3 rejects the
    // alias while decoding, as the wrapper does.
    let (ek, _) = keypair::<K>(11);
    let index = (0..coefficients::<K>()).find(|&i| coefficient(&ek, i) + Q < 4096).unwrap();
    let mut alias = ek.clone();
    set_coefficient(&mut alias, index, coefficient(&ek, index) + Q);
    assert_ne!(alias, ek);
    assert!(crate_ek::<K>(&alias).is_err(), "premise: the crate rejects the alias");

    assert!(encapsulate::<K>(&ek).is_ok());
    assert_eq!(encapsulate::<K>(&alias).unwrap_err(), EK_NOT_CANONICAL);
}

fn rho_is_not_checked<K: KemLevel>() {
    // FIPS 203 §7.2 checks only ek[0..384k]; the last 32 bytes are the seed rho.
    let (ek, _) = keypair::<K>(13);
    let mut noise = [0u8; 32];
    rand_core::Rng::fill_bytes(&mut TestRng(99), &mut noise);
    for rho in [[0x00; 32], [0xff; 32], noise] {
        let mut key = ek.clone();
        key[K::EK_LEN - 32..].copy_from_slice(&rho);
        assert!(encapsulate::<K>(&key).is_ok(), "rho {rho:02x?} was rejected");
        assert!(crate_ek::<K>(&key).is_ok(), "rho {rho:02x?}: crate disagrees");
    }
}

fn valid_keys_encapsulate_exactly_as_the_crate_does<K: KemLevel>() {
    use ml_kem::Encapsulate;

    for seed in SEEDS {
        let (ek, _) = keypair::<K>(seed);
        let (ours_ct, ours_ss) = kem_encapsulate::<K>(&ek, &mut TestRng(seed ^ 0xa5a5)).unwrap();

        let key = crate_ek::<K>(&ek).unwrap();
        let (ct, ss) = key.encapsulate_with_rng(&mut TestRng(seed ^ 0xa5a5));
        assert_eq!(ours_ct[..], ct[..], "seed {seed}");
        assert_eq!(ours_ss[..], ss[..], "seed {seed}");
    }
}

fn wrong_length_encapsulation_key_is_still_rejected<K: KemLevel>() {
    let (ek, _) = keypair::<K>(17);
    let expected = format!("invalid encapsulation key length: expected {} bytes", K::EK_LEN);
    for len in [0, K::EK_LEN - 1, K::EK_LEN + 1] {
        let mut key = ek.clone();
        key.resize(len, 0);
        assert_eq!(encapsulate::<K>(&key).unwrap_err(), expected, "length {len}");
    }
}

// ── Decapsulation key checks (FIPS 203 §7.3) ───────────────────────────────

// dk = dk_PKE ‖ ek ‖ H(ek) ‖ z (FIPS 203 Algorithm 16).
fn dk_pke<K: KemLevel>() -> Range<usize> {
    0..K::EK_LEN - 32
}

fn dk_ek<K: KemLevel>() -> Range<usize> {
    K::EK_LEN - 32..2 * K::EK_LEN - 32
}

fn dk_h<K: KemLevel>() -> Range<usize> {
    2 * K::EK_LEN - 32..2 * K::EK_LEN
}

fn dk_z<K: KemLevel>() -> Range<usize> {
    2 * K::EK_LEN..K::DK_LEN
}

fn sha3_256(bytes: &[u8]) -> Vec<u8> {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(bytes).to_vec()
}

// ML-KEM's implicit-rejection key J(z ‖ c) = SHAKE256(z ‖ c) truncated to 32 bytes.
fn implicit_rejection(z: &[u8], ct: &[u8]) -> Vec<u8> {
    use shake::{ExtendableOutput, Update, XofReader};
    let mut shake = shake::Shake256::default();
    shake.update(z);
    shake.update(ct);
    let mut out = vec![0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

fn dk_layout_matches_fips_203<K: KemLevel>() {
    for seed in SEEDS {
        let (ek, dk) = keypair::<K>(seed);
        assert_eq!(dk.len(), K::DK_LEN);
        assert_eq!(dk_z::<K>().len(), 32);
        assert_eq!(dk[dk_ek::<K>()], ek[..], "seed {seed}: ek copy");
        assert_eq!(dk[dk_h::<K>()], sha3_256(&ek)[..], "seed {seed}: H(ek)");
    }
}

fn valid_keys_decapsulate_as_before<K: KemLevel>() {
    for seed in SEEDS {
        let (ek, dk) = keypair::<K>(seed);
        let (ct, ss) = encapsulated::<K>(&ek, seed);
        assert_eq!(decapsulate::<K>(&dk, &ct), Ok(ss.clone()), "seed {seed}");

        let raw_ss = crate_dk::<K>(&dk).unwrap().decapsulate(&crate_ct::<K>(&ct));
        assert_eq!(raw_ss[..], ss[..], "seed {seed}: crate");
    }
}

fn changed_embedded_ek_is_rejected<K: KemLevel>() {
    // Some of these flips also make the ek non-canonical; the hash check runs
    // first, so the error is the hash one, as before that check existed.
    let (ek, dk) = keypair::<K>(19);
    let (ct, _) = encapsulated::<K>(&ek, 19);
    for position in dk_ek::<K>() {
        let mut key = dk.clone();
        key[position] ^= 1 << (position % 8);
        assert_eq!(decapsulate::<K>(&key, &ct).unwrap_err(), DK_HASH_MISMATCH, "position {position}");
        assert!(crate_dk::<K>(&key).is_err(), "position {position}: crate disagrees");
    }
}

fn changed_stored_hash_is_rejected<K: KemLevel>() {
    // Every bit of H(ek), so a check that compares only part of it fails here.
    let (ek, dk) = keypair::<K>(23);
    let (ct, _) = encapsulated::<K>(&ek, 23);
    for position in dk_h::<K>() {
        for bit in 0..8 {
            let mut key = dk.clone();
            key[position] ^= 1 << bit;
            assert_eq!(
                decapsulate::<K>(&key, &ct).unwrap_err(),
                DK_HASH_MISMATCH,
                "position {position} bit {bit}"
            );
            assert!(crate_dk::<K>(&key).is_err(), "position {position} bit {bit}: crate disagrees");
        }
    }
}

fn changed_z_is_not_detected<K: KemLevel>() {
    // §7.3 has no check for z. It only feeds implicit rejection, so a valid
    // ciphertext still yields the sender's secret.
    let (ek, dk) = keypair::<K>(29);
    let (ct, ss) = encapsulated::<K>(&ek, 29);
    for position in dk_z::<K>() {
        let mut key = dk.clone();
        key[position] ^= 0x01;
        assert_eq!(decapsulate::<K>(&key, &ct), Ok(ss.clone()), "position {position}");
        assert!(crate_dk::<K>(&key).is_ok(), "position {position}: crate disagrees");
    }
}

fn changed_dk_pke_is_not_detected<K: KemLevel>() {
    // §7.3 has no check for dk_PKE either. A changed secret vector decrypts
    // to another message, the re-encryption no longer matches, and ML-KEM
    // returns its implicit-rejection key instead of an error.
    let (ek, dk) = keypair::<K>(31);
    let (ct, ss) = encapsulated::<K>(&ek, 31);
    let end = dk_pke::<K>().end;
    for position in [0, 1, 383, 384, end / 2, end - 1] {
        let mut key = dk.clone();
        key[position] ^= 0x01;
        let got = decapsulate::<K>(&key, &ct);
        assert_eq!(got, Ok(implicit_rejection(&key[dk_z::<K>()], &ct)), "position {position}");
        assert_ne!(got, Ok(ss.clone()), "position {position}");
        assert!(crate_dk::<K>(&key).is_ok(), "position {position}: crate disagrees");
    }
}

fn corrupted_ciphertext_still_yields_implicit_rejection<K: KemLevel>() {
    // A bad ciphertext is not an input-check failure: decapsulation must
    // still return J(z ‖ c), never an error and never the sender's secret.
    let (ek, dk) = keypair::<K>(37);
    let (ct, ss) = encapsulated::<K>(&ek, 37);
    let mut rng = TestRng(41);
    for _ in 0..64 {
        let position = rand_core::Rng::next_u32(&mut rng) as usize % ct.len();
        let mask = 1 + (rand_core::Rng::next_u32(&mut rng) % 255) as u8;
        let mut bad = ct.clone();
        bad[position] ^= mask;
        let got = decapsulate::<K>(&dk, &bad);
        assert_eq!(
            got,
            Ok(implicit_rejection(&dk[dk_z::<K>()], &bad)),
            "position {position} mask {mask:#04x}"
        );
        assert_ne!(got, Ok(ss.clone()), "position {position} mask {mask:#04x}");
    }
}

/// `dk` with one coefficient of its embedded ek set to `value`, and H(ek)
/// recomputed so the hash check passes.
fn with_embedded_coefficient<K: KemLevel>(dk: &[u8], index: usize, value: u16) -> Vec<u8> {
    let mut key = dk.to_vec();
    set_coefficient(&mut key[dk_ek::<K>()], index, value);
    let h = sha3_256(&key[dk_ek::<K>()]);
    key[dk_h::<K>()].copy_from_slice(&h);
    key
}

fn aliased_embedded_ek_with_matching_hash_is_rejected<K: KemLevel>() {
    // FIPS 203 §7.3 and noble check only the hash, which this key passes.
    // KeyGen never produces it and ml-kem 0.3 refuses to load it. Before 0.4.0
    // an ML-KEM-768 key like it decapsulated to the implicit-rejection key,
    // never the sender's secret.
    let (ek, dk) = keypair::<K>(47);
    let (ct, _) = encapsulated::<K>(&ek, 47);
    let index = (0..coefficients::<K>()).find(|&i| coefficient(&ek, i) + Q < 4096).unwrap();
    let alias = with_embedded_coefficient::<K>(&dk, index, coefficient(&ek, index) + Q);
    assert!(crate_dk::<K>(&alias).is_err(), "premise: the crate rejects it");

    assert_eq!(decapsulate::<K>(&alias, &ct).unwrap_err(), DK_EK_NOT_CANONICAL);
}

fn unreduced_embedded_coefficients_are_rejected_everywhere<K: KemLevel>() {
    let (ek, dk) = keypair::<K>(53);
    let (ct, _) = encapsulated::<K>(&ek, 53);
    for index in 0..coefficients::<K>() {
        for value in [Q, 4095] {
            let key = with_embedded_coefficient::<K>(&dk, index, value);
            assert_eq!(
                decapsulate::<K>(&key, &ct).unwrap_err(),
                DK_EK_NOT_CANONICAL,
                "coefficient {index} = {value}"
            );
            assert!(crate_dk::<K>(&key).is_err(), "coefficient {index} = {value}: crate disagrees");
        }
        let key = with_embedded_coefficient::<K>(&dk, index, Q - 1);
        assert!(decapsulate::<K>(&key, &ct).is_ok(), "coefficient {index} = 3328 was rejected");
        assert!(crate_dk::<K>(&key).is_ok(), "coefficient {index} = 3328: crate disagrees");
    }
}

fn wrong_length_decapsulation_inputs_are_still_rejected<K: KemLevel>() {
    let (ek, dk) = keypair::<K>(43);
    let (ct, _) = encapsulated::<K>(&ek, 43);
    let expected = format!("invalid decapsulation key length: expected {} bytes", K::DK_LEN);
    for len in [0, K::DK_LEN - 1, K::DK_LEN + 1] {
        let mut key = dk.clone();
        key.resize(len, 0);
        assert_eq!(decapsulate::<K>(&key, &ct).unwrap_err(), expected, "dk length {len}");
    }
    let expected = format!("invalid ciphertext length: expected {} bytes", K::CT_LEN);
    for len in [0, K::CT_LEN - 1, K::CT_LEN + 1] {
        let mut bad = ct.clone();
        bad.resize(len, 0);
        assert_eq!(decapsulate::<K>(&dk, &bad).unwrap_err(), expected, "ciphertext length {len}");
    }
}

for_each_kem_level!(
    lengths_match_the_crate,
    generated_keys_are_accepted,
    os_randomness_round_trips,
    largest_reduced_coefficient_is_accepted_everywhere,
    unreduced_coefficients_are_rejected_everywhere,
    alias_of_a_real_key_is_rejected,
    rho_is_not_checked,
    valid_keys_encapsulate_exactly_as_the_crate_does,
    wrong_length_encapsulation_key_is_still_rejected,
    dk_layout_matches_fips_203,
    valid_keys_decapsulate_as_before,
    changed_embedded_ek_is_rejected,
    changed_stored_hash_is_rejected,
    changed_z_is_not_detected,
    changed_dk_pke_is_not_detected,
    corrupted_ciphertext_still_yields_implicit_rejection,
    aliased_embedded_ek_with_matching_hash_is_rejected,
    unreduced_embedded_coefficients_are_rejected_everywhere,
    wrong_length_decapsulation_inputs_are_still_rejected,
);

// ── Outputs for pinned randomness ──────────────────────────────────────────

// SHA3-256 of ek ‖ dk ‖ ct ‖ ss for each seed in SEEDS, recorded from ml-kem
// 0.2.3 (release 0.3.1). The same randomness must give the same keys,
// ciphertexts and secrets across dependency upgrades, so stored keys and the
// other side of an exchange keep working.
const PINNED: [&str; 8] = [
    "991e1f1c818650ba42d19bbf1109489afccc378354c78b75bbe53fe1c66a3a5d",
    "5b3302c2f6ae31386412fd38567fb00b0d924eece835a5448dc0b73528ee6432",
    "5e3a5e72d0c4478178383d2490bedda165bbb60bf7078646e8911d21cb1aa059",
    "f5b499dc203531a920c02b18b60954254371435c49f8fa767b115f672b63f7e8",
    "d64f7acb94c463f86e4d0d64d5bf4f2fed1f6f29c151a233a31433a87b0c5438",
    "321dd2e2d75619d8b0f124e3c120266bb196f994346be0d2771c5c28e0805af4",
    "ed281663cf7eaaace5d6236e0ac0165fcf58877e8b2145a6432fc8c668eba008",
    "b9368ed3a822209d93f369057ddb2a9dabfa5452ead7852b6045c1db8ed74b1d",
];

#[test]
fn pinned_randomness_gives_the_same_outputs() {
    use ml_kem::MlKem768;

    for (seed, expected) in SEEDS.into_iter().zip(PINNED) {
        let (ek, dk) = keypair::<MlKem768>(seed);
        let (ct, ss) = encapsulated::<MlKem768>(&ek, seed);
        let digest: String = sha3_256(&[ek, dk, ct, ss].concat())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, expected, "seed {seed}");
    }
}

// ── Hedged ML-DSA signing (FIPS 204) ───────────────────────────────────────

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, Signature, SigningKey};

/// Every byte zero: hedged signing with rnd = 0 is FIPS 204's deterministic variant.
struct ZeroRng;

impl rand_core::TryRng for ZeroRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(0)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        dest.fill(0);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for ZeroRng {}

/// Fails every request, as getrandom does on a platform without randomness.
struct BrokenRng;

#[derive(Debug)]
struct NoRandomness;

impl core::fmt::Display for NoRandomness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no randomness")
    }
}

impl core::error::Error for NoRandomness {}

impl rand_core::TryRng for BrokenRng {
    type Error = NoRandomness;

    fn try_next_u32(&mut self) -> Result<u32, NoRandomness> {
        Err(NoRandomness)
    }

    fn try_next_u64(&mut self) -> Result<u64, NoRandomness> {
        Err(NoRandomness)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), NoRandomness> {
        Err(NoRandomness)
    }
}

impl rand_core::TryCryptoRng for BrokenRng {}

const MESSAGES: [&[u8]; 4] = [b"", b"m", b"a message of a few dozen bytes, signed", &[0xa5; 1024]];

fn signing_seed(seed: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    rand_core::Rng::fill_bytes(&mut TestRng(seed), &mut out);
    out
}

fn verifies<P: DsaLevel>(seed: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let sk = SigningKey::<P>::from_seed(&B32::from(*seed));
    let signature = Signature::<P>::try_from(signature).unwrap();
    sk.verifying_key().verify(message, &signature).is_ok()
}

fn dsa_lengths_match_the_crate<P: DsaLevel>() {
    assert_eq!(size_of::<EncodedVerifyingKey<P>>(), P::VK_LEN);
    assert_eq!(size_of::<EncodedSignature<P>>(), P::SIG_LEN);
}

fn zero_randomness_gives_the_deterministic_signature<P: DsaLevel>() {
    // try_sign is the crate's deterministic Signer, which 0.3.x called for
    // ML-DSA-65.
    for seed in SEEDS {
        let sk_bytes = signing_seed(seed);
        let sk = SigningKey::<P>::from_seed(&B32::from(sk_bytes));
        for message in MESSAGES {
            let deterministic = sk.try_sign(message).unwrap().encode().to_vec();
            let hedged = dsa_sign::<P>(&sk_bytes, message, &mut ZeroRng);
            assert_eq!(hedged, Ok(deterministic), "seed {seed}, {}-byte message", message.len());
        }
    }
}

fn signatures_are_hedged<P: DsaLevel>() {
    let sk_bytes = signing_seed(61);
    for message in MESSAGES {
        let deterministic = dsa_sign::<P>(&sk_bytes, message, &mut ZeroRng).unwrap();
        let pinned_a = dsa_sign::<P>(&sk_bytes, message, &mut TestRng(1)).unwrap();
        let pinned_b = dsa_sign::<P>(&sk_bytes, message, &mut TestRng(2)).unwrap();
        let os_a = dsa_sign::<P>(&sk_bytes, message, &mut SysRng).unwrap();
        let os_b = dsa_sign::<P>(&sk_bytes, message, &mut SysRng).unwrap();

        let all = [&deterministic, &pinned_a, &pinned_b, &os_a, &os_b];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.len(), P::SIG_LEN);
            assert!(verifies::<P>(&sk_bytes, message, a), "signature {i} does not verify");
            for (j, b) in all.iter().enumerate().skip(i + 1) {
                assert_ne!(a, b, "signatures {i} and {j} are equal");
            }
        }
        assert_eq!(dsa_sign::<P>(&sk_bytes, message, &mut TestRng(1)).unwrap(), pinned_a);
    }
}

fn generated_keys_sign_and_verify<P: DsaLevel>() {
    for _ in 0..4 {
        let (vk, sk) = dsa_generate::<P>();
        assert_eq!((vk.len(), sk.len()), (P::VK_LEN, 32));
        let signature = dsa_sign::<P>(&sk, b"m", &mut SysRng).unwrap();
        assert_eq!(dsa_verify::<P>(&vk, b"m", &signature), Ok(true));
        assert_eq!(dsa_verify::<P>(&vk, b"n", &signature), Ok(false));
    }
}

fn failed_randomness_is_an_error_not_a_panic<P: DsaLevel>() {
    let got = dsa_sign::<P>(&signing_seed(67), b"m", &mut BrokenRng);
    assert!(matches!(&got, Err(e) if e.starts_with("signing failed")), "{got:?}");
}

fn wrong_lengths_are_still_rejected<P: DsaLevel>() {
    for len in [0, 31, 33] {
        assert_eq!(
            dsa_sign::<P>(&vec![7; len], b"m", &mut SysRng).unwrap_err(),
            "invalid signing key length: expected 32 bytes",
            "seed length {len}"
        );
    }
    let (vk, sk) = dsa_generate::<P>();
    let signature = dsa_sign::<P>(&sk, b"m", &mut SysRng).unwrap();
    let expected = format!("invalid verifying key length: expected {} bytes", P::VK_LEN);
    for len in [0, P::VK_LEN - 1, P::VK_LEN + 1] {
        let mut key = vk.clone();
        key.resize(len, 0);
        assert_eq!(dsa_verify::<P>(&key, b"m", &signature).unwrap_err(), expected, "vk length {len}");
    }
    let expected = format!("invalid signature length: expected {} bytes", P::SIG_LEN);
    for len in [0, P::SIG_LEN - 1, P::SIG_LEN + 1] {
        let mut bad = signature.clone();
        bad.resize(len, 0);
        assert_eq!(dsa_verify::<P>(&vk, b"m", &bad).unwrap_err(), expected, "signature length {len}");
    }
}

for_each_dsa_level!(
    dsa_lengths_match_the_crate,
    zero_randomness_gives_the_deterministic_signature,
    signatures_are_hedged,
    generated_keys_sign_and_verify,
    failed_randomness_is_an_error_not_a_panic,
    wrong_lengths_are_still_rejected,
);

// ── Wiping allocator ───────────────────────────────────────────────────────

// The crate's only unsafe code. These tests call it directly and through
// collections, so Miri can check it for undefined behaviour:
//   cargo +nightly miri test --target x86_64-unknown-linux-gnu allocator
// On a Windows target Miri interprets std's System allocator, which reads a
// header just before an over-aligned block; Stacked Borrows rejects that read
// under any allocator that wraps System, even one that only forwards calls.
#[allow(unsafe_code)]
mod allocator {
    use crate::wiping_alloc::WipingAlloc;
    use core::alloc::{GlobalAlloc, Layout};

    const ALIGNS: [usize; 5] = [1, 8, 16, 64, 4096];
    // Miri interprets every byte the allocator wipes, so it gets smaller blocks.
    const SIZES: &[usize] = if cfg!(miri) { &[1, 7, 64, 1000] } else { &[1, 7, 64, 1000, 4096, 20_000] };
    const PUSHES: usize = if cfg!(miri) { 2_000 } else { 20_000 };

    fn pattern(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + seed) as u8).collect()
    }

    #[test]
    fn allocator_realloc_keeps_data_and_alignment() {
        for align in ALIGNS {
            for &from in SIZES {
                for &to in SIZES {
                    let data = pattern(from, align + to);
                    let old = Layout::from_size_align(from, align).unwrap();
                    let new = Layout::from_size_align(to, align).unwrap();
                    // SAFETY: each block is used within its layout and freed once,
                    // with the layout it has at that point.
                    unsafe {
                        let block = WipingAlloc.alloc(old);
                        assert!(!block.is_null());
                        assert_eq!(block as usize % align, 0);
                        block.copy_from_nonoverlapping(data.as_ptr(), from);

                        let moved = WipingAlloc.realloc(block, old, to);
                        assert!(!moved.is_null());
                        assert_eq!(moved as usize % align, 0, "align {align}, {from} -> {to}");
                        let kept = from.min(to);
                        assert_eq!(
                            core::slice::from_raw_parts(moved, kept),
                            &data[..kept],
                            "align {align}, {from} -> {to}"
                        );
                        WipingAlloc.dealloc(moved, new);
                    }
                }
            }
        }
    }

    #[test]
    fn allocator_alloc_zeroed_is_zero() {
        for align in ALIGNS {
            for &size in SIZES {
                let layout = Layout::from_size_align(size, align).unwrap();
                // SAFETY: the block is read within its layout, then freed once.
                unsafe {
                    let block = WipingAlloc.alloc_zeroed(layout);
                    assert!(!block.is_null());
                    assert!(core::slice::from_raw_parts(block, size).iter().all(|&b| b == 0));
                    WipingAlloc.dealloc(block, layout);
                }
            }
        }
    }

    #[test]
    fn allocator_backs_growing_and_shrinking_collections() {
        // These go through the global allocator: growth reallocates, and
        // shrink_to_fit and drop free.
        let mut bytes = Vec::new();
        for i in 0..PUSHES {
            bytes.push(i as u8);
        }
        bytes.truncate(100);
        bytes.shrink_to_fit();
        assert_eq!(bytes, (0..100usize).map(|i| i as u8).collect::<Vec<_>>());

        let mut text = String::with_capacity(1);
        for i in 0..1000 {
            text.push_str(&i.to_string());
        }
        assert!(text.starts_with("0123456789101112"));
        drop(text);

        let boxed: Box<[u64]> = (0..512u64).collect();
        assert_eq!(boxed.iter().sum::<u64>(), 511 * 512 / 2);
    }
}
