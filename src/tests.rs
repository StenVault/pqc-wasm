// Native unit tests for the ML-KEM-768 input checks (FIPS 203 §7.2, §7.3)
// and for ML-DSA-65 hedged signing (FIPS 204). They drive the inner
// functions behind the wasm exports, because JsError cannot be built outside
// wasm32. Run: cargo test

// The API exposes the expanded decapsulation key, which ml-kem 0.3 deprecates.
#![allow(deprecated)]

use super::*;
use core::convert::Infallible;
use core::ops::Range;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768,
    ExpandedKeyEncoding, InvalidKey, Kem, KeyExport, MlKem768,
};

type EK = EncapsulationKey768;
type DK = DecapsulationKey768;

const NOT_CANONICAL: &str = "encapsulation key is not canonical";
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

fn keypair(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let (dk, ek) = MlKem768::generate_keypair_from_rng(&mut TestRng(seed));
    (ek.to_bytes().to_vec(), dk.to_expanded_bytes().to_vec())
}

// The crate's own decoding, to check it accepts and rejects what the wrapper does.
fn crate_ek(ek: &[u8]) -> Result<EK, InvalidKey> {
    EK::new(ek.try_into().unwrap())
}

fn crate_dk(dk: &[u8]) -> Result<DK, InvalidKey> {
    DK::from_expanded(dk.try_into().unwrap())
}

fn crate_ct(ct: &[u8]) -> Ciphertext<MlKem768> {
    ct.try_into().unwrap()
}

// t̂ packs 768 coefficients as 12-bit values, two per 3-byte group:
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

fn encapsulate(ek: &[u8]) -> Result<MlKem768EncapResult, &'static str> {
    encapsulate_768(ek, &mut TestRng(42))
}

// ── Encapsulation key modulus check (FIPS 203 §7.2) ────────────────────────

#[test]
fn generated_keys_are_accepted() {
    for seed in SEEDS {
        let (ek, dk) = keypair(seed);
        let encap = encapsulate(&ek).unwrap_or_else(|e| panic!("seed {seed}: {e}"));

        let dk = crate_dk(&dk).unwrap_or_else(|_| panic!("seed {seed}: crate rejected dk"));
        let ss = dk.decapsulate(&crate_ct(&encap.ciphertext));
        assert_eq!(ss[..], encap.shared_secret[..], "seed {seed}");
    }
}

#[test]
fn exported_key_generation_round_trips() {
    // The export draws from the OS RNG, which the other tests replace with TestRng.
    for _ in 0..4 {
        let kp = ml_kem_768_generate();
        assert_eq!(kp.encapsulation_key.len(), 1184);
        assert_eq!(kp.decapsulation_key.len(), 2400);
        let encap = encapsulate_768(&kp.encapsulation_key, &mut UnwrapErr(SysRng)).unwrap();
        let decap = decapsulate_768(&kp.decapsulation_key, &encap.ciphertext).unwrap();
        assert_eq!(decap.shared_secret, encap.shared_secret);
    }
}

#[test]
fn largest_reduced_coefficient_is_accepted_everywhere() {
    let (ek, _) = keypair(7);
    for index in 0..768 {
        let mut key = ek.clone();
        set_coefficient(&mut key, index, Q - 1);
        assert!(encapsulate(&key).is_ok(), "coefficient {index} = 3328 was rejected");
        assert!(crate_ek(&key).is_ok(), "coefficient {index} = 3328: crate disagrees");
    }
}

#[test]
fn unreduced_coefficients_are_rejected_everywhere() {
    let (ek, _) = keypair(7);
    for index in 0..768 {
        for value in [Q, 4095] {
            let mut key = ek.clone();
            set_coefficient(&mut key, index, value);
            assert_eq!(
                encapsulate(&key).err(),
                Some(NOT_CANONICAL),
                "coefficient {index} = {value} was accepted"
            );
            assert!(crate_ek(&key).is_err(), "coefficient {index} = {value}: crate disagrees");
        }
    }
}

#[test]
fn alias_of_a_real_key_is_rejected() {
    // c and c + q are the same field element: ml-kem 0.2 decoded both byte
    // strings to one key, a second encoding of it. ml-kem 0.3 rejects the
    // alias while decoding, as the wrapper does.
    let (ek, _) = keypair(11);
    let index = (0..768).find(|&i| coefficient(&ek, i) + Q < 4096).unwrap();
    let mut alias = ek.clone();
    set_coefficient(&mut alias, index, coefficient(&ek, index) + Q);
    assert_ne!(alias, ek);
    assert!(crate_ek(&alias).is_err(), "premise: the crate rejects the alias");

    assert!(encapsulate(&ek).is_ok());
    assert_eq!(encapsulate(&alias).err(), Some(NOT_CANONICAL));
}

#[test]
fn rho_is_not_checked() {
    // FIPS 203 §7.2 checks only ek[0..384k]; the last 32 bytes are the seed rho.
    let (ek, _) = keypair(13);
    let mut noise = [0u8; 32];
    rand_core::Rng::fill_bytes(&mut TestRng(99), &mut noise);
    for rho in [[0x00; 32], [0xff; 32], noise] {
        let mut key = ek.clone();
        key[1152..].copy_from_slice(&rho);
        assert!(encapsulate(&key).is_ok(), "rho {rho:02x?} was rejected");
        assert!(crate_ek(&key).is_ok(), "rho {rho:02x?}: crate disagrees");
    }
}

#[test]
fn valid_keys_encapsulate_exactly_as_the_crate_does() {
    for seed in SEEDS {
        let (ek, _) = keypair(seed);
        let ours = encapsulate_768(&ek, &mut TestRng(seed ^ 0xa5a5)).unwrap();

        let key = crate_ek(&ek).unwrap();
        let (ct, ss) = key.encapsulate_with_rng(&mut TestRng(seed ^ 0xa5a5));
        assert_eq!(ours.ciphertext[..], ct[..], "seed {seed}");
        assert_eq!(ours.shared_secret[..], ss[..], "seed {seed}");
    }
}

#[test]
fn wrong_length_encapsulation_key_is_still_rejected() {
    let (ek, _) = keypair(17);
    for len in [0, 1183, 1185] {
        let mut key = ek.clone();
        key.resize(len, 0);
        assert_eq!(
            encapsulate(&key).err(),
            Some("invalid encapsulation key length: expected 1184 bytes"),
            "length {len}"
        );
    }
}

// ── Decapsulation key checks (FIPS 203 §7.3) ───────────────────────────────

const HASH_MISMATCH: &str = "decapsulation key hash check failed";

// dk = dk_PKE ‖ ek ‖ H(ek) ‖ z (FIPS 203 Algorithm 16, k = 3).
const DK_EK: Range<usize> = 1152..2336;
const DK_H: Range<usize> = 2336..2368;
const DK_Z: Range<usize> = 2368..2400;

fn decapsulate(dk: &[u8], ct: &[u8]) -> Result<Vec<u8>, &'static str> {
    decapsulate_768(dk, ct).map(|r| r.shared_secret.clone())
}

/// Encapsulates to `ek` with pinned randomness; returns (ciphertext, secret).
fn encapsulated(ek: &[u8], seed: u64) -> (Vec<u8>, Vec<u8>) {
    let r = encapsulate_768(ek, &mut TestRng(seed)).unwrap();
    (r.ciphertext.clone(), r.shared_secret.clone())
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

#[test]
fn dk_layout_matches_fips_203() {
    for seed in SEEDS {
        let (ek, dk) = keypair(seed);
        assert_eq!(dk.len(), 2400);
        assert_eq!(dk[DK_EK], ek[..], "seed {seed}: ek copy");
        assert_eq!(dk[DK_H], sha3_256(&ek)[..], "seed {seed}: H(ek)");
    }
}

#[test]
fn valid_keys_decapsulate_as_before() {
    for seed in SEEDS {
        let (ek, dk) = keypair(seed);
        let (ct, ss) = encapsulated(&ek, seed);
        assert_eq!(decapsulate(&dk, &ct), Ok(ss.clone()), "seed {seed}");

        let raw_ss = crate_dk(&dk).unwrap().decapsulate(&crate_ct(&ct));
        assert_eq!(raw_ss[..], ss[..], "seed {seed}: crate");
    }
}

#[test]
fn changed_embedded_ek_is_rejected() {
    // Some of these flips also make the ek non-canonical; the hash check runs
    // first, so the error is the hash one, as before that check existed.
    let (ek, dk) = keypair(19);
    let (ct, _) = encapsulated(&ek, 19);
    for position in DK_EK {
        let mut key = dk.clone();
        key[position] ^= 1 << (position % 8);
        assert_eq!(decapsulate(&key, &ct), Err(HASH_MISMATCH), "position {position}");
        assert!(crate_dk(&key).is_err(), "position {position}: crate disagrees");
    }
}

#[test]
fn changed_stored_hash_is_rejected() {
    // Every bit of H(ek), so a check that compares only part of it fails here.
    let (ek, dk) = keypair(23);
    let (ct, _) = encapsulated(&ek, 23);
    for position in DK_H {
        for bit in 0..8 {
            let mut key = dk.clone();
            key[position] ^= 1 << bit;
            assert_eq!(decapsulate(&key, &ct), Err(HASH_MISMATCH), "position {position} bit {bit}");
            assert!(crate_dk(&key).is_err(), "position {position} bit {bit}: crate disagrees");
        }
    }
}

#[test]
fn changed_z_is_not_detected() {
    // §7.3 has no check for z. It only feeds implicit rejection, so a valid
    // ciphertext still yields the sender's secret.
    let (ek, dk) = keypair(29);
    let (ct, ss) = encapsulated(&ek, 29);
    for position in DK_Z {
        let mut key = dk.clone();
        key[position] ^= 0x01;
        assert_eq!(decapsulate(&key, &ct), Ok(ss.clone()), "position {position}");
        assert!(crate_dk(&key).is_ok(), "position {position}: crate disagrees");
    }
}

#[test]
fn changed_dk_pke_is_not_detected() {
    // §7.3 has no check for dk_PKE either. A changed secret vector decrypts
    // to another message, the re-encryption no longer matches, and ML-KEM
    // returns its implicit-rejection key instead of an error.
    let (ek, dk) = keypair(31);
    let (ct, ss) = encapsulated(&ek, 31);
    for position in [0, 1, 383, 384, 767, 768, 1151] {
        let mut key = dk.clone();
        key[position] ^= 0x01;
        let got = decapsulate(&key, &ct);
        assert_eq!(got, Ok(implicit_rejection(&key[DK_Z], &ct)), "position {position}");
        assert_ne!(got, Ok(ss.clone()), "position {position}");
        assert!(crate_dk(&key).is_ok(), "position {position}: crate disagrees");
    }
}

#[test]
fn corrupted_ciphertext_still_yields_implicit_rejection() {
    // A bad ciphertext is not an input-check failure: decapsulation must
    // still return J(z ‖ c), never an error and never the sender's secret.
    let (ek, dk) = keypair(37);
    let (ct, ss) = encapsulated(&ek, 37);
    let mut rng = TestRng(41);
    for _ in 0..64 {
        let position = rand_core::Rng::next_u32(&mut rng) as usize % ct.len();
        let mask = 1 + (rand_core::Rng::next_u32(&mut rng) % 255) as u8;
        let mut bad = ct.clone();
        bad[position] ^= mask;
        let got = decapsulate(&dk, &bad);
        assert_eq!(got, Ok(implicit_rejection(&dk[DK_Z], &bad)), "position {position} mask {mask:#04x}");
        assert_ne!(got, Ok(ss.clone()), "position {position} mask {mask:#04x}");
    }
}

const EMBEDDED_NOT_CANONICAL: &str = "decapsulation key embeds a non-canonical encapsulation key";

/// `dk` with one coefficient of its embedded ek set to `value`, and H(ek)
/// recomputed so the hash check passes.
fn with_embedded_coefficient(dk: &[u8], index: usize, value: u16) -> Vec<u8> {
    let mut key = dk.to_vec();
    set_coefficient(&mut key[DK_EK], index, value);
    let h = sha3_256(&key[DK_EK]);
    key[DK_H].copy_from_slice(&h);
    key
}

#[test]
fn aliased_embedded_ek_with_matching_hash_is_rejected() {
    // FIPS 203 §7.3 and noble check only the hash, which this key passes.
    // KeyGen never produces it and ml-kem 0.3 refuses to load it. Before 0.4.0
    // it decapsulated to the implicit-rejection key, never the sender's secret.
    let (ek, dk) = keypair(47);
    let (ct, _) = encapsulated(&ek, 47);
    let index = (0..768).find(|&i| coefficient(&ek, i) + Q < 4096).unwrap();
    let alias = with_embedded_coefficient(&dk, index, coefficient(&ek, index) + Q);
    assert!(crate_dk(&alias).is_err(), "premise: the crate rejects it");

    assert_eq!(decapsulate(&alias, &ct), Err(EMBEDDED_NOT_CANONICAL));
}

#[test]
fn unreduced_embedded_coefficients_are_rejected_everywhere() {
    let (ek, dk) = keypair(53);
    let (ct, _) = encapsulated(&ek, 53);
    for index in 0..768 {
        for value in [Q, 4095] {
            let key = with_embedded_coefficient(&dk, index, value);
            assert_eq!(decapsulate(&key, &ct), Err(EMBEDDED_NOT_CANONICAL), "coefficient {index} = {value}");
            assert!(crate_dk(&key).is_err(), "coefficient {index} = {value}: crate disagrees");
        }
        let key = with_embedded_coefficient(&dk, index, Q - 1);
        assert!(decapsulate(&key, &ct).is_ok(), "coefficient {index} = 3328 was rejected");
        assert!(crate_dk(&key).is_ok(), "coefficient {index} = 3328: crate disagrees");
    }
}

#[test]
fn wrong_length_decapsulation_inputs_are_still_rejected() {
    let (ek, dk) = keypair(43);
    let (ct, _) = encapsulated(&ek, 43);
    for len in [0, 2399, 2401] {
        let mut key = dk.clone();
        key.resize(len, 0);
        assert_eq!(
            decapsulate(&key, &ct),
            Err("invalid decapsulation key length: expected 2400 bytes"),
            "dk length {len}"
        );
    }
    for len in [0, 1087, 1089] {
        let mut bad = ct.clone();
        bad.resize(len, 0);
        assert_eq!(
            decapsulate(&dk, &bad),
            Err("invalid ciphertext length: expected 1088 bytes"),
            "ciphertext length {len}"
        );
    }
}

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
    for (seed, expected) in SEEDS.into_iter().zip(PINNED) {
        let (ek, dk) = keypair(seed);
        let (ct, ss) = encapsulated(&ek, seed);
        let digest: String = sha3_256(&[ek, dk, ct, ss].concat())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, expected, "seed {seed}");
    }
}

// ── ML-DSA-65 hedged signing (FIPS 204) ────────────────────────────────────

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{B32, MlDsa65, Signature, SigningKey};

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

fn verifies(seed: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let sk = SigningKey::<MlDsa65>::from_seed(&B32::from(*seed));
    let signature = Signature::<MlDsa65>::try_from(signature).unwrap();
    sk.verifying_key().verify(message, &signature).is_ok()
}

#[test]
fn zero_randomness_gives_the_deterministic_signature_of_0_3() {
    // try_sign is the crate's deterministic Signer, which 0.3.x called.
    for seed in SEEDS {
        let sk_bytes = signing_seed(seed);
        let sk = SigningKey::<MlDsa65>::from_seed(&B32::from(sk_bytes));
        for message in MESSAGES {
            let before = sk.try_sign(message).unwrap().encode().to_vec();
            let now = sign_65(&sk_bytes, message, &mut ZeroRng);
            assert_eq!(now, Ok(before), "seed {seed}, {}-byte message", message.len());
        }
    }
}

#[test]
fn signatures_are_hedged() {
    let sk_bytes = signing_seed(61);
    for message in MESSAGES {
        let deterministic = sign_65(&sk_bytes, message, &mut ZeroRng).unwrap();
        let pinned_a = sign_65(&sk_bytes, message, &mut TestRng(1)).unwrap();
        let pinned_b = sign_65(&sk_bytes, message, &mut TestRng(2)).unwrap();
        let os_a = sign_65(&sk_bytes, message, &mut SysRng).unwrap();
        let os_b = sign_65(&sk_bytes, message, &mut SysRng).unwrap();

        let all = [&deterministic, &pinned_a, &pinned_b, &os_a, &os_b];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.len(), 3309);
            assert!(verifies(&sk_bytes, message, a), "signature {i} does not verify");
            for (j, b) in all.iter().enumerate().skip(i + 1) {
                assert_ne!(a, b, "signatures {i} and {j} are equal");
            }
        }
        assert_eq!(sign_65(&sk_bytes, message, &mut TestRng(1)).unwrap(), pinned_a);
    }
}

#[test]
fn failed_randomness_is_an_error_not_a_panic() {
    let got = sign_65(&signing_seed(67), b"m", &mut BrokenRng);
    assert!(matches!(&got, Err(e) if e.starts_with("signing failed")), "{got:?}");
}

#[test]
fn wrong_length_signing_key_is_still_rejected() {
    for len in [0, 31, 33] {
        assert_eq!(
            sign_65(&vec![7; len], b"m", &mut SysRng),
            Err("invalid signing key length: expected 32 bytes".to_string()),
            "length {len}"
        );
    }
}
