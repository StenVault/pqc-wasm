// Native unit tests for the ML-KEM-768 input checks (FIPS 203 §7.2, §7.3).
// They drive the inner functions behind the wasm exports, because JsError
// cannot be built outside wasm32. Run: cargo test

use super::*;
use ml_kem::kem::Encapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

type EK = <MlKem768 as KemCore>::EncapsulationKey;

const NOT_CANONICAL: &str = "encapsulation key is not canonical";
const Q: u16 = 3329;

/// SplitMix64, so key generation and encapsulation randomness can be pinned.
struct TestRng(u64);

impl rand_core::RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand_core::impls::fill_bytes_via_next(self, dest)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for TestRng {}

const SEEDS: [u64; 8] = [0, 1, 2, 3, 0x5eed, 0xdead_beef, u64::MAX, 0x0123_4567_89ab_cdef];

fn keypair(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let (dk, ek) = MlKem768::generate(&mut TestRng(seed));
    (ek.as_bytes().to_vec(), dk.as_bytes().to_vec())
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

        use ml_kem::kem::Decapsulate;
        type DK = <MlKem768 as KemCore>::DecapsulationKey;
        let dk = DK::from_bytes(&ml_kem::Encoded::<DK>::from_fn(|i| dk[i]));
        let ct = ml_kem::Ciphertext::<MlKem768>::from_fn(|i| encap.ciphertext[i]);
        assert_eq!(dk.decapsulate(&ct).unwrap()[..], encap.shared_secret[..], "seed {seed}");
    }
}

#[test]
fn largest_reduced_coefficient_is_accepted_everywhere() {
    let (ek, _) = keypair(7);
    for index in 0..768 {
        let mut key = ek.clone();
        set_coefficient(&mut key, index, Q - 1);
        assert!(encapsulate(&key).is_ok(), "coefficient {index} = 3328 was rejected");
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
        }
    }
}

#[test]
fn alias_of_a_real_key_is_rejected() {
    // c and c + q are the same field element, so without the check the crate
    // decodes both byte strings to one key: a second encoding of the same key.
    let (ek, _) = keypair(11);
    let index = (0..768).find(|&i| coefficient(&ek, i) + Q < 4096).unwrap();
    let mut alias = ek.clone();
    set_coefficient(&mut alias, index, coefficient(&ek, index) + Q);
    assert_ne!(alias, ek);

    let decode = |b: &[u8]| EK::from_bytes(&ml_kem::Encoded::<EK>::from_fn(|i| b[i]));
    assert_eq!(decode(&alias), decode(&ek), "premise: the crate reduces mod q while decoding");

    assert!(encapsulate(&ek).is_ok());
    assert_eq!(encapsulate(&alias).err(), Some(NOT_CANONICAL));
}

#[test]
fn rho_is_not_checked() {
    // FIPS 203 §7.2 checks only ek[0..384k]; the last 32 bytes are the seed rho.
    let (ek, _) = keypair(13);
    let mut noise = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut TestRng(99), &mut noise);
    for rho in [[0x00; 32], [0xff; 32], noise] {
        let mut key = ek.clone();
        key[1152..].copy_from_slice(&rho);
        assert!(encapsulate(&key).is_ok(), "rho {rho:02x?} was rejected");
    }
}

#[test]
fn valid_keys_encapsulate_exactly_as_the_crate_does() {
    for seed in SEEDS {
        let (ek, _) = keypair(seed);
        let ours = encapsulate_768(&ek, &mut TestRng(seed ^ 0xa5a5)).unwrap();

        let key = EK::from_bytes(&ml_kem::Encoded::<EK>::from_fn(|i| ek[i]));
        let (ct, ss) = key.encapsulate(&mut TestRng(seed ^ 0xa5a5)).unwrap();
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
