#![no_main]
use libfuzzer_sys::fuzz_target;
use ml_kem::kem::Decapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};

type DK = <MlKem768 as KemCore>::DecapsulationKey;
type CT = ml_kem::Ciphertext<MlKem768>;

/// Copy of `dk_hash_matches` in src/lib.rs (FIPS 203 §7.3 hash check).
fn dk_hash_matches(dk_bytes: &[u8]) -> bool {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(&dk_bytes[1152..2336]).as_slice() == &dk_bytes[2336..2368]
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2400 + 1088 {
        return;
    }
    let mut dk_bytes = data[..2400].to_vec();
    let ct_bytes = &data[2400..2400 + 1088];

    // The wrapper rejects a dk whose stored H(ek) is wrong. Random bytes almost
    // never pass, so write the correct hash in and keep decapsulation fuzzed.
    if !dk_hash_matches(&dk_bytes) {
        use sha3::{Digest, Sha3_256};
        let h = Sha3_256::digest(&dk_bytes[1152..2336]);
        dk_bytes[2336..2368].copy_from_slice(&h);
        assert!(dk_hash_matches(&dk_bytes));
    }

    let dk_enc = ml_kem::Encoded::<DK>::from_fn(|i| dk_bytes[i]);
    let dk = DK::from_bytes(&dk_enc);

    let ct = CT::from_fn(|i| ct_bytes[i]);

    let _ = dk.decapsulate(&ct);
});
