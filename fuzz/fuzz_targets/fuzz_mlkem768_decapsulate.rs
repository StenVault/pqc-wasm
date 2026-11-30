#![no_main]
use libfuzzer_sys::fuzz_target;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey768, ExpandedDecapsulationKey, InvalidKey, MlKem768,
};
use sha3::{Digest, Sha3_256};

const Q: u16 = 3329;

/// Copy of `dk_hash_matches` in src/lib.rs (FIPS 203 §7.3 hash check).
fn dk_hash_matches(dk_bytes: &[u8]) -> bool {
    Sha3_256::digest(&dk_bytes[1152..2336]).as_slice() == &dk_bytes[2336..2368]
}

/// Copy of `ek_is_canonical` in src/lib.rs (FIPS 203 §7.2 modulus check).
fn ek_is_canonical(ek_bytes: &[u8]) -> bool {
    ek_bytes[..1152].chunks_exact(3).all(|b| {
        let c0 = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
        let c1 = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
        c0 < Q && c1 < Q
    })
}

/// Replaces each 12-bit coefficient c of t̂ = ek[..1152] with c mod q.
fn reduce(ek_bytes: &mut [u8]) {
    for b in ek_bytes[..1152].chunks_exact_mut(3) {
        let c0 = (u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8)) % Q;
        let c1 = (u16::from(b[1] >> 4) | (u16::from(b[2]) << 4)) % Q;
        b[0] = c0 as u8;
        b[1] = (c0 >> 8) as u8 | ((c1 & 0x0f) << 4) as u8;
        b[2] = (c1 >> 4) as u8;
    }
}

/// Sets the 12-bit coefficient `index` of t̂ = ek[..1152] to `value`.
fn set_coefficient(ek_bytes: &mut [u8], index: usize, value: u16) {
    let b = &mut ek_bytes[3 * (index / 2)..][..3];
    if index % 2 == 0 {
        b[0] = value as u8;
        b[1] = (b[1] & 0xf0) | (value >> 8) as u8;
    } else {
        b[1] = (b[1] & 0x0f) | ((value & 0x0f) << 4) as u8;
        b[2] = (value >> 4) as u8;
    }
}

/// Writes SHA3-256 of the embedded ek into the H(ek) slot.
fn write_hash(dk_bytes: &mut [u8]) {
    let h = Sha3_256::digest(&dk_bytes[1152..2336]);
    dk_bytes[2336..2368].copy_from_slice(&h);
}

/// The checks `decapsulate_768` in src/lib.rs runs before calling ml-kem.
fn wrapper_accepts(dk_bytes: &[u8]) -> bool {
    dk_hash_matches(dk_bytes) && ek_is_canonical(&dk_bytes[1152..2336])
}

// ml-kem 0.3 deprecates the expanded key form, which the wrapper takes.
#[allow(deprecated)]
fn load(dk_bytes: &[u8]) -> Result<DecapsulationKey768, InvalidKey> {
    let dk: &ExpandedDecapsulationKey<MlKem768> = dk_bytes.try_into().unwrap();
    DecapsulationKey768::from_expanded(dk)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2400 + 1088 {
        return;
    }
    let mut dk_bytes = data[..2400].to_vec();
    let ct: &Ciphertext<MlKem768> = data[2400..2400 + 1088].try_into().unwrap();

    // The wrapper's checks run before the crate's and must agree with them.
    assert_eq!(wrapper_accepts(&dk_bytes), load(&dk_bytes).is_ok());

    // Random bytes almost never pass the hash check, so the comparison above
    // rarely reaches the ek check. Reduce the embedded ek, set one
    // coefficient, picked by the input, to a value around q, and write the
    // hash in.
    reduce(&mut dk_bytes[1152..2336]);
    let index = usize::from(u16::from_le_bytes([data[0], data[1]])) % 768;
    let value = Q - 8 + u16::from(data[2] % 16);
    set_coefficient(&mut dk_bytes[1152..2336], index, value);
    write_hash(&mut dk_bytes);
    assert_eq!(wrapper_accepts(&dk_bytes), load(&dk_bytes).is_ok());

    // A fully reduced ek with its hash written in must always load, and it
    // keeps decapsulation fuzzed.
    reduce(&mut dk_bytes[1152..2336]);
    write_hash(&mut dk_bytes);
    let dk = load(&dk_bytes).expect("a key that passes the wrapper's checks must load");
    let _ = dk.decapsulate(ct);
});
