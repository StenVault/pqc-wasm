//! Kani proofs for stenvault-pqc: size invariants, boundary rejection,
//! and exhaustive conversion safety for the wrappers in `src/lib.rs`.
//!
//! Full decoding paths are intractable (polynomial parsing blows up SAT);
//! those are covered by the cargo-fuzz harnesses instead.
//!
//! Linux only; inert elsewhere via `#[cfg(kani)]`. Run: `cargo kani`.

// ── ML-KEM (FIPS 203) ─────────────────────────────────────────────────────

#[cfg(kani)]
mod mlkem {
    use ml_kem::{
        EncapsulationKey1024, EncapsulationKey768, ExpandedDecapsulationKey, Key, MlKem1024,
        MlKem768,
    };

    // ── Size invariants ────────────────────────────────────────────────
    // If ml-kem changes a key or ciphertext size, the hardcoded length
    // checks in src/lib.rs go stale and every slice-to-array conversion
    // after them fails. These proofs fail first.

    #[kani::proof]
    fn ek_encoded_size_is_1184() {
        assert!(
            core::mem::size_of::<Key<EncapsulationKey768>>() == 1184,
            "EK encoded size diverged from wrapper constant — update KemLevel for MlKem768"
        );
    }

    #[kani::proof]
    fn dk_encoded_size_is_2400() {
        assert!(
            core::mem::size_of::<ExpandedDecapsulationKey<MlKem768>>() == 2400,
            "DK encoded size diverged from wrapper constant — update KemLevel for MlKem768"
        );
    }

    #[kani::proof]
    fn ct_size_is_1088() {
        assert!(
            core::mem::size_of::<ml_kem::Ciphertext<MlKem768>>() == 1088,
            "Ciphertext size diverged from wrapper constant — update KemLevel for MlKem768"
        );
    }

    #[kani::proof]
    fn ek_1024_encoded_size_is_1568() {
        assert!(
            core::mem::size_of::<Key<EncapsulationKey1024>>() == 1568,
            "EK encoded size diverged from wrapper constant — update KemLevel for MlKem1024"
        );
    }

    #[kani::proof]
    fn dk_1024_encoded_size_is_3168() {
        assert!(
            core::mem::size_of::<ExpandedDecapsulationKey<MlKem1024>>() == 3168,
            "DK encoded size diverged from wrapper constant — update KemLevel for MlKem1024"
        );
    }

    #[kani::proof]
    fn ct_1024_size_is_1568() {
        assert!(
            core::mem::size_of::<ml_kem::Ciphertext<MlKem1024>>() == 1568,
            "Ciphertext size diverged from wrapper constant — update KemLevel for MlKem1024"
        );
    }
}

// ── ML-DSA (FIPS 204) ─────────────────────────────────────────────────────

#[cfg(kani)]
mod mldsa {
    use ml_dsa::{B32, EncodedVerifyingKey, MlDsa65, MlDsa87, Signature};

    // ── Size boundary proofs ───────────────────────────────────────────
    // Confirms one-byte-short inputs are rejected by try_from, aligning
    // the library's internal checks with our wrapper's length guards.

    #[kani::proof]
    fn vk_rejects_1951_bytes() {
        let bytes = [0u8; 1951];
        assert!(
            EncodedVerifyingKey::<MlDsa65>::try_from(&bytes[..]).is_err(),
            "1951-byte input must be rejected"
        );
    }

    #[kani::proof]
    fn sig_rejects_3308_bytes() {
        let bytes = [0u8; 3308];
        assert!(
            Signature::<MlDsa65>::try_from(&bytes[..]).is_err(),
            "3308-byte input must be rejected"
        );
    }

    #[kani::proof]
    fn vk_87_rejects_2591_bytes() {
        let bytes = [0u8; 2591];
        assert!(
            EncodedVerifyingKey::<MlDsa87>::try_from(&bytes[..]).is_err(),
            "2591-byte input must be rejected"
        );
    }

    #[kani::proof]
    fn sig_87_rejects_4626_bytes() {
        let bytes = [0u8; 4626];
        assert!(
            Signature::<MlDsa87>::try_from(&bytes[..]).is_err(),
            "4626-byte input must be rejected"
        );
    }

    // ── Seed conversion safety (symbolic — exhaustive) ─────────────────
    // 256 symbolic bits is tractable; proves B32::from never panics
    // for any 32-byte seed used in ml_dsa_65_sign.

    #[kani::proof]
    fn b32_from_no_panic() {
        let bytes: [u8; 32] = kani::any();
        let _ = B32::from(bytes);
    }

    // ── try_into::<[u8; 32]> safety (symbolic — exhaustive) ────────────
    // Proves the try_into after the `len != 32` guard in src/lib.rs is
    // infallible for any 32-byte content.

    #[kani::proof]
    fn try_into_32_infallible() {
        let bytes: [u8; 32] = kani::any();
        let slice: &[u8] = &bytes;
        let result: Result<[u8; 32], _> = slice.try_into();
        assert!(result.is_ok(), "try_into must succeed when len == 32");
    }
}
