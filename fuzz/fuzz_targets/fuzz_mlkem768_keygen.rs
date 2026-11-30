#![no_main]
use core::convert::Infallible;
use libfuzzer_sys::fuzz_target;
use ml_kem::{Kem, MlKem768};
use rand_core::{TryCryptoRng, TryRng};

/// Deterministic RNG backed by fuzzer-supplied bytes.
/// Returns 0x00 once the input is exhausted.
struct SliceRng<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceRng<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl TryRng for SliceRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for byte in dest.iter_mut() {
            if self.pos < self.data.len() {
                *byte = self.data[self.pos];
                self.pos += 1;
            } else {
                *byte = 0;
            }
        }
        Ok(())
    }
}

impl TryCryptoRng for SliceRng<'_> {}

// ML-KEM-768 keygen needs 64 bytes of randomness (d=32 + z=32 per FIPS 203).
fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let mut rng = SliceRng::new(data);
    let _ = MlKem768::generate_keypair_from_rng(&mut rng);
});
