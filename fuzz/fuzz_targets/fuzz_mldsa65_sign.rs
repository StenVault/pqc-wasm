#![no_main]
use core::convert::Infallible;
use libfuzzer_sys::fuzz_target;
use ml_dsa::{B32, MlDsa65, SigningKey};
use rand_core::{TryCryptoRng, TryRng};

/// Deterministic RNG backed by fuzzer-supplied bytes.
/// Returns 0x00 once the input is exhausted.
struct SliceRng<'a> {
    data: &'a [u8],
    pos: usize,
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

// Input: 32-byte seed ‖ 32-byte rnd ‖ message. The wrapper signs hedged, so
// the 32 bytes it draws from crypto.getRandomValues come from the input here.
fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let seed_arr: [u8; 32] = data[..32].try_into().unwrap();
    let seed = B32::from(seed_arr);
    let mut rng = SliceRng { data: &data[32..64], pos: 0 };
    let message = &data[64..];

    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let _ = sk.expanded_key().sign_randomized(message, &[], &mut rng);
});
