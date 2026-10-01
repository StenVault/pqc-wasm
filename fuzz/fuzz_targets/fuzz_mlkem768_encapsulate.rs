#![no_main]
use libfuzzer_sys::fuzz_target;
use ml_kem::kem::Encapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand_core::{CryptoRng, RngCore};

type EK = <MlKem768 as KemCore>::EncapsulationKey;

/// Deterministic RNG backed by fuzzer-supplied bytes.
struct SliceRng<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceRng<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl RngCore for SliceRng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest.iter_mut() {
            if self.pos < self.data.len() {
                *byte = self.data[self.pos];
                self.pos += 1;
            } else {
                *byte = 0;
            }
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SliceRng<'_> {}

/// Copy of `ek_is_canonical` in src/lib.rs (FIPS 203 §7.2 modulus check).
fn ek_is_canonical(ek_bytes: &[u8]) -> bool {
    const Q: u16 = 3329;
    ek_bytes[..1152].chunks_exact(3).all(|b| {
        let c0 = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
        let c1 = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
        c0 < Q && c1 < Q
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 1184 {
        return;
    }
    let ek_bytes = &data[..1184];
    let ek_enc = ml_kem::Encoded::<EK>::from_fn(|i| ek_bytes[i]);
    let ek = EK::from_bytes(&ek_enc);

    // FIPS 203 defines the check as ByteEncode12(ByteDecode12(t̂)) == t̂, which is
    // the crate's decode/encode round trip; the wrapper's direct check must agree.
    let round_trips = ek.as_bytes()[..1152] == ek_bytes[..1152];
    assert_eq!(ek_is_canonical(ek_bytes), round_trips);

    // The wrapper rejects a non-canonical key here. The crate has already reduced
    // `ek` to its canonical form, so encapsulating it keeps that path fuzzed even
    // though random bytes are almost never canonical.
    let mut rng = SliceRng::new(&data[1184..]);
    let _ = ek.encapsulate(&mut rng);
});
