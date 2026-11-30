#![no_main]
use core::convert::Infallible;
use libfuzzer_sys::fuzz_target;
use ml_kem::{Encapsulate, EncapsulationKey768, InvalidKey};
use rand_core::{TryCryptoRng, TryRng};

const Q: u16 = 3329;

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

fn load(ek_bytes: &[u8]) -> Result<EncapsulationKey768, InvalidKey> {
    EncapsulationKey768::new(ek_bytes.try_into().unwrap())
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 1184 {
        return;
    }
    let mut ek_bytes = data[..1184].to_vec();

    // ml-kem 0.3 decodes with the spec's definition of the 7.2 check, the
    // ByteDecode12/ByteEncode12 round trip; the wrapper's direct check, which
    // runs first, must agree with it.
    assert_eq!(ek_is_canonical(&ek_bytes), load(&ek_bytes).is_ok());

    // Random bytes are almost never canonical, so the comparison above
    // rarely meets the boundary. Reduce every coefficient, then set one,
    // picked by the input, to a value around q.
    reduce(&mut ek_bytes);
    let index = usize::from(u16::from_le_bytes([data[0], data[1]])) % 768;
    let value = Q - 8 + u16::from(data[2] % 16);
    set_coefficient(&mut ek_bytes, index, value);
    assert_eq!(ek_is_canonical(&ek_bytes), load(&ek_bytes).is_ok());

    // A fully reduced key must always load, and it keeps encapsulation fuzzed.
    reduce(&mut ek_bytes);
    let ek = load(&ek_bytes).expect("a reduced key must load");

    let mut rng = SliceRng::new(&data[1184..]);
    let _ = ek.encapsulate_with_rng(&mut rng);
});
