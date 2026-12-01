# @stenvault/pqc-wasm

Post-quantum cryptography WASM wrapper for StenVault — ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204) compiled from RustCrypto crates to WebAssembly.

## Why

Replaces `@openforge-sh/liboqs` (unofficial C wrapper, single anonymous maintainer, 0 stars) with a self-maintained Rust→WASM build using the RustCrypto ecosystem (`ml-kem` + `ml-dsa` crates).

WASM preserves constant-time properties from the Rust `subtle` crate — pure JS alternatives (noble-post-quantum, mlkem) cannot guarantee this due to V8 JIT and GC interference.

## Build

Requires Rust toolchain with `wasm32-unknown-unknown` target and `wasm-pack`:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack

# Build both targets
wasm-pack build --target bundler --release --out-dir pkg-bundler
wasm-pack build --target nodejs  --release --out-dir pkg-nodejs
```

## Test

```bash
cargo test                 # Rust unit tests (native target)
npm test                   # interop, FIPS 203 input checks and Wycheproof vectors, against the pkg-nodejs build
npm run test:fips203-scan  # every single-byte change of one public key, checked against noble (~2.5 min)
```

The FIPS 203 tests draw their samples from a seed that is printed in the output.
`FIPS203_SEED=<n> npm test` replays a run.

## API

```typescript
import {
  generateKemKeyPair,
  encapsulate,
  decapsulate,
  generateSignatureKeyPair,
  sign,
  verify,
} from '@stenvault/pqc-wasm'

// ML-KEM-768
const kp = await generateKemKeyPair()
// kp.publicKey: Uint8Array (1,184 bytes)
// kp.secretKey: Uint8Array (2,400 bytes)

const { ciphertext, sharedSecret } = await encapsulate(kp.publicKey)
const decrypted = await decapsulate(ciphertext, kp.secretKey)
// sharedSecret === decrypted (32 bytes)

// ML-DSA-65
const sigKp = await generateSignatureKeyPair()
// sigKp.publicKey: Uint8Array (1,952 bytes)
// sigKp.secretKey: Uint8Array (32 bytes, FIPS 204 seed)

const signature = await sign(message, sigKp.secretKey)
// signature: Uint8Array (3,309 bytes)

const valid = await verify(message, signature, sigKp.publicKey)
```

### ML-KEM input errors

`encapsulate` and `decapsulate` reject (the promise throws) on malformed keys:

| Function | Message | Cause |
|----------|---------|-------|
| `encapsulate` | `invalid encapsulation key length: expected 1184 bytes` | wrong length |
| `encapsulate` | `encapsulation key is not canonical` | a 12-bit coefficient of `publicKey[0..1152]` is ≥ 3329 (FIPS 203 §7.2) |
| `decapsulate` | `invalid decapsulation key length: expected 2400 bytes` | wrong length |
| `decapsulate` | `invalid ciphertext length: expected 1088 bytes` | wrong length |
| `decapsulate` | `decapsulation key hash check failed` | SHA3-256 of the public key inside `secretKey` differs from the hash stored after it (FIPS 203 §7.3) |
| `decapsulate` | `decapsulation key embeds a non-canonical encapsulation key` | the hash matches, but a 12-bit coefficient of the public key inside `secretKey` is ≥ 3329 (the §7.2 check, applied to that key); key generation never produces such a key |

A corrupted ciphertext does not throw. `decapsulate` returns ML-KEM's
implicit-rejection secret, which does not match the sender's.

## Architecture

```
Consumer (StenVault)
    ↓ imports from "@stenvault/pqc-wasm"
index.browser.ts / index.node.ts   ← ensurePqcInit() + re-export
    ↓
core.ts                             ← free() in try/finally, param order normalization
    ↓
pkg-bundler/ or pkg-nodejs/         ← wasm-bindgen generated bindings
    ↓
src/lib.rs                          ← 7 Rust functions, zeroize on Drop
    ↓
ml-kem + ml-dsa (RustCrypto)        ← FIPS 203/204 implementations
```

The consumer never calls `free()`, never calls `init()`, and never imports from `pkg-*` directly. The `exports` field in `package.json` routes `browser` to `pkg-bundler` and `node`/`default` to `pkg-nodejs` automatically.

## Key sizes (FIPS)

| Algorithm | Public Key | Secret Key | Ciphertext | Signature | Shared Secret |
|-----------|-----------|-----------|-----------|----------|--------------|
| ML-KEM-768 | 1,184 B | 2,400 B | 1,088 B | — | 32 B |
| ML-DSA-65 | 1,952 B | 32 B (seed) | — | 3,309 B | — |

## Security

- **Constant-time**: `subtle` crate in Rust, preserved through WASM compilation
- **Memory wiping**: every heap block is zeroed before it is freed, and each operation then overwrites the part of the stack it used, so no secret key, seed or shared secret is left in the module's memory after a call. `tests/memory.ts` scans the memory after every operation. The `Uint8Array`s returned to JavaScript are the caller's to overwrite.
- **FIPS 203 input checks**: `encapsulate` runs the §7.2 modulus check; `decapsulate` runs the §7.3 hash check, then the §7.2 check on the public key inside the secret key. `ml-kem` 0.3 runs the same checks; this package runs its own first, so the errors do not depend on the crate.
- **No audit**: Neither RustCrypto nor this wrapper have been independently audited. RustCrypto is honest about this.
- **CVE-2026-22705**: Timing side-channel in `ml-dsa` Decompose function, patched in `>= 0.1.0-rc.3` (Barrett reduction).
- **CVE-2026-24850**: Signature malleability via duplicate hint indices in `ml-dsa`, patched in `>= 0.1.0-rc.4`.
- **GHSA-h37v-hp6w-2pp8**: Off-by-two in `ml-dsa` `use_hint` when `r0 = 0` (FIPS 204 Alg. 40 deviation), patched in `>= 0.1.0-rc.5`.
- **RUSTSEC-2026-0385**: Non-constant-time mask generation and `u128` comparisons in `ctutils`, which `ml-dsa` uses for constant-time selection, patched in `ctutils >= 0.4.4` (this package: 0.3.1).
- Cargo.toml requires `ml-dsa >= 0.1.2`, the first release that pulls a patched `ctutils`.
- Cargo.toml requires `ml-kem >= 0.3.4`, which removed a secret-indexed table lookup from noise sampling and made the conditional subtraction mod q constant-time.
- **Hedged signing**: `sign` uses FIPS 204's default, hedged variant: each signature mixes in 32 fresh bytes from `crypto.getRandomValues`, so two signatures of the same message differ. That keeps a fault or a side channel from being lined up across repeated signings. With those bytes pinned to zero it gives the deterministic variant, which the tests use to compare against known-answer vectors. If no randomness is available, `sign` throws instead of signing.
- **Supply chain**: `Cargo.lock` committed, CI runs `cargo audit` before every build.

## License

MIT
