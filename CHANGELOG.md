# Changelog

Earlier releases have no entries here; see the git tags `v0.1.0` to `v0.2.2`.

## 0.3.1 (2026-11-30)

### Security

- `ml-dsa` 0.1.1 → 0.1.2, which moves `ctutils` 0.4.2 → 0.4.8. `ctutils`
  before 0.4.4 is affected by RUSTSEC-2026-0385: its mask generation could
  compile to a branch, and its `u128` comparisons branched on 32-bit targets,
  wasm32 among them. `ml-dsa` uses it for constant-time selection while
  signing.
- `ml-dsa` 0.1.2 also computes the infinity norm with constant-time selection
  instead of `max()` (RustCrypto/signatures#1386), zeroizes its SHAKE state
  (#1473), and returns an error instead of panicking when rejection sampling
  runs out of attempts (#1481).
- `Cargo.toml` now requires `ml-dsa >= 0.1.2`, so the lockfile cannot fall
  back to an affected `ctutils`.

Unchanged:

- The API, the key and signature formats, and the error messages.
- Signing is deterministic, and signatures are byte-identical to 0.3.0 for the
  same seed and message. They also match `@noble/post-quantum`'s deterministic
  signatures.
- `ml-kem` stays at 0.2.3. Moving to 0.3, which has further constant-time
  hardening, needs API changes and comes in a later release.

### Build

- The `.wasm` is no longer run through `wasm-opt`, a binary `wasm-pack`
  downloads at build time that rewrites the module after LLVM. The release
  profile strips the debug name section instead, so the module stays close to
  its old size: about 90 KB, up from 81 KB.
- Signing takes about 4.9 ms instead of 3.7 ms in Node 24: the constant-time
  and zeroization changes in `ml-dsa` 0.1.2 cost more than dropping `wasm-opt`
  saves. Encapsulation and decapsulation take about the same time.
- Release builds use a pinned Rust toolchain, 1.100.1.
- Published from a job that installs nothing and holds the only npm OIDC
  token: it publishes the tarball the build job tested. The build pins its
  tools and actions, and runs `npm ci --ignore-scripts`.

### Dependencies

- `module-lattice` 0.2.3 → 0.2.4 and `cmov` 0.5.3 → 0.5.4, and `block-buffer`
  0.12.1 added, all through `ml-dsa` 0.1.2.

## 0.3.0 (2026-10-01)

### Changed: breaking for callers that pass malformed ML-KEM keys

- `encapsulate(publicKey)` throws `encapsulation key is not canonical` when a
  12-bit coefficient of `publicKey[0..1152]` is 3329 or more (FIPS 203 §7.2
  modulus check). Before, `ml-kem` 0.2.3 reduced such coefficients mod q and
  encapsulated anyway, so a changed key was accepted, and replacing a
  coefficient `c` with `c + 3329` gave a second working encoding of a real key.
- `decapsulate(ciphertext, secretKey)` throws `decapsulation key hash check failed`
  when SHA3-256 of the public key embedded in the 2400-byte secret key differs
  from the hash stored after it (FIPS 203 §7.3 hash check). Before, the stored
  hash was used as is and decapsulation returned a secret.

Unchanged:

- Keys from any conforming ML-KEM-768 key generation give the same ciphertexts
  and shared secrets as before.
- Wrong lengths fail with the same messages.
- A corrupted ciphertext still returns the implicit-rejection secret without
  throwing.
- The `dk_PKE` and `z` parts of the secret key are still not checked; FIPS 203
  has no check for them.

Known difference from `ml-kem` 0.3: `DecapsulationKey::from_expanded` there
also runs the §7.2 modulus check on the public key embedded in the secret key.
This package checks only the hash, as FIPS 203 §7.3 and noble do. A secret key
whose embedded key is a non-canonical alias, with its hash recomputed,
decapsulates to the implicit-rejection secret instead of throwing. A test pins
this behaviour.

### Added

- Rust unit tests (`cargo test`), now run in CI.
- `tests/fips203.ts`, part of `npm test`. It cross-checks the FIPS 203 input
  checks against `@noble/post-quantum`, a new dev dependency.
- `npm run test:fips203-scan`, which checks every single-byte change of one
  public key (301,920 variants).
- `tests/wycheproof.ts`, part of `npm test`. It runs the Wycheproof ML-KEM-768
  encapsulation and semi-expanded decapsulation vectors (C2SP/wycheproof
  `3fa63dd`, 274 vectors), which are copied byte for byte and checked by
  sha256.

### Dependencies

- `sha3` 0.10 is now a direct dependency, for the hash check; `ml-kem` already
  used the same version.
- `der` 0.8.0 → 0.8.2. Upstream yanked 0.8.0 for a CI reason, not a security
  issue.
- `ml-kem` stays at 0.2.3.
