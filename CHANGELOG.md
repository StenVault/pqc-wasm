# Changelog

Earlier releases have no entries here; see the git tags `v0.1.0` to `v0.2.2`.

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
