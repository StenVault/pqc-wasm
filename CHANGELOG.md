# Changelog

Earlier releases have no entries here; see the git tags `v0.1.0` to `v0.2.2`.

## 0.4.1 (2026-12-02)

### Security

- Each key, seed and shared secret now reaches JavaScript as a single copy.
  The wasm-bindgen getters already return a fresh `Uint8Array` that owns its
  bytes, but the JS layer copied it again with `new Uint8Array(...)` and
  dropped the first copy without zeroing it. Every secret was left twice in
  the JavaScript heap, once where the caller could not zero it. The JS layer
  now reads each getter once and returns its array as is, for
  `generateKeyPair`, `encapsulate` and `decapsulate` at every parameter set.
  Public values (keys, ciphertexts, signatures) take the same path.
- This reduces the copies but is not a full guarantee: the JavaScript engine's
  garbage collector and JIT may copy the bytes where no code can reach them.
  Callers should still overwrite the returned arrays with `fill(0)`.

Unchanged: the API, the key, ciphertext and signature formats, the outputs,
and the Rust code.

### Added

- `tests/core.ts`, part of `npm test`: with fake bindings, every secret
  returned must be the getter's own array, read once, at every parameter set.
  It fails on 0.4.0.
- `tests/memory.ts` also checks, on the real build, that each secret returned
  owns its buffer rather than being a view of the module's memory, which the
  JS layer now relies on.

### Documentation

- README and SECURITY.md say what the constant-time and proof claims rest on.
  The crates use `ctutils`, not `subtle`, and constant time is not verified on
  the final `.wasm`; a Known Limitations item says what `npm run test:timing`
  can and cannot see. The README describes what the Kani proofs, the fuzz
  targets and Miri cover.
- They also say how many copies of a secret reach JavaScript, and that the
  caller must still zero the one it receives.

## 0.4.0 (2026-12-01)

### Security

- `ml-kem` 0.2.3 → 0.3.4. The 0.2 line gets no more fixes. 0.3.3 removed a
  secret-indexed table lookup from CBD sampling, and 0.3.4 makes the
  conditional subtraction constant-time (through `module-lattice` 0.2.4) and
  hardens zeroization and equality checks. None of these has an advisory.
  `Cargo.toml` now requires `ml-kem >= 0.3.4`.
- ML-DSA signing is hedged, the FIPS 204 default: every signature mixes in 32
  fresh bytes from `crypto.getRandomValues`. Deterministic signing let an
  attacker repeat the exact same computation, which helps fault attacks and
  the averaging of side-channel traces. If the random source fails, `sign`
  throws instead of trapping.
- Secrets no longer stay in the module's memory, which JavaScript can read at
  any time. A global allocator zeroes every heap block before freeing it, and
  each operation then overwrites the stack it ran on: 64, 96, 256 and 384 KiB
  for ML-KEM-768, ML-KEM-1024, ML-DSA-65 and ML-DSA-87. Before, freed input
  copies, values handed to JavaScript, the crates' keys and the stack kept
  secret keys, shared secrets and seeds after every operation. The allocator
  is the crate's only `unsafe` code. The `Uint8Array`s returned to JavaScript
  are the caller's to overwrite.

### Changed

- Two signatures of the same message now differ, and both verify. Callers
  that compared signature bytes, or expected the same signature twice, must
  verify instead. With `crypto.getRandomValues` pinned to zero, `sign` gives
  the deterministic signature, byte-identical to 0.3.x; tests can rely on
  that.
- `decapsulate` throws `decapsulation key embeds a non-canonical encapsulation
  key` for a secret key whose embedded public key is a non-canonical alias,
  with its hash recomputed. 0.3.x returned the implicit-rejection secret (the
  known difference noted under 0.3.0). Key generation never produces such a
  key, and `ml-kem` 0.3 refuses to load one. The check runs after the hash
  check, so every key rejected before keeps its error.
- The JS glue calls only `globalThis.crypto.getRandomValues`, without the
  `require('crypto')` fallback. Browsers and Node 19 or later have it; Node 18
  and earlier, end of life since April 2025, do not.

Unchanged:

- The top-level functions, the key, ciphertext and signature formats, and the
  other error messages.
- For the same randomness, ML-KEM key generation, encapsulation and
  decapsulation give the same bytes as 0.3.x.
- The package still runs the FIPS 203 §7.2 and §7.3 checks itself, before
  `ml-kem`, which now runs them too, so the errors do not depend on the crate.
  Tests check that both accept and reject exactly the same keys.

### Added

- ML-KEM-1024 and ML-DSA-87 (security level 5), with the same input checks as
  ML-KEM-768 and ML-DSA-65. Each parameter set is an object with the same
  methods: `mlKem768` and `mlKem1024` (type `Kem`), `mlDsa65` and `mlDsa87`
  (type `SignatureScheme`). A key works only with its own parameter set.
- Every test runs at both levels: the FIPS 203 checks against
  `@noble/post-quantum` (the full scan adds 399,840 ML-KEM-1024 variants),
  liboqs interop, and Wycheproof vectors, now also ML-KEM-1024 (`3fa63dd`),
  ML-DSA-65 and ML-DSA-87 (`7a32593`), copied byte for byte and checked by
  sha256.
- `tests/memory.ts`, part of `npm test`: after every operation it scans the
  module's memory for keys, seeds and shared secrets, and checks that the
  operation stayed within the stack it wipes.
- `npm run test:timing`, a dudect-style timing test of decapsulation (valid
  against invalid ciphertexts) and signing (fixed against random seeds). It is
  not part of `npm test`: it takes about a minute and depends on the machine.
- CI runs the allocator tests under Miri and audits the fuzz and proof
  lockfiles. The fuzz targets and Kani proofs use the shipped crate versions,
  and the proofs cover the level-5 sizes.

### Build

- The `.wasm` grows from about 90 KB to about 104 KB (38 KB gzip), for the
  level-5 code.
- In Node 24, ML-KEM-768 encapsulation takes about 140 µs instead of 80, and
  decapsulation about 195 µs instead of 100. The cost comes from how
  opt-level "s" compiles `ml-kem` 0.3: at opt-level 2 it runs about as fast as
  before, in a module over 60% larger. The release profile stays at "s".
  Signing takes about the same time, 4.5 to 5 ms.

### Dependencies

- One random-number stack: `getrandom` 0.4 and `rand_core` 0.10.
- `sha3` 0.10 → 0.12, and `kem` 0.3.0-pre.0 → 0.3.0.
- Dropped: `getrandom` 0.2, `rand_core` 0.6, `keccak` 0.1, `digest` 0.10,
  `hybrid-array` 0.2, `block-buffer` 0.10, `crypto-common` 0.1,
  `generic-array`, `cpufeatures` 0.2, `version_check` and `wasi`. The lockfile
  holds one version of each crate.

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
