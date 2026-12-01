# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.4.x   | Yes       |
| 0.3.x   | No        |
| 0.2.x   | No        |
| 0.1.x   | No        |

0.3.x reaches end of life with 0.4.0 and will get no further releases. It
links `ml-kem` 0.2.3, which lacks the constant-time fixes of `ml-kem` 0.3.3
and 0.3.4; it signs deterministically; and it leaves secrets in the module's
memory after each call. Upgrading changes nothing for stored keys, but
signatures now differ from one call to the next (see CHANGELOG.md).

0.2.x reached end of life with 0.3.0. It does not run the FIPS 203 input
checks: it accepts ML-KEM public keys that fail the §7.2 modulus check and
secret keys that fail the §7.3 hash check. Upgrading changes nothing for keys
from a conforming key generation (see CHANGELOG.md).

## Reporting a Vulnerability

If you discover a security vulnerability in `@stenvault/pqc-wasm`, please report it responsibly:

1. **Do not** open a public GitHub issue.
2. Email **security@stenvault.io** with:
   - Description of the vulnerability
   - Steps to reproduce
   - Affected versions
   - Suggested fix (if any)

We aim to acknowledge reports within **48 hours** and provide a fix or mitigation within **7 days** for critical issues.

## Security Measures

- **Constant time**: RustCrypto writes `ml-kem` and `ml-dsa` to run in constant time, with `ctutils` for selections and comparisons. This package relies on that and has not verified it on the final `.wasm` (see Known Limitations).
- **Memory wiping**: JavaScript can read a WASM module's memory at any time, so nothing secret is left there after a call. A small global allocator zeroes every heap block before freeing it (input copies, values handed to JavaScript, the crates' keys), and each operation then overwrites the part of the stack it used. `tests/memory.ts` scans the memory after every operation for keys, seeds and shared secrets.
- **Supply chain**: `Cargo.lock` committed, `cargo audit` runs before every CI build
- **Trusted Publishing**: npm packages published via OIDC (no static tokens), with `--provenance` attestation
- **Dependency monitoring**: Dependabot opens update pull requests for Rust crates daily. Every Monday, `audit.yml` runs `cargo audit` and `npm audit` and lists upstream releases not yet reviewed.

## Known Limitations

- **Constant time is not verified on the final `.wasm`**: the code passes through LLVM and then the engine's WebAssembly compilers (Liftoff and TurboFan in V8), and any of them could turn constant-time Rust into secret-dependent branches or memory accesses. The `.wasm` has not been inspected for them. `npm run test:timing` is a dudect-style Welch t-test of decapsulation (valid against invalid ciphertexts) and signing (a fixed seed against random seeds), at both parameter sets, in Node 24: it fails at |t| ≥ 4.5, and a control that must exceed |t| = 10 shows the test can see a difference. It measures total time on one engine and machine only, so it cannot see cache effects, other engines, or differences below about 0.3 µs.
- **JS-side memory**: Each key, seed and shared secret is copied out of the module's memory once, into the ordinary `Uint8Array` returned to the caller, and the package keeps no other copy (`tests/core.ts` checks this). The caller should overwrite that array (`fill(0)`) when done. This reduces the copies but is not a full guarantee: the JavaScript engine's garbage collector and JIT may copy the bytes where no code can reach or wipe them (in V8, small arrays such as 32-byte secrets live inside the JavaScript heap, which the garbage collector moves), and copies the caller makes (`slice`, `postMessage`, structured clone) are the caller's to wipe.
- **No independent audit**: Neither RustCrypto nor this wrapper have been independently audited.

## Past Vulnerabilities

| ID | Severity | Description | Fixed In |
|----|----------|-------------|----------|
| RUSTSEC-2026-0385 | Unrated | Non-constant-time mask generation and `u128` comparisons in `ctutils`, used by `ml-dsa` for constant-time selection; the comparisons branched on 32-bit targets such as wasm32 | `ctutils >= 0.4.4` (this package: 0.3.1) |
| GHSA-h37v-hp6w-2pp8 | Moderate | Off-by-two in `ml-dsa` `use_hint` when `r0 = 0` (valid signatures fail verify in edge case; FIPS 204 Alg. 40 deviation) | `ml-dsa >= 0.1.0-rc.5` |
| CVE-2026-24850 | Medium | Signature malleability via duplicate hint indices in `ml-dsa` | `ml-dsa >= 0.1.0-rc.4` |
| CVE-2026-22705 | High | Timing side-channel in `ml-dsa` Decompose function | `ml-dsa >= 0.1.0-rc.3` |
