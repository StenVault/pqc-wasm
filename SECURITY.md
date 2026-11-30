# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.3.x   | Yes       |
| 0.2.x   | No        |
| 0.1.x   | No        |

0.2.x reaches end of life with 0.3.0 and will get no further releases. It does
not run the FIPS 203 input checks: it accepts ML-KEM public keys that fail the
§7.2 modulus check and secret keys that fail the §7.3 hash check. Upgrading
changes nothing for keys from a conforming key generation (see CHANGELOG.md).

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

- **Constant-time operations**: RustCrypto's `subtle` crate, preserved through WASM compilation
- **Memory zeroing**: `zeroize` crate with `#[derive(ZeroizeOnDrop)]` on all secret-holding structs
- **Supply chain**: `Cargo.lock` committed, `cargo audit` runs before every CI build
- **Trusted Publishing**: npm packages published via OIDC (no static tokens), with `--provenance` attestation
- **Dependency monitoring**: Dependabot checks Rust crates daily for new advisories

## Known Limitations

- **JS-side memory**: Secret material copied across the WASM/JS boundary (via getters) cannot be deterministically zeroized by JavaScript. The Rust-side structs are zeroized on `free()`.
- **No independent audit**: Neither RustCrypto nor this wrapper have been independently audited.

## Past Vulnerabilities

| ID | Severity | Description | Fixed In |
|----|----------|-------------|----------|
| RUSTSEC-2026-0385 | Unrated | Non-constant-time mask generation and `u128` comparisons in `ctutils`, used by `ml-dsa` for constant-time selection; the comparisons branched on 32-bit targets such as wasm32 | `ctutils >= 0.4.4` (this package: 0.3.1) |
| GHSA-h37v-hp6w-2pp8 | Moderate | Off-by-two in `ml-dsa` `use_hint` when `r0 = 0` (valid signatures fail verify in edge case; FIPS 204 Alg. 40 deviation) | `ml-dsa >= 0.1.0-rc.5` |
| CVE-2026-24850 | Medium | Signature malleability via duplicate hint indices in `ml-dsa` | `ml-dsa >= 0.1.0-rc.4` |
| CVE-2026-22705 | High | Timing side-channel in `ml-dsa` Decompose function | `ml-dsa >= 0.1.0-rc.3` |
