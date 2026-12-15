# Changelog

All notable changes to `brody` are documented in this file.

## [0.1.1] - 2026-10-09

### Fixed

- Bug fix - COSE_Sign1 does not attach the digest payload following the draft-ietf-suit-manifest-37 specification

## [0.1.0] - 2026-09-21

- Initial implementation

## [Unreleased]

### Changed

- The CLI defaults to ES384 when `--alg` is omitted. ES256 remains available via
  `--alg es256`, but ES384 is recommended.

### Added

- PKCS#11 HSM signing via `--key-source hsm`, configurable through CLI arguments or
  `hsm_config.toml`; the existing provided-key workflow remains the default.
- Read HSM PINs from `HSM_PIN`, a named environment variable, or an interactive no-echo
  prompt; direct CLI and config PINs remain available for testing.
- `sign_envelope` verifies that the `SUIT_Digest` in `SUIT_Authentication[0]` matches the
  `suit-manifest` (key 3) before signing, as required by draft-ietf-suit-manifest-37 §8.3.
  Supports SHA-256, SHA-384, and SHA-512. A mismatch returns the new
  `Error::DigestMismatch` and writes no output.
- `envelope::verify_manifest_digest` for checking the digest without signing.
- Dependencies on `sha2` and `ciborium-ll` (already part of `ciborium`'s dependency tree).

- `assets/DESIGN.md`: design documentation covering architecture, the `SUIT_Envelope`/
  `COSE_Sign1` pipeline, key handling, error model, and deliberate non-goals.
- Doc comments for previously undocumented items in `src/main.rs` (`Args`, `parse_args`,
  `load_signer`, `run`).
- `repository` field in `Cargo.toml`, required for crates.io publishing.
- Change package name to `brody`

### Fixed

- README status link pointed at a removed `assets/PLAN.md`; now points at
  `assets/DESIGN.md`.
- Restored dual MIT/Apache-2.0 licensing to match `Cargo.toml`'s
  `license = "MIT OR Apache-2.0"`: split the single `LICENSE.md` into
  `LICENSE-MIT` and a new `LICENSE-APACHE`, and fixed the README's license
  section (previously MIT-only with a dead link).
