# Changelog

All notable changes to lockswap are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The public API is the exported Go API of the root
package, the CLI commands and flags, and the on-disk file format.

## [Unreleased]

## [2.2.1] - 2026-12-04

### Added
- Release assets are now signed with keyless cosign (Sigstore). Each archive and `SHA256SUMS` has a `.sigstore.json` bundle.
- `scripts/install.sh` and `scripts/install.ps1`: installers that check the SHA-256 (and the cosign signature when cosign is present).
- Homebrew tap (`Mohamed2007Sarhan/lockswap`) and a Scoop bucket in this repository.
- `docs/VERIFYING.md`: how to verify a download, and how to get past Gatekeeper and SmartScreen safely.

## [2.2.0] - 2026-12-04

### Added
- `lockswap report`: a post-quantum readiness inventory of a tree (share of files on quantum-safe locks, counts by lock and data
  cipher, files needing attention). Output as `json`, `csv`, `md` or `sarif` (for GitHub code scanning and other SARIF tools).
  Library: `BuildReport`.
- `lockswap key split` and `key combine`: Shamir secret sharing (GF(256)) for private key files. Split a key into N shares, any K restore it,
  fewer than K reveal nothing; wrong, mixed or corrupted shares are detected. Library: `SplitSecret`, `CombineShares`.

## [2.1.0] - 2026-12-04

### Added
- More legacy input formats, each tested against the real `openssl` binary: `openssl-pbkdf2-sha512`,
  `openssl-aes128-pbkdf2`, `openssl-aes192-pbkdf2`, `openssl-aes256ctr-pbkdf2`, `openssl-aes128-evp`,
  `openssl-evp-sha256`, and `aes-cbc-raw` (iv | ciphertext with a raw hex key).
- `lockswap key import --pem FILE --out NAME` and `ImportPEM`: bring existing RSA keys (PKCS#1, PKCS#8,
  public key, certificate) in as locks. Encrypted PEM and RSA below 2048 bits are refused.
- Hardening test suite: truncation and bit-flip sweeps over a whole file, chunk reorder/duplication,
  read/write failure injection, 300 MB streaming test (peak heap about 4 MB), 600-file tree migration with an
  unreadable file, wrong-key and wrong-verify-key safety, concurrency under `-race`, a decrypt fuzz target.
- CI now runs on Linux, macOS and Windows, checks gofmt and runs `govulncheck`.

### Changed
- Files written by migrate, convert and stage are fsynced before the atomic rename.

## [2.0.0] - 2026-12-04

### Added
- Framework: the root package is now an importable library (Engine, Pipeline, Plan, Policy, Audit).
- Plugin points: `RegisterLock`, `RegisterCipher`, `RegisterFormat`, with a working example in `examples/customplugin`.
- CLI commands: `lock add`, `lock remove`, `verify`, `audit`, `inspect --json`, `plan init/validate/show/status/run`, `key info/protect/unprotect`, `run --phase rollback`.
- Passphrase-protected private key files (PBKDF2 + AES-GCM) via `keygen --protect`.
- Include/exclude filters, JSONL audit log (`--log`), exit code 3 for audit violations.
- Signed release process: cross-platform binaries, `SHA256SUMS`, GitHub build provenance attestations.

### Changed
- The CLI moved to `cmd/lockswap`. Build with `go build ./cmd/lockswap`.

### Security
- Outputs are written atomically, the last lock cannot be removed, rollback verifies hashes, plan files with unknown fields are rejected, a failed decrypt leaves no output file.

## [1.0.0]

- First version: hybrid X25519 + ML-KEM-768 lock, RSA and passphrase legacy locks, OpenSSL and raw AES-GCM legacy formats, staged migration with cutover and purge.
