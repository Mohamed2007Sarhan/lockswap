# lockswap

[![ci](https://github.com/Mohamed2007Sarhan/lockswap/actions/workflows/ci.yml/badge.svg)](https://github.com/Mohamed2007Sarhan/lockswap/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Mohamed2007Sarhan/lockswap)](https://github.com/Mohamed2007Sarhan/lockswap/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/Mohamed2007Sarhan/lockswap.svg)](https://pkg.go.dev/github.com/Mohamed2007Sarhan/lockswap)
[![license](https://img.shields.io/github/license/Mohamed2007Sarhan/lockswap)](LICENSE)

Change the lock on encrypted data without losing the data.

Many organizations hold files locked with RSA, old passphrase schemes or old OpenSSL
formats. Those locks need to change (post-quantum, policy, a leaked key). `lockswap`
reads the old lock, applies a new one, checks the result, and only then lets you
delete the old copy. Pure Go, standard library only, no dependencies. Needs Go 1.24+.

## How it works

Files use envelope encryption: the data is encrypted once with a random data key (DEK).
The DEK is wrapped for one or more "locks" (recipients). Changing a lock means
re-wrapping a 32-byte key, not re-encrypting terabytes. The data blocks are
authenticated separately from the locks, so a lock swap leaves them byte-identical.

| Piece | Algorithms |
|---|---|
| Data | AES-256-GCM (or AES-128-GCM), 64 KiB chunks, truncation and tamper detection |
| Legacy lock | RSA-OAEP-SHA256 (quantum-vulnerable), PBKDF2 passphrase |
| New lock | Hybrid X25519 + ML-KEM-768 (FIPS 203), combined with HKDF-SHA256 |

If either X25519 or ML-KEM turns out weak, the other still protects the key.

## Install

Linux, macOS, FreeBSD (checks the SHA-256 before installing):

    curl -fsSL https://raw.githubusercontent.com/Mohamed2007Sarhan/lockswap/main/scripts/install.sh | sh

Windows (PowerShell):

    irm https://raw.githubusercontent.com/Mohamed2007Sarhan/lockswap/main/scripts/install.ps1 | iex

Homebrew: `brew install Mohamed2007Sarhan/lockswap/lockswap`

Scoop: `scoop bucket add lockswap https://github.com/Mohamed2007Sarhan/lockswap` then `scoop install lockswap`

Or download a binary for Linux, macOS, Windows or FreeBSD (amd64 and arm64) from the
[Releases page](https://github.com/Mohamed2007Sarhan/lockswap/releases). Releases are signed with
keyless cosign and carry a build attestation. The binaries are not signed with an Apple or Windows
certificate, so a browser download may trigger a Gatekeeper or SmartScreen warning.
[docs/VERIFYING.md](docs/VERIFYING.md) shows how to verify a download and bypass the warning safely.

Or with Go 1.24+:

    go install github.com/Mohamed2007Sarhan/lockswap/cmd/lockswap@latest

As a library: `go get github.com/Mohamed2007Sarhan/lockswap`

Versioning follows [semver](https://semver.org/). See [CHANGELOG.md](docs/CHANGELOG.md),
[SECURITY.md](docs/SECURITY.md) and [CONTRIBUTING.md](docs/CONTRIBUTING.md).

## Build from source

    go build -o lockswap ./cmd/lockswap
    GOOS=windows go build -o lockswap.exe ./cmd/lockswap    # also linux, darwin, arm64
    go test ./...

## Two ways to use it

- **CLI**: `lockswap help` lists every command. Exit codes: 0 ok, 1 failure, 2 usage, 3 audit violations.
- **Framework**: `import ls "github.com/Mohamed2007Sarhan/lockswap"`. Engine, Pipeline, Plan and Policy
  APIs, plus plugin points for lock schemes, data ciphers and legacy formats. See [FRAMEWORK.md](docs/FRAMEWORK.md)
  and `go run ./examples/customplugin`.

New in v2.2: `report` (SARIF/CSV/Markdown/JSON readiness inventory), Shamir `key split/combine`, `key import` for existing PEM keys, more legacy formats.

New in v2: framework API and plugins, `plan` files, `audit` with policies, `lock add/remove`,
`verify`, `rollback`, passphrase-protected key files, include/exclude filters, JSONL audit log.

## Quick start

    lockswap keygen --type rsa-oaep-sha256 --out old --bits 3072
    lockswap keygen --type x25519-mlkem768 --out new
    # protect the private key with a passphrase: LOCKSWAP_KEY_PASSPHRASE=... lockswap keygen --out new --protect
    lockswap encrypt --in report.pdf --out report.pdf.lsw --to old.pub.json
    lockswap inspect --in report.pdf.lsw
    lockswap decrypt --in report.pdf.lsw --out report.pdf --key old.key.json

Already have RSA keys? `lockswap key import --pem server.pem --out old` converts a PKCS#1, PKCS#8, public key or
certificate PEM into lockswap key files.

`*.key.json` files are secret. Keep them offline or in an HSM/secret store.

## Modes

### 1. Find what is exposed

    lockswap scan --src /data

Flags files by lock: `quantum-vulnerable-lock` (RSA), `weak-margin-data-cipher`, `pq-safe`.

### 2. Direct migration (old lock to new lock)

    lockswap migrate --src /data --in-place \
      --old-key old.key.json --to new.pub.json --verify-key new.key.json
    # add --data-alg aes-256-gcm to also upgrade the data cipher (full re-encrypt)
    # add --dry-run first to see what would change, --keep-old for a .legacy copy

Idempotent: files already on the new lock are skipped. Not-lockswap files are skipped.
Writes go to a temp file then an atomic rename.

### 3. Bridge legacy formats into the new lock

    LOCKSWAP_LEGACY_PASSPHRASE=oldpw lockswap convert --src legacy/ --out converted/ \
      --from-format openssl-pbkdf2 --to new.pub.json --verify-key new.key.json

Formats (run `lockswap list` for the live set):

| Name | What it reads |
|---|---|
| `plaintext` | unencrypted files, just add the new lock |
| `openssl-pbkdf2` | `openssl enc -aes-256-cbc -pbkdf2` (`--legacy-iter N` if you used `-iter`) |
| `openssl-pbkdf2-sha512` | same with `-md sha512` |
| `openssl-aes128-pbkdf2`, `openssl-aes192-pbkdf2` | `-aes-128-cbc` / `-aes-192-cbc` with `-pbkdf2` |
| `openssl-aes256ctr-pbkdf2` | `-aes-256-ctr -pbkdf2` |
| `openssl-evp`, `openssl-aes128-evp`, `openssl-evp-sha256` | old (pre-PBKDF2) key derivation with md5 or sha256 |
| `aes-gcm-raw` | nonce(12) \| ciphertext \| tag, raw key via `--legacy-key-hex` |
| `aes-cbc-raw` | iv(16) \| ciphertext (PKCS#7), raw key via `--legacy-key-hex` |

All of the openssl formats are tested against the real `openssl` binary. Your own format: `RegisterFormat`.
 Output is a verified lockswap file.
Note: the old CBC formats have no authentication, so a wrong passphrase is caught only
by the padding check. Verify against a known file first.

### 4. Staged, resumable migration (recommended for production)

    S="--src /data --stage /stage --state state.json --verify-key new.key.json"
    lockswap run $S --phase stage   --old-key old.key.json --to new.pub.json --dual
    lockswap run $S --phase cutover
    lockswap run $S --phase purge                    # dry run: lists what would be deleted
    lockswap run $S --phase purge --confirm-purge

1. **stage**: writes new copies to `/stage`, decrypts each one with the new key and
   compares it to the old plaintext. Originals are not touched.
2. **cutover**: swaps the staged file in. The old file stays as `NAME.legacy`.
   If the source changed since staging, the file is flagged `conflict-src-changed`.
3. **purge**: deletes `.legacy` only if the live file still matches the verified copy
   and decrypts with the new key.

Progress is journaled to `state.json` after every file. Crashed or interrupted? Run the
same command again. `--phase status` prints counts.

Multi-stage rollout with `--dual`: stage with `--dual` so files open with the old key and
the new key. Move your readers to the new key at your own pace. Then run `stage` again
without `--dual` (new `--stage` dir and state file) to drop the old lock.

### 5. Rollback

    lockswap run $S --phase rollback

Restores the originals of every cut-over file from `NAME.legacy` (hash-checked). Not possible after purge.

### 6. Plans: a migration as a file

    lockswap plan init --file plan.json      # write a template, then edit it
    lockswap plan validate --file plan.json
    lockswap plan run --file plan.json --phase audit      # what violates the policy now
    lockswap plan run --file plan.json --phase stage
    lockswap plan run --file plan.json --phase cutover
    lockswap plan run --file plan.json --phase purge --confirm-purge

A plan holds paths, keys, filters, the policy and an audit log path. Relative paths resolve against
the plan file. Unknown fields are rejected. No secrets live in it.

### 7. Policies and audit

    {"require_quantum_safe": true, "min_data_key_bits": 256, "forbid_locks": ["rsa-oaep-sha256"],
     "min_locks": 1, "forbid_plaintext": false}

    lockswap audit --src /data --policy policy.json      # exit 3 if any file violates it

Leftover `.legacy` copies still carry the old lock, so audit reports them until you purge.

### 8. Add or remove one lock (no migration)

    lockswap lock add    --src /data --key current.key.json --to escrow.pub.json
    lockswap lock remove --src /data --key current.key.json --id OLDKEYID
    lockswap verify --in /data --key current.key.json    # decrypt everything, write nothing

Data blocks stay byte-identical. The last lock cannot be removed.

### 9. Report: post-quantum readiness inventory

    lockswap report --src /data                                  # JSON summary and per-file list
    lockswap report --src /data --format md --out readiness.md   # for people
    lockswap report --src /data --format sarif --out lockswap.sarif   # for code scanning dashboards
    lockswap report --src /data --format csv

Shows what share of files is on quantum-safe locks, a count by lock and data cipher, and every file that needs attention.

### 10. Key escrow with Shamir shares

    lockswap key split --key new.key.json --shares 5 --threshold 3 --out escrow
    # escrow.1.share ... escrow.5.share: give each to a different person or vault
    lockswap key combine --share escrow.2.share --share escrow.4.share --share escrow.5.share --out restored.key.json

Any 3 of the 5 shares restore the key byte for byte. 2 shares reveal nothing. Wrong or mixed shares are detected. If the key
file is passphrase-protected (`--protect`), the shares carry the protected file, so the passphrase is still needed.

## Passphrases

Env vars, never flags: `LOCKSWAP_PASSPHRASE` (old lock), `LOCKSWAP_NEW_PASSPHRASE`
(new passphrase lock, PBKDF2-SHA256 600k iterations), `LOCKSWAP_LEGACY_PASSPHRASE`,
`LOCKSWAP_KEY_PASSPHRASE` (protected private key files).

## File format

`"LSWP\x01" | u32 len | params JSON | u32 len | recipients JSON | chunks`.
Chunk = `u32 len | AES-GCM(data)`, AAD = params + counter + final flag. Recipients are
outside the AAD on purpose, so locks can change.

## Tested how

Besides unit and CLI end-to-end tests: every truncation point and bit flip of a file, chunk reordering, I/O failure
injection, a 300 MB streaming rewrite (peak heap about 4 MB, about 3 GB/s AES-GCM on a modern CPU), a 600-file tree with an
unreadable file, concurrency under the race detector, fuzzing of the header parser and decryptor, and interop with the
`openssl` binary. See `hardening_test.go`. Run them with `go test -race ./...` (`-short` skips the slow ones).

## Limits (read these)

- `convert` reads each legacy file fully into memory (the old CBC formats cannot be verified until the end). Lockswap files stream.

- Per-file envelope format. It does not re-encrypt disk volumes, databases or TLS.
- Hybrid KEM key size: public key about 1.2 KB. RSA stays supported only to read old data.
- Private keys are plain JSON (mode 0600) unless you use `--protect` (PBKDF2 + AES-GCM). For high value keys use your own KMS/HSM.
- Not independently audited. Review before protecting anything critical.
- Test the whole flow on a copy of your data before the first real run.
