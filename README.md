# lockswap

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

## Build

    go build -o lockswap .
    GOOS=windows go build -o lockswap.exe .    # also linux, darwin, arm64
    go test ./...

## Quick start

    lockswap keygen --type rsa-oaep-sha256 --out old --bits 3072
    lockswap keygen --type x25519-mlkem768 --out new
    lockswap encrypt --in report.pdf --out report.pdf.lsw --to old.pub.json
    lockswap inspect --in report.pdf.lsw
    lockswap decrypt --in report.pdf.lsw --out report.pdf --key old.key.json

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

Formats: `plaintext`, `openssl-pbkdf2` (`openssl enc -aes-256-cbc -pbkdf2`, `--legacy-iter N`
if you used `-iter`), `openssl-evp` (old MD5 key derivation), `aes-gcm-raw`
(nonce(12) | ciphertext | tag, with `--legacy-key-hex`). Output is a verified lockswap file.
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

## Passphrases

Env vars, never flags: `LOCKSWAP_PASSPHRASE` (old lock), `LOCKSWAP_NEW_PASSPHRASE`
(new passphrase lock, PBKDF2-SHA256 600k iterations), `LOCKSWAP_LEGACY_PASSPHRASE`.

## File format

`"LSWP\x01" | u32 len | params JSON | u32 len | recipients JSON | chunks`.
Chunk = `u32 len | AES-GCM(data)`, AAD = params + counter + final flag. Recipients are
outside the AAD on purpose, so locks can change.

## Limits (read these)

- Per-file envelope format. It does not re-encrypt disk volumes, databases or TLS.
- Hybrid KEM key size: public key about 1.2 KB. RSA stays supported only to read old data.
- Private keys are stored as plain JSON (mode 0600). Wrap them with your own KMS/HSM.
- Not independently audited. Review before protecting anything critical.
- Test the whole flow on a copy of your data before the first real run.
