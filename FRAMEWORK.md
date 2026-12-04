# lockswap framework guide

`lockswap` is two things: a CLI (`cmd/lockswap`) and a Go library (the root package).
The CLI is a thin layer over the library, so everything it does you can do in code.

    import ls "github.com/Mohamed2007Sarhan/lockswap"

Pure standard library. Go 1.24+.

## Concepts

| Term | Meaning |
|---|---|
| Lock / recipient | A wrapped copy of the data key (DEK), for one key or one passphrase. A file can have several. |
| Data cipher | The AEAD that encrypts the data blocks. Changing a lock never touches these bytes. |
| Engine | The high-level API: encrypt, decrypt, migrate, convert, scan, change locks, verify. |
| Pipeline | The staged, resumable migration: stage, cutover, purge, rollback. Journaled in a state file. |
| Plan | A JSON file that describes a whole migration (paths, keys, filters, policy, log). |
| Policy | Rules a file must satisfy, checked by `audit`. |

## Plugin points

Three interfaces, each with a `Register*` function. Plugins are used by name everywhere:
CLI flags, plans, policies, `scan`.

    type LockScheme interface {        // a way to lock a data key
        Type() string; QuantumSafe() bool
        Generate(bits int) (*KeyFile, error)
        Wrap(pub *KeyFile, dek []byte) (Recipient, error)
        Unwrap(r Recipient, k *KeyFile) ([]byte, error)
    }
    type DataCipher interface {        // an AEAD with a 12 byte nonce
        Name() string; KeySize() int; SecurityBits() int
        New(key []byte) (cipher.AEAD, error)
    }
    type LegacyFormat interface {      // old file format -> plaintext
        Name() string
        Decode(data []byte, o LegacyOptions) ([]byte, error)
    }

`RegisterLock`, `RegisterCipher`, `RegisterFormat` return an error on duplicates or invalid
plugins (a cipher with a non-12-byte nonce is refused). Unknown lock schemes found in files
are reported by `scan` as `unknown-lock`, never silently treated as safe.
Run `go run ./examples/customplugin` for a working example.

Built in: locks `rsa-oaep-sha256` (quantum-vulnerable), `x25519-mlkem768` (hybrid post-quantum),
plus the passphrase lock; ciphers `aes-256-gcm`, `aes-128-gcm`; legacy formats `plaintext`,
`openssl-pbkdf2`, `openssl-evp`, `aes-gcm-raw`.

## Library tour

    e := &ls.Engine{
        Old:    &ls.Unlocker{Keys: oldKeys},
        Target: &ls.Target{Pubs: []*ls.KeyFile{newPub}},
        Verify: &ls.Unlocker{Keys: []*ls.KeyFile{newPriv}},
        Filter: &ls.Filter{Exclude: []string{"*.tmp"}},
        OnResult: func(r ls.Result) { log.Println(r.Path, r.Status) },
    }
    results, err := e.Migrate("/data", "", false, false)   // in place, verified
    e.Encrypt(w, r); e.Decrypt(w, r)                       // streams
    e.ChangeLocks(path, removeIDs, dryRun)                 // add (e.Target) and/or remove locks
    e.VerifyFile(path)                                     // authenticates every chunk
    ls.Inspect(r)                                          // header only
    ls.Audit(root, policy, filter)                         // policy violations

    p := &ls.Pipeline{Engine: e, Src: "/data", Stage: "/stage", StatePath: "state.json"}
    p.RunStage(); p.RunCutover(); p.RunPurge(true)         // or p.RunRollback()

Every result has a status string. `failed*`, `refused*` and `conflict*` mean something needs
attention; the CLI exits 1 for them.

## Safety properties

- Writes are atomic (temp file, then rename). A crash never leaves a half-written file in place.
- Nothing is staged or purged without a verification key. The new file must decrypt to the same
  plaintext hash as the old one.
- Purge deletes `.legacy` only after the live file re-verifies and only with `--confirm-purge`.
- Rollback restores originals from `.legacy` and refuses if the copy no longer matches.
- If the source changes after staging, cutover reports `conflict-src-changed` instead of overwriting.
- `lock remove` refuses to remove the last lock.
- Private keys can be passphrase-protected (`keygen --protect`, PBKDF2-SHA256 + AES-256-GCM).
- Passphrases come from environment variables only, never flags or plan files.

## Not covered

Not independently audited. Per-file format only: no disks, databases or TLS. Old OpenSSL CBC
inputs have no authentication, so a wrong passphrase is detected by padding only (about 1 in 256
wrong passphrases decode to garbage without an error). Use `--verify-key` and keep the originals
until `purge`.
