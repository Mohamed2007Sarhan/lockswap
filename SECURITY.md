# Security Policy

## Status

lockswap handles encryption keys and encrypted data. It uses only the Go standard library
(`crypto/mlkem`, `crypto/ecdh`, `crypto/aes`, `crypto/hkdf`, `crypto/pbkdf2`) and has **not been
independently audited**. Review it yourself, and test on a copy of your data, before relying on it
for anything critical. Private key files are plain JSON unless you use `--protect`; for high value
keys use a KMS or HSM.

## Supported versions

| Version | Supported |
|---|---|
| 2.x | Yes (security fixes) |
| 1.x | No. Migrate to 2.x |

## Reporting a vulnerability

Please do not open a public issue for a vulnerability.

Use GitHub private reporting: go to the **Security** tab of
https://github.com/Mohamed2007Sarhan/lockswap and choose **Report a vulnerability**.

Include the version, a description, and steps or a test file that reproduces it. You can expect an
acknowledgement within 7 days. Fixes are released as a patch version with a CHANGELOG entry, and
reporters are credited unless they prefer not to be.

## Verifying a download

Every release carries `SHA256SUMS` and a GitHub build provenance attestation:

    sha256sum -c SHA256SUMS --ignore-missing
    gh attestation verify lockswap_v2.1.0_linux_amd64.tar.gz --repo Mohamed2007Sarhan/lockswap

## Scope

In scope: flaws in the file format, key wrapping, chunk authentication, key file protection, path
handling in migration, and loss of data during migration or rollback. Out of scope: weaknesses in
the Go standard library itself (report those to the Go project), and misuse such as leaving key
files unprotected.
