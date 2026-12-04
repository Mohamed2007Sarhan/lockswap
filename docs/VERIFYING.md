# Verifying and installing lockswap

lockswap release binaries are **not** signed with an Apple Developer ID or a Windows Authenticode certificate. Those need paid certificates (see the end of this page). Instead, every release is signed and attested with free, public tools, so you can check that a download came from this repository's release workflow and was not changed.

## Easiest install (checks the checksum for you)

Linux, macOS, FreeBSD:

```sh
curl -fsSL https://raw.githubusercontent.com/Mohamed2007Sarhan/lockswap/main/scripts/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/Mohamed2007Sarhan/lockswap/main/scripts/install.ps1 | iex
```

Both scripts download the archive and `SHA256SUMS` from the release, stop if the hash does not match, and install to `~/.local/bin` (or `%LOCALAPPDATA%\lockswap`). Set `LOCKSWAP_VERSION=v2.2.1` to pin a version. If `cosign` is installed, the Linux/macOS script also checks the signature. You can read the scripts first: [install.sh](../scripts/install.sh), [install.ps1](../scripts/install.ps1).

Package managers:

```sh
# Homebrew (macOS, Linux)
brew install Mohamed2007Sarhan/lockswap/lockswap

# Scoop (Windows)
scoop bucket add lockswap https://github.com/Mohamed2007Sarhan/lockswap
scoop install lockswap
```

Both check the SHA-256 recorded in the formula or manifest.

## Verify a download by hand

Every release has, next to each archive, a Sigstore bundle named `<file>.sigstore.json`. It is a keyless signature: it proves the file was produced by the `release.yml` workflow of this repository, with no private key to leak.

1. Download the archive, `SHA256SUMS`, and `SHA256SUMS.sigstore.json` from the release page.
2. Check the checksum:
   ```sh
   sha256sum -c SHA256SUMS --ignore-missing      # Linux
   shasum -a 256 -c SHA256SUMS --ignore-missing  # macOS
   ```
   ```powershell
   (Get-FileHash .\lockswap_vX.Y.Z_windows_amd64.zip -Algorithm SHA256).Hash   # compare with SHA256SUMS
   ```
3. Check the signature with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):
   ```sh
   cosign verify-blob SHA256SUMS \
     --bundle SHA256SUMS.sigstore.json \
     --certificate-identity-regexp '^https://github.com/Mohamed2007Sarhan/lockswap/\.github/workflows/release\.yml@' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```
   It prints `Verified OK`. Because `SHA256SUMS` lists every archive, a good signature plus a matching checksum covers the archive. Each archive also has its own `.sigstore.json` bundle if you want to verify it directly with the same command.
4. Optional, with the GitHub CLI: check the build provenance attestation.
   ```sh
   gh attestation verify lockswap_vX.Y.Z_linux_amd64.tar.gz --repo Mohamed2007Sarhan/lockswap
   ```

If any step fails, do not run the file. Open an issue or use the private vulnerability report link in [SECURITY.md](SECURITY.md).

## macOS: "cannot be opened" or "unidentified developer"

Files downloaded in a browser get a quarantine flag, and Gatekeeper blocks unsigned apps that carry it. Binaries fetched by the install script, `curl`, or Homebrew do not get the flag, so they run without a prompt.

For a browser download, verify it first (above), then do one of these:

- Remove the flag on that one file:
  ```sh
  xattr -d com.apple.quarantine ./lockswap
  ```
- Or in Finder: Control-click the file, choose Open, then Open in the dialog. On macOS 15 and later, go to System Settings > Privacy & Security and click "Open Anyway" after the first block.

Only do this for a file you verified. Never use `sudo spctl --master-disable`, which turns Gatekeeper off for everything.

## Windows: SmartScreen "Windows protected your PC"

SmartScreen warns about files with no reputation, which is every new, unsigned program. After you verify the hash:

- Click "More info", then "Run anyway", or
- Right-click the downloaded zip, open Properties, tick "Unblock", then extract, or
  ```powershell
  Unblock-File .\lockswap.exe
  ```

The install script and Scoop do not trigger the prompt. Do not turn SmartScreen or Defender off.

## Build from source

The most direct check is to build it yourself. The release binaries are built with `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid="` from the tagged source:

```sh
git clone --branch vX.Y.Z https://github.com/Mohamed2007Sarhan/lockswap
cd lockswap && go build -trimpath ./cmd/lockswap
```

## What is not done, and why

| Item | Status | Cost |
| --- | --- | --- |
| Apple Developer ID signing and notarization (removes the Gatekeeper prompt for browser downloads) | Not done | Apple Developer Program, 99 USD per year |
| Windows Authenticode signing (removes the "unknown publisher" label) | Not done | A code signing certificate from a commercial authority, usually a few hundred USD per year (varies by vendor). Microsoft's Artifact Signing service is cheaper but only open to individual developers in the US and Canada. SmartScreen reputation still builds slowly even after signing. |
| Cosign keyless signatures, SHA256SUMS, GitHub build attestation | Done | Free |
| Homebrew tap, Scoop bucket, install scripts | Done | Free |
| Homebrew core, winget-pkgs | Not done | Free, but needs a review by their maintainers |
