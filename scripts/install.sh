#!/bin/sh
# lockswap installer for Linux, macOS and FreeBSD.
# Downloads a release archive, checks it against the release's SHA256SUMS,
# and installs the binary. Optional: verifies the cosign signature if cosign is installed.
#   curl -fsSL https://raw.githubusercontent.com/Mohamed2007Sarhan/lockswap/main/scripts/install.sh | sh
#   LOCKSWAP_VERSION=v2.2.1 INSTALL_DIR=/usr/local/bin sh install.sh
set -eu

REPO="Mohamed2007Sarhan/lockswap"
VERSION="${LOCKSWAP_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

fail() { echo "lockswap install: $*" >&2; exit 1; }

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  FreeBSD) os=freebsd ;;
  *) fail "unsupported OS: $(uname -s). Use the Windows script or build from source." ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail "unsupported CPU: $(uname -m)" ;;
esac
[ "$os" = freebsd ] && [ "$arch" != amd64 ] && fail "no FreeBSD $arch build"

if command -v curl >/dev/null 2>&1; then
  get() { curl -fsSL "$1" -o "$2"; }
  get_stdout() { curl -fsSL "$1"; }
elif command -v wget >/dev/null 2>&1; then
  get() { wget -q "$1" -O "$2"; }
  get_stdout() { wget -qO- "$1"; }
else
  fail "need curl or wget"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "need sha256sum or shasum"
fi

if [ "$VERSION" = latest ]; then
  VERSION=$(get_stdout "https://api.github.com/repos/$REPO/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)
  [ -n "$VERSION" ] || fail "could not find the latest release"
fi

name="lockswap_${VERSION}_${os}_${arch}"
base="https://github.com/$REPO/releases/download/$VERSION"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading lockswap $VERSION for $os/$arch"
get "$base/$name.tar.gz" "$tmp/$name.tar.gz"
get "$base/SHA256SUMS" "$tmp/SHA256SUMS"

want=$(grep " $name.tar.gz\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
[ -n "$want" ] || fail "$name.tar.gz is not listed in SHA256SUMS"
got=$(sha "$tmp/$name.tar.gz")
[ "$want" = "$got" ] || fail "checksum mismatch (expected $want, got $got). Nothing was installed."
echo "Checksum OK"

# Optional signature check. Releases from v2.2.1 on carry a keyless cosign bundle for SHA256SUMS.
if command -v cosign >/dev/null 2>&1; then
  if get "$base/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS.sigstore.json" 2>/dev/null; then
    cosign verify-blob "$tmp/SHA256SUMS" \
      --bundle "$tmp/SHA256SUMS.sigstore.json" \
      --certificate-identity-regexp "^https://github.com/$REPO/\.github/workflows/release\.yml@" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 \
      && echo "cosign signature OK" \
      || fail "cosign signature check FAILED. Nothing was installed."
  else
    echo "No cosign bundle for $VERSION, skipped signature check"
  fi
else
  echo "cosign not found, skipped signature check (see docs/VERIFYING.md)"
fi

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$INSTALL_DIR"
cp "$tmp/$name/lockswap" "$INSTALL_DIR/lockswap"
chmod 755 "$INSTALL_DIR/lockswap"
# Files fetched with curl or wget carry no macOS quarantine flag, so Gatekeeper does not prompt.
echo "Installed $INSTALL_DIR/lockswap"
"$INSTALL_DIR/lockswap" version || true
case ":$PATH:" in *":$INSTALL_DIR:"*) ;; *) echo "Add $INSTALL_DIR to your PATH." ;; esac
