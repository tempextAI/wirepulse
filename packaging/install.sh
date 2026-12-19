#!/usr/bin/env sh
# Checksum-verifying installer for WirePulse prebuilt release archives.
# Usage: VERSION=1.0.0 PREFIX="$HOME/.local/bin" sh packaging/install.sh
set -eu

VERSION="${VERSION:-1.0.0}"
REPO="${REPO:-TempextAI/wirepulse}"
PREFIX="${PREFIX:-$HOME/.local/bin}"
LIBC="${LIBC:-musl}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64) TARGET="x86_64-apple-darwin" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-${LIBC}" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-${LIBC}" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  FreeBSD)
    case "$ARCH" in
      amd64|x86_64) TARGET="x86_64-unknown-freebsd" ;;
      *) echo "Unsupported FreeBSD architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (use packaging/install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

ARCHIVE="wirepulse-v${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Downloading ${ARCHIVE} and SHA256SUMS.txt..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"

EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP}/SHA256SUMS.txt")"
if [ -z "$EXPECTED" ]; then
  echo "Checksum entry not found for ${ARCHIVE} in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v sha256 >/dev/null 2>&1; then
  ACTUAL="$(sha256 -q "${TMP}/${ARCHIVE}")"
else
  echo "No SHA-256 verification tool found (need sha256sum, shasum, or sha256)" >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "SHA-256 mismatch for ${ARCHIVE}: expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi
echo "SHA-256 verified: ${ACTUAL}"

tar -xzf "${TMP}/${ARCHIVE}" -C "$TMP"
mkdir -p "$PREFIX"
install -m 0755 "${TMP}/wirepulse-v${VERSION}-${TARGET}/wirepulse" "${PREFIX}/wirepulse"
echo "Installed ${PREFIX}/wirepulse"
"${PREFIX}/wirepulse" --doctor --offline
