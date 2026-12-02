#!/usr/bin/env bash
# One-click installer for SessionForge (aghub) on Linux (amd64 / arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Lhzero/sessionforge/main/scripts/install.sh | bash
set -euo pipefail

REPO="${AGHUB_REPO:-Lhzero/sessionforge}"
VERSION="${AGHUB_VERSION:-latest}"
INSTALL_DIR="${AGHUB_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

if [ "$OS" != "linux" ]; then
  echo "Prebuilt binary installer currently ships Linux (amd64/arm64) and Windows (amd64)." >&2
  echo "On $OS, install via Go: go install github.com/${REPO}/cmd/aghub@latest" >&2
  exit 1
fi

ASSET="aghub-${OS}-${ARCH}"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum..."
EXPECTED="$(grep "  ${ASSET}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "error: ${ASSET} not found in SHA256SUMS.txt" >&2
  exit 1
fi
ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "SECURITY ALERT: SHA-256 checksum mismatch for ${ASSET}!" >&2
  echo "  expected: $EXPECTED" >&2
  echo "  actual:   $ACTUAL" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/aghub"

echo ""
echo "Installed aghub -> ${INSTALL_DIR}/aghub"
"${INSTALL_DIR}/aghub" --version
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH, e.g.:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Next steps:"
echo "  1. aghub device init --id <device-name> --remote ssh://<vault-host>/~/sessionforge-vault"
echo "  2. On a new secondary device: aghub device pubkey  (enroll it from an existing device)"
echo "  3. Register MCP server: aghub mcp"
