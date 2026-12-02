#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -n "${GO_BIN:-}" ]; then
  GO_CMD="$GO_BIN"
elif command -v go >/dev/null 2>&1; then
  GO_CMD="go"
elif [ -x "$HOME/.local/go/bin/go" ]; then
  GO_CMD="$HOME/.local/go/bin/go"
else
  echo "error: go compiler not found in PATH or \$HOME/.local/go/bin/go" >&2
  exit 1
fi

OUT_DIR="${ROOT}/dist"
mkdir -p "$OUT_DIR"
cd "$ROOT"

GO_VER="$("$GO_CMD" version)"
echo "Building multi-platform zero-CGO static binaries with ${GO_VER}..."
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 "$GO_CMD" build -buildvcs=false -trimpath -ldflags="-s -w" -o "$OUT_DIR/aghub-linux-amd64" ./cmd/aghub
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 "$GO_CMD" build -buildvcs=false -trimpath -ldflags="-s -w" -o "$OUT_DIR/aghub-linux-arm64" ./cmd/aghub
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$GO_CMD" build -buildvcs=false -trimpath -ldflags="-s -w" -o "$OUT_DIR/aghub-windows-amd64.exe" ./cmd/aghub

(
  cd "$OUT_DIR"
  sha256sum aghub-linux-amd64 aghub-linux-arm64 aghub-windows-amd64.exe > SHA256SUMS.txt
)
ls -lh "$OUT_DIR"
cat "$OUT_DIR/SHA256SUMS.txt"
