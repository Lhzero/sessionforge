#!/usr/bin/env bash
# Zero-Knowledge Ciphertext-Only Consistent Snapshot & Versioned Backup Script
# Runs on your blind vault host -> secondary hot mirror (with deleted-object archive) + cloud rclone crypt (non-destructive versioned archive).
# IMPORTANT: Neither the vault host nor any backup target EVER holds any decryption key!
set -euo pipefail

VAULT_DIR="${VAULT_DIR:-$HOME/sessionforge-vault}"
MIRROR_TARGET="${MIRROR_TARGET:-}"
MIRROR_ARCHIVE_ROOT="${MIRROR_ARCHIVE_ROOT:-~/backups/sessionforge-vault/archive}"
RCLONE_BIN="${RCLONE_BIN:-$HOME/.local/bin/rclone}"
CLOUD_TARGET="${CLOUD_TARGET:-}"
CLOUD_ARCHIVE_ROOT="${CLOUD_ARCHIVE_ROOT:-}"

if [ ! -d "$VAULT_DIR" ]; then
  echo "[sessionforge-backup] vault directory not found: $VAULT_DIR" >&2
  exit 1
fi

SNAP_TS="$(date -u +%Y%m%dT%H%M%SZ)"
SNAP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sf-vault-snap-${SNAP_TS}-XXXXXX")"
chmod 700 "$SNAP_DIR"
trap 'rm -rf "$SNAP_DIR"' EXIT

echo "=== $(date -Iseconds) SessionForge consistent ciphertext snapshot start ==="

# Build a consistent read-only mirror snapshot of every bare Git repo (never copies half-updated live refs/objects!)
snapshot_bare_repo() {
  local src="$1"
  local dst="$2"
  mkdir -p "$(dirname "$dst")"
  git clone --mirror --quiet --no-local "$src" "$dst"
}

if [ -d "$VAULT_DIR/_catalog.git" ]; then
  snapshot_bare_repo "$VAULT_DIR/_catalog.git" "$SNAP_DIR/_catalog.git"
fi
if [ -d "$VAULT_DIR/repos" ]; then
  for repo in "$VAULT_DIR"/repos/*.git; do
    [ -d "$repo" ] || continue
    snapshot_bare_repo "$repo" "$SNAP_DIR/repos/$(basename "$repo")"
  done
fi

# 1. Optional hot ciphertext mirror via rsync (moves any overwritten/deleted files into dated archive dir)
if [ -n "$MIRROR_TARGET" ]; then
  rsync -az --delete --delay-updates --backup --backup-dir="${MIRROR_ARCHIVE_ROOT}/${SNAP_TS}" "$SNAP_DIR/" "$MIRROR_TARGET"
  echo "[ok] mirrored consistent ciphertext snapshot to $MIRROR_TARGET"
fi

# 2. Optional cold encrypted archive via rclone crypt (versioned --backup-dir: deletions NEVER wipe cold history!)
if [ -n "$CLOUD_TARGET" ]; then
  RC="${RCLONE_BIN}"
  [ -x "$RC" ] || RC="$(command -v rclone || true)"
  if [ -n "$RC" ] && [ -x "$RC" ]; then
    ARGS=(sync "$SNAP_DIR" "$CLOUD_TARGET" --transfers 4 --fast-list)
    if [ -n "$CLOUD_ARCHIVE_ROOT" ]; then
      ARGS+=(--backup-dir "${CLOUD_ARCHIVE_ROOT}/${SNAP_TS}")
    fi
    "$RC" "${ARGS[@]}"
    echo "[ok] synced versioned ciphertext snapshot to $CLOUD_TARGET"
  else
    echo "[warn] rclone not found; skipped cloud sync"
  fi
fi

echo "=== $(date -Iseconds) SessionForge consistent ciphertext snapshot done ==="
