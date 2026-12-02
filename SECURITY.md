# Security Model & Audit Guarantees (`SessionForge / aghub`)

## 1. Threat Model: Untrusted Blind Server (Zero-Knowledge)
`SessionForge` assumes every remote storage host (VPS, cloud object storage, Google Drive, GitHub, or NAS) can be **fully compromised with root access** at any time, and may behave **actively maliciously** (reading all bytes, substituting repos, planting symlinks, forging manifests, or rolling back history).

## 2. Hard Cryptographic Guarantees & Observable Remote Metadata
1. **Encrypted Session Content & Topic Metadata**:
   - Topic slugs, descriptions, file contents, filenames, branch names (`devices/<device_id>`), device hostnames/OS, and session commit messages are **strictly encrypted** on trusted client endpoints.
   - Remote topic directories use blind HMAC-SHA256 IDs (`repos/r_<32hex>.git`).
   - All session Git objects live inside XChaCha20-Poly1305 encrypted Git bundles bound with length-prefixed AAD `(vault_id, blind_repo_id, purpose, seq, dek_epoch)`.
   - **What remains observable to the untrusted server** (standard for blind Git ciphertext vaults): outer Git push timestamps & generic commit labels (`vault`/`sync`/`keyset`/`compact`), bundle sequence numbers & `-full` marker, approximate ciphertext sizes, key/DEK epoch numbers, and an opaque 16-hex signer key fingerprint (`signer_key_id`).
2. **Three-Tier Envelope Encryption + Fast Enroll + True Revoke**:
   - **Per-Repo DEK (256-bit, rotatable epochs)** encrypts incremental Git bundles and manifests; each `RepoKeyset` binds its `catalog_epoch` so concurrent enroll/compact operations cannot grant a revoked device a newly rotated DEK.
   - **Independent Rotatable Catalog Key (256-bit)** encrypts topic names/descriptions and rotates on every `device revoke` so revoked devices cannot decrypt future catalog updates.
   - **Per-Device X25519 (`filippo.io/age`) + Ed25519 Signing Keypairs** live strictly on each trusted client (`zalando/go-keyring`: Linux Secret Service / Windows DPAPI Credential Manager, or Argon2id 64 MiB encrypted keyfile via `AGHUB_PASSPHRASE` / `--passphrase-file`).
   - **Offline Emergency Recovery Key** (`age` X25519 identity) is displayed before the initial remote push at `vault init` and never persisted on any server.
3. **Pinned Trust Root, Chained Membership Verification & Anti-Rollback (`internal/pinstore`)**:
   - Adapted from `hibariya/git-remote-sealed`'s Apalache-verified PinStore: enforces URL→VaultID binding, monotonic `counter` / `format` / `seqfloor` / `key_epoch`, forked-twin detection, permanent `sequence_memory` (anti-rebinding), lost-ACK `pending` tracking, and **pinned `TrustedSignPubs`** (with cryptographically verified first-parent membership chain catch-up for offline devices).
   - First-contact pairing uses Trust-On-First-Use (TOFU) over authenticated SSH/Tailscale transport.
4. **Hardened Local & Remote Hygiene**:
   - All Git invocations enforce `-c core.symlinks=false` and `LC_ALL=C`; remote trees containing symlinks (`120000`) or gitlinks (`160000`) are rejected before reading or writing.
   - Single-writer per-device branch push invariant + strict fast-forward enforcement prevents divergent local branches from overwriting newer remote tips.
   - Plaintext temporary bundles are created inside a private `0700` directory under `StateDir/tmp` (on Windows, keep `state_dir` under the user-private `%LOCALAPPDATA%` profile directory rather than shared paths).
   - Compaction uses `--force-with-lease` bound to the exact verified base OID.
   - Two-tier secret redaction (`internal/redact`) scrubs PEM private keys, `age` keys, internal vault key fields, Anthropic/OpenAI/GitHub/AWS/Google OAuth/Telegram tokens **before** truncation across text, titles, and tool arguments.
   - Optional LLM L1 summarizer is **off by default** (100% offline extractive summarization); if explicitly configured, requires HTTPS for all non-loopback endpoints and redacts LLM output before storage.

## 3. Zero-Telemetry & Credential Isolation Iron Law
- **Zero telemetry, zero analytics endpoints, zero background phone-home.**
- **Auto-discovery (`discover` / `--latest-agent`) skips symlinks and non-regular files and NEVER reads, indexes, or hashes** `~/.claude.json`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, or any cloud/OAuth credential store. (Explicit `--source <path>` reads only the user-specified transcript file.)
- Full-text BM25 search (`internal/index`) runs strictly on locally decrypted files under a transactional lock and is never uploaded.
