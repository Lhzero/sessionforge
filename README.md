# SessionForge (`aghub`)

**Zero-Knowledge, Device-Branched "GitHub" for AI Coding Agent Sessions (Claude Code · Codex CLI · Antigravity).**

Each device maintains its own isolated Git branch (`devices/ubuntu-wp`, `devices/win-laptop`, ...) inside per-topic encrypted repositories—so dual-boot Linux/Windows machines and laptops never suffer merge conflicts or offline-host failures. When you attach another device's latest delta, `aghub` injects an explicit **Environment Provenance & Anti-Hallucination Banner** plus **L1 milestone summaries** (with lazy **L2 turn drill-down** via MCP), eliminating cross-OS path/GPU hallucination.

See [SECURITY.md](SECURITY.md) for the cryptographic threat model, three-tier envelope encryption, pinned anti-rollback store, and zero-telemetry guarantees.

---

## One-Click Install

### Linux (`amd64` / `arm64`)
```bash
curl -fsSL https://raw.githubusercontent.com/Lhzero/sessionforge/main/scripts/install.sh | bash
```

### Windows (PowerShell, `amd64`)
```powershell
irm https://raw.githubusercontent.com/Lhzero/sessionforge/main/scripts/install.ps1 | iex
```

### From Source (Go 1.22+, zero CGO)
```bash
go install github.com/Lhzero/sessionforge/cmd/aghub@latest
```

---

## Quickstart

### 1. Initialize Primary Device & Blind Vault
```bash
# Uses native OS keyring (Linux Secret Service / Windows DPAPI) automatically,
# or pass AGHUB_PASSPHRASE / --passphrase-file for Argon2id encrypted keyfile fallback.
aghub device init --id ubuntu-wp \
  --remote ssh://vault-host/~/sessionforge-vault \
  --tendency "Linux GPU workstation: training, builds, server ops"

# Prints ONE-TIME Offline Emergency Recovery Key — save offline (e.g. KeePassXC)!
aghub vault init

# Create per-project encrypted session repos
aghub topic create --slug my-project --desc "Cross-device engineering & experiments"
```

### 2. Enroll Secondary Device (e.g. Windows Laptop)
On Windows laptop:
```powershell
aghub device init --id win-laptop `
  --remote ssh://vault-host/~/sessionforge-vault `
  --tendency "Windows laptop: writing, slides, review, remote bridge"
aghub device pubkey
```
Copy the printed public JSON and authorize it from your primary device (`O(1)` keyset rewrap):
```bash
aghub device enroll --pubkey-json '<paste JSON here>'
```

### 3. Push Incremental Sessions (Claude Code / Codex CLI / Antigravity)
```bash
aghub discover --agent all --limit 10
aghub push --topic my-project --latest-agent claude
# or specify exact transcript:
aghub push --topic my-project --agent antigravity --source ~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl
```

### 4. Attach Another Device's Unread Delta (Zero Hallucination)
```powershell
aghub pull --all
aghub status --topic my-project
aghub attach --topic my-project --peer ubuntu-wp
```

### 5. Connect MCP Server (`aghub mcp`) to Claude Code / Codex / Antigravity
Register stdio MCP command `aghub mcp`:
- **Claude Code**: `claude mcp add -s user sessionforge -- aghub mcp`
- **Codex CLI** (`~/.codex/config.toml`):
  ```toml
  [mcp_servers.sessionforge]
  command = "aghub"
  args = ["mcp"]
  ```
- **Antigravity** (`~/.gemini/config/mcp_config.json`):
  ```json
  {
    "mcpServers": {
      "sessionforge": {
        "command": "aghub",
        "args": ["mcp"]
      }
    }
  }
  ```

Exposed MCP tools:
- `list_topics` — list decrypted topics & sync trigger modes
- `peer_radar` — zero-noise L0 unread counts per peer device
- `attach_peer_delta` — Environment Diff Banner + L1 Delta + watermark progression
- `read_peer_turn` — lazy L2 raw turn drill-down by `turn_id`
- `search_peers` — local decrypted Chinese + English BM25 search
- `get_env_diff` — live OS/GPU/tool/Tailscale diff against a peer manifest
- `discover_local_sessions` — scan local Claude/Codex/Antigravity transcripts

### 6. Optional Zero-Noise SessionStart Radar Hook
```bash
# Claude Code / Codex:
aghub hook session-start --client claude
# Antigravity:
aghub hook session-start --client agy
```
Configure per-topic `sync_trigger` in `~/.config/aghub/config.yaml`: `off` | `radar_l0` (default, <60 tokens) | `auto_l1`.

### 7. Ciphertext-Only Hot/Cold Backup
See [scripts/vault-backup.sh](scripts/vault-backup.sh) — creates consistent `git clone --mirror` snapshots and mirrors blind ciphertext with dated `--backup-dir` archives to secondary hosts and `rclone crypt` cloud remotes (zero keys on any server).

---

## License
MIT
