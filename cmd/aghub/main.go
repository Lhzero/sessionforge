package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Lhzero/sessionforge/internal/adapters"
	"github.com/Lhzero/sessionforge/internal/config"
	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
	"github.com/Lhzero/sessionforge/internal/device"
	"github.com/Lhzero/sessionforge/internal/index"
	"github.com/Lhzero/sessionforge/internal/ir"
	"github.com/Lhzero/sessionforge/internal/keystore"
	"github.com/Lhzero/sessionforge/internal/mcp"
	"github.com/Lhzero/sessionforge/internal/redact"
	"github.com/Lhzero/sessionforge/internal/topic"
	"github.com/Lhzero/sessionforge/internal/vault"
)

const version = "0.1.0"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "aghub error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Println("aghub", version)
		return nil
	}

	switch args[0] {
	case "device":
		return cmdDevice(args[1:])
	case "vault":
		return cmdVault(args[1:])
	case "topic":
		return cmdTopic(args[1:])
	case "discover":
		return cmdDiscover(args[1:])
	case "push":
		return cmdPush(args[1:])
	case "pull":
		return cmdPull(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "attach":
		return cmdAttach(args[1:])
	case "turn":
		return cmdTurn(args[1:])
	case "search":
		return cmdSearch(args[1:])
	case "compact":
		return cmdCompact(args[1:])
	case "hook":
		return cmdHook(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	default:
		printUsage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage() {
	fmt.Print(`SessionForge (aghub) — Zero-Knowledge, Device-Branched GitHub for AI Agent Sessions

Zero telemetry. Zero plaintext on servers. Supports Claude Code, Codex CLI, and Antigravity.

Usage:
  aghub device init     --id <name> --remote <ssh://vault-host/~/sessionforge-vault> [--tendency "..."] [--passphrase "..."]
  aghub device pubkey   Print non-secret public enrollment JSON for this device
  aghub device enroll   --pubkey-json '<json>'   Enroll a new device (O(1) keyset rewrap)
  aghub device revoke   --id <device_id> [--compact]  Revoke lost device + rotate catalog & DEK keys
  aghub device manifest Print auto-detected local device capability manifest

  aghub vault init      Initialize a new blind encrypted vault (prints ONE-TIME offline recovery key)

  aghub topic create    --slug <name> [--desc "..."]
  aghub topic list      List decrypted topics in the vault

  aghub discover        [--agent all|claude|codex|antigravity] [--limit 15]
  aghub push            --topic <slug> (--source <path> --agent <claude|codex|antigravity> | --latest-agent <...>)
  aghub pull            [--topic <slug> | --all] [--recovery-key <AGE-SECRET-KEY-1...>]
  aghub status          [--topic <slug>] [--fetch]
  aghub attach          --topic <slug> --peer <device_id> [--mode mode_a_logical|mode_b_local_reground|mode_c_remote_bridge] [--full] [--no-advance]
  aghub turn            --topic <slug> --peer <device_id> --id <turn_id> [--window 1]
  aghub search          --query <text> [--topic <slug>] [--device <device_id>] [--limit 10]
  aghub compact         --topic <slug>

  aghub hook session-start --client claude|agy|codex [--topic <slug>]
  aghub mcp             Run stdio JSON-RPC 2.0 MCP server for Claude Code / Codex / Antigravity
`)
}

// ---- device subcommands ----

func cmdDevice(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: aghub device <init|pubkey|enroll|revoke|manifest>")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("device init", flag.ContinueOnError)
		devID := fs.String("id", "", "Device ID (e.g. ubuntu-wp, win-laptop)")
		remote := fs.String("remote", "", "Vault remote base (e.g. ssh://vault-host/~/sessionforge-vault or local dir)")
		tendency := fs.String("tendency", "", "Per-device session tendency / role description")
		passphrase := fs.String("passphrase", "", "Optional passphrase for Argon2id encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
		passFile := fs.String("passphrase-file", "", "Optional path to file containing passphrase (avoids shell history / ps exposure)")
		force := fs.Bool("force", false, "Explicitly overwrite an existing device identity & config in config-dir")
		cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
		stateDir := fs.String("state-dir", config.DefaultStateDir(), "Local state directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ks := keystore.NewStore(*cfgDir)
		cfgPath := filepath.Join(*cfgDir, "config.yaml")
		if !*force {
			if ks.Exists() {
				return fmt.Errorf("device identity already exists in %s; refusing silent overwrite (pass --force only if you intend to replace this device's private key)", *cfgDir)
			}
			if _, err := os.Stat(cfgPath); err == nil {
				return fmt.Errorf("config already exists at %s; refusing silent overwrite (pass --force to replace)", cfgPath)
			}
		}
		pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
		if err != nil {
			return err
		}
		m := device.Detect(*devID, *tendency, nil)
		id, err := sfcrypto.GenerateDeviceIdentity(m.DeviceID)
		if err != nil {
			return err
		}
		backend, err := ks.Save(id, pass)
		if err != nil {
			return err
		}
		cfg := &config.Config{
			DeviceID:   m.DeviceID,
			RemoteBase: *remote,
			StateDir:   *stateDir,
			Tendency:   m.Tendency,
			Topics:     map[string]config.TopicConfig{},
		}
		if err := config.Save(*cfgDir, cfg); err != nil {
			return err
		}
		fmt.Printf("Initialized device %q (os=%s/%s, keystore=%s)\n", m.DeviceID, m.OS, m.Arch, backend)
		fmt.Printf("Config saved: %s\n", cfgPath)
		fmt.Printf("Age Public Key:  %s\n", id.AgePublicKey)
		fmt.Printf("Sign Public Key: %s\n", id.SignPublicB64)
		return nil

	case "pubkey":
		fs := flag.NewFlagSet("device pubkey", flag.ContinueOnError)
		cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ks := keystore.NewStore(*cfgDir)
		devID, agePub, signPub, err := ks.LoadPublic()
		if err != nil {
			return err
		}
		rec := sfcrypto.DevicePublicRecord{
			DeviceID:      devID,
			AgePublicKey:  agePub,
			SignPublicB64: signPub,
		}
		b, _ := json.Marshal(rec)
		fmt.Println(string(b))
		return nil

	case "enroll":
		fs := flag.NewFlagSet("device enroll", flag.ContinueOnError)
		pubJSON := fs.String("pubkey-json", "", "Enrollment JSON printed by `aghub device pubkey` on the new device")
		cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
		passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
		passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*pubJSON) == "" {
			return errors.New("--pubkey-json is required")
		}
		var rec sfcrypto.DevicePublicRecord
		if err := json.Unmarshal([]byte(*pubJSON), &rec); err != nil {
			return fmt.Errorf("parse --pubkey-json: %w", err)
		}
		pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
		if err != nil {
			return err
		}
		_, vc, err := loadContext(*cfgDir, pass)
		if err != nil {
			return err
		}
		if err := vc.EnrollDevice(rec); err != nil {
			return err
		}
		fmt.Printf("Enrolled device %q into vault (O(1) keyset rewrap complete).\n", rec.DeviceID)
		return nil

	case "revoke":
		fs := flag.NewFlagSet("device revoke", flag.ContinueOnError)
		targetID := fs.String("id", "", "Device ID to revoke")
		compact := fs.Bool("compact", true, "Compact topic vaults to purge historical bundles encrypted under old DEKs")
		cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
		passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
		passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*targetID) == "" {
			return errors.New("--id is required")
		}
		pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
		if err != nil {
			return err
		}
		_, vc, err := loadContext(*cfgDir, pass)
		if err != nil {
			return err
		}
		if err := vc.RevokeDevice(*targetID, *compact); err != nil {
			return err
		}
		fmt.Printf("Revoked device %q (catalog key & repo DEKs rotated, compact=%v).\n", *targetID, *compact)
		return nil

	case "manifest":
		fs := flag.NewFlagSet("device manifest", flag.ContinueOnError)
		cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		cfg, _ := config.Load(*cfgDir)
		devID, tendency := "", ""
		var ws []string
		if cfg != nil {
			devID, tendency, ws = cfg.DeviceID, cfg.Tendency, cfg.Workspaces
		}
		m := device.Detect(devID, tendency, ws)
		y, err := m.MarshalYAML()
		if err != nil {
			return err
		}
		fmt.Print(string(y))
		return nil

	default:
		return fmt.Errorf("unknown device subcommand %q", args[0])
	}
}

// ---- vault & topic subcommands ----

func cmdVault(args []string) error {
	if len(args) == 0 || args[0] != "init" {
		return errors.New("usage: aghub vault init [--config-dir ...] [--passphrase-file ...]")
	}
	fs := flag.NewFlagSet("vault init", flag.ContinueOnError)
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	cfg, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	if cfg.RemoteBase == "" {
		return errors.New("remote_base is empty in config.yaml")
	}
	// Print offline recovery key BEFORE remote push so a transient push/pin error never orphans the recovery recipient.
	vaultID, _, err := vc.InitVaultWithCallback(func(vID, recSecret string) {
		fmt.Printf("Initializing Vault %s on %s...\n\n", vID, cfg.RemoteBase)
		fmt.Println("==========================================================================")
		fmt.Println("OFFLINE EMERGENCY RECOVERY KEY (SAVE OFFLINE NOW — NEVER SHOWN AGAIN!):")
		fmt.Println("  " + recSecret)
		fmt.Println("NEVER paste this key into chats, cloud notes, or any server.")
		fmt.Println("Store in an offline password manager (e.g. KeePassXC) or printed backup.")
		fmt.Println("==========================================================================")
	})
	if err != nil {
		return err
	}
	fmt.Printf("\nVault initialized successfully!\n")
	fmt.Printf("  Vault ID:    %s\n", vaultID)
	fmt.Printf("  Remote Base: %s\n", cfg.RemoteBase)
	return nil
}

func cmdTopic(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: aghub topic <create|list>")
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("topic create", flag.ContinueOnError)
		slug := fs.String("slug", "", "Topic slug (e.g. my-project, infra-ops)")
		desc := fs.String("desc", "", "Short description")
		cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
		passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
		passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *slug == "" {
			return errors.New("--slug is required")
		}
		pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
		if err != nil {
			return err
		}
		_, vc, err := loadContext(*cfgDir, pass)
		if err != nil {
			return err
		}
		entry, err := vc.CreateTopic(*slug, *desc)
		if err != nil {
			return err
		}
		fmt.Printf("Created encrypted topic %q (blind remote id=%s)\n", entry.Slug, entry.BlindRepoID)
		return nil

	case "list":
		fs := flag.NewFlagSet("topic list", flag.ContinueOnError)
		cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
		passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
		passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
		if err != nil {
			return err
		}
		_, vc, err := loadContext(*cfgDir, pass)
		if err != nil {
			return err
		}
		_, cat, err := vc.LoadVault()
		if err != nil {
			return err
		}
		slugs := make([]string, 0, len(cat.Topics))
		for s := range cat.Topics {
			slugs = append(slugs, s)
		}
		sort.Strings(slugs)
		if len(slugs) == 0 {
			fmt.Println("(no topics yet; create one with `aghub topic create --slug <name>`)")
			return nil
		}
		for _, s := range slugs {
			t := cat.Topics[s]
			fmt.Printf("- %-24s blind=%s  created_by=%s  %s\n", t.Slug, t.BlindRepoID, t.CreatedBy, t.Description)
		}
		return nil

	default:
		return fmt.Errorf("unknown topic subcommand %q", args[0])
	}
}

// ---- discover, push, pull, status, attach, turn, search, compact ----

func cmdDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	agentFlag := fs.String("agent", "all", "Filter: all|claude|codex|antigravity")
	limit := fs.Int("limit", 15, "Max sessions per agent")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f := strings.ToLower(*agentFlag)
	var all []ir.DiscoveredSession
	if f == "all" || f == "claude" {
		if xs, err := adapters.DiscoverClaudeSessions("", *limit); err == nil {
			all = append(all, xs...)
		}
	}
	if f == "all" || f == "codex" {
		if xs, err := adapters.DiscoverCodexSessions("", *limit); err == nil {
			all = append(all, xs...)
		}
	}
	if f == "all" || f == "antigravity" || f == "agy" {
		if xs, err := adapters.DiscoverAntigravitySessions("", *limit); err == nil {
			all = append(all, xs...)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].UpdatedAt > all[j].UpdatedAt })
	if *asJSON {
		b, _ := json.MarshalIndent(all, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	for _, s := range all {
		fmt.Printf("[%s] %s  %-12s  %s\n    path: %s\n", s.UpdatedAt, s.Agent, short(s.NativeThreadRef, 12), s.Title, s.SourcePath)
	}
	return nil
}

func cmdPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	topicSlug := fs.String("topic", "", "Target topic slug")
	agentFlag := fs.String("agent", "", "Source agent: claude|codex|antigravity")
	sourcePath := fs.String("source", "", "Path to local session transcript JSONL")
	latestAgent := fs.String("latest-agent", "", "Shortcut: ingest most recently updated session from claude|codex|antigravity")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *topicSlug == "" {
		return errors.New("--topic is required")
	}

	ag := normalizeAgentAlias(*agentFlag)
	src := *sourcePath
	if *latestAgent != "" {
		ag = normalizeAgentAlias(*latestAgent)
		var list []ir.DiscoveredSession
		switch ag {
		case "claude":
			list, _ = adapters.DiscoverClaudeSessions("", 1)
		case "codex":
			list, _ = adapters.DiscoverCodexSessions("", 1)
		case "antigravity":
			list, _ = adapters.DiscoverAntigravitySessions("", 1)
		default:
			return fmt.Errorf("unknown --latest-agent %q", *latestAgent)
		}
		if len(list) == 0 {
			return fmt.Errorf("no local %s sessions found", ag)
		}
		src = list[0].SourcePath
	}

	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	cfg, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	man := device.Detect(cfg.DeviceID, cfg.Tendency, cfg.Workspaces)

	m, repoDir, err := vc.RunTopicTransaction(*topicSlug, true, true, func(_ *vault.TopicEntry, repoDir string) error {
		if src == "" {
			return nil
		}
		state, err := topic.LoadSyncState(repoDir, cfg.DeviceID)
		if err != nil {
			return err
		}
		srcKey := fmt.Sprintf("%s:%s", ag, filepath.ToSlash(src))
		cur := state.IngestedSources[srcKey]

		var res *adapters.IngestResult
		switch ag {
		case "claude":
			res, err = adapters.ParseClaudeIncrementalWithHash(src, cfg.DeviceID, man.OS, cur.Offset, cur.LastSeq, cur.HeadHash)
		case "codex":
			res, err = adapters.ParseCodexIncrementalWithHash(src, cfg.DeviceID, man.OS, cur.Offset, cur.LastSeq, cur.HeadHash)
		case "antigravity":
			res, err = adapters.ParseAntigravityIncrementalWithHash(src, cfg.DeviceID, man.OS, cur.Offset, cur.LastSeq, cur.HeadHash)
		default:
			return fmt.Errorf("--agent must be claude, codex, or antigravity (got %q)", ag)
		}
		if err != nil {
			return err
		}
		if len(res.Turns) == 0 {
			fmt.Println("No new turns since last incremental offset; checking remote sync...")
			return nil
		}
		if redact.HasCatastrophic(res.Findings) {
			fmt.Fprintf(os.Stderr, "Notice: catastrophic secret(s) detected and scrubbed before storage: %s\n", redact.FormatSummary(res.Findings))
		}
		sumCfg := ir.SummarizeConfig{
			BaseURL: cfg.Summarizer.BaseURL,
			Model:   cfg.Summarizer.Model,
			Timeout: 20 * time.Second,
		}
		if cfg.Summarizer.APIKeyEnv != "" {
			sumCfg.APIKey = os.Getenv(cfg.Summarizer.APIKeyEnv)
		}
		cp, err := topic.CommitIngest(context.Background(), repoDir, man, src, res, sumCfg)
		if err != nil {
			return err
		}
		fmt.Printf("Committed checkpoint %s on devices/%s (%d turns, redaction=%s)\n",
			cp.CheckpointID, cfg.DeviceID, cp.TurnCount, cp.RedactionSummary)
		return nil
	})
	if err != nil {
		return err
	}
	if idx, err := index.Open(cfg.StateDir); err == nil {
		_, _ = topic.ReindexTopic(*topicSlug, repoDir, idx)
	}
	fmt.Printf("Encrypted push complete for topic %q (remote manifest counter=%d, bundles=%d)\n", *topicSlug, m.Counter, len(m.Bundles))
	return nil
}

func cmdPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	topicSlug := fs.String("topic", "", "Topic slug to pull (omit or pass --all for all topics)")
	allFlag := fs.Bool("all", false, "Pull all topics in vault")
	recKey := fs.String("recovery-key", "", "Optional offline Recovery Key (prefer AGHUB_RECOVERY_KEY or --recovery-key-file)")
	recKeyFile := fs.String("recovery-key-file", "", "Optional path to private file containing offline Recovery Key")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	rkVal, err := resolveSecret(*recKey, *recKeyFile, "AGHUB_RECOVERY_KEY")
	if err != nil {
		return err
	}
	cfg, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	var extra []string
	if rkVal != "" {
		extra = append(extra, rkVal)
	}
	_, cat, err := vc.LoadVault(extra...)
	if err != nil {
		return err
	}
	var slugs []string
	if *topicSlug != "" && !*allFlag {
		slugs = []string{*topicSlug}
	} else {
		for s := range cat.Topics {
			slugs = append(slugs, s)
		}
		sort.Strings(slugs)
	}
	idx, _ := index.Open(cfg.StateDir)
	for _, s := range slugs {
		_, m, repoDir, err := vc.PullTopic(s, extra...)
		if err != nil {
			return fmt.Errorf("pull %q: %w", s, err)
		}
		docs := 0
		if idx != nil {
			docs, _ = topic.ReindexTopic(s, repoDir, idx)
		}
		fmt.Printf("Pulled & verified topic %q (counter=%d, refs=%d, local_indexed_docs=%d)\n", s, m.Counter, len(m.Refs), docs)
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	topicSlug := fs.String("topic", "", "Optional topic filter")
	fetch := fs.Bool("fetch", true, "Fetch latest encrypted remote state first")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	cfg, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	_, cat, err := vc.LoadVault()
	if err != nil {
		return err
	}
	var all []topic.PeerRadarItem
	for slug, entry := range cat.Topics {
		if *topicSlug != "" && slug != *topicSlug {
			continue
		}
		repoDir := vc.LocalTopicRepoPath(entry.BlindRepoID)
		if *fetch {
			if _, _, rp, perr := vc.PullTopic(slug); perr == nil {
				repoDir = rp
			} else {
				fmt.Fprintf(os.Stderr, "[WARN] fetch/verify failed for topic %q (%v); showing cached local state\n", slug, perr)
			}
		}
		items, _ := topic.PeerRadar(slug, repoDir, cfg.DeviceID)
		all = append(all, items...)
	}
	fmt.Printf("Device: %s\n", cfg.DeviceID)
	if len(all) == 0 {
		fmt.Println("No peer device branches synced yet.")
		return nil
	}
	for _, it := range all {
		fmt.Printf("- topic=%-18s peer=%-14s (%s) unread=%d  latest=%s\n",
			it.Topic, it.PeerDeviceID, it.PeerOS, it.AheadCheckpoints, strings.Join(it.LatestTitles, "; "))
	}
	if hint := topic.FormatRadarHint(all); hint != "" {
		fmt.Println("\n" + hint)
	}
	return nil
}

func cmdAttach(args []string) error {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	topicSlug := fs.String("topic", "", "Topic slug")
	peerID := fs.String("peer", "", "Peer device ID (e.g. ubuntu-wp)")
	modeStr := fs.String("mode", "", "mode_a_logical | mode_b_local_reground | mode_c_remote_bridge")
	full := fs.Bool("full", false, "Replay all checkpoints from peer instead of unseen delta")
	noAdvance := fs.Bool("no-advance", false, "Do not advance watermark / commit graft record")
	noFetch := fs.Bool("no-fetch", false, "Use local decrypted mirror without fetching remote")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *topicSlug == "" || *peerID == "" {
		return errors.New("--topic and --peer are required")
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	cfg, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	man := device.Detect(cfg.DeviceID, cfg.Tendency, cfg.Workspaces)
	var att *topic.DeltaAttachment
	_, _, err = vc.RunTopicTransaction(*topicSlug, !*noFetch, false, func(_ *vault.TopicEntry, repoDir string) error {
		var aerr error
		att, aerr = topic.AttachPeerDelta(*topicSlug, repoDir, man, *peerID, device.ContinueMode(*modeStr), cfg.SharedResourcesForTopic(*topicSlug), !*noAdvance, *full)
		return aerr
	})
	if err != nil {
		return err
	}
	fmt.Println(att.RenderedMarkdown)
	return nil
}

func cmdTurn(args []string) error {
	fs := flag.NewFlagSet("turn", flag.ContinueOnError)
	topicSlug := fs.String("topic", "", "Topic slug")
	peerID := fs.String("peer", "", "Peer device ID")
	turnID := fs.String("id", "", "Exact turn_id")
	window := fs.Int("window", 1, "Neighboring turns on each side (0..50)")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*topicSlug) == "" || strings.TrimSpace(*peerID) == "" || strings.TrimSpace(*turnID) == "" {
		return errors.New("--topic, --peer, and --id are required")
	}
	if *window < 0 || *window > 50 {
		return errors.New("--window must be between 0 and 50")
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	_, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	_, cat, err := vc.LoadVault()
	if err != nil {
		return err
	}
	e, ok := cat.Topics[*topicSlug]
	if !ok {
		return fmt.Errorf("topic %q not found", *topicSlug)
	}
	turns, err := topic.ReadPeerTurn(vc.LocalTopicRepoPath(e.BlindRepoID), *peerID, *turnID, *window)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(turns, "", "  ")
	fmt.Println(string(b))
	return nil
}

func cmdSearch(args []string) error {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	query := fs.String("query", "", "Search query (Chinese & English supported)")
	topicFilter := fs.String("topic", "", "Optional topic filter")
	devFilter := fs.String("device", "", "Optional device filter")
	limit := fs.Int("limit", 10, "Max results")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*query) == "" {
		return errors.New("--query is required")
	}
	cfg, err := config.Load(*cfgDir)
	if err != nil {
		return err
	}
	idx, err := index.Open(cfg.StateDir)
	if err != nil {
		return err
	}
	hits := idx.Search(*query, *topicFilter, *devFilter, *limit)
	if len(hits) == 0 {
		fmt.Println("No matches in local decrypted index.")
		return nil
	}
	for _, h := range hits {
		fmt.Printf("[%.2f] %s / %s (%s:%s) — %s\n    %s\n",
			h.Score, h.Doc.Topic, h.Doc.DeviceID, h.Doc.Kind, h.Doc.RefID, h.Doc.Title, h.Snippet)
	}
	return nil
}

func cmdCompact(args []string) error {
	fs := flag.NewFlagSet("compact", flag.ContinueOnError)
	topicSlug := fs.String("topic", "", "Topic slug to compact")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *topicSlug == "" {
		return errors.New("--topic is required")
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	_, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	if err := vc.CompactTopic(*topicSlug); err != nil {
		return err
	}
	fmt.Printf("Compacted topic %q into a fresh encrypted -full bundle.\n", *topicSlug)
	return nil
}

// ---- SessionStart Hook (zero-noise L0 radar / auto L1 per topic trigger config) ----

func cmdHook(args []string) error {
	if len(args) == 0 || args[0] != "session-start" {
		return errors.New("usage: aghub hook session-start --client claude|agy|codex [--topic <slug>]")
	}
	fs := flag.NewFlagSet("hook session-start", flag.ContinueOnError)
	client := fs.String("client", "claude", "claude|agy|codex")
	topicSlug := fs.String("topic", "", "Optional topic slug")
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		emitHook(*client, nil)
		return nil
	}
	cfg, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		emitHook(*client, nil)
		return nil // Hooks fail open cleanly so agent startup is never blocked
	}
	_, cat, err := vc.LoadVault()
	if err != nil {
		emitHook(*client, nil)
		return nil
	}

	man := device.Detect(cfg.DeviceID, cfg.Tendency, cfg.Workspaces)
	var lines []string
	var radarItems []topic.PeerRadarItem

	for slug, entry := range cat.Topics {
		if *topicSlug != "" && slug != *topicSlug {
			continue
		}
		trig := cfg.TriggerForTopic(slug)
		if trig == config.TriggerOff {
			continue
		}
		repoDir := vc.LocalTopicRepoPath(entry.BlindRepoID)
		items, err := topic.PeerRadar(slug, repoDir, cfg.DeviceID)
		if err != nil {
			continue
		}
		for _, it := range items {
			if it.AheadCheckpoints <= 0 {
				continue
			}
			if trig == config.TriggerAutoL1 {
				if att, err := topic.AttachPeerDelta(slug, repoDir, man, it.PeerDeviceID, "", cfg.SharedResourcesForTopic(slug), false, false); err == nil {
					lines = append(lines, att.RenderedMarkdown)
				}
			} else {
				radarItems = append(radarItems, it)
			}
		}
	}
	if hint := topic.FormatRadarHint(radarItems); hint != "" {
		lines = append([]string{hint}, lines...)
	}
	emitHook(*client, lines)
	return nil
}

func emitHook(client string, lines []string) {
	if client == "agy" {
		if len(lines) == 0 {
			fmt.Println("{}")
			return
		}
		payload := map[string]any{
			"injectSteps": []map[string]any{
				{"systemMessage": map[string]any{"systemMessage": strings.Join(lines, "\n\n")}},
			},
		}
		b, _ := json.Marshal(payload)
		fmt.Println(string(b))
		return
	}
	if len(lines) > 0 {
		fmt.Println(strings.Join(lines, "\n\n"))
	}
}

// ---- MCP Server ----

func cmdMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	cfgDir := fs.String("config-dir", config.DefaultConfigDir(), "Config directory")
	passphrase := fs.String("passphrase", "", "Passphrase if using encrypted keyfile (prefer AGHUB_PASSPHRASE or --passphrase-file)")
	passFile := fs.String("passphrase-file", "", "Path to file containing passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pass, err := resolveSecret(*passphrase, *passFile, "AGHUB_PASSPHRASE")
	if err != nil {
		return err
	}
	cfg, vc, err := loadContext(*cfgDir, pass)
	if err != nil {
		return err
	}
	man := device.Detect(cfg.DeviceID, cfg.Tendency, cfg.Workspaces)
	srv := &mcp.Server{
		Cfg:      cfg,
		Vault:    vc,
		Manifest: man,
		ManifestProvider: func() *device.Manifest {
			return device.Detect(cfg.DeviceID, cfg.Tendency, cfg.Workspaces)
		},
	}
	return srv.ServeStdio(os.Stdin, os.Stdout)
}

func resolveSecret(flagVal, filePath, envName string) (string, error) {
	if strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal), nil
	}
	if strings.TrimSpace(filePath) != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("read secret file %s: %w", filePath, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if envName != "" {
		return strings.TrimSpace(os.Getenv(envName)), nil
	}
	return "", nil
}

func normalizeAgentAlias(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "agy", "antigravity":
		return "antigravity"
	case "claude", "claude-code":
		return "claude"
	case "codex", "codex-cli":
		return "codex"
	default:
		return strings.ToLower(strings.TrimSpace(a))
	}
}

func loadContext(cfgDir, passphrase string) (*config.Config, *vault.Client, error) {
	cfg, err := config.Load(cfgDir)
	if err != nil {
		return nil, nil, fmt.Errorf("load config from %s (run `aghub device init` first): %w", cfgDir, err)
	}
	ks := keystore.NewStore(cfgDir)
	id, _, err := ks.Load(passphrase)
	if err != nil {
		return nil, nil, fmt.Errorf("unlock local device identity: %w", err)
	}
	vc := vault.NewClient(cfg.RemoteBase, cfg.StateDir, id)
	return cfg, vc, nil
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
