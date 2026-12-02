package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// TriggerMode controls how unseen peer updates are surfaced when starting a new session.
type TriggerMode string

const (
	TriggerOff     TriggerMode = "off"      // Mode A: completely silent until explicit attach
	TriggerRadarL0 TriggerMode = "radar_l0" // Mode B (default): <60 token L0 status hint, attach on confirm
	TriggerAutoL1  TriggerMode = "auto_l1"  // Mode C: automatically pre-inject L1 delta on session start
)

// SummarizerConfig configures optional OpenAI-compatible L1 refinement (never stores raw API keys).
type SummarizerConfig struct {
	BaseURL   string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	Model     string `yaml:"model,omitempty" json:"model,omitempty"`
	APIKeyEnv string `yaml:"api_key_env,omitempty" json:"api_key_env,omitempty"`
}

// TopicConfig holds per-topic local preferences.
type TopicConfig struct {
	SyncTrigger     TriggerMode `yaml:"sync_trigger,omitempty" json:"sync_trigger,omitempty"`
	SharedResources []string    `yaml:"shared_resources,omitempty" json:"shared_resources,omitempty"`
}

// Config is stored at ~/.config/aghub/config.yaml (never contains secrets or private keys).
type Config struct {
	DeviceID   string                 `yaml:"device_id" json:"device_id"`
	RemoteBase string                 `yaml:"remote_base" json:"remote_base"`
	StateDir   string                 `yaml:"state_dir" json:"state_dir"`
	Tendency   string                 `yaml:"tendency,omitempty" json:"tendency,omitempty"`
	Workspaces []string               `yaml:"workspaces,omitempty" json:"workspaces,omitempty"`
	Summarizer SummarizerConfig       `yaml:"summarizer,omitempty" json:"summarizer,omitempty"`
	Topics     map[string]TopicConfig `yaml:"topics,omitempty" json:"topics,omitempty"`
}

// DefaultConfigDir returns ~/.config/aghub (or AGHUB_CONFIG_DIR if set).
func DefaultConfigDir() string {
	if env := strings.TrimSpace(os.Getenv("AGHUB_CONFIG_DIR")); env != "" {
		return ExpandHome(env)
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "aghub")
}

// DefaultStateDir returns ~/.local/share/aghub (or %LOCALAPPDATA%\aghub on Windows).
func DefaultStateDir() string {
	if env := strings.TrimSpace(os.Getenv("AGHUB_STATE_DIR")); env != "" {
		return ExpandHome(env)
	}
	if lad := os.Getenv("LOCALAPPDATA"); lad != "" {
		return filepath.Join(lad, "aghub")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "aghub")
}

// Load reads config.yaml from configDir.
func Load(configDir string) (*Config, error) {
	p := filepath.Join(configDir, "config.yaml")
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir()
	} else {
		cfg.StateDir = ExpandHome(cfg.StateDir)
	}
	if cfg.Topics == nil {
		cfg.Topics = map[string]TopicConfig{}
	}
	return &cfg, nil
}

// Save atomically writes config.yaml with 0600 permissions.
func Save(configDir string, cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	p := filepath.Join(configDir, "config.yaml")
	tmp, err := os.CreateTemp(configDir, ".cfg-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, p); err != nil {
		return err
	}
	ok = true
	return nil
}

// TriggerForTopic returns the configured trigger mode (defaulting to TriggerRadarL0).
func (c *Config) TriggerForTopic(slug string) TriggerMode {
	if tc, ok := c.Topics[slug]; ok && tc.SyncTrigger != "" {
		return tc.SyncTrigger
	}
	return TriggerRadarL0
}

// SharedResourcesForTopic returns configured shared resources for slug.
func (c *Config) SharedResourcesForTopic(slug string) []string {
	if tc, ok := c.Topics[slug]; ok {
		return tc.SharedResources
	}
	return nil
}

// ExpandHome expands a leading ~/ path.
func ExpandHome(p string) string {
	if strings.HasPrefix(p, "~/") || p == "~" {
		home, _ := os.UserHomeDir()
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}
