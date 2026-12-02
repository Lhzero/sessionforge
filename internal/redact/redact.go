package redact

import (
	"fmt"
	"regexp"
	"strings"
)

// Severity classifies a detected secret.
type Severity string

const (
	SeverityCatastrophic Severity = "catastrophic" // Private keys, age secret keys, recovery keys
	SeverityCredential   Severity = "credential"   // API keys, OAuth tokens, JWTs, bot tokens
)

// Finding describes one scrubbed occurrence (never stores the raw secret!).
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Count    int      `json:"count"`
}

type rule struct {
	name     string
	severity Severity
	re       *regexp.Regexp
	replace  string
}

// Rules adapted from agentsync's two-tier secret sanitizer + OAuth/Telegram/SessionForge patterns.
var rules = []rule{
	// Tier 1: Catastrophic (never permitted in transcripts or vault metadata)
	{
		name:     "pem-private-key",
		severity: SeverityCatastrophic,
		re:       regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		replace:  "[REDACTED:pem-private-key]",
	},
	{
		name:     "age-secret-key",
		severity: SeverityCatastrophic,
		re:       regexp.MustCompile(`AGE-SECRET-KEY-1[A-Z0-9]{58}`),
		replace:  "[REDACTED:age-secret-key]",
	},
	{
		name:     "aghub-recovery-key",
		severity: SeverityCatastrophic,
		re:       regexp.MustCompile(`AGHUB-RECOVERY-[A-Z0-9-]{20,}`),
		replace:  "[REDACTED:aghub-recovery-key]",
	},
	{
		name:     "sessionforge-internal-secret-field",
		severity: SeverityCatastrophic,
		re:       regexp.MustCompile(`(?i)("(?:sign_private_b64|vault_key_b64|catalog_key_b64|age_secret_key)"\s*:\s*")((?:[^"\\\r\n]|\\.)+)(")`),
		replace:  `${1}[REDACTED:sessionforge-key]${3}`,
	},
	{
		name:     "sessionforge-deks-object",
		severity: SeverityCatastrophic,
		re:       regexp.MustCompile(`(?s)("deks"\s*:\s*\{)[^}]*(\})`),
		replace:  `${1}"_redacted":"[REDACTED:repo-deks]"${2}`,
	},

	// Tier 2: High-precision credential prefixes
	{
		name:     "anthropic-api-key",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`sk-ant-api03-[A-Za-z0-9_-]{32,}`),
		replace:  "[REDACTED:anthropic-api-key]",
	},
	{
		name:     "openai-project-key",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`sk-proj-[A-Za-z0-9_-]{32,}`),
		replace:  "[REDACTED:openai-project-key]",
	},
	{
		name:     "openai-legacy-key",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\bsk-[A-Za-z0-9]{32,}\b`),
		replace:  "[REDACTED:openai-api-key]",
	},
	{
		name:     "github-pat",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b`),
		replace:  "[REDACTED:github-token]",
	},
	{
		name:     "github-fine-grained-pat",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{60,}\b`),
		replace:  "[REDACTED:github-fine-grained-pat]",
	},
	{
		name:     "gitlab-pat",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
		replace:  "[REDACTED:gitlab-pat]",
	},
	{
		name:     "aws-access-key",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		replace:  "[REDACTED:aws-access-key]",
	},
	{
		name:     "google-api-key",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		replace:  "[REDACTED:google-api-key]",
	},
	{
		name:     "google-oauth-access-token",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\bya29\.[0-9A-Za-z._-]{25,}\b`),
		replace:  "[REDACTED:google-oauth-access-token]",
	},
	{
		name:     "google-oauth-refresh-token",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`1//[0-9A-Za-z_-]{35,}`),
		replace:  "[REDACTED:google-oauth-refresh-token]",
	},
	{
		name:     "telegram-bot-token",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\b[0-9]{8,10}:AA[A-Za-z0-9_-]{28,}\b`),
		replace:  "[REDACTED:telegram-bot-token]",
	},
	{
		name:     "slack-token",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
		replace:  "[REDACTED:slack-token]",
	},
	{
		name:     "jwt",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		replace:  "[REDACTED:jwt]",
	},
	{
		name:     "bearer-auth-header",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`(?i)(Authorization["']?\s*[:=]\s*["']?Bearer\s+)[A-Za-z0-9._~+/=-]{16,}`),
		replace:  `${1}[REDACTED:bearer-token]`,
	},
	{
		name:     "json-secret-field",
		severity: SeverityCredential,
		re:       regexp.MustCompile(`(?i)("(?:access_token|refresh_token|client_secret|api_key|apikey|bot_token|private_key|password|secret_key)"\s*:\s*")([^"\[\r\n\\](?:[^"\\\r\n]|\\.){7,})(")`),
		replace:  `${1}[REDACTED:secret-field]${3}`,
	},
}

// SanitizeText scrubs secrets from text and returns sanitized output + summary findings.
func SanitizeText(input string) (string, []Finding) {
	if input == "" {
		return "", nil
	}
	out := input
	var findings []Finding
	for _, r := range rules {
		matches := r.re.FindAllStringIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		out = r.re.ReplaceAllString(out, r.replace)
		findings = append(findings, Finding{
			Rule:     r.name,
			Severity: r.severity,
			Count:    len(matches),
		})
	}
	return out, findings
}

// HasCatastrophic reports whether any catastrophic finding was detected.
func HasCatastrophic(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityCatastrophic {
			return true
		}
	}
	return false
}

// FormatSummary returns a compact human-readable redaction summary.
func FormatSummary(findings []Finding) string {
	if len(findings) == 0 {
		return "clean"
	}
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		parts = append(parts, fmt.Sprintf("%s(%d)", f.Rule, f.Count))
	}
	return strings.Join(parts, ", ")
}
