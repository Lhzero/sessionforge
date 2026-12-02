package ir

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/Lhzero/sessionforge/internal/redact"
)

// SummarizeConfig optionally enables an OpenAI-compatible LLM endpoint (e.g. https://api.example.com/v1 or local Ollama)
// to synthesize an even tighter L1 summary from already-redacted turns. If BaseURL is empty or fails,
// deterministic local extractive summarization is used automatically (100% offline capable).
type SummarizeConfig struct {
	BaseURL string
	APIKey  string
	Model   string
	Timeout time.Duration
}

// BuildCheckpointDigest generates an L0 one-line radar title and a token-budgeted L1 milestone summary
// from a batch of newly ingested, already-redacted turns.
func BuildCheckpointDigest(ctx context.Context, turns []Turn, sourceTitle string, cfg SummarizeConfig) (l0Title string, l1Summary string, files []string, artifacts []string) {
	prompts, replies, commands, files, artifacts := extractSignals(turns)

	l0Title, _ = redact.SanitizeText(pickL0Title(sourceTitle, prompts, files))
	l1Deterministic := renderDeterministicL1(prompts, replies, commands, files, artifacts, turns)

	if cfg.BaseURL != "" && cfg.Model != "" {
		if refined, err := refineWithLLM(ctx, cfg, l0Title, l1Deterministic); err == nil && strings.TrimSpace(refined) != "" {
			cleanRefined, _ := redact.SanitizeText(refined)
			return l0Title, cleanRefined, files, artifacts
		}
	}
	return l0Title, l1Deterministic, files, artifacts
}

func extractSignals(turns []Turn) (prompts, replies, commands, files, artifacts []string) {
	seenFile := map[string]struct{}{}
	seenArt := map[string]struct{}{}
	seenCmd := map[string]struct{}{}

	for _, t := range turns {
		for _, f := range t.FilesTouched {
			if f != "" {
				if _, ok := seenFile[f]; !ok {
					seenFile[f] = struct{}{}
					files = append(files, f)
				}
			}
		}
		for _, a := range t.Artifacts {
			if a != "" {
				if _, ok := seenArt[a]; !ok {
					seenArt[a] = struct{}{}
					artifacts = append(artifacts, a)
				}
			}
		}
		for _, tool := range t.Tools {
			if tool.TargetPath != "" && (tool.CanonicalOp == OpEditFile || tool.CanonicalOp == OpWriteFile) {
				if _, ok := seenFile[tool.TargetPath]; !ok {
					seenFile[tool.TargetPath] = struct{}{}
					files = append(files, tool.TargetPath)
				}
			}
			if tool.CanonicalOp == OpExecCmd && tool.Summary != "" {
				s := cleanLine(tool.Summary, 110)
				if _, ok := seenCmd[s]; !ok {
					seenCmd[s] = struct{}{}
					commands = append(commands, s)
				}
			}
		}
		txt := strings.TrimSpace(t.Text)
		if txt == "" {
			continue
		}
		if t.Role == "user" {
			prompts = append(prompts, cleanLine(txt, 220))
		} else if t.Role == "assistant" {
			replies = append(replies, cleanLine(txt, 420))
		}
	}
	return prompts, replies, commands, files, artifacts
}

func pickL0Title(sourceTitle string, prompts, files []string) string {
	if st := strings.TrimSpace(sourceTitle); st != "" && len([]rune(st)) >= 4 {
		return cleanLine(st, 72)
	}
	boilerplate := []string{"继续", "ok", "yes", "go", "好的", "可以", "continue"}
	for i := len(prompts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(prompts[i])
		low := strings.ToLower(p)
		skip := len([]rune(p)) < 5
		for _, b := range boilerplate {
			if low == b {
				skip = true
				break
			}
		}
		if !skip {
			return cleanLine(p, 72)
		}
	}
	if len(files) > 0 {
		return "Updated " + filepath.Base(files[len(files)-1])
	}
	return "Session checkpoint"
}

func renderDeterministicL1(prompts, replies, commands, files, artifacts []string, turns []Turn) string {
	var b strings.Builder
	if len(prompts) > 0 {
		b.WriteString("### User Requests\n")
		for _, p := range tailSlice(prompts, 6) {
			b.WriteString("- " + p + "\n")
		}
		b.WriteString("\n")
	}
	if len(replies) > 0 {
		b.WriteString("### Key Conclusions & Replies\n")
		for _, r := range tailSlice(replies, 5) {
			b.WriteString("- " + r + "\n")
		}
		b.WriteString("\n")
	}
	if len(files) > 0 {
		b.WriteString("### Files Touched (on Origin Host)\n")
		for _, f := range tailSlice(files, 15) {
			b.WriteString("- `" + f + "`\n")
		}
		b.WriteString("\n")
	}
	if len(commands) > 0 {
		b.WriteString("### Key Actions / Commands\n")
		for _, c := range tailSlice(commands, 8) {
			b.WriteString("- `" + c + "`\n")
		}
		b.WriteString("\n")
	}
	if len(artifacts) > 0 {
		b.WriteString("### Artifacts\n")
		for _, a := range tailSlice(artifacts, 8) {
			b.WriteString("- `" + a + "`\n")
		}
		b.WriteString("\n")
	}
	if len(turns) > 0 {
		b.WriteString(fmt.Sprintf("_Turn range: `%s` .. `%s` (%d turns)_\n",
			turns[0].TurnID, turns[len(turns)-1].TurnID, len(turns)))
	}
	return strings.TrimSpace(b.String())
}

func refineWithLLM(ctx context.Context, cfg SummarizeConfig, title, draft string) (string, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": "You compress an already-redacted AI coding session delta into a crisp, high-signal Markdown handoff summary (<= 250 words) with sections: Goals, Decisions & Conclusions, State/Artifacts, Open Next Steps. Preserve exact numbers, model/branch names, and file paths. Never fabricate details.",
			},
			{
				"role":    "user",
				"content": fmt.Sprintf("Title: %s\n\nExtracted signals:\n%s", title, draft),
			},
		},
		"temperature": 0.2,
	}
	rawBody, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(cfg.BaseURL, "/") + "/chat/completions"
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback) {
		return "", fmt.Errorf("refusing non-HTTPS remote summarizer endpoint %q", cfg.BaseURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("llm status %d", resp.StatusCode)
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("empty llm response")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

func cleanLine(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes-1]) + "…"
	}
	return s
}

func tailSlice(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	return items[len(items)-n:]
}
