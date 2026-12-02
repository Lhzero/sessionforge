package adapters

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lhzero/sessionforge/internal/ir"
)

func TestAllThreeAdaptersIncrementalAndRedaction(t *testing.T) {
	tmp := t.TempDir()

	// 1. Claude Code JSONL fixture (with secret token & signed thinking block)
	claudePath := filepath.Join(tmp, "claude-session.jsonl")
	claudeLines := strings.Join([]string{
		`{"type":"ai-title","aiTitle":"Backend 架构交接","sessionId":"4e6057aa-6b9f-42bf"}`,
		`{"type":"user","uuid":"u1","sessionId":"4e6057aa-6b9f-42bf","cwd":"/home/alice/project","timestamp":"2026-12-02T01:00:00Z","message":{"role":"user","content":"检查缓存压测结果，token是 sk-ant-api03-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345"}}`,
		`{"type":"assistant","uuid":"a1","sessionId":"4e6057aa-6b9f-42bf","timestamp":"2026-12-02T01:01:00Z","message":{"role":"assistant","model":"claude-opus-5-5","content":[{"type":"thinking","thinking":"secret thoughts","signature":"sig_xyz"},{"type":"tool_use","id":"tc1","name":"Edit","input":{"file_path":"/home/alice/project/server.go","old_string":"80","new_string":"92"}},{"type":"text","text":"缓存命中率压测通过，吞吐提升至 92k req/s。"}]}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(claudePath, []byte(claudeLines), 0o600); err != nil {
		t.Fatal(err)
	}
	cRes, err := ParseClaudeIncremental(claudePath, "ubuntu-wp", "linux", 0, 0)
	if err != nil {
		t.Fatalf("ParseClaudeIncremental: %v", err)
	}
	if len(cRes.Turns) != 2 || cRes.SourceTitle != "Backend 架构交接" {
		t.Fatalf("unexpected claude parse: turns=%d title=%q", len(cRes.Turns), cRes.SourceTitle)
	}
	if strings.Contains(cRes.Turns[0].Text, "sk-ant-api03-") {
		t.Fatal("claude adapter leaked Anthropic API key!")
	}
	if len(cRes.Turns[1].FilesTouched) != 1 || cRes.Turns[1].Tools[0].CanonicalOp != ir.OpEditFile {
		t.Fatalf("unexpected claude tool mapping: %+v", cRes.Turns[1])
	}
	// Incremental call at NextOffset should yield 0 new turns!
	cRes2, err := ParseClaudeIncremental(claudePath, "ubuntu-wp", "linux", cRes.NextOffset, cRes.NextSeq)
	if err != nil || len(cRes2.Turns) != 0 {
		t.Fatalf("expected 0 turns on unchanged incremental read, got %d err=%v", len(cRes2.Turns), err)
	}

	// 2. Codex 0.170.0 rollout JSONL fixture (custom_tool_call `input` + reasoning `encrypted_content`)
	codexPath := filepath.Join(tmp, "rollout-2026-12-02.jsonl")
	codexLines := strings.Join([]string{
		`{"timestamp":"2026-12-02T02:00:00Z","type":"session_meta","payload":{"id":"01a23525-2a2e","cwd":"/home/alice/project","cli_version":"0.170.0"}}`,
		`{"timestamp":"2026-12-02T02:00:05Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"把核心模块编译检查一下"}]}}`,
		`{"timestamp":"2026-12-02T02:00:07Z","type":"response_item","payload":{"type":"reasoning","encrypted_content":"ENCRYPTED_BLOB_MUST_NOT_APPEAR"}}`,
		`{"timestamp":"2026-12-02T02:00:10Z","type":"response_item","payload":{"type":"custom_tool_call","name":"apply_patch","call_id":"call_1","input":"*** Begin Patch\n*** Update File: cmd/server/main.go\n+92k_rps\n*** End Patch"}}`,
		`{"timestamp":"2026-12-02T02:00:15Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"核心模块已通过编译检查，无 Warning。"}]}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(codexPath, []byte(codexLines), 0o600); err != nil {
		t.Fatal(err)
	}
	xRes, err := ParseCodexIncremental(codexPath, "ubuntu-wp", "linux", 0, 0)
	if err != nil {
		t.Fatalf("ParseCodexIncremental: %v", err)
	}
	if len(xRes.Turns) != 3 || xRes.NativeThreadRef != "01a23525-2a2e" {
		t.Fatalf("unexpected codex parse: turns=%d ref=%q", len(xRes.Turns), xRes.NativeThreadRef)
	}
	if len(xRes.Turns[1].FilesTouched) != 1 || xRes.Turns[1].FilesTouched[0] != "cmd/server/main.go" {
		t.Fatalf("expected apply_patch target path parsed from input, got %+v", xRes.Turns[1])
	}

	// 3. Antigravity transcript.jsonl fixture (with <USER_REQUEST> wrapper & quoted tool args & sibling artifact)
	agyConvDir := filepath.Join(tmp, "brain", "conv-12345678")
	agyLogDir := filepath.Join(agyConvDir, ".system_generated", "logs")
	if err := os.MkdirAll(agyLogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(agyConvDir, "architecture_plan.md"), []byte("# Plan"), 0o600)
	agyPath := filepath.Join(agyLogDir, "transcript.jsonl")
	agyLines := strings.Join([]string{
		`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-02T03:00:00Z","content":"<USER_REQUEST>\n帮我给 vault-host 配好零知识仓库\n</USER_REQUEST>\n<ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>"}`,
		`{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-02T03:01:00Z","content":"已配置完成 vault-host 盲仓库。","tool_calls":[{"name":"edit_file","args":{"Path":"\"/home/alice/.ssh/config\""}}]}`,
	}, "\n") + "\n"
	if err := os.WriteFile(agyPath, []byte(agyLines), 0o600); err != nil {
		t.Fatal(err)
	}
	aRes, err := ParseAntigravityIncremental(agyPath, "ubuntu-wp", "linux", 0, 0)
	if err != nil {
		t.Fatalf("ParseAntigravityIncremental: %v", err)
	}
	if len(aRes.Turns) != 2 || aRes.Turns[0].Text != "帮我给 vault-host 配好零知识仓库" {
		t.Fatalf("unexpected agy parse: %+v", aRes.Turns)
	}
	if aRes.Turns[1].Tools[0].TargetPath != "/home/alice/.ssh/config" {
		t.Fatalf("expected unquoted Path, got %q", aRes.Turns[1].Tools[0].TargetPath)
	}
	if len(aRes.Turns[1].Artifacts) != 1 || aRes.Turns[1].Artifacts[0] != "artifact://architecture_plan.md" {
		t.Fatalf("expected sibling artifact discovered, got %+v", aRes.Turns[1].Artifacts)
	}
}

func TestPartialTrailingLineStableCodexIDAndRedactBeforeTruncate(t *testing.T) {
	tmp := t.TempDir()

	// M1 + M2 + S1: Partial trailing JSONL line must not advance offset; resumed Codex read keeps session_meta ID & skips AGENTS.md boilerplate.
	codexPath := filepath.Join(tmp, "rollout-2026-12-02T13-00-00-01a23525-2a2e.jsonl")
	part1 := strings.Join([]string{
		`{"timestamp":"2026-12-02T02:00:00Z","type":"session_meta","payload":{"id":"01a23525-2a2e-7b73","cwd":"/home/alice/work"}}`,
		`{"timestamp":"2026-12-02T02:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"# AGENTS.md instructions <INSTRUCTIONS> secret boilerplate"}]}}`,
		`{"timestamp":"2026-12-02T02:00:05Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"修复增量同步的断行丢字问题"}]}}`,
	}, "\n") + "\n"
	partialLine := `{"timestamp":"2026-12-02T02:00:10Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"已完成`

	if err := os.WriteFile(codexPath, []byte(part1+partialLine), 0o600); err != nil {
		t.Fatal(err)
	}
	r1, err := ParseCodexIncrementalWithHash(codexPath, "ubuntu-wp", "linux", 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Turns) != 1 || r1.SourceTitle != "修复增量同步的断行丢字问题" {
		t.Fatalf("expected 1 turn & clean title (skipping AGENTS.md), got turns=%d title=%q", len(r1.Turns), r1.SourceTitle)
	}
	if r1.NextOffset != int64(len(part1)) {
		t.Fatalf("offset advanced into partial trailing line: got %d want %d", r1.NextOffset, len(part1))
	}

	// Complete the partial line and resume incrementally:
	completed := part1 + partialLine + `修复并验证。"}]}}` + "\n"
	if err := os.WriteFile(codexPath, []byte(completed), 0o600); err != nil {
		t.Fatal(err)
	}
	r2, err := ParseCodexIncrementalWithHash(codexPath, "ubuntu-wp", "linux", r1.NextOffset, r1.NextSeq, r1.HeadHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Turns) != 1 || r2.NativeThreadRef != "01a23525-2a2e-7b73" {
		t.Fatalf("expected resumed Codex read to keep session_meta ID & pick up completed turn: turns=%d ref=%q", len(r2.Turns), r2.NativeThreadRef)
	}
	if !strings.Contains(r2.Turns[0].Text, "已完成修复并验证") {
		t.Fatalf("missing completed turn text: %q", r2.Turns[0].Text)
	}

	// H5: Redact BEFORE truncate so a PEM private key crossing the truncation boundary is still completely scrubbed!
	pemBody := strings.Repeat("A", 5950) + "\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7testsecret\n-----END PRIVATE KEY-----\n"
	clean, findings := sanitizeAndTruncate(pemBody, 6000)
	if strings.Contains(clean, "BEGIN PRIVATE KEY") || strings.Contains(clean, "MIIEvQIBADAN") || len(findings) == 0 {
		t.Fatalf("redact-before-truncate failed to scrub boundary PEM key: findings=%+v", findings)
	}
}
