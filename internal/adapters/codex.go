package adapters

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Lhzero/sessionforge/internal/ir"
	"github.com/Lhzero/sessionforge/internal/redact"
)

// DiscoverCodexSessions scans ~/.codex/sessions/**/*.jsonl (read-only; skips symlinks; NEVER touches ~/.codex/auth.json).
func DiscoverCodexSessions(codexDir string, limit int) ([]ir.DiscoveredSession, error) {
	if codexDir == "" {
		home, _ := os.UserHomeDir()
		codexDir = filepath.Join(home, ".codex")
	}
	sessRoot := filepath.Join(codexDir, "sessions")
	if _, err := os.Stat(sessRoot); err != nil {
		return nil, nil
	}
	type fileEntry struct {
		path  string
		mtime time.Time
		size  int64
	}
	var files []fileEntry
	_ = filepath.Walk(sessRoot, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		if strings.HasSuffix(info.Name(), ".jsonl") {
			files = append(files, fileEntry{path: p, mtime: info.ModTime(), size: info.Size()})
		}
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].mtime.After(files[j].mtime) })
	if limit > 0 && len(files) > limit {
		files = files[:limit]
	}
	out := make([]ir.DiscoveredSession, 0, len(files))
	for _, fe := range files {
		title, cwd, sid := peekCodexMeta(fe.path)
		if sid == "" {
			sid = strings.TrimSuffix(filepath.Base(fe.path), ".jsonl")
		}
		if title == "" {
			title = sid
		}
		cleanTitle, _ := redact.SanitizeText(title)
		out = append(out, ir.DiscoveredSession{
			Agent:           ir.AgentCodex,
			NativeThreadRef: sid,
			Title:           truncateRunes(cleanTitle, 90),
			CWD:             cwd,
			SourcePath:      fe.path,
			UpdatedAt:       fe.mtime.UTC().Format(time.RFC3339),
			SizeBytes:       fe.size,
		})
	}
	return out, nil
}

// ParseCodexIncremental parses an OpenAI Codex CLI rollout JSONL (including Codex 0.170.0 schema).
// Handles both function_call (`arguments`) and custom_tool_call (`input`), and drops reasoning.encrypted_content.
func ParseCodexIncremental(path, deviceID, osName string, startOffset int64, startSeq int) (*IngestResult, error) {
	return ParseCodexIncrementalWithHash(path, deviceID, osName, startOffset, startSeq, "")
}

// ParseCodexIncrementalWithHash verifies source head hash and preserves stable session_meta ID across resumed reads.
func ParseCodexIncrementalWithHash(path, deviceID, osName string, startOffset int64, startSeq int, expectedHeadHash string) (*IngestResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	headHash := fileHeadHash(f)
	if startOffset > info.Size() || (expectedHeadHash != "" && headHash != expectedHeadHash) {
		startOffset = 0
		startSeq = 0
	}

	// Preserve stable session_meta ID & CWD even when resuming past offset 0!
	peekTitle, peekCWD, peekSID := peekCodexMeta(path)
	defaultSID := strings.TrimSuffix(filepath.Base(path), ".jsonl")
	if peekSID != "" {
		defaultSID = peekSID
	}

	if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
		return nil, err
	}

	var allFindings []redact.Finding
	cleanPeekTitle, fTitle := redact.SanitizeText(peekTitle)
	allFindings = append(allFindings, fTitle...)

	res := &IngestResult{
		Agent:           ir.AgentCodex,
		NativeThreadRef: defaultSID,
		SourceTitle:     truncateRunes(cleanPeekTitle, 120),
		CWD:             peekCWD,
		NextOffset:      startOffset,
		NextSeq:         startSeq,
		HeadHash:        headHash,
	}
	var currentModel string
	reader := bufio.NewReaderSize(f, 64*1024)
	offset := startOffset

	for {
		rawLine, err := reader.ReadBytes('\n')
		if len(rawLine) > 0 {
			line := strings.TrimSpace(string(rawLine))
			if line == "" {
				offset += int64(len(rawLine))
			} else {
				var obj map[string]any
				if jerr := json.Unmarshal([]byte(line), &obj); jerr == nil {
					offset += int64(len(rawLine))
					processCodexLine(obj, deviceID, osName, &currentModel, res, &allFindings)
				} else if err == io.EOF && rawLine[len(rawLine)-1] != '\n' {
					// Partially written live trailing JSON line: stop BEFORE it!
					break
				} else {
					offset += int64(len(rawLine))
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	res.NextOffset = offset
	res.Findings = mergeFindings(allFindings)
	return res, nil
}

func processCodexLine(obj map[string]any, deviceID, osName string, model *string, res *IngestResult, findings *[]redact.Finding) {
	lineType := strVal(obj["type"])
	payload, _ := obj["payload"].(map[string]any)
	if payload == nil {
		return
	}
	ts := firstNonEmpty(strVal(obj["timestamp"]), strVal(payload["timestamp"]), time.Now().UTC().Format(time.RFC3339))

	switch lineType {
	case "session_meta":
		if id := firstNonEmpty(strVal(payload["id"]), strVal(payload["session_id"])); id != "" {
			res.NativeThreadRef = id
		}
		if cwd := strVal(payload["cwd"]); cwd != "" {
			res.CWD = cwd
		}
		if m := strVal(payload["model"]); m != "" {
			*model = m
		}

	case "turn_context":
		if cwd := strVal(payload["cwd"]); cwd != "" && res.CWD == "" {
			res.CWD = cwd
		}
		if m := strVal(payload["model"]); m != "" {
			*model = m
		}

	case "event_msg":
		sub := strVal(payload["type"])
		switch sub {
		case "user_message":
			emitCodexTurn(res, findings, deviceID, osName, *model, ts, "user", strVal(payload["message"]), nil, nil)
		case "agent_message":
			emitCodexTurn(res, findings, deviceID, osName, *model, ts, "assistant", strVal(payload["message"]), nil, nil)
		}

	case "response_item":
		sub := strVal(payload["type"])
		switch sub {
		case "message":
			role := strVal(payload["role"])
			if role != "user" && role != "assistant" {
				return // Skip developer/system prompt boilerplate
			}
			txt := extractCodexContentText(payload["content"])
			if role == "user" && isCodexBoilerplate(txt) {
				return // Skip injected AGENTS.md / environment_context boilerplate blocks
			}
			if res.SourceTitle == "" && role == "user" && strings.TrimSpace(txt) != "" {
				cleanT, ft := redact.SanitizeText(txt)
				*findings = append(*findings, ft...)
				res.SourceTitle = truncateRunes(strings.Join(strings.Fields(cleanT), " "), 90)
			}
			emitCodexTurn(res, findings, deviceID, osName, *model, ts, role, txt, nil, nil)

		case "function_call", "custom_tool_call":
			rawName := firstNonEmpty(strVal(payload["name"]), strVal(payload["tool"]))
			callID := strVal(payload["call_id"])
			// Codex 0.170.0 custom_tool_call uses `input`; function_call uses `arguments`.
			rawArg := payload["arguments"]
			if rawArg == nil {
				rawArg = payload["input"]
			}
			argStr := extractCodexToolArgSummary(rawName, rawArg)
			cleanSum, f1 := sanitizeAndTruncate(argStr, 260)
			*findings = append(*findings, f1...)
			op := ir.MapCanonicalOp(rawName)
			rawTarget := extractCodexTargetPath(rawName, rawArg)
			cleanTarget, f0 := redact.SanitizeText(rawTarget)
			*findings = append(*findings, f0...)
			var files []string
			if cleanTarget != "" && (op == ir.OpEditFile || op == ir.OpWriteFile) {
				files = append(files, cleanTarget)
			}
			emitCodexTurn(res, findings, deviceID, osName, *model, ts, "assistant", "", []ir.ToolEvent{{
				CanonicalOp: op,
				RawName:     rawName,
				CallID:      callID,
				TargetPath:  cleanTarget,
				Summary:     cleanSum,
			}}, files)

		case "function_call_output", "custom_tool_call_output":
			callID := strVal(payload["call_id"])
			outStr := extractAnyText(payload["output"])
			cleanOut, f2 := sanitizeAndTruncate(outStr, 360)
			*findings = append(*findings, f2...)
			emitCodexTurn(res, findings, deviceID, osName, *model, ts, "user", "", []ir.ToolEvent{{
				CanonicalOp:   ir.OpOther,
				RawName:       sub,
				CallID:        callID,
				OutputPreview: cleanOut,
			}}, nil)

		case "reasoning":
			// Intentionally skip encrypted_content to preserve security & keep IR clean.
		}
	}
}

func emitCodexTurn(res *IngestResult, findings *[]redact.Finding, deviceID, osName, model, ts, role, rawText string, tools []ir.ToolEvent, files []string) {
	trimmed := strings.TrimSpace(rawText)
	if trimmed == "" && len(tools) == 0 {
		return
	}
	// Skip duplicate adjacent identical text (Codex sometimes emits both event_msg and response_item).
	cleanText, f := sanitizeAndTruncate(trimmed, 6000)
	*findings = append(*findings, f...)
	if len(res.Turns) > 0 && cleanText != "" && len(tools) == 0 {
		last := res.Turns[len(res.Turns)-1]
		if last.Role == role && last.Text == cleanText {
			return
		}
	}
	res.NextSeq++
	res.Turns = append(res.Turns, ir.Turn{
		TurnID:    fmt.Sprintf("%s:codex:%s:%05d", deviceID, stableThreadKey(res.NativeThreadRef), res.NextSeq),
		Seq:       res.NextSeq,
		Timestamp: ts,
		Origin: ir.OriginMeta{
			DeviceID:        deviceID,
			OS:              osName,
			Agent:           ir.AgentCodex,
			NativeThreadRef: res.NativeThreadRef,
			CWD:             res.CWD,
			Model:           model,
		},
		Role:         role,
		Text:         cleanText,
		Tools:        tools,
		FilesTouched: dedupStrings(files),
	})
}

func extractCodexContentText(content any) string {
	arr, ok := content.([]any)
	if !ok {
		return extractAnyText(content)
	}
	var parts []string
	for _, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if t := firstNonEmpty(strVal(m["text"]), strVal(m["input_text"]), strVal(m["output_text"])); strings.TrimSpace(t) != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n")
}

func extractCodexToolArgSummary(toolName string, rawArg any) string {
	if rawArg == nil {
		return ""
	}
	if s, ok := rawArg.(string); ok {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			if cmd := firstNonEmpty(strVal(m["command"]), strVal(m["cmd"]), strVal(m["file_path"]), strVal(m["path"])); cmd != "" {
				return cmd
			}
		}
		return s
	}
	if m, ok := rawArg.(map[string]any); ok {
		if cmd := firstNonEmpty(strVal(m["command"]), strVal(m["cmd"]), strVal(m["file_path"]), strVal(m["path"])); cmd != "" {
			return cmd
		}
	}
	b, _ := json.Marshal(rawArg)
	return string(b)
}

func extractCodexTargetPath(toolName string, rawArg any) string {
	var text string
	switch v := rawArg.(type) {
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(v), &m) == nil {
			if p := firstNonEmpty(strVal(m["file_path"]), strVal(m["path"])); p != "" {
				return p
			}
			text = strVal(m["patch"])
		} else {
			text = v
		}
	case map[string]any:
		if p := firstNonEmpty(strVal(v["file_path"]), strVal(v["path"])); p != "" {
			return p
		}
		text = strVal(v["patch"])
	}
	// Parse "*** Update File: path/to/file" or "*** Add File: path/to/file" from apply_patch payloads.
	for _, line := range strings.Split(text, "\n") {
		for _, prefix := range []string{"*** Update File: ", "*** Add File: ", "*** Delete File: "} {
			if strings.HasPrefix(line, prefix) {
				return strings.TrimSpace(strings.TrimPrefix(line, prefix))
			}
		}
	}
	return ""
}

func peekCodexMeta(path string) (title, cwd, sid string) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", ""
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 32*1024)
	for i := 0; i < 80; i++ {
		raw, err := r.ReadBytes('\n')
		if len(raw) > 0 {
			var obj map[string]any
			if json.Unmarshal(raw, &obj) == nil {
				payload, _ := obj["payload"].(map[string]any)
				if payload == nil {
					continue
				}
				switch strVal(obj["type"]) {
				case "session_meta":
					if sid == "" {
						sid = firstNonEmpty(strVal(payload["id"]), strVal(payload["session_id"]))
					}
					if cwd == "" {
						cwd = strVal(payload["cwd"])
					}
				case "event_msg":
					if title == "" && strVal(payload["type"]) == "user_message" {
						if txt := strings.TrimSpace(strVal(payload["message"])); txt != "" && !isCodexBoilerplate(txt) {
							clean, _ := redact.SanitizeText(txt)
							title = truncateRunes(strings.Join(strings.Fields(clean), " "), 90)
						}
					}
				case "response_item":
					if title == "" && strVal(payload["type"]) == "message" && strVal(payload["role"]) == "user" {
						if txt := strings.TrimSpace(extractCodexContentText(payload["content"])); txt != "" && !isCodexBoilerplate(txt) {
							clean, _ := redact.SanitizeText(txt)
							title = truncateRunes(strings.Join(strings.Fields(clean), " "), 90)
						}
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	return title, cwd, sid
}

func isCodexBoilerplate(txt string) bool {
	t := strings.TrimSpace(txt)
	if t == "" {
		return true
	}
	for _, prefix := range []string{
		"# AGENTS.md instructions",
		"<INSTRUCTIONS>",
		"<environment_context>",
		"<permissions instructions>",
		"<collaboration_mode>",
		"<skill>",
	} {
		if strings.HasPrefix(t, prefix) {
			return true
		}
	}
	return false
}
