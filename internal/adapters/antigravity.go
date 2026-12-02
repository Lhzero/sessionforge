package adapters

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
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

// DiscoverAntigravitySessions scans ~/.gemini/antigravity/brain/<conv-id>/.system_generated/logs/transcript.jsonl.
// Pure filesystem scan (skips symlinks, zero SQLite/CGO dependency, works identically on Linux & Windows).
func DiscoverAntigravitySessions(agyDir string, limit int) ([]ir.DiscoveredSession, error) {
	if agyDir == "" {
		home, _ := os.UserHomeDir()
		agyDir = filepath.Join(home, ".gemini", "antigravity")
	}
	brainRoot := filepath.Join(agyDir, "brain")
	entries, err := os.ReadDir(brainRoot)
	if err != nil {
		return nil, nil
	}
	type item struct {
		cid   string
		path  string
		mtime time.Time
		size  int64
	}
	var found []item
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		tPath := filepath.Join(brainRoot, e.Name(), ".system_generated", "logs", "transcript.jsonl")
		info, err := os.Lstat(tPath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		found = append(found, item{
			cid:   e.Name(),
			path:  tPath,
			mtime: info.ModTime(),
			size:  info.Size(),
		})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].mtime.After(found[j].mtime) })
	if limit > 0 && len(found) > limit {
		found = found[:limit]
	}
	out := make([]ir.DiscoveredSession, 0, len(found))
	for _, it := range found {
		title := peekAntigravityTitle(it.path)
		if title == "" {
			title = "AGY " + shortID(it.cid)
		}
		cleanTitle, _ := redact.SanitizeText(title)
		out = append(out, ir.DiscoveredSession{
			Agent:           ir.AgentAntigravity,
			NativeThreadRef: it.cid,
			Title:           truncateRunes(cleanTitle, 90),
			SourcePath:      it.path,
			UpdatedAt:       it.mtime.UTC().Format(time.RFC3339),
			SizeBytes:       it.size,
		})
	}
	return out, nil
}

// ParseAntigravityIncremental parses an Antigravity transcript.jsonl from startOffset and attaches sibling Markdown artifact names.
func ParseAntigravityIncremental(transcriptPath, deviceID, osName string, startOffset int64, startSeq int) (*IngestResult, error) {
	return ParseAntigravityIncrementalWithHash(transcriptPath, deviceID, osName, startOffset, startSeq, "")
}

// ParseAntigravityIncrementalWithHash verifies source head hash to detect file replacement cleanly.
func ParseAntigravityIncrementalWithHash(transcriptPath, deviceID, osName string, startOffset int64, startSeq int, expectedHeadHash string) (*IngestResult, error) {
	f, err := os.Open(transcriptPath)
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
	if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
		return nil, err
	}

	// Derive conversation ID from .../<conv-id>/.system_generated/logs/transcript.jsonl
	convDir := filepath.Dir(filepath.Dir(filepath.Dir(transcriptPath)))
	convID := filepath.Base(convDir)
	artifacts := listBrainMarkdownArtifacts(convDir)

	var allFindings []redact.Finding
	peekTitle := peekAntigravityTitle(transcriptPath)
	cleanPeek, fTitle := redact.SanitizeText(peekTitle)
	allFindings = append(allFindings, fTitle...)

	res := &IngestResult{
		Agent:           ir.AgentAntigravity,
		NativeThreadRef: convID,
		SourceTitle:     truncateRunes(cleanPeek, 120),
		NextOffset:      startOffset,
		NextSeq:         startSeq,
		HeadHash:        headHash,
	}
	reader := bufio.NewReaderSize(f, 64*1024)
	offset := startOffset

	for {
		rawLine, err := reader.ReadBytes('\n')
		if len(rawLine) > 0 {
			line := strings.TrimSpace(string(rawLine))
			if line == "" {
				offset += int64(len(rawLine))
			} else {
				var step map[string]any
				if jerr := json.Unmarshal([]byte(line), &step); jerr == nil {
					offset += int64(len(rawLine))
					processAntigravityStep(step, deviceID, osName, res, &allFindings)
				} else if err == io.EOF && rawLine[len(rawLine)-1] != '\n' {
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

	if len(artifacts) > 0 && len(res.Turns) > 0 {
		res.Turns[len(res.Turns)-1].Artifacts = dedupStrings(append(res.Turns[len(res.Turns)-1].Artifacts, artifacts...))
	}
	res.NextOffset = offset
	res.Findings = mergeFindings(allFindings)
	return res, nil
}

func processAntigravityStep(step map[string]any, deviceID, osName string, res *IngestResult, findings *[]redact.Finding) {
	stype := strVal(step["type"])
	src := strVal(step["source"])
	ts := firstNonEmpty(strVal(step["created_at"]), time.Now().UTC().Format(time.RFC3339))

	if stype == "USER_INPUT" || src == "USER_EXPLICIT" {
		txt := stripUserRequestTags(strVal(step["content"]))
		txt = strings.TrimSpace(txt)
		if txt == "" {
			return
		}
		clean, f := sanitizeAndTruncate(txt, 6000)
		*findings = append(*findings, f...)
		if res.SourceTitle == "" {
			res.SourceTitle = truncateRunes(strings.Join(strings.Fields(clean), " "), 90)
		}
		res.NextSeq++
		res.Turns = append(res.Turns, ir.Turn{
			TurnID:    fmt.Sprintf("%s:agy:%s:%05d", deviceID, stableThreadKey(res.NativeThreadRef), res.NextSeq),
			Seq:       res.NextSeq,
			Timestamp: ts,
			Origin: ir.OriginMeta{
				DeviceID:        deviceID,
				OS:              osName,
				Agent:           ir.AgentAntigravity,
				NativeThreadRef: res.NativeThreadRef,
			},
			Role: "user",
			Text: clean,
		})
		return
	}

	if stype == "PLANNER_RESPONSE" {
		rawText := strings.TrimSpace(strVal(step["content"]))
		var tools []ir.ToolEvent
		var files []string
		if tcs, ok := step["tool_calls"].([]any); ok {
			for _, tc := range tcs {
				m, ok := tc.(map[string]any)
				if !ok {
					continue
				}
				name := strVal(m["name"])
				args, _ := m["args"].(map[string]any)
				op := ir.MapCanonicalOp(name)
				rawTarget := unquoteAGYArg(strVal(args["Path"]))
				cleanTarget, f0 := redact.SanitizeText(rawTarget)
				*findings = append(*findings, f0...)
				summary := firstNonEmpty(
					unquoteAGYArg(strVal(args["toolSummary"])),
					unquoteAGYArg(strVal(args["CommandLine"])),
					unquoteAGYArg(strVal(args["query"])),
					rawTarget,
				)
				cleanSum, f1 := sanitizeAndTruncate(summary, 240)
				*findings = append(*findings, f1...)
				tools = append(tools, ir.ToolEvent{
					CanonicalOp: op,
					RawName:     name,
					TargetPath:  cleanTarget,
					Summary:     cleanSum,
				})
				if cleanTarget != "" && (op == ir.OpEditFile || op == ir.OpWriteFile) {
					files = append(files, cleanTarget)
				}
			}
		}
		if rawText == "" && len(tools) == 0 {
			return
		}
		cleanText, f2 := sanitizeAndTruncate(rawText, 6000)
		*findings = append(*findings, f2...)
		res.NextSeq++
		res.Turns = append(res.Turns, ir.Turn{
			TurnID:    fmt.Sprintf("%s:agy:%s:%05d", deviceID, stableThreadKey(res.NativeThreadRef), res.NextSeq),
			Seq:       res.NextSeq,
			Timestamp: ts,
			Origin: ir.OriginMeta{
				DeviceID:        deviceID,
				OS:              osName,
				Agent:           ir.AgentAntigravity,
				NativeThreadRef: res.NativeThreadRef,
			},
			Role:         "assistant",
			Text:         cleanText,
			Tools:        tools,
			FilesTouched: dedupStrings(files),
		})
	}
}

func stripUserRequestTags(s string) string {
	const openTag = "<USER_REQUEST>"
	const closeTag = "</USER_REQUEST>"
	if start := strings.Index(s, openTag); start >= 0 {
		rest := s[start+len(openTag):]
		if end := strings.Index(rest, closeTag); end >= 0 {
			return strings.TrimSpace(rest[:end])
		}
		return strings.TrimSpace(rest)
	}
	return s
}

// Antigravity transcript tool_calls often serialize string args with nested JSON quotes ("\"/path\"").
func unquoteAGYArg(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var u string
		if json.Unmarshal([]byte(s), &u) == nil {
			return u
		}
		return strings.Trim(s, `"`)
	}
	return s
}

func peekAntigravityTitle(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 32*1024)
	for i := 0; i < 60; i++ {
		raw, err := r.ReadBytes('\n')
		if len(raw) > 0 {
			var step map[string]any
			if json.Unmarshal(raw, &step) == nil {
				if strVal(step["type"]) == "USER_INPUT" || strVal(step["source"]) == "USER_EXPLICIT" {
					txt := stripUserRequestTags(strVal(step["content"]))
					txt = strings.Join(strings.Fields(txt), " ")
					if txt != "" {
						return truncateRunes(txt, 90)
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	return ""
}

func listBrainMarkdownArtifacts(convDir string) []string {
	entries, err := os.ReadDir(convDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
			out = append(out, "artifact://"+e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// ---- Shared Adapter Utilities ----

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func extractAnyText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				if t := strVal(m["text"]); t != "" {
					parts = append(parts, t)
				}
			} else if s, ok := item.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func truncateRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes-1]) + "…"
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// stableThreadKey produces a short, collision-resistant identifier safe for TurnIDs & filenames.
func stableThreadKey(s string) string {
	var clean strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			clean.WriteRune(r)
		}
	}
	c := clean.String()
	if c == "" {
		c = "thread"
	}
	if len(c) <= 16 {
		return c
	}
	sum := sha256.Sum256([]byte(s))
	return c[:8] + "_" + hex.EncodeToString(sum[:4])
}

// sanitizeAndTruncate ALWAYS redacts secrets BEFORE truncating so PEM footers or long tokens cannot evade detection.
func sanitizeAndTruncate(s string, maxRunes int) (string, []redact.Finding) {
	clean, findings := redact.SanitizeText(s)
	return truncateRunes(clean, maxRunes), findings
}

func fileHeadHash(f *os.File) string {
	_, _ = f.Seek(0, io.SeekStart)
	buf := make([]byte, 512)
	n, _ := io.ReadFull(f, buf)
	_, _ = f.Seek(0, io.SeekStart)
	sum := sha256.Sum256(buf[:n])
	return hex.EncodeToString(sum[:16])
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func mergeFindings(in []redact.Finding) []redact.Finding {
	if len(in) == 0 {
		return nil
	}
	byRule := make(map[string]redact.Finding)
	for _, f := range in {
		cur, ok := byRule[f.Rule]
		if !ok {
			byRule[f.Rule] = f
		} else {
			cur.Count += f.Count
			byRule[f.Rule] = cur
		}
	}
	out := make([]redact.Finding, 0, len(byRule))
	for _, f := range byRule {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}
