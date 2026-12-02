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

// IngestResult holds incrementally parsed, redacted canonical turns plus the next file byte offset.
type IngestResult struct {
	Agent           ir.AgentKind
	NativeThreadRef string
	SourceTitle     string
	CWD             string
	Turns           []ir.Turn
	Findings        []redact.Finding
	NextOffset      int64
	NextSeq         int
	HeadHash        string
}

// DiscoverClaudeSessions scans ~/.claude/projects/**/*.jsonl (read-only; skips symlinks; NEVER touches ~/.claude.json).
func DiscoverClaudeSessions(claudeDir string, limit int) ([]ir.DiscoveredSession, error) {
	if claudeDir == "" {
		home, _ := os.UserHomeDir()
		claudeDir = filepath.Join(home, ".claude")
	}
	projRoot := filepath.Join(claudeDir, "projects")
	if _, err := os.Stat(projRoot); err != nil {
		return nil, nil
	}
	type fileEntry struct {
		path  string
		mtime time.Time
		size  int64
	}
	var files []fileEntry
	_ = filepath.Walk(projRoot, func(p string, info os.FileInfo, err error) error {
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
		title, cwd, sid := peekClaudeMeta(fe.path)
		if sid == "" {
			sid = strings.TrimSuffix(filepath.Base(fe.path), ".jsonl")
		}
		if title == "" {
			title = sid
		}
		cleanTitle, _ := redact.SanitizeText(title)
		out = append(out, ir.DiscoveredSession{
			Agent:           ir.AgentClaude,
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

// ParseClaudeIncremental parses a Claude Code session JSONL from startOffset using unlimited line reader.
func ParseClaudeIncremental(path, deviceID, osName string, startOffset int64, startSeq int) (*IngestResult, error) {
	return ParseClaudeIncrementalWithHash(path, deviceID, osName, startOffset, startSeq, "")
}

// ParseClaudeIncrementalWithHash verifies source head hash to detect file replacement even when size >= startOffset.
func ParseClaudeIncrementalWithHash(path, deviceID, osName string, startOffset int64, startSeq int, expectedHeadHash string) (*IngestResult, error) {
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
		startOffset = 0 // File truncated or replaced
		startSeq = 0
	}

	// Preserve stable sessionId & title even when resuming past line 1.
	peekTitle, peekCWD, peekSID := peekClaudeMeta(path)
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
		Agent:           ir.AgentClaude,
		NativeThreadRef: defaultSID,
		SourceTitle:     truncateRunes(cleanPeekTitle, 120),
		CWD:             peekCWD,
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
				var obj map[string]any
				if jerr := json.Unmarshal([]byte(line), &obj); jerr == nil {
					offset += int64(len(rawLine))
					processClaudeLine(obj, deviceID, osName, res, &allFindings)
				} else if err == io.EOF && rawLine[len(rawLine)-1] != '\n' {
					// Partially written live trailing JSON line: stop BEFORE it so next push ingests it cleanly.
					break
				} else {
					// Complete malformed historical line: advance past it.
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

func processClaudeLine(obj map[string]any, deviceID, osName string, res *IngestResult, findings *[]redact.Finding) {
	if sid := strVal(obj["sessionId"]); sid != "" {
		res.NativeThreadRef = sid
	}
	if cwd := strVal(obj["cwd"]); cwd != "" && res.CWD == "" {
		res.CWD = cwd
	}

	lineType := strVal(obj["type"])
	if lineType == "ai-title" || lineType == "custom-title" {
		if t := firstNonEmpty(strVal(obj["aiTitle"]), strVal(obj["customTitle"]), strVal(obj["title"])); t != "" {
			cleanT, ft := redact.SanitizeText(t)
			*findings = append(*findings, ft...)
			res.SourceTitle = truncateRunes(strings.Join(strings.Fields(cleanT), " "), 120)
		}
		return
	}
	if lineType != "user" && lineType != "assistant" {
		return
	}
	if b, ok := obj["isSidechain"].(bool); ok && b {
		return
	}

	msgMap, _ := obj["message"].(map[string]any)
	if msgMap == nil {
		return
	}
	ts := strVal(obj["timestamp"])
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	model := strVal(msgMap["model"])

	var textParts []string
	var tools []ir.ToolEvent
	var files []string

	switch c := msgMap["content"].(type) {
	case string:
		if strings.TrimSpace(c) != "" {
			textParts = append(textParts, c)
		}
	case []any:
		for _, item := range c {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch strVal(m["type"]) {
			case "text":
				if txt := strings.TrimSpace(strVal(m["text"])); txt != "" {
					textParts = append(textParts, txt)
				}
			case "tool_use":
				rawName := strVal(m["name"])
				inMap, _ := m["input"].(map[string]any)
				op := ir.MapCanonicalOp(rawName)
				rawTarget := firstNonEmpty(strVal(inMap["file_path"]), strVal(inMap["path"]))
				cleanTarget, f0 := redact.SanitizeText(rawTarget)
				*findings = append(*findings, f0...)
				summary := firstNonEmpty(strVal(inMap["description"]), strVal(inMap["command"]), strVal(inMap["pattern"]), rawTarget)
				cleanSum, f1 := sanitizeAndTruncate(summary, 240)
				*findings = append(*findings, f1...)
				tools = append(tools, ir.ToolEvent{
					CanonicalOp: op,
					RawName:     rawName,
					CallID:      strVal(m["id"]),
					TargetPath:  cleanTarget,
					Summary:     cleanSum,
				})
				if cleanTarget != "" && (op == ir.OpEditFile || op == ir.OpWriteFile) {
					files = append(files, cleanTarget)
				}
			case "tool_result":
				outStr := extractAnyText(m["content"])
				cleanOut, f2 := sanitizeAndTruncate(outStr, 360)
				*findings = append(*findings, f2...)
				isErr, _ := m["is_error"].(bool)
				tools = append(tools, ir.ToolEvent{
					CanonicalOp:   ir.OpOther,
					RawName:       "tool_result",
					CallID:        strVal(m["tool_use_id"]),
					OutputPreview: cleanOut,
					IsError:       isErr,
				})
			case "thinking":
				// Intentionally omit raw signed thinking blocks (never forge or leak signatures).
			}
		}
	}

	rawText := strings.TrimSpace(strings.Join(textParts, "\n"))
	if rawText == "" && len(tools) == 0 {
		return
	}
	cleanText, f3 := sanitizeAndTruncate(rawText, 6000)
	*findings = append(*findings, f3...)

	res.NextSeq++
	res.Turns = append(res.Turns, ir.Turn{
		TurnID:    fmt.Sprintf("%s:claude:%s:%05d", deviceID, stableThreadKey(res.NativeThreadRef), res.NextSeq),
		Seq:       res.NextSeq,
		Timestamp: ts,
		Origin: ir.OriginMeta{
			DeviceID:        deviceID,
			OS:              osName,
			Agent:           ir.AgentClaude,
			NativeThreadRef: res.NativeThreadRef,
			CWD:             res.CWD,
			Model:           model,
		},
		Role:         lineType,
		Text:         cleanText,
		Tools:        tools,
		FilesTouched: dedupStrings(files),
	})
}

func peekClaudeMeta(path string) (title, cwd, sid string) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", ""
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 32*1024)
	for i := 0; i < 120; i++ {
		raw, err := r.ReadBytes('\n')
		if len(raw) > 0 {
			var obj map[string]any
			if json.Unmarshal(raw, &obj) == nil {
				if sid == "" {
					sid = strVal(obj["sessionId"])
				}
				if cwd == "" {
					cwd = strVal(obj["cwd"])
				}
				switch strVal(obj["type"]) {
				case "ai-title", "custom-title":
					if t := firstNonEmpty(strVal(obj["aiTitle"]), strVal(obj["customTitle"]), strVal(obj["title"])); t != "" {
						title = t
					}
				case "user":
					if title == "" {
						if m, ok := obj["message"].(map[string]any); ok {
							txt := strings.TrimSpace(extractAnyText(m["content"]))
							if txt != "" {
								clean, _ := redact.SanitizeText(txt)
								title = truncateRunes(strings.Join(strings.Fields(clean), " "), 90)
							}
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
