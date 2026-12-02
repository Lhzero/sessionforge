package ir

// AgentKind identifies one of the supported coding agent runtimes.
type AgentKind string

const (
	AgentClaude      AgentKind = "claude"
	AgentCodex       AgentKind = "codex"
	AgentAntigravity AgentKind = "antigravity"
)

// CanonicalOp normalizes provider-specific tool names into a provider-neutral taxonomy
// (inspired by session-bridge and session-porter).
type CanonicalOp string

const (
	OpExecCmd   CanonicalOp = "exec_cmd"
	OpReadFile  CanonicalOp = "read_file"
	OpEditFile  CanonicalOp = "edit_file"
	OpWriteFile CanonicalOp = "write_file"
	OpSearch    CanonicalOp = "search"
	OpWeb       CanonicalOp = "web"
	OpMCP       CanonicalOp = "mcp"
	OpOther     CanonicalOp = "other"
)

// OriginMeta permanently binds every canonical turn to the device and agent where it executed.
type OriginMeta struct {
	DeviceID        string    `json:"device_id"`
	OS              string    `json:"os"`
	Agent           AgentKind `json:"agent"`
	NativeThreadRef string    `json:"native_thread_ref"`
	CWD             string    `json:"cwd,omitempty"`
	Model           string    `json:"model,omitempty"`
}

// ToolEvent represents a normalized, redacted tool call / execution step.
type ToolEvent struct {
	CanonicalOp   CanonicalOp `json:"canonical_op"`
	RawName       string      `json:"raw_name"`
	CallID        string      `json:"call_id,omitempty"`
	TargetPath    string      `json:"target_path,omitempty"`
	Summary       string      `json:"summary,omitempty"`
	OutputPreview string      `json:"output_preview,omitempty"`
	IsError       bool        `json:"is_error,omitempty"`
}

// Turn is one vendor-neutral, redacted conversational or tool-execution turn stored in L2 JSONL.
type Turn struct {
	TurnID       string      `json:"turn_id"`
	Seq          int         `json:"seq"`
	Timestamp    string      `json:"timestamp"`
	Origin       OriginMeta  `json:"origin"`
	Role         string      `json:"role"` // "user" | "assistant" | "system"
	Text         string      `json:"text,omitempty"`
	Tools        []ToolEvent `json:"tools,omitempty"`
	FilesTouched []string    `json:"files_touched,omitempty"`
	Artifacts    []string    `json:"artifacts,omitempty"`
}

// Checkpoint is an L0/L1 structured milestone committed to devices/<device_id>/checkpoints/.
type Checkpoint struct {
	CheckpointID     string    `json:"checkpoint_id"`
	DeviceID         string    `json:"device_id"`
	OS               string    `json:"os"`
	Agent            AgentKind `json:"agent"`
	NativeThreadRef  string    `json:"native_thread_ref"`
	SourceTitle      string    `json:"source_title,omitempty"`
	CreatedAt        string    `json:"created_at"`
	L0Title          string    `json:"l0_title"`
	L1Summary        string    `json:"l1_summary"`
	FilesTouched     []string  `json:"files_touched,omitempty"`
	Artifacts        []string  `json:"artifacts,omitempty"`
	TurnStartSeq     int       `json:"turn_start_seq"`
	TurnEndSeq       int       `json:"turn_end_seq"`
	TurnCount        int       `json:"turn_count"`
	TurnsFile        string    `json:"turns_file"`
	RedactionSummary string    `json:"redaction_summary"`
}

// DiscoveredSession describes a local native session discovered on disk for Claude/Codex/Antigravity.
type DiscoveredSession struct {
	Agent           AgentKind `json:"agent"`
	NativeThreadRef string    `json:"native_thread_ref"`
	Title           string    `json:"title"`
	CWD             string    `json:"cwd,omitempty"`
	SourcePath      string    `json:"source_path"`
	UpdatedAt       string    `json:"updated_at"`
	SizeBytes       int64     `json:"size_bytes"`
}

// MapCanonicalOp normalizes Claude Code, Codex CLI, and Antigravity tool names.
func MapCanonicalOp(rawName string) CanonicalOp {
	switch rawName {
	case "Bash", "PowerShell", "shell_command", "shell", "exec_command", "run_command":
		return OpExecCmd
	case "Read", "read_file", "view_file":
		return OpReadFile
	case "Edit", "MultiEdit", "apply_patch", "edit_file":
		return OpEditFile
	case "Write", "write_file", "write_to_file":
		return OpWriteFile
	case "Grep", "Glob", "grep_search", "find_by_name":
		return OpSearch
	case "WebSearch", "WebFetch", "search_web", "read_url_content":
		return OpWeb
	default:
		if len(rawName) > 5 && rawName[:5] == "mcp__" {
			return OpMCP
		}
		return OpOther
	}
}
