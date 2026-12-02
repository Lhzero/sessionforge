package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Lhzero/sessionforge/internal/adapters"
	"github.com/Lhzero/sessionforge/internal/config"
	"github.com/Lhzero/sessionforge/internal/device"
	"github.com/Lhzero/sessionforge/internal/index"
	"github.com/Lhzero/sessionforge/internal/ir"
	"github.com/Lhzero/sessionforge/internal/topic"
	"github.com/Lhzero/sessionforge/internal/vault"
)

const (
	ServerName    = "sessionforge-aghub"
	ServerVersion = "0.1.0"
	ProtocolVer   = "2024-11-05"
)

// Server implements a zero-dependency stdio JSON-RPC 2.0 MCP server compatible with
// Claude Code, Codex CLI, and Antigravity 2.0.
type Server struct {
	Cfg              *config.Config
	Vault            *vault.Client
	Manifest         *device.Manifest
	ManifestProvider func() *device.Manifest

	mu             sync.Mutex
	cachedManifest *device.Manifest
	cachedAt       time.Time
}

func (s *Server) currentManifest() *device.Manifest {
	if s.ManifestProvider == nil {
		return s.Manifest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cachedManifest != nil && time.Since(s.cachedAt) < 30*time.Second {
		return s.cachedManifest
	}
	if m := s.ManifestProvider(); m != nil {
		s.cachedManifest = m
		s.cachedAt = time.Now()
		return m
	}
	return s.Manifest
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var nullJSONID = json.RawMessage("null")

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 messages from in and writes responses to out.
func (s *Server) ServeStdio(in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, 64*1024)
	enc := json.NewEncoder(out)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				resp := s.HandleRaw([]byte(trimmed))
				if resp != nil {
					if werr := enc.Encode(resp); werr != nil {
						return werr
					}
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// HandleRaw processes a single JSON-RPC 2.0 request payload.
func (s *Server) HandleRaw(raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      nullJSONID,
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		}
	}
	idTrim := bytes.TrimSpace(req.ID)
	hasID := len(idTrim) > 0
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		respID := nullJSONID
		if hasID && isValidRPCID(idTrim) {
			respID = idTrim
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      respID,
			Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"},
		}
	}
	if hasID && !isValidRPCID(idTrim) {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      nullJSONID,
			Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC id type"},
		}
	}
	// JSON-RPC 2.0 Notification (no id): suppress replies and NEVER execute mutating request methods.
	if !hasID {
		return nil
	}

	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      idTrim,
			Result: map[string]any{
				"protocolVersion": ProtocolVer,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": ServerName, "version": ServerVersion},
			},
		}
	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: idTrim, Result: map[string]any{}}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      idTrim,
			Result:  map[string]any{"tools": toolDefinitions()},
		}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return &rpcResponse{JSONRPC: "2.0", ID: idTrim, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text, isErr := s.dispatchTool(params.Name, params.Arguments)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      idTrim,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      idTrim,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func isValidRPCID(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	if bytes.Equal(raw, []byte("null")) {
		return true
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return true
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&n); err == nil && n.String() != "" {
		// Reject JSON objects/arrays/booleans
		c := raw[0]
		return c == '-' || (c >= '0' && c <= '9')
	}
	return false
}

func (s *Server) dispatchTool(name string, args map[string]any) (string, bool) {
	if args == nil {
		args = map[string]any{}
	}
	switch name {
	case "list_topics":
		_, cat, err := s.Vault.LoadVault()
		if err != nil {
			return "error loading encrypted vault catalog: " + err.Error(), true
		}
		out := make([]map[string]any, 0, len(cat.Topics))
		for _, t := range cat.Topics {
			localRepo := s.Vault.LocalTopicRepoPath(t.BlindRepoID)
			peers, _ := topic.ListPeerDevices(localRepo)
			out = append(out, map[string]any{
				"slug":         t.Slug,
				"description":  t.Description,
				"created_by":   t.CreatedBy,
				"created_at":   t.CreatedAt,
				"sync_trigger": s.Cfg.TriggerForTopic(t.Slug),
				"devices":      peers,
			})
		}
		return prettyJSON(map[string]any{"this_device": s.Cfg.DeviceID, "topics": out}), false

	case "peer_radar":
		topicSlug, err := strictStrArg(args, "topic")
		if err != nil {
			return err.Error(), true
		}
		doFetch, err := strictBoolArg(args, "fetch", true)
		if err != nil {
			return err.Error(), true
		}
		_, cat, err := s.Vault.LoadVault()
		if err != nil {
			return "error loading vault: " + err.Error(), true
		}
		var all []topic.PeerRadarItem
		var warnings []string
		for _, t := range cat.Topics {
			if topicSlug != "" && t.Slug != topicSlug {
				continue
			}
			repoPath := s.Vault.LocalTopicRepoPath(t.BlindRepoID)
			if doFetch {
				if _, _, rp, perr := s.Vault.PullTopic(t.Slug); perr == nil {
					repoPath = rp
				} else {
					warnings = append(warnings, fmt.Sprintf("topic %q fetch/verify failed (%v); showing cached local state", t.Slug, perr))
				}
			}
			items, err := topic.PeerRadar(t.Slug, repoPath, s.Cfg.DeviceID)
			if err == nil {
				all = append(all, items...)
			}
		}
		res := map[string]any{
			"this_device": s.Cfg.DeviceID,
			"radar_hint":  topic.FormatRadarHint(all),
			"peers":       all,
		}
		if len(warnings) > 0 {
			res["warnings"] = warnings
		}
		return prettyJSON(res), false

	case "attach_peer_delta":
		topicSlug, err := strictStrArg(args, "topic")
		if err != nil {
			return err.Error(), true
		}
		peerID, err := strictStrArg(args, "peer_device")
		if err != nil {
			return err.Error(), true
		}
		if topicSlug == "" || peerID == "" {
			return "topic and peer_device are required", true
		}
		doFetch, err := strictBoolArg(args, "fetch", true)
		if err != nil {
			return err.Error(), true
		}
		advance, err := strictBoolArg(args, "advance_watermark", true)
		if err != nil {
			return err.Error(), true
		}
		full, err := strictBoolArg(args, "full_replay", false)
		if err != nil {
			return err.Error(), true
		}
		modeStr, err := strictStrArg(args, "mode")
		if err != nil {
			return err.Error(), true
		}
		mode := device.ContinueMode(modeStr)

		var att *topic.DeltaAttachment
		_, repoPath, txErr := s.Vault.RunTopicTransaction(topicSlug, doFetch, false, func(_ *vault.TopicEntry, rp string) error {
			var aerr error
			att, aerr = topic.AttachPeerDelta(
				topicSlug,
				rp,
				s.currentManifest(),
				peerID,
				mode,
				s.Cfg.SharedResourcesForTopic(topicSlug),
				advance,
				full,
			)
			return aerr
		})
		if txErr != nil {
			return "attach_peer_delta failed: " + txErr.Error(), true
		}
		// Refresh local decrypted search index transactionally
		if idx, err := index.Open(s.Cfg.StateDir); err == nil {
			_, _ = topic.ReindexTopic(topicSlug, repoPath, idx)
		}
		return att.RenderedMarkdown, false

	case "read_peer_turn":
		topicSlug, err := strictStrArg(args, "topic")
		if err != nil {
			return err.Error(), true
		}
		peerID, err := strictStrArg(args, "peer_device")
		if err != nil {
			return err.Error(), true
		}
		turnID, err := strictStrArg(args, "turn_id")
		if err != nil {
			return err.Error(), true
		}
		window, err := strictIntArg(args, "window", 1)
		if err != nil {
			return err.Error(), true
		}
		if window < 0 || window > 50 {
			return "window must be between 0 and 50", true
		}
		if topicSlug == "" || peerID == "" || turnID == "" {
			return "topic, peer_device, and turn_id are required", true
		}
		_, cat, err := s.Vault.LoadVault()
		if err != nil {
			return "load vault failed: " + err.Error(), true
		}
		entry, ok := cat.Topics[topicSlug]
		if !ok {
			return fmt.Sprintf("topic %q not found", topicSlug), true
		}
		turns, err := topic.ReadPeerTurn(s.Vault.LocalTopicRepoPath(entry.BlindRepoID), peerID, turnID, window)
		if err != nil {
			return "read_peer_turn failed: " + err.Error(), true
		}
		return prettyJSON(turns), false

	case "search_peers":
		query, err := strictStrArg(args, "query")
		if err != nil {
			return err.Error(), true
		}
		if query == "" {
			return "query is required", true
		}
		topicFilter, err := strictStrArg(args, "topic")
		if err != nil {
			return err.Error(), true
		}
		devFilter, err := strictStrArg(args, "device")
		if err != nil {
			return err.Error(), true
		}
		limit, err := strictIntArg(args, "limit", 8)
		if err != nil {
			return err.Error(), true
		}
		idx, err := index.Open(s.Cfg.StateDir)
		if err != nil {
			return "open local index failed: " + err.Error(), true
		}
		hits := idx.Search(query, topicFilter, devFilter, limit)
		return prettyJSON(hits), false

	case "get_env_diff":
		topicSlug, err := strictStrArg(args, "topic")
		if err != nil {
			return err.Error(), true
		}
		peerID, err := strictStrArg(args, "peer_device")
		if err != nil {
			return err.Error(), true
		}
		if topicSlug == "" || peerID == "" {
			return "topic and peer_device are required", true
		}
		modeStr, err := strictStrArg(args, "mode")
		if err != nil {
			return err.Error(), true
		}
		_, cat, err := s.Vault.LoadVault()
		if err != nil {
			return "load vault failed: " + err.Error(), true
		}
		entry, ok := cat.Topics[topicSlug]
		if !ok {
			return fmt.Sprintf("topic %q not found", topicSlug), true
		}
		att, err := topic.AttachPeerDelta(
			topicSlug,
			s.Vault.LocalTopicRepoPath(entry.BlindRepoID),
			s.currentManifest(),
			peerID,
			device.ContinueMode(modeStr),
			s.Cfg.SharedResourcesForTopic(topicSlug),
			false,
			false,
		)
		if err != nil {
			return "get_env_diff failed: " + err.Error(), true
		}
		return prettyJSON(att.EnvDiff), false

	case "discover_local_sessions":
		agentStr, err := strictStrArg(args, "agent")
		if err != nil {
			return err.Error(), true
		}
		agentFilter := strings.ToLower(agentStr)
		limit, err := strictIntArg(args, "limit", 10)
		if err != nil {
			return err.Error(), true
		}
		var all []ir.DiscoveredSession
		if agentFilter == "" || agentFilter == "all" || agentFilter == "claude" {
			if cs, err := adapters.DiscoverClaudeSessions("", limit); err == nil {
				all = append(all, cs...)
			}
		}
		if agentFilter == "" || agentFilter == "all" || agentFilter == "codex" {
			if xs, err := adapters.DiscoverCodexSessions("", limit); err == nil {
				all = append(all, xs...)
			}
		}
		if agentFilter == "" || agentFilter == "all" || agentFilter == "antigravity" || agentFilter == "agy" {
			if as, err := adapters.DiscoverAntigravitySessions("", limit); err == nil {
				all = append(all, as...)
			}
		}
		return prettyJSON(all), false

	default:
		return "unknown tool: " + name, true
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_topics",
			"description": "List all encrypted SessionForge topics in the vault, along with device branches and sync trigger modes.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "peer_radar",
			"description": "Zero-noise L0 radar: check how many unread milestones other devices (e.g. ubuntu-wp, win-laptop) have pushed since this device's last watermark.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"topic": map[string]any{"type": "string", "description": "Optional topic slug filter"},
					"fetch": map[string]any{"type": "boolean", "description": "Fetch latest encrypted bundles from vault before checking (default true)"},
				},
			},
		},
		{
			"name":        "attach_peer_delta",
			"description": "Attach unseen L1 progress from another device branch together with an Environment Provenance & Anti-Hallucination Banner so you never confuse foreign OS paths/GPUs with the current machine.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"topic":             map[string]any{"type": "string"},
					"peer_device":       map[string]any{"type": "string", "description": "Peer device ID, e.g. ubuntu-wp or win-laptop"},
					"mode":              map[string]any{"type": "string", "enum": []string{"mode_a_logical", "mode_b_local_reground", "mode_c_remote_bridge"}},
					"fetch":             map[string]any{"type": "boolean"},
					"advance_watermark": map[string]any{"type": "boolean"},
					"full_replay":       map[string]any{"type": "boolean", "description": "Include all checkpoints from peer instead of only unseen delta"},
				},
				"required": []string{"topic", "peer_device"},
			},
		},
		{
			"name":        "read_peer_turn",
			"description": "Lazy L2 drill-down: read exact redacted turn details (plus surrounding window) from a peer device branch by turn_id.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"topic":       map[string]any{"type": "string"},
					"peer_device": map[string]any{"type": "string"},
					"turn_id":     map[string]any{"type": "string"},
					"window":      map[string]any{"type": "integer", "description": "Number of surrounding turns to include on each side (default 1)"},
				},
				"required": []string{"topic", "peer_device", "turn_id"},
			},
		},
		{
			"name":        "search_peers",
			"description": "Search locally decrypted Chinese+English BM25 index across all synced topics and peer devices (zero server exposure).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":  map[string]any{"type": "string"},
					"topic":  map[string]any{"type": "string"},
					"device": map[string]any{"type": "string"},
					"limit":  map[string]any{"type": "integer"},
				},
				"required": []string{"query"},
			},
		},
		{
			"name":        "get_env_diff",
			"description": "Compare current host capabilities (OS, GPU, tools, Tailscale reachability) against a peer device manifest.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"topic":       map[string]any{"type": "string"},
					"peer_device": map[string]any{"type": "string"},
					"mode":        map[string]any{"type": "string"},
				},
				"required": []string{"topic", "peer_device"},
			},
		},
		{
			"name":        "discover_local_sessions",
			"description": "Discover recent local Claude Code, Codex CLI, and Antigravity sessions on this device for ingestion.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"agent": map[string]any{"type": "string", "enum": []string{"all", "claude", "codex", "antigravity"}},
					"limit": map[string]any{"type": "integer"},
				},
			},
		},
	}
}

func prettyJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func strictStrArg(m map[string]any, key string) (string, error) {
	v, exists := m[key]
	if !exists || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("argument %q must be a string", key)
	}
	return strings.TrimSpace(s), nil
}

func strictBoolArg(m map[string]any, key string, def bool) (bool, error) {
	v, exists := m[key]
	if !exists || v == nil {
		return def, nil
	}
	b, ok := v.(bool)
	if !ok {
		return def, fmt.Errorf("argument %q must be a boolean", key)
	}
	return b, nil
}

func strictIntArg(m map[string]any, key string, def int) (int, error) {
	v, exists := m[key]
	if !exists || v == nil {
		return def, nil
	}
	f, ok := v.(float64)
	if !ok || math.Trunc(f) != f || math.IsInf(f, 0) || math.IsNaN(f) || f < math.MinInt32 || f > math.MaxInt32 {
		return def, fmt.Errorf("argument %q must be an integer", key)
	}
	return int(f), nil
}
