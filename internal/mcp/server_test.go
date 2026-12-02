package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lhzero/sessionforge/internal/adapters"
	"github.com/Lhzero/sessionforge/internal/config"
	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
	"github.com/Lhzero/sessionforge/internal/device"
	"github.com/Lhzero/sessionforge/internal/ir"
	"github.com/Lhzero/sessionforge/internal/topic"
	"github.com/Lhzero/sessionforge/internal/vault"
)

func TestMCPStdioEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	remote := filepath.Join(tmp, "remote")
	ubuntuID, _ := sfcrypto.GenerateDeviceIdentity("ubuntu-wp")
	winID, _ := sfcrypto.GenerateDeviceIdentity("win-laptop")

	uVault := vault.NewClient(remote, filepath.Join(tmp, "u-state"), ubuntuID)
	wState := filepath.Join(tmp, "w-state")
	wVault := vault.NewClient(remote, wState, winID)

	if _, _, err := uVault.InitVault(); err != nil {
		t.Fatal(err)
	}
	if _, err := uVault.CreateTopic("infra-ops", "Server operations"); err != nil {
		t.Fatal(err)
	}
	if err := uVault.EnrollDevice(winID.PublicRecord("2026-12-02T13:00:00Z")); err != nil {
		t.Fatal(err)
	}

	_, _, uRepo, err := uVault.PullTopic("infra-ops")
	if err != nil {
		t.Fatal(err)
	}
	uMan := &device.Manifest{DeviceID: "ubuntu-wp", OS: "linux", Arch: "amd64", Shell: "bash", HomeDir: "/home/alice"}
	if _, err := topic.CommitIngest(context.Background(), uRepo, uMan, "/tmp/s.jsonl", &adapters.IngestResult{
		Agent: ir.AgentAntigravity, NativeThreadRef: "agy-conv-1", SourceTitle: "Vault 节点配置",
		NextOffset: 100, NextSeq: 1,
		Turns: []ir.Turn{{
			TurnID: "ubuntu-wp:agy:agy-conv:00001", Seq: 1, Timestamp: "2026-12-02T05:00:00Z",
			Origin: ir.OriginMeta{DeviceID: "ubuntu-wp", OS: "linux", Agent: ir.AgentAntigravity, NativeThreadRef: "agy-conv-1"},
			Role: "assistant", Text: "已配置好 vault-host 防火墙与 Telemetry 监控。",
		}},
	}, ir.SummarizeConfig{}); err != nil {
		t.Fatal(err)
	}
	if _, err := uVault.PushTopic("infra-ops"); err != nil {
		t.Fatal(err)
	}

	srv := &Server{
		Cfg:      &config.Config{DeviceID: "win-laptop", RemoteBase: remote, StateDir: wState},
		Vault:    wVault,
		Manifest: &device.Manifest{DeviceID: "win-laptop", OS: "windows", Arch: "amd64", Shell: "powershell", HomeDir: `C:\Users\alice`},
	}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"peer_radar","arguments":{"topic":"infra-ops","fetch":true}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"attach_peer_delta","arguments":{"topic":"infra-ops","peer_device":"ubuntu-wp"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"search_peers","arguments":{"query":"Telemetry"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}
	for i, l := range lines {
		var resp map[string]any
		if err := json.Unmarshal([]byte(l), &resp); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i+1, err)
		}
		if resp["error"] != nil {
			t.Fatalf("line %d returned error: %v", i+1, resp["error"])
		}
	}
	if !strings.Contains(lines[3], "NEVER assume your local filesystem matches the origin host") {
		t.Fatalf("attach_peer_delta response missing anti-hallucination banner: %s", lines[3])
	}
	if !strings.Contains(lines[4], "Telemetry") {
		t.Fatalf("search_peers response missing Telemetry hit: %s", lines[4])
	}

	// M7: Protocol edge cases — parse error emits id:null, notifications produce no reply, wrong arg type fails cleanly.
	parseResp := srv.HandleRaw([]byte(`{not valid json`))
	if parseResp == nil || parseResp.Error == nil || string(parseResp.ID) != "null" {
		t.Fatalf("expected parse error with id:null, got %+v", parseResp)
	}
	if notifResp := srv.HandleRaw([]byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"attach_peer_delta","arguments":{"topic":"infra-ops","peer_device":"ubuntu-wp"}}}`)); notifResp != nil {
		t.Fatalf("notification without id must not emit reply or execute: got %+v", notifResp)
	}
	badTypeResp := srv.HandleRaw([]byte(`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"attach_peer_delta","arguments":{"topic":"infra-ops","peer_device":"ubuntu-wp","advance_watermark":"false"}}}`))
	if badTypeResp == nil {
		t.Fatal("expected response for bad arg type")
	}
	resMap, _ := badTypeResp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); !isErr {
		t.Fatalf("expected wrong-typed boolean argument to return tool error, got %+v", badTypeResp)
	}
}
