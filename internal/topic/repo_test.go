package topic

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lhzero/sessionforge/internal/adapters"
	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
	"github.com/Lhzero/sessionforge/internal/device"
	"github.com/Lhzero/sessionforge/internal/index"
	"github.com/Lhzero/sessionforge/internal/ir"
	"github.com/Lhzero/sessionforge/internal/vault"
)

func TestDeviceIsolatedBranchingDeltaAttachAndSearch(t *testing.T) {
	tmp := t.TempDir()
	remoteDir := filepath.Join(tmp, "vault-host-blind")
	ubuntuID, _ := sfcrypto.GenerateDeviceIdentity("ubuntu-wp")
	winID, _ := sfcrypto.GenerateDeviceIdentity("win-laptop")

	ubuntuVault := vault.NewClient(remoteDir, filepath.Join(tmp, "ubuntu-state"), ubuntuID)
	winVault := vault.NewClient(remoteDir, filepath.Join(tmp, "win-state"), winID)

	if _, _, err := ubuntuVault.InitVault(); err != nil {
		t.Fatal(err)
	}
	if _, err := ubuntuVault.CreateTopic("demo-project", "Demo cross-device project"); err != nil {
		t.Fatal(err)
	}
	if err := ubuntuVault.EnrollDevice(winID.PublicRecord("2026-12-02T13:00:00Z")); err != nil {
		t.Fatal(err)
	}

	ubuntuManifest := &device.Manifest{
		DeviceID: "ubuntu-wp",
		Hostname: "wp",
		OS:       "linux",
		Arch:     "amd64",
		Shell:    "bash",
		HomeDir:  "/home/alice",
		GPUs:     []string{"RTX 4090, 24564 MiB"},
		Tools:    []string{"git", "ssh", "claude", "codex", "docker", "nvidia-smi"},
		SSHHosts: []string{"backup-host", "vault-host"},
		Tendency: "Linux GPU主力开发机：跑实验、仿真与运维",
	}
	winManifest := &device.Manifest{
		DeviceID: "win-laptop",
		Hostname: "laptop-t9cc2a29",
		OS:       "windows",
		Arch:     "amd64",
		Shell:    "powershell",
		HomeDir:  `C:\Users\alice`,
		Tools:    []string{"git", "ssh", "claude", "codex"},
		SSHHosts: []string{"backup-host", "vault-host"},
		Tendency: "Windows笔记本：外出写PPT、审论文、轻量复现",
	}

	// 1. Ubuntu ingests a Claude session checkpoint & pushes encrypted bundle
	_, _, ubuntuRepo, err := ubuntuVault.PullTopic("demo-project")
	if err != nil {
		t.Fatal(err)
	}
	ing1 := &adapters.IngestResult{
		Agent:           ir.AgentClaude,
		NativeThreadRef: "sess-ubuntu-01",
		SourceTitle:     "引擎压测复现",
		NextOffset:      500,
		NextSeq:         2,
		Turns: []ir.Turn{
			{
				TurnID:    "ubuntu-wp:claude:sess-ubu:00001",
				Seq:       1,
				Timestamp: "2026-12-02T01:00:00Z",
				Origin:    ir.OriginMeta{DeviceID: "ubuntu-wp", OS: "linux", Agent: ir.AgentClaude, NativeThreadRef: "sess-ubuntu-01"},
				Role:      "user",
				Text:      "检查核心引擎压测复现结果",
			},
			{
				TurnID:       "ubuntu-wp:claude:sess-ubu:00002",
				Seq:          2,
				Timestamp:    "2026-12-02T01:02:00Z",
				Origin:       ir.OriginMeta{DeviceID: "ubuntu-wp", OS: "linux", Agent: ir.AgentClaude, NativeThreadRef: "sess-ubuntu-01"},
				Role:         "assistant",
				Text:         "核心引擎压测复现通过，吞吐从 80k/s 提升到 92k/s，基准报告已归档。",
				FilesTouched: []string{"/home/alice/project/engine.cpp"},
			},
		},
	}
	if _, err := CommitIngest(context.Background(), ubuntuRepo, ubuntuManifest, "/home/alice/.claude/s1.jsonl", ing1, ir.SummarizeConfig{}); err != nil {
		t.Fatalf("ubuntu CommitIngest: %v", err)
	}
	if _, err := ubuntuVault.PushTopic("demo-project"); err != nil {
		t.Fatalf("ubuntu PushTopic: %v", err)
	}

	// 2. Windows pulls & checks L0 PeerRadar -> must detect 1 unread milestone from ubuntu-wp!
	_, _, winRepo, err := winVault.PullTopic("demo-project")
	if err != nil {
		t.Fatal(err)
	}
	radar, err := PeerRadar("demo-project", winRepo, "win-laptop")
	if err != nil || len(radar) != 1 || radar[0].AheadCheckpoints != 1 {
		t.Fatalf("unexpected radar on Windows: %+v err=%v", radar, err)
	}

	// 3. Windows attaches delta from ubuntu-wp -> must contain Environment Provenance Guardrails (Windows vs Linux/GPU) & L1 summary!
	att, err := AttachPeerDelta("demo-project", winRepo, winManifest, "ubuntu-wp", "", []string{"github.com/example/demo-project"}, true, false)
	if err != nil {
		t.Fatalf("AttachPeerDelta: %v", err)
	}
	if att.EnvDiff.SameOS || att.EnvDiff.RecommendedMode != device.ModeLogical {
		t.Fatalf("expected cross-OS ModeLogical, got %+v", att.EnvDiff)
	}
	for _, want := range []string{
		"Current Host (YOU ARE HERE)**: `win-laptop`",
		"Imported Context Origin**: `ubuntu-wp`",
		"NEVER assume your local filesystem matches the origin host",
		"92k/s",
		"backup-host",
	} {
		if !strings.Contains(att.RenderedMarkdown, want) {
			t.Fatalf("delta markdown missing %q:\n%s", want, att.RenderedMarkdown)
		}
	}

	// 4. After advancing watermark, PeerRadar on Windows must now show 0 unread!
	radarAfter, err := PeerRadar("demo-project", winRepo, "win-laptop")
	if err != nil || radarAfter[0].AheadCheckpoints != 0 {
		t.Fatalf("expected 0 unread after watermark advance, got %+v", radarAfter)
	}

	// 5. Lazy L2 drill-down: Windows reads exact raw turn from ubuntu-wp without touching branches!
	turns, err := ReadPeerTurn(winRepo, "ubuntu-wp", "ubuntu-wp:claude:sess-ubu:00002", 1)
	if err != nil || len(turns) != 2 {
		t.Fatalf("ReadPeerTurn failed: turns=%d err=%v", len(turns), err)
	}
	// M8: Oversized window must clamp cleanly without overflow panic!
	clampedTurns, err := ReadPeerTurn(winRepo, "ubuntu-wp", "ubuntu-wp:claude:sess-ubu:00002", 1<<30)
	if err != nil || len(clampedTurns) != 2 {
		t.Fatalf("ReadPeerTurn oversized window failed: turns=%d err=%v", len(clampedTurns), err)
	}
	// M9: Numeric checkpoint watermark comparison handles > 9999 properly!
	if !checkpointGreater("10000_20261202T000000Z_claude", "9999_20261202T000000Z_claude") {
		t.Fatal("expected checkpoint 10000 to sort after 9999")
	}

	// 6. Local Chinese+English BM25 Search Index on Windows finds Ubuntu's decrypted findings!
	idx, err := index.Open(filepath.Join(tmp, "win-state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReindexTopic("demo-project", winRepo, idx); err != nil {
		t.Fatal(err)
	}
	hits := idx.Search("复现 92k", "demo-project", "ubuntu-wp", 5)
	if len(hits) == 0 {
		t.Fatal("expected local BM25 CJK+number search to hit demo checkpoint/turn")
	}
}
