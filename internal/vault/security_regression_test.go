package vault

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
)

func TestCodexAuditSecurityRegressions(t *testing.T) {
	tmp := t.TempDir()
	remoteDir := filepath.Join(tmp, "remote")
	ubuntuID, _ := sfcrypto.GenerateDeviceIdentity("ubuntu-wp")
	winID, _ := sfcrypto.GenerateDeviceIdentity("win-laptop")
	evilID, _ := sfcrypto.GenerateDeviceIdentity("evil-attacker")

	ubuntu := NewClient(remoteDir, filepath.Join(tmp, "u-state"), ubuntuID)
	win := NewClient(remoteDir, filepath.Join(tmp, "w-state"), winID)

	vaultID, _, err := ubuntu.InitVault()
	if err != nil {
		t.Fatal(err)
	}
	// #14: Re-initializing an already-paired remote must be refused!
	if _, _, err := ubuntu.InitVault(); err == nil {
		t.Fatal("expected InitVault on already-paired remote to fail")
	}

	if _, err := ubuntu.CreateTopic("sec-test", "security"); err != nil {
		t.Fatal(err)
	}
	if err := ubuntu.EnrollDevice(winID.PublicRecord("2026-12-02T13:00:00Z")); err != nil {
		t.Fatal(err)
	}
	// #12: Duplicate enroll with same DeviceID + different pubkey must fail!
	fakeWin := evilID.PublicRecord("2026-12-02T13:01:00Z")
	fakeWin.DeviceID = "win-laptop"
	if err := ubuntu.EnrollDevice(fakeWin); err == nil {
		t.Fatal("expected duplicate enroll with mismatched pubkey to fail")
	}

	// Windows pins vault on first contact
	if _, _, err := win.LoadVault(); err != nil {
		t.Fatalf("win initial LoadVault: %v", err)
	}

	// #1: Attack simulation — evil attacker knows ubuntu+win age pubkeys + vaultID,
	// crafts a forged vault-keyset.age inserting evilID as signer and pushes counter=99!
	evil := NewClient(remoteDir, filepath.Join(tmp, "e-state"), evilID)
	evilMirror := evil.mirrorPath(CatalogBlindID)
	if _, err := runGit("", "clone", "--branch", "main", ubuntu.remoteRepoURL(CatalogBlindID), evilMirror); err != nil {
		t.Fatal(err)
	}
	catKey, _ := sfcrypto.RandomBytes(sfcrypto.KeySize)
	vKey, _ := sfcrypto.RandomBytes(sfcrypto.KeySize)
	forgedVK := &sfcrypto.VaultKeyset{
		Version:       1,
		VaultID:       vaultID,
		VaultKeyB64:   encodeB64(vKey),
		CatalogKeyB64: encodeB64(catKey),
		KeyEpoch:      99,
		EnrolledDevices: map[string]sfcrypto.DevicePublicRecord{
			"ubuntu-wp":     ubuntuID.PublicRecord("2026-12-02T13:00:00Z"),
			"win-laptop":    winID.PublicRecord("2026-12-02T13:00:00Z"),
			"evil-attacker": evilID.PublicRecord("2026-12-02T13:00:00Z"),
		},
	}
	forgedCat := &Catalog{Format: FormatVersion, VaultID: vaultID, Counter: 99, SeqFloor: 1, Topics: map[string]TopicEntry{}}
	if err := evil.writeCatalogOnMirror(forgedVK, forgedCat, false); err != nil {
		t.Fatalf("attacker push forged catalog: %v", err)
	}

	// Pinned Windows MUST reject self-signed membership forgery!
	if _, _, err := win.LoadVault(); err == nil || !strings.Contains(err.Error(), "pinned trusted signers") {
		t.Fatalf("expected pinned trust root to reject self-signed catalog forgery, got: %v", err)
	}
}

func TestSymlinkOnUntrustedRemoteRejected(t *testing.T) {
	tmp := t.TempDir()
	remoteDir := filepath.Join(tmp, "remote")
	ubuntuID, _ := sfcrypto.GenerateDeviceIdentity("ubuntu-wp")
	ubuntu := NewClient(remoteDir, filepath.Join(tmp, "u-state"), ubuntuID)

	if _, _, err := ubuntu.InitVault(); err != nil {
		t.Fatal(err)
	}
	// Plant a symlink inside remote _catalog.git tree directly using git hash-object + mktree + commit-tree!
	bare := filepath.Join(remoteDir, "_catalog.git")
	blobSHA, err := runGit(bare, "hash-object", "-w", "--stdin")
	if err != nil {
		t.Fatal(err)
	}
	treeIn := "120000 blob " + strings.TrimSpace(blobSHA) + "\tevil-link\n"
	cmd := execGitWithStdin(bare, treeIn, "mktree")
	if cmd == "" {
		t.Fatal("failed to craft symlink tree")
	}
	parentSHA, _ := resolveRef(bare, "refs/heads/main")
	commitSHA, err := runGit(bare, "commit-tree", cmd, "-p", parentSHA, "-m", "plant symlink")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runGit(bare, "update-ref", "refs/heads/main", strings.TrimSpace(commitSHA)); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ubuntu.LoadVault(); err == nil || !strings.Contains(err.Error(), "disallowed entry mode 120000") {
		t.Fatalf("expected remote symlink attack to be blocked, got: %v", err)
	}
}

func execGitWithStdin(dir, stdinStr string, args ...string) string {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(stdinStr)
	b, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func TestOfflineDeviceTrustChainCatchUpAndDivergentPushRejected(t *testing.T) {
	tmp := t.TempDir()
	remoteDir := filepath.Join(tmp, "remote")
	devAID, _ := sfcrypto.GenerateDeviceIdentity("dev-a")
	devBID, _ := sfcrypto.GenerateDeviceIdentity("dev-b")
	devCID, _ := sfcrypto.GenerateDeviceIdentity("dev-c")

	devA := NewClient(remoteDir, filepath.Join(tmp, "a-state"), devAID)
	devB := NewClient(remoteDir, filepath.Join(tmp, "b-state"), devBID)
	devC := NewClient(remoteDir, filepath.Join(tmp, "c-state"), devCID)

	if _, _, err := devA.InitVault(); err != nil {
		t.Fatal(err)
	}
	if err := devA.EnrollDevice(devBID.PublicRecord("2026-12-02T13:00:00Z")); err != nil {
		t.Fatal(err)
	}
	// devB pins trust root = {devA, devB}, then goes offline.
	if _, _, err := devB.LoadVault(); err != nil {
		t.Fatal(err)
	}
	// While devB is offline: devA enrolls devC, then devC creates a new topic (signing HEAD catalog with devC's key!).
	if err := devA.EnrollDevice(devCID.PublicRecord("2026-12-02T13:01:00Z")); err != nil {
		t.Fatal(err)
	}
	if _, err := devC.CreateTopic("from-c", "created by newly enrolled dev-c"); err != nil {
		t.Fatalf("devC CreateTopic: %v", err)
	}
	// M3: devB comes back online and MUST catch up cleanly via verified first-parent membership chain!
	_, cat, err := devB.LoadVault()
	if err != nil {
		t.Fatalf("offline devB failed to verify valid membership trust chain: %v", err)
	}
	if _, ok := cat.Topics["from-c"]; !ok {
		t.Fatal("devB did not see topic created by devC")
	}

	// H2: Simulate divergent local branch on devA vs newer remote on same branch -> PushTopic & CompactTopic must refuse!
	entry := cat.Topics["from-c"]
	if _, _, _, err := devA.PullTopic("from-c"); err != nil {
		t.Fatal(err)
	}
	repoA := devA.LocalTopicRepoPath(entry.BlindRepoID)
	commitFileOnBranch(t, repoA, "devices/dev-a", "a.txt", "v1")
	if _, err := devA.PushTopic("from-c"); err != nil {
		t.Fatal(err)
	}
	// Reset local devices/dev-a to an unrelated orphan commit (true divergence!)
	if _, err := runGit(repoA, "checkout", "--orphan", "tmp-diverge"); err != nil {
		t.Fatal(err)
	}
	_, _ = runGit(repoA, "rm", "-rf", "--ignore-unmatch", ".")
	commitFileOnBranch(t, repoA, "tmp-diverge", "b.txt", "divergent")
	if _, err := runGit(repoA, "branch", "-M", "tmp-diverge", "devices/dev-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := devA.PushTopic("from-c"); err == nil || !strings.Contains(err.Error(), "non-fast-forward") {
		t.Fatalf("expected divergent local push to be rejected, got: %v", err)
	}
	if err := devA.CompactTopic("from-c"); err == nil || !strings.Contains(err.Error(), "diverges") {
		t.Fatalf("expected divergent compact to be rejected, got: %v", err)
	}
}
