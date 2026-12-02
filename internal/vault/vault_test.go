package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
	"github.com/Lhzero/sessionforge/internal/pinstore"
)

func TestZeroKnowledgeMultiDeviceVaultLifecycle(t *testing.T) {
	tmp := t.TempDir()
	remoteDir := filepath.Join(tmp, "untrusted-vault-host")
	ubuntuState := filepath.Join(tmp, "ubuntu-state")
	winState := filepath.Join(tmp, "win-state")

	ubuntuID, err := sfcrypto.GenerateDeviceIdentity("ubuntu-wp")
	if err != nil {
		t.Fatal(err)
	}
	winID, err := sfcrypto.GenerateDeviceIdentity("win-laptop")
	if err != nil {
		t.Fatal(err)
	}

	ubuntu := NewClient(remoteDir, ubuntuState, ubuntuID)
	win := NewClient(remoteDir, winState, winID)

	// 1. Ubuntu initializes Vault (receives offline recovery key)
	vaultID, recSecret, err := ubuntu.InitVault()
	if err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	if vaultID == "" || !strings.HasPrefix(recSecret, "AGE-SECRET-KEY-1") {
		t.Fatalf("unexpected vault init result: vaultID=%q", vaultID)
	}

	// 2. Ubuntu creates a topic "demo-project"
	entry, err := ubuntu.CreateTopic("demo-project", "Demo encrypted topic")
	if err != nil {
		t.Fatalf("CreateTopic: %v", err)
	}

	// 3. Ubuntu commits a secret-sounding session checkpoint on devices/ubuntu-wp branch
	ubuntuRepo := ubuntu.LocalTopicRepoPath(entry.BlindRepoID)
	if _, _, _, err := ubuntu.PullTopic("demo-project"); err != nil {
		t.Fatalf("ubuntu initial PullTopic: %v", err)
	}
	commitFileOnBranch(t, ubuntuRepo, "devices/ubuntu-wp", "checkpoints/0001.md", "SECRET_SESSION_CONTENT_BENCHMARK_92K")

	if _, err := ubuntu.PushTopic("demo-project"); err != nil {
		t.Fatalf("ubuntu PushTopic: %v", err)
	}

	// 4. ZERO-KNOWLEDGE AUDIT: Scan EVERY file on the untrusted remote server!
	// Neither the topic name, nor branch name, nor checkpoint content may appear anywhere in plaintext!
	forbidden := []string{"demo-project", "ubuntu-wp", "SECRET_SESSION_CONTENT_BENCHMARK_92K", "checkpoints/0001.md"}
	err = filepath.Walk(remoteDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		for _, bad := range forbidden {
			if strings.Contains(path, bad) {
				t.Fatalf("ZERO-KNOWLEDGE LEAK in remote path %s (contains %q)", path, bad)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, bad := range forbidden {
			if bytes.Contains(data, []byte(bad)) {
				t.Fatalf("ZERO-KNOWLEDGE LEAK in remote file %s (contains %q)", path, bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 5. Before enroll, Windows MUST fail to decrypt the vault!
	if _, _, _, err := win.PullTopic("demo-project"); err == nil {
		t.Fatal("unenrolled Windows device should NOT be able to read vault")
	}

	// 6. Ubuntu enrolls Windows (O(1) keyset rewrap!)
	if err := ubuntu.EnrollDevice(winID.PublicRecord("2026-12-02T13:00:00Z")); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}

	// 7. Windows pulls and reads Ubuntu's branch cleanly!
	_, _, winRepo, err := win.PullTopic("demo-project")
	if err != nil {
		t.Fatalf("win PullTopic after enroll: %v", err)
	}
	gotContent, err := runGit(winRepo, "show", "devices/ubuntu-wp:checkpoints/0001.md")
	if err != nil || strings.TrimSpace(gotContent) != "SECRET_SESSION_CONTENT_BENCHMARK_92K" {
		t.Fatalf("windows failed to read decrypted ubuntu branch: content=%q err=%v", gotContent, err)
	}

	// 8. Windows writes on its OWN isolated branch devices/win-laptop & pushes incrementally!
	commitFileOnBranch(t, winRepo, "devices/win-laptop", "checkpoints/0001_ppt.md", "WINDOWS_PPT_DRAFT_V3")
	if _, err := win.PushTopic("demo-project"); err != nil {
		t.Fatalf("win PushTopic: %v", err)
	}

	// 9. Ubuntu pulls Windows' branch with ZERO conflicts while preserving Ubuntu's own branch!
	if _, _, _, err := ubuntu.PullTopic("demo-project"); err != nil {
		t.Fatalf("ubuntu PullTopic after win push: %v", err)
	}
	pptContent, err := runGit(ubuntuRepo, "show", "devices/win-laptop:checkpoints/0001_ppt.md")
	if err != nil || strings.TrimSpace(pptContent) != "WINDOWS_PPT_DRAFT_V3" {
		t.Fatalf("ubuntu failed to read win branch: %q err=%v", pptContent, err)
	}

	// 10. Simulate Compromised Server ROLLBACK ATTACK: reset bare remote branch back 1 commit!
	remoteTopicBare := filepath.Join(remoteDir, "repos", entry.BlindRepoID+".git")
	if _, err := runGit(remoteTopicBare, "update-ref", "refs/heads/main", "refs/heads/main~1"); err != nil {
		t.Fatalf("simulate rollback: %v", err)
	}
	if _, _, _, err := ubuntu.PullTopic("demo-project"); !errors.Is(err, pinstore.ErrRollback) {
		t.Fatalf("expected rollback attack to be blocked with ErrRollback, got: %v", err)
	}

	// Restore remote HEAD from win mirror so we can test Revoke + Compact + Recovery Key!
	if _, err := runGit(win.mirrorPath(entry.BlindRepoID), "push", "--force", "origin", "HEAD:refs/heads/main"); err != nil {
		t.Fatalf("restore remote head: %v", err)
	}

	// 11. Ubuntu revokes Windows + Compacts (rotates DEK, drops old bundles)
	if err := ubuntu.RevokeDevice("win-laptop", true); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	commitFileOnBranch(t, ubuntuRepo, "devices/ubuntu-wp", "checkpoints/0002_after_revoke.md", "POST_REVOKE_SECRET")
	if _, err := ubuntu.PushTopic("demo-project"); err != nil {
		t.Fatalf("ubuntu PushTopic post-revoke: %v", err)
	}

	// Revoked Windows MUST be unable to decrypt!
	if _, _, _, err := win.PullTopic("demo-project"); err == nil {
		t.Fatal("revoked Windows device must NOT decrypt post-revoke vault")
	}

	// 12. Offline Disaster Recovery: brand-new device with ONLY the offline Recovery Key decrypts everything!
	rescueID, _ := sfcrypto.GenerateDeviceIdentity("rescue-pc")
	rescue := NewClient(remoteDir, filepath.Join(tmp, "rescue-state"), rescueID)
	_, _, rescueRepo, err := rescue.PullTopic("demo-project", recSecret)
	if err != nil {
		t.Fatalf("disaster recovery with recovery key failed: %v", err)
	}
	postRevoke, err := runGit(rescueRepo, "show", "devices/ubuntu-wp:checkpoints/0002_after_revoke.md")
	if err != nil || strings.TrimSpace(postRevoke) != "POST_REVOKE_SECRET" {
		t.Fatalf("recovery content mismatch: %q err=%v", postRevoke, err)
	}
}

func commitFileOnBranch(t *testing.T, repoDir, branch, relPath, content string) {
	t.Helper()
	if _, err := runGit(repoDir, "rev-parse", "--verify", "refs/heads/"+branch); err == nil {
		if _, err := runGit(repoDir, "checkout", branch); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err := runGit(repoDir, "checkout", "--orphan", branch); err != nil {
			t.Fatal(err)
		}
		_, _ = runGit(repoDir, "rm", "-rf", "--ignore-unmatch", ".")
	}
	full := filepath.Join(repoDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runGit(repoDir, "add", relPath); err != nil {
		t.Fatal(err)
	}
	if _, err := runGit(repoDir, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-m", "add "+relPath); err != nil {
		t.Fatal(err)
	}
}
