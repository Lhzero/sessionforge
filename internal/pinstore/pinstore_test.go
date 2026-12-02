package pinstore

import (
	"errors"
	"testing"
)

func TestPinStoreSecurityBattery(t *testing.T) {
	m1 := ManifestView{
		VaultID:     "vault-aaa",
		BlindRepoID: "r_0001",
		Format:      1,
		Counter:     1,
		SeqFloor:    2,
		Bundles:     map[uint64]string{1: "hash_b1"},
	}
	p1, err := ValidateAndAdvance(nil, m1, "digest_m1")
	if err != nil {
		t.Fatalf("first contact failed: %v", err)
	}

	// Same counter + same digest -> idempotent OK
	if _, err := ValidateAndAdvance(p1, m1, "digest_m1"); err != nil {
		t.Fatalf("idempotent read failed: %v", err)
	}

	// Attack 1: Twin fork (same counter, different manifest ciphertext!)
	if _, err := ValidateAndAdvance(p1, m1, "digest_m1_FORKED"); !errors.Is(err, ErrTwinFork) {
		t.Fatalf("expected ErrTwinFork, got %v", err)
	}

	// Normal advance to counter=2, seq=2
	m2 := ManifestView{
		VaultID:     "vault-aaa",
		BlindRepoID: "r_0001",
		Format:      1,
		Counter:     2,
		SeqFloor:    3,
		Bundles:     map[uint64]string{1: "hash_b1", 2: "hash_b2"},
	}
	p2, err := ValidateAndAdvance(p1, m2, "digest_m2")
	if err != nil {
		t.Fatalf("advance m2 failed: %v", err)
	}

	// Attack 2: Rollback to counter=1
	if _, err := ValidateAndAdvance(p2, m1, "digest_m1"); !errors.Is(err, ErrRollback) {
		t.Fatalf("expected ErrRollback, got %v", err)
	}

	// Attack 3: Sequence rebinding (counter advances, but bundle 1 substituted!)
	m3Rebound := ManifestView{
		VaultID:     "vault-aaa",
		BlindRepoID: "r_0001",
		Format:      1,
		Counter:     3,
		SeqFloor:    3,
		Bundles:     map[uint64]string{1: "hash_b1_TAMPERED", 2: "hash_b2"},
	}
	if _, err := ValidateAndAdvance(p2, m3Rebound, "digest_m3"); !errors.Is(err, ErrSequenceRebound) {
		t.Fatalf("expected ErrSequenceRebound, got %v", err)
	}

	// Attack 4: Vault swap
	mSwap := m2
	mSwap.VaultID = "vault-EVIL"
	mSwap.Counter = 5
	if _, err := ValidateAndAdvance(p2, mSwap, "digest_evil"); !errors.Is(err, ErrVaultMismatch) {
		t.Fatalf("expected ErrVaultMismatch, got %v", err)
	}

	// Lost-ACK pending resolution & allocation guard
	p2.Pending[3] = "hash_my_lost_ack"
	nextSeq, err := AllocateNextSeq(p2, 3, m2.Bundles)
	if err != nil {
		t.Fatal(err)
	}
	if nextSeq != 4 {
		t.Fatalf("expected writer to skip pending seq 3 and allocate 4, got %d", nextSeq)
	}
	// If seq 3 actually landed with our ciphertext, ValidateAndAdvance promotes it!
	m3Landed := ManifestView{
		VaultID:     "vault-aaa",
		BlindRepoID: "r_0001",
		Format:      1,
		Counter:     3,
		SeqFloor:    4,
		Bundles:     map[uint64]string{1: "hash_b1", 2: "hash_b2", 3: "hash_my_lost_ack"},
	}
	p3, err := ValidateAndAdvance(p2, m3Landed, "digest_m3_ok")
	if err != nil {
		t.Fatal(err)
	}
	if p3.SequenceMemory[3] != "hash_my_lost_ack" || len(p3.Pending) != 0 {
		t.Fatalf("expected pending seq 3 promoted to SequenceMemory, got mem=%v pending=%v", p3.SequenceMemory, p3.Pending)
	}
}
