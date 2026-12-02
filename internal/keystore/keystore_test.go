package keystore

import (
	"testing"

	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
)

func TestEncryptedFileKeystoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir)
	id, err := sfcrypto.GenerateDeviceIdentity("ubuntu-wp")
	if err != nil {
		t.Fatal(err)
	}
	backend, err := st.Save(id, "test-passphrase-999")
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if backend != BackendEncryptedFile {
		t.Fatalf("expected encrypted-file backend, got %s", backend)
	}

	devID, agePub, signPub, err := st.LoadPublic()
	if err != nil {
		t.Fatalf("LoadPublic: %v", err)
	}
	if devID != "ubuntu-wp" || agePub != id.AgePublicKey || signPub != id.SignPublicB64 {
		t.Fatal("public metadata mismatch")
	}

	if _, _, err := st.Load("wrong-passphrase"); err == nil {
		t.Fatal("wrong passphrase should fail")
	}
	got, _, err := st.Load("test-passphrase-999")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.AgeSecretKey != id.AgeSecretKey || got.SignPrivateB64 != id.SignPrivateB64 {
		t.Fatal("loaded secret identity mismatch")
	}
}
