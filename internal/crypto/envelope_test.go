package crypto

import (
	"bytes"
	"testing"
)

func TestEnvelopeEncryptDecryptAndAAD(t *testing.T) {
	key, err := RandomBytes(KeySize)
	if err != nil {
		t.Fatal(err)
	}
	aad1 := BuildAAD("vault1", "r_abc", "bundle", "1", "1")
	aad2 := BuildAAD("vault1", "r_xyz", "bundle", "1", "1")
	plain := []byte("sensitive session delta from ubuntu-wp")

	sealed, err := SealBytes(key, plain, aad1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("plaintext leaked into ciphertext")
	}
	got, err := OpenBytes(key, sealed, aad1)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("roundtrip mismatch")
	}
	// Cross-repo transplant attack must fail AAD check!
	if _, err := OpenBytes(key, sealed, aad2); err == nil {
		t.Fatal("expected AAD mismatch to fail")
	}
	// Single-bit tamper must fail Poly1305 authentication!
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := OpenBytes(key, tampered, aad1); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}
}

func TestPassphraseArgon2idRoundTrip(t *testing.T) {
	aad := BuildAAD("keystore", "ubuntu-wp")
	secret := []byte(`{"age_secret_key":"AGE-SECRET-KEY-1TEST"}`)
	sealed, err := SealWithPassphrase("strong-pass-123!", secret, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenWithPassphrase("strong-pass-123!", sealed, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("passphrase roundtrip mismatch")
	}
	if _, err := OpenWithPassphrase("wrong-pass", sealed, aad); err == nil {
		t.Fatal("wrong passphrase should fail")
	}
}

func TestAgeMultiRecipientAndBlindID(t *testing.T) {
	devA, err := GenerateDeviceIdentity("ubuntu-wp")
	if err != nil {
		t.Fatal(err)
	}
	devB, err := GenerateDeviceIdentity("win-laptop")
	if err != nil {
		t.Fatal(err)
	}
	devC, err := GenerateDeviceIdentity("stranger")
	if err != nil {
		t.Fatal(err)
	}
	recSec, recPub, err := GenerateRecoveryIdentity()
	if err != nil {
		t.Fatal(err)
	}

	ct, err := EncryptAge([]byte("vault-master-key"), []string{devA.AgePublicKey, devB.AgePublicKey, recPub})
	if err != nil {
		t.Fatal(err)
	}
	for name, sk := range map[string]string{"devA": devA.AgeSecretKey, "devB": devB.AgeSecretKey, "recovery": recSec} {
		pt, err := DecryptAge(ct, sk)
		if err != nil || string(pt) != "vault-master-key" {
			t.Fatalf("%s failed to decrypt: %v", name, err)
		}
	}
	if _, err := DecryptAge(ct, devC.AgeSecretKey); err == nil {
		t.Fatal("unenrolled device should not decrypt")
	}

	vaultKey, _ := RandomBytes(KeySize)
	id1, err := BlindRepoID(vaultKey, "rl-recovery")
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := BlindRepoID(vaultKey, "rl-recovery")
	id3, _ := BlindRepoID(vaultKey, "vps-ops")
	if id1 != id2 || id1 == id3 {
		t.Fatalf("blind ID deterministic/uniqueness failed: %s %s %s", id1, id2, id3)
	}

	// Signature verification test
	privA, err := devA.ParseSignPrivate()
	if err != nil {
		t.Fatal(err)
	}
	sig := SignPayload(privA, "test-domain", []byte("payload"))
	if err := VerifyPayload(devA.SignPublicB64, "test-domain", []byte("payload"), sig); err != nil {
		t.Fatalf("verify valid sig failed: %v", err)
	}
	if err := VerifyPayload(devB.SignPublicB64, "test-domain", []byte("payload"), sig); err == nil {
		t.Fatal("wrong signer pubkey should fail")
	}
}
