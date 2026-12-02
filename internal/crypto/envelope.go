package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	KeySize          = 32
	ArgonTime        = 3
	ArgonMemoryKiB   = 64 * 1024 // 64 MiB
	ArgonThreads     = 4
	ArgonSaltSize    = 16
	CipherMagic      = "SFENC1"
	PassphraseMagic  = "SFPWD1"
	RecoveryKeyLabel = "AGHUB-RECOVERY-KEY"
)

// DeviceIdentity holds the per-device cryptographic key material.
// Private keys MUST remain strictly on the local trusted device.
type DeviceIdentity struct {
	DeviceID       string `json:"device_id"`
	AgeSecretKey   string `json:"age_secret_key"`
	AgePublicKey   string `json:"age_public_key"`
	SignPrivateB64 string `json:"sign_private_b64"`
	SignPublicB64  string `json:"sign_public_b64"`
}

// DevicePublicRecord is the non-secret public record stored inside encrypted keysets.
type DevicePublicRecord struct {
	DeviceID      string `json:"device_id"`
	AgePublicKey  string `json:"age_public_key"`
	SignPublicB64 string `json:"sign_public_b64"`
	EnrolledAt    string `json:"enrolled_at"`
}

// VaultKeyset is wrapped in vault-keyset.age for all enrolled devices + offline recovery key.
// BlindIDKeyB64 stays immutable (so remote blind repo directory IDs remain stable across revocations),
// while CatalogKeyB64 is independently rotated on every device revocation so revoked devices cannot read future catalog updates.
type VaultKeyset struct {
	Version         int                           `json:"version"`
	VaultID         string                        `json:"vault_id"`
	VaultKeyB64     string                        `json:"vault_key_b64"`
	CatalogKeyB64   string                        `json:"catalog_key_b64,omitempty"`
	RecoveryAgePub  string                        `json:"recovery_age_pub"`
	KeyEpoch        uint64                        `json:"key_epoch"`
	EnrolledDevices map[string]DevicePublicRecord `json:"enrolled_devices"`
}

// RepoKeyset is wrapped in per-repo keyset.age; supports fast O(1) enroll and epoch-based DEK rotation on revoke.
type RepoKeyset struct {
	Version      int               `json:"version"`
	VaultID      string            `json:"vault_id"`
	BlindRepoID  string            `json:"blind_repo_id"`
	CatalogEpoch uint64            `json:"catalog_epoch,omitempty"`
	ActiveEpoch  uint64            `json:"active_epoch"`
	DEKs         map[uint64]string `json:"deks"` // epoch -> base64(32-byte key)
}

// GenerateDeviceIdentity creates a fresh per-device X25519 (age) + Ed25519 keypair.
func GenerateDeviceIdentity(deviceID string) (*DeviceIdentity, error) {
	if strings.TrimSpace(deviceID) == "" {
		return nil, errors.New("device_id must not be empty")
	}
	ageID, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, fmt.Errorf("generate age identity: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return &DeviceIdentity{
		DeviceID:       deviceID,
		AgeSecretKey:   ageID.String(),
		AgePublicKey:   ageID.Recipient().String(),
		SignPrivateB64: base64.StdEncoding.EncodeToString(priv),
		SignPublicB64:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// GenerateRecoveryIdentity creates an offline disaster-recovery age X25519 identity.
func GenerateRecoveryIdentity() (secret string, pub string, err error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", "", fmt.Errorf("generate recovery identity: %w", err)
	}
	return id.String(), id.Recipient().String(), nil
}

// ParseAgeIdentity parses a stored age secret key string.
func (d *DeviceIdentity) ParseAgeIdentity() (*age.X25519Identity, error) {
	return age.ParseX25519Identity(d.AgeSecretKey)
}

// ParseSignPrivate parses the Ed25519 private signing key.
func (d *DeviceIdentity) ParseSignPrivate() (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(d.SignPrivateB64)
	if err != nil {
		return nil, fmt.Errorf("decode ed25519 private key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length: %d", len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}

// PublicRecord returns the non-secret public metadata for enrollment.
func (d *DeviceIdentity) PublicRecord(enrolledAt string) DevicePublicRecord {
	return DevicePublicRecord{
		DeviceID:      d.DeviceID,
		AgePublicKey:  d.AgePublicKey,
		SignPublicB64: d.SignPublicB64,
		EnrolledAt:    enrolledAt,
	}
}

// RandomBytes returns n cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("crypto/rand failed: %w", err)
	}
	return b, nil
}

// RandomHex returns n random bytes hex-encoded (2n lowercase hex chars).
func RandomHex(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// DeriveSubkey derives a 32-byte domain-separated subkey using HKDF-SHA256.
func DeriveSubkey(masterKey []byte, info string) ([]byte, error) {
	if len(masterKey) != KeySize {
		return nil, fmt.Errorf("master key must be %d bytes, got %d", KeySize, len(masterKey))
	}
	r := hkdf.New(sha256.New, masterKey, nil, []byte(info))
	out := make([]byte, KeySize)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, fmt.Errorf("hkdf derive %q: %w", info, err)
	}
	return out, nil
}

// BlindRepoID computes an opaque server-side directory ID from a human-readable topic slug.
// Untrusted servers only ever see "r_<32 hex chars>", leaking zero topic names.
func BlindRepoID(vaultKey []byte, topicSlug string) (string, error) {
	sub, err := DeriveSubkey(vaultKey, "sessionforge-v1-blind-repo-id")
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, sub)
	mac.Write([]byte(strings.TrimSpace(topicSlug)))
	sum := mac.Sum(nil)
	return "r_" + hex.EncodeToString(sum[:16]), nil
}

// CatalogKey derives the dedicated symmetric key for encrypting the vault's topic catalog.
func CatalogKey(vaultKey []byte) ([]byte, error) {
	return DeriveSubkey(vaultKey, "sessionforge-v1-catalog-key")
}

// SealBytes encrypts plaintext with XChaCha20-Poly1305 and explicit associated data (AAD).
// Format: CipherMagic (6B) || Nonce (24B) || Ciphertext+Tag.
func SealBytes(key []byte, plaintext []byte, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("new xchacha20poly1305: %w", err)
	}
	nonce, err := RandomBytes(chacha20poly1305.NonceSizeX)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(CipherMagic)+len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, CipherMagic...)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// OpenBytes decrypts and authenticates a payload produced by SealBytes.
func OpenBytes(key []byte, sealed []byte, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("new xchacha20poly1305: %w", err)
	}
	minLen := len(CipherMagic) + chacha20poly1305.NonceSizeX + aead.Overhead()
	if len(sealed) < minLen {
		return nil, errors.New("ciphertext too short")
	}
	if string(sealed[:len(CipherMagic)]) != CipherMagic {
		return nil, errors.New("invalid ciphertext magic header")
	}
	nonceStart := len(CipherMagic)
	nonceEnd := nonceStart + chacha20poly1305.NonceSizeX
	nonce := sealed[nonceStart:nonceEnd]
	ct := sealed[nonceEnd:]
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("aead authentication failed: %w", err)
	}
	return pt, nil
}

// SealWithPassphrase encrypts plaintext using Argon2id + XChaCha20-Poly1305 (used for fallback local keystore / recovery backup).
// Format: PassphraseMagic (6B) || Salt (16B) || SealBytes(derivedKey, plaintext, aad).
func SealWithPassphrase(passphrase string, plaintext []byte, aad []byte) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	salt, err := RandomBytes(ArgonSaltSize)
	if err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(passphrase), salt, ArgonTime, ArgonMemoryKiB, ArgonThreads, KeySize)
	defer zeroBytes(key)
	inner, err := SealBytes(key, plaintext, aad)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(PassphraseMagic)+len(salt)+len(inner))
	out = append(out, PassphraseMagic...)
	out = append(out, salt...)
	out = append(out, inner...)
	return out, nil
}

// OpenWithPassphrase decrypts a payload produced by SealWithPassphrase.
func OpenWithPassphrase(passphrase string, data []byte, aad []byte) ([]byte, error) {
	if len(data) < len(PassphraseMagic)+ArgonSaltSize {
		return nil, errors.New("passphrase ciphertext too short")
	}
	if string(data[:len(PassphraseMagic)]) != PassphraseMagic {
		return nil, errors.New("invalid passphrase ciphertext header")
	}
	saltStart := len(PassphraseMagic)
	saltEnd := saltStart + ArgonSaltSize
	salt := data[saltStart:saltEnd]
	key := argon2.IDKey([]byte(passphrase), salt, ArgonTime, ArgonMemoryKiB, ArgonThreads, KeySize)
	defer zeroBytes(key)
	return OpenBytes(key, data[saltEnd:], aad)
}

// EncryptAge encrypts plaintext to one or more age X25519 public keys.
func EncryptAge(plaintext []byte, recipientPubKeys []string) ([]byte, error) {
	if len(recipientPubKeys) == 0 {
		return nil, errors.New("at least one age recipient is required")
	}
	seen := make(map[string]struct{}, len(recipientPubKeys))
	recipients := make([]age.Recipient, 0, len(recipientPubKeys))
	for _, pk := range recipientPubKeys {
		pk = strings.TrimSpace(pk)
		if pk == "" {
			continue
		}
		if _, dup := seen[pk]; dup {
			continue
		}
		seen[pk] = struct{}{}
		r, err := age.ParseX25519Recipient(pk)
		if err != nil {
			return nil, fmt.Errorf("parse age recipient %q: %w", pk, err)
		}
		recipients = append(recipients, r)
	}
	if len(recipients) == 0 {
		return nil, errors.New("no valid age recipients provided")
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipients...)
	if err != nil {
		return nil, fmt.Errorf("age encrypt init: %w", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, fmt.Errorf("age encrypt write: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("age encrypt close: %w", err)
	}
	return buf.Bytes(), nil
}

// DecryptAge decrypts an age ciphertext using one or more age X25519 secret keys.
func DecryptAge(ciphertext []byte, ageSecretKeys ...string) ([]byte, error) {
	identities := make([]age.Identity, 0, len(ageSecretKeys))
	for _, sk := range ageSecretKeys {
		sk = strings.TrimSpace(sk)
		if sk == "" {
			continue
		}
		id, err := age.ParseX25519Identity(sk)
		if err != nil {
			return nil, fmt.Errorf("parse age identity: %w", err)
		}
		identities = append(identities, id)
	}
	if len(identities) == 0 {
		return nil, errors.New("no age identities provided")
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identities...)
	if err != nil {
		return nil, fmt.Errorf("age decrypt failed: %w", err)
	}
	pt, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("age read plaintext: %w", err)
	}
	return pt, nil
}

// MarshalAndEncryptAge JSON-marshals v and age-encrypts it to recipientPubKeys.
func MarshalAndEncryptAge(v any, recipientPubKeys []string) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal json: %w", err)
	}
	return EncryptAge(raw, recipientPubKeys)
}

// DecryptAgeAndUnmarshal age-decrypts ciphertext and unmarshals JSON into dst.
func DecryptAgeAndUnmarshal(ciphertext []byte, dst any, ageSecretKeys ...string) error {
	raw, err := DecryptAge(ciphertext, ageSecretKeys...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("unmarshal decrypted json: %w", err)
	}
	return nil
}

// Recipients collects all authorized age public keys (all enrolled devices + recovery key).
func (vk *VaultKeyset) Recipients() []string {
	out := make([]string, 0, len(vk.EnrolledDevices)+1)
	if vk.RecoveryAgePub != "" {
		out = append(out, vk.RecoveryAgePub)
	}
	for _, dev := range vk.EnrolledDevices {
		if dev.AgePublicKey != "" {
			out = append(out, dev.AgePublicKey)
		}
	}
	return out
}

// VaultKeyBytes returns the raw 32-byte master blind-ID root key.
func (vk *VaultKeyset) VaultKeyBytes() ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(vk.VaultKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode vault key: %w", err)
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("invalid vault key size: %d", len(b))
	}
	return b, nil
}

// CatalogKeyBytes returns the independent rotatable 32-byte catalog encryption key
// (falling back to HKDF(VaultKey) only for legacy v1 keysets without CatalogKeyB64).
func (vk *VaultKeyset) CatalogKeyBytes() ([]byte, error) {
	if vk.CatalogKeyB64 != "" {
		b, err := base64.StdEncoding.DecodeString(vk.CatalogKeyB64)
		if err != nil {
			return nil, fmt.Errorf("decode catalog key: %w", err)
		}
		if len(b) != KeySize {
			return nil, fmt.Errorf("invalid catalog key size: %d", len(b))
		}
		return b, nil
	}
	master, err := vk.VaultKeyBytes()
	if err != nil {
		return nil, err
	}
	return CatalogKey(master)
}

// RotateCatalogKey replaces CatalogKeyB64 with a fresh 256-bit random key (used on device revocation).
func (vk *VaultKeyset) RotateCatalogKey() error {
	raw, err := RandomBytes(KeySize)
	if err != nil {
		return err
	}
	vk.CatalogKeyB64 = base64.StdEncoding.EncodeToString(raw)
	return nil
}

// ActiveDEK returns the current epoch and raw 32-byte DEK for a RepoKeyset.
func (rk *RepoKeyset) ActiveDEK() (uint64, []byte, error) {
	return rk.DEKForEpoch(rk.ActiveEpoch)
}

// DEKForEpoch returns the 32-byte DEK for a specific epoch.
func (rk *RepoKeyset) DEKForEpoch(epoch uint64) (uint64, []byte, error) {
	b64, ok := rk.DEKs[epoch]
	if !ok {
		return 0, nil, fmt.Errorf("DEK epoch %d not found in repo keyset", epoch)
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return 0, nil, fmt.Errorf("decode DEK epoch %d: %w", epoch, err)
	}
	if len(b) != KeySize {
		return 0, nil, fmt.Errorf("invalid DEK length for epoch %d: %d", epoch, len(b))
	}
	return epoch, b, nil
}

// RotateDEK adds a fresh random 256-bit DEK under ActiveEpoch+1.
func (rk *RepoKeyset) RotateDEK() (uint64, error) {
	raw, err := RandomBytes(KeySize)
	if err != nil {
		return 0, err
	}
	if rk.DEKs == nil {
		rk.DEKs = make(map[uint64]string)
	}
	rk.ActiveEpoch++
	rk.DEKs[rk.ActiveEpoch] = base64.StdEncoding.EncodeToString(raw)
	return rk.ActiveEpoch, nil
}

// NewRepoKeyset creates a new per-repo keyset with epoch 1 random DEK.
func NewRepoKeyset(vaultID, blindRepoID string) (*RepoKeyset, error) {
	raw, err := RandomBytes(KeySize)
	if err != nil {
		return nil, err
	}
	return &RepoKeyset{
		Version:     1,
		VaultID:     vaultID,
		BlindRepoID: blindRepoID,
		ActiveEpoch: 1,
		DEKs: map[uint64]string{
			1: base64.StdEncoding.EncodeToString(raw),
		},
	}, nil
}

// BuildAAD builds canonical length-prefixed Associated Data so no field boundary ambiguity exists.
func BuildAAD(parts ...string) []byte {
	var buf bytes.Buffer
	var lenBuf [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(p)))
		buf.Write(lenBuf[:])
		buf.WriteString(p)
	}
	return buf.Bytes()
}

// SignPayload signs a domain-tagged payload with Ed25519 and returns base64 signature.
func SignPayload(priv ed25519.PrivateKey, domain string, payload []byte) string {
	msg := signMessage(domain, payload)
	sig := ed25519.Sign(priv, msg)
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyPayload verifies an Ed25519 base64 signature against base64 public key.
func VerifyPayload(pubB64 string, domain string, payload []byte, sigB64 string) error {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid ed25519 signature")
	}
	msg := signMessage(domain, payload)
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

func signMessage(domain string, payload []byte) []byte {
	h := sha256.Sum256(payload)
	var buf bytes.Buffer
	buf.WriteString(domain)
	buf.WriteByte(0)
	buf.Write(h[:])
	return buf.Bytes()
}

// SHA256Hex returns lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
