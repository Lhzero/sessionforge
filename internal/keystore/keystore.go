package keystore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zalando/go-keyring"

	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
)

const (
	KeyringService = "sessionforge-aghub-v1"
)

// Backend identifies how the local device private key is protected at rest.
type Backend string

const (
	BackendOSKeyring     Backend = "os-keyring"
	BackendEncryptedFile Backend = "encrypted-file"
)

// encryptedKeyFile wraps the Argon2id+XChaCha20-Poly1305 ciphertext together with its
// authenticated device_id header so public metadata cache corruption can NEVER brick decryption.
type encryptedKeyFile struct {
	Version    int    `json:"version"`
	DeviceID   string `json:"device_id"`
	Ciphertext []byte `json:"ciphertext"`
}

// Store manages loading and saving the local DeviceIdentity safely.
// Primary: OS native keyring (namespaced per ConfigDir so multiple profiles never collide).
// Fallback: Argon2id + XChaCha20-Poly1305 encrypted file (0600) for headless Linux / SSH / WSL.
type Store struct {
	ConfigDir   string
	ServiceName string
}

// NewStore returns a Store rooted at configDir (e.g. ~/.config/aghub).
func NewStore(configDir string) *Store {
	absDir, err := filepath.Abs(configDir)
	if err != nil {
		absDir = filepath.Clean(configDir)
	}
	return &Store{
		ConfigDir:   absDir,
		ServiceName: KeyringService,
	}
}

func (s *Store) keyringAccount() string {
	sum := sha256.Sum256([]byte("sf-keyring-v1:" + filepath.Clean(s.ConfigDir)))
	return "device-identity-" + hex.EncodeToString(sum[:8])
}

func (s *Store) encFilePath() string {
	return filepath.Join(s.ConfigDir, "device.identity.enc")
}

func (s *Store) metaFilePath() string {
	return filepath.Join(s.ConfigDir, "device.identity.pub.json")
}

// Save stores the DeviceIdentity. If passphrase == "", it tries the OS native keyring first.
// Encrypted keyfile is written BEFORE updating public metadata cache to avoid AAD desync on crash.
func (s *Store) Save(id *sfcrypto.DeviceIdentity, passphrase string) (Backend, error) {
	if id == nil {
		return "", errors.New("identity is nil")
	}
	if err := os.MkdirAll(s.ConfigDir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir config dir: %w", err)
	}
	raw, err := json.Marshal(id)
	if err != nil {
		return "", fmt.Errorf("marshal identity: %w", err)
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()

	if passphrase == "" {
		passphrase = os.Getenv("AGHUB_PASSPHRASE")
	}

	var backend Backend
	if passphrase != "" {
		aad := sfcrypto.BuildAAD("sessionforge-keystore-v2", id.DeviceID)
		sealed, err := sfcrypto.SealWithPassphrase(passphrase, raw, aad)
		if err != nil {
			return "", fmt.Errorf("encrypt identity file: %w", err)
		}
		envelope, err := json.MarshalIndent(encryptedKeyFile{
			Version:    2,
			DeviceID:   id.DeviceID,
			Ciphertext: sealed,
		}, "", "  ")
		if err != nil {
			return "", err
		}
		if err := atomicWriteFile(s.encFilePath(), envelope, 0o600); err != nil {
			return "", fmt.Errorf("write encrypted identity file: %w", err)
		}
		backend = BackendEncryptedFile
	} else {
		if err := keyring.Set(s.ServiceName, s.keyringAccount(), string(raw)); err != nil {
			return "", fmt.Errorf("os keyring unavailable (%w): pass --passphrase or set AGHUB_PASSPHRASE to use Argon2id encrypted keyfile", err)
		}
		// Remove stale encrypted keyfile; fail loudly if removal fails for any reason other than NotExist
		// because an unremoved enc file would shadow the newly saved keyring entry on Load().
		if err := os.Remove(s.encFilePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("remove superseded encrypted keyfile: %w", err)
		}
		backend = BackendOSKeyring
	}

	// Update public metadata cache AFTER secret storage succeeds.
	pubRec := struct {
		DeviceID      string `json:"device_id"`
		AgePublicKey  string `json:"age_public_key"`
		SignPublicB64 string `json:"sign_public_b64"`
	}{
		DeviceID:      id.DeviceID,
		AgePublicKey:  id.AgePublicKey,
		SignPublicB64: id.SignPublicB64,
	}
	pubRaw, _ := json.MarshalIndent(pubRec, "", "  ")
	if err := atomicWriteFile(s.metaFilePath(), pubRaw, 0o600); err != nil {
		return backend, fmt.Errorf("write public identity metadata: %w", err)
	}
	return backend, nil
}

// Exists reports whether a device identity metadata or encrypted keyfile already exists in ConfigDir.
func (s *Store) Exists() bool {
	if _, err := os.Stat(s.encFilePath()); err == nil {
		return true
	}
	if _, err := os.Stat(s.metaFilePath()); err == nil {
		return true
	}
	return false
}

// LoadPublic loads only non-secret device metadata without unlocking the private key.
func (s *Store) LoadPublic() (deviceID, agePub, signPub string, err error) {
	raw, err := os.ReadFile(s.metaFilePath())
	if err != nil {
		return "", "", "", err
	}
	var pubRec struct {
		DeviceID      string `json:"device_id"`
		AgePublicKey  string `json:"age_public_key"`
		SignPublicB64 string `json:"sign_public_b64"`
	}
	if err := json.Unmarshal(raw, &pubRec); err != nil {
		return "", "", "", fmt.Errorf("parse public identity metadata: %w", err)
	}
	return pubRec.DeviceID, pubRec.AgePublicKey, pubRec.SignPublicB64, nil
}

// Load retrieves the DeviceIdentity from either encrypted-file (if present) or OS keyring.
func (s *Store) Load(passphrase string) (*sfcrypto.DeviceIdentity, Backend, error) {
	if _, err := os.Stat(s.encFilePath()); err == nil {
		if passphrase == "" {
			passphrase = os.Getenv("AGHUB_PASSPHRASE")
		}
		if passphrase == "" {
			return nil, BackendEncryptedFile, errors.New("encrypted identity file requires passphrase (--passphrase or AGHUB_PASSPHRASE)")
		}
		data, err := os.ReadFile(s.encFilePath())
		if err != nil {
			return nil, BackendEncryptedFile, fmt.Errorf("read encrypted identity: %w", err)
		}
		var env encryptedKeyFile
		if err := json.Unmarshal(data, &env); err != nil || env.Version != 2 || env.DeviceID == "" {
			return nil, BackendEncryptedFile, errors.New("corrupt encrypted identity file header")
		}
		aad := sfcrypto.BuildAAD("sessionforge-keystore-v2", env.DeviceID)
		pt, err := sfcrypto.OpenWithPassphrase(passphrase, env.Ciphertext, aad)
		if err != nil {
			return nil, BackendEncryptedFile, fmt.Errorf("decrypt identity file (wrong passphrase?): %w", err)
		}
		var id sfcrypto.DeviceIdentity
		if err := json.Unmarshal(pt, &id); err != nil {
			return nil, BackendEncryptedFile, fmt.Errorf("unmarshal decrypted identity: %w", err)
		}
		return &id, BackendEncryptedFile, nil
	}

	secretStr, err := keyring.Get(s.ServiceName, s.keyringAccount())
	if err != nil {
		return nil, BackendOSKeyring, fmt.Errorf("load identity from os keyring: %w", err)
	}
	var id sfcrypto.DeviceIdentity
	if err := json.Unmarshal([]byte(secretStr), &id); err != nil {
		return nil, BackendOSKeyring, fmt.Errorf("unmarshal keyring identity: %w", err)
	}
	return &id, BackendOSKeyring, nil
}

// Delete removes stored identity secrets from both encrypted file and OS keyring,
// surfacing any real filesystem deletion error.
func (s *Store) Delete() error {
	var errs []error
	if err := os.Remove(s.encFilePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove encrypted keyfile: %w", err))
	}
	if err := os.Remove(s.metaFilePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove public metadata: %w", err))
	}
	if err := keyring.Delete(s.ServiceName, s.keyringAccount()); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		errs = append(errs, fmt.Errorf("delete keyring secret: %w", err))
	}
	return errors.Join(errs...)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	// Best-effort parent directory sync for power-loss durability on POSIX filesystems.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	success = true
	return nil
}
