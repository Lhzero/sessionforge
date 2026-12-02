package pinstore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Pin implements trust-on-first-use anti-rollback, anti-twin, anti-rebinding,
// anti-vault-swap, and pinned-trust-root signer guarantees adapted from git-remote-sealed.
type Pin struct {
	VaultID          string            `json:"vault_id"`
	BlindRepoID      string            `json:"blind_repo_id"`
	Format           uint64            `json:"format"`
	Counter          uint64            `json:"counter"`
	ManifestDigest   string            `json:"manifest_digest"` // SHA-256 hex of manifest/catalog ciphertext at Counter
	KeyEpoch         uint64            `json:"key_epoch,omitempty"`
	TrustedSignPubs  map[string]string `json:"trusted_sign_pubs,omitempty"` // pinned signer key_id -> Ed25519 pub B64 (prevents self-signed membership forgery!)
	SeqFloor         uint64            `json:"seqfloor"`
	SequenceMemory   map[uint64]string `json:"sequence_memory"` // confirmed seq -> bundle ciphertext SHA-256
	Pending          map[uint64]string `json:"pending"`         // writer-local unacknowledged seq -> bundle ciphertext SHA-256
}

// ManifestView is the minimal validated manifest view required by the Pin acceptance battery.
type ManifestView struct {
	VaultID         string
	BlindRepoID     string
	Format          uint64
	Counter         uint64
	KeyEpoch        uint64
	TrustedSignPubs map[string]string
	SeqFloor        uint64
	Bundles         map[uint64]string // seq -> ciphertext SHA-256
}

var (
	ErrVaultMismatch       = errors.New("SECURITY ALERT: vault identity changed (possible whole-vault swap)")
	ErrRepoMismatch        = errors.New("SECURITY ALERT: blind repo identity changed")
	ErrRollback            = errors.New("SECURITY ALERT: remote rolled back to an older manifest counter")
	ErrTwinFork            = errors.New("SECURITY ALERT: remote served a different manifest with an already-seen counter (forked twin)")
	ErrFormatRegression    = errors.New("SECURITY ALERT: remote format version regressed")
	ErrSeqFloorRegression  = errors.New("SECURITY ALERT: remote seqfloor regressed")
	ErrSequenceRebound     = errors.New("SECURITY ALERT: remote rebound an already-observed bundle sequence number to different ciphertext")
	ErrEmptyRemoteWithPin  = errors.New("SECURITY ALERT: remote presented an empty vault while local pin exists (rollback-via-reinit)")
	ErrAllocationCollision = errors.New("writer allocation collision: fetched base predates this device's own history; refetch required")
)

// Store persists pins under <RootDir>/pins/ keyed by (vault_id, blind_repo_id),
// plus URL -> (vault_id, blind_repo_id) bindings so URL aliases share one memory while
// preventing vault substitution at a familiar URL.
type Store struct {
	RootDir string
}

func NewStore(rootDir string) *Store {
	return &Store{RootDir: rootDir}
}

func (s *Store) urlAssocPath(remoteURL, blindRepoID string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(remoteURL) + "\x00" + strings.TrimSpace(blindRepoID)))
	return filepath.Join(s.RootDir, "pins", "urls", hex.EncodeToString(h[:])+".json")
}

func (s *Store) pinPath(vaultID, blindRepoID string) string {
	safeVault := sanitizeID(vaultID)
	safeRepo := sanitizeID(blindRepoID)
	return filepath.Join(s.RootDir, "pins", "vaults", safeVault, safeRepo+".pin.json")
}

type urlAssociation struct {
	RemoteURL   string `json:"remote_url"`
	VaultID     string `json:"vault_id"`
	BlindRepoID string `json:"blind_repo_id"`
}

// CheckURLAssociation ensures a familiar (remoteURL, blindRepoID) always maps to the same VaultID.
func (s *Store) CheckURLAssociation(remoteURL, blindRepoID, observedVaultID string) error {
	p := s.urlAssocPath(remoteURL, blindRepoID)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read url association: %w", err)
	}
	var assoc urlAssociation
	if err := json.Unmarshal(raw, &assoc); err != nil {
		return fmt.Errorf("corrupt url association: %w", err)
	}
	if assoc.VaultID != observedVaultID {
		return fmt.Errorf("%w: URL %q pinned to vault %s, remote claims %s", ErrVaultMismatch, remoteURL, assoc.VaultID, observedVaultID)
	}
	return nil
}

// HasURLAssociation returns true if this URL+repo was previously paired.
func (s *Store) HasURLAssociation(remoteURL, blindRepoID string) (string, bool, error) {
	p := s.urlAssocPath(remoteURL, blindRepoID)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var assoc urlAssociation
	if err := json.Unmarshal(raw, &assoc); err != nil {
		return "", false, err
	}
	return assoc.VaultID, true, nil
}

// SaveURLAssociation binds (remoteURL, blindRepoID) -> vaultID durably.
func (s *Store) SaveURLAssociation(remoteURL, blindRepoID, vaultID string) error {
	p := s.urlAssocPath(remoteURL, blindRepoID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(urlAssociation{
		RemoteURL:   remoteURL,
		VaultID:     vaultID,
		BlindRepoID: blindRepoID,
	}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(p, raw)
}

// Load loads an existing Pin for (vaultID, blindRepoID), or returns (nil, nil) on first contact.
func (s *Store) Load(vaultID, blindRepoID string) (*Pin, error) {
	p := s.pinPath(vaultID, blindRepoID)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read pin: %w", err)
	}
	var pin Pin
	if err := json.Unmarshal(raw, &pin); err != nil {
		return nil, fmt.Errorf("corrupt pin file %s: %w", p, err)
	}
	if pin.SequenceMemory == nil {
		pin.SequenceMemory = make(map[uint64]string)
	}
	if pin.Pending == nil {
		pin.Pending = make(map[uint64]string)
	}
	return &pin, nil
}

// Save atomically persists a Pin with 0600 permissions.
func (s *Store) Save(pin *Pin) error {
	p := s.pinPath(pin.VaultID, pin.BlindRepoID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(pin, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(p, raw)
}

// ValidateAndAdvance runs the full acceptance battery on an incoming manifest and returns the advanced Pin.
// Does not mutate prev.
func ValidateAndAdvance(prev *Pin, m ManifestView, manifestCiphertextDigest string) (*Pin, error) {
	if prev != nil {
		if prev.VaultID != m.VaultID {
			return nil, fmt.Errorf("%w: pinned=%s seen=%s", ErrVaultMismatch, prev.VaultID, m.VaultID)
		}
		if prev.BlindRepoID != m.BlindRepoID {
			return nil, fmt.Errorf("%w: pinned=%s seen=%s", ErrRepoMismatch, prev.BlindRepoID, m.BlindRepoID)
		}
		if m.Format < prev.Format {
			return nil, fmt.Errorf("%w: pinned=%d seen=%d", ErrFormatRegression, prev.Format, m.Format)
		}
		if m.Counter < prev.Counter {
			return nil, fmt.Errorf("%w: pinned=%d seen=%d", ErrRollback, prev.Counter, m.Counter)
		}
		if m.Counter == prev.Counter && prev.ManifestDigest != manifestCiphertextDigest {
			return nil, fmt.Errorf("%w: counter=%d", ErrTwinFork, m.Counter)
		}
		if m.KeyEpoch > 0 && prev.KeyEpoch > 0 && m.KeyEpoch < prev.KeyEpoch {
			return nil, fmt.Errorf("%w: key_epoch pinned=%d seen=%d", ErrRollback, prev.KeyEpoch, m.KeyEpoch)
		}
		if m.SeqFloor < prev.SeqFloor {
			return nil, fmt.Errorf("%w: pinned=%d seen=%d", ErrSeqFloorRegression, prev.SeqFloor, m.SeqFloor)
		}
		for seq, digest := range m.Bundles {
			if remembered, ok := prev.SequenceMemory[seq]; ok && remembered != digest {
				return nil, fmt.Errorf("%w: seq=%d", ErrSequenceRebound, seq)
			}
		}
	}

	next := &Pin{
		VaultID:         m.VaultID,
		BlindRepoID:     m.BlindRepoID,
		Format:          m.Format,
		Counter:         m.Counter,
		ManifestDigest:  manifestCiphertextDigest,
		KeyEpoch:        m.KeyEpoch,
		TrustedSignPubs: copyStringMap(m.TrustedSignPubs),
		SeqFloor:        m.SeqFloor,
		SequenceMemory:  make(map[uint64]string),
		Pending:         make(map[uint64]string),
	}
	if len(next.TrustedSignPubs) == 0 && prev != nil {
		next.TrustedSignPubs = copyStringMap(prev.TrustedSignPubs)
	}
	if next.KeyEpoch == 0 && prev != nil {
		next.KeyEpoch = prev.KeyEpoch
	}
	if prev != nil {
		for k, v := range prev.SequenceMemory {
			next.SequenceMemory[k] = v
		}
		// Resolve pending entries from previous lost-ACK pushes:
		for seq, pendingDigest := range prev.Pending {
			if publishedDigest, ok := m.Bundles[seq]; ok {
				if publishedDigest == pendingDigest {
					// Our previously unacknowledged push actually landed! Promote to confirmed.
					next.SequenceMemory[seq] = pendingDigest
				}
				// Otherwise another writer took seq cleanly; drop pending.
			} else if seq >= m.SeqFloor {
				// Fate still unknown; keep pending so writer does not reuse seq with different bytes.
				next.Pending[seq] = pendingDigest
			}
		}
	}
	for seq, digest := range m.Bundles {
		next.SequenceMemory[seq] = digest
	}
	return next, nil
}

// AllocateNextSeq picks the strictly increasing next bundle sequence number,
// skipping both confirmed sequence_memory and writer-local pending numbers.
func AllocateNextSeq(pin *Pin, remoteSeqFloor uint64, remoteBundles map[uint64]string) (uint64, error) {
	var maxSeen uint64
	if remoteSeqFloor > 0 {
		maxSeen = remoteSeqFloor - 1
	}
	for seq := range remoteBundles {
		if seq > maxSeen {
			maxSeen = seq
		}
	}
	candidate := maxSeen + 1
	if pin != nil {
		// Allocation guard: if candidate is already in our confirmed memory, remote is stale!
		if _, exists := pin.SequenceMemory[candidate]; exists {
			return 0, fmt.Errorf("%w: seq=%d", ErrAllocationCollision, candidate)
		}
		// Skip our own unresolved pending numbers so a lost-ACK push can never be rebound.
		for {
			if _, isPending := pin.Pending[candidate]; isPending {
				candidate++
				continue
			}
			if _, isConfirmed := pin.SequenceMemory[candidate]; isConfirmed {
				return 0, fmt.Errorf("%w: seq=%d", ErrAllocationCollision, candidate)
			}
			break
		}
	}
	return candidate, nil
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func atomicWrite(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pin-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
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
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	ok = true
	return nil
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
