package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	posixpath "path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	sfcrypto "github.com/Lhzero/sessionforge/internal/crypto"
	"github.com/Lhzero/sessionforge/internal/pinstore"
)

const (
	FormatVersion     uint64 = 1
	CatalogBlindID           = "_catalog"
	ManifestSignDom          = "sessionforge-manifest-v1"
	CatalogSignDom           = "sessionforge-catalog-v1"
	MaxPushRetries           = 4
	FormatFileName           = "sealed-format"
	VaultKeysetFile          = "vault-keyset.age"
	RepoKeysetFile           = "keyset.age"
	CatalogSealedFile        = "catalog.sealed"
	CatalogMetaFile          = "catalog.meta.json"
	ManifestSealed           = "manifest.sealed"
	ManifestMetaFile         = "manifest.meta.json"
	BundlesDirName           = "bundles"
)

var (
	validBlindIDRe = regexp.MustCompile(`^(_catalog|r_[0-9a-f]{32})$`)
	validSlugRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	errNonFFPush   = errors.New("remote rejected non-fast-forward push")
)

// TopicEntry is an entry in the client-decrypted encrypted topic catalog.
type TopicEntry struct {
	Slug        string `json:"slug"`
	BlindRepoID string `json:"blind_repo_id"`
	Description string `json:"description,omitempty"`
	CreatedAt   string `json:"created_at"`
	CreatedBy   string `json:"created_by"`
}

// Catalog is decrypted strictly on trusted client endpoints.
type Catalog struct {
	Format   uint64                `json:"format"`
	VaultID  string                `json:"vault_id"`
	Counter  uint64                `json:"counter"`
	SeqFloor uint64                `json:"seqfloor"`
	Topics   map[string]TopicEntry `json:"topics"` // slug -> entry
}

type catalogMeta struct {
	Format           uint64 `json:"format"`
	KeyEpoch         uint64 `json:"key_epoch"`
	KeysetSHA256     string `json:"keyset_sha256"`
	SignerKeyID      string `json:"signer_key_id"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	SignatureB64     string `json:"signature_b64"`
}

// BundleRecord describes one encrypted incremental or full Git bundle stored in the vault.
type BundleRecord struct {
	Seq            uint64 `json:"seq"`
	Full           bool   `json:"full"`
	DEKEpoch       uint64 `json:"dek_epoch"`
	CiphertextHash string `json:"ciphertext_sha256"`
	CreatedAt      string `json:"created_at"`
	PushedBy       string `json:"pushed_by"`
}

// RepoManifest is the authoritative encrypted index for a single blind topic repo.
type RepoManifest struct {
	Format      uint64                  `json:"format"`
	VaultID     string                  `json:"vault_id"`
	BlindRepoID string                  `json:"blind_repo_id"`
	Counter     uint64                  `json:"counter"`
	SeqFloor    uint64                  `json:"seqfloor"`
	HeadRef     string                  `json:"head_ref,omitempty"`
	Refs        map[string]string       `json:"refs"`    // full ref name (refs/heads/...) -> commit sha
	Bundles     map[uint64]BundleRecord `json:"bundles"` // seq -> record
}

type manifestMeta struct {
	Format           uint64 `json:"format"`
	DEKEpoch         uint64 `json:"dek_epoch"`
	KeysetSHA256     string `json:"keyset_sha256"`
	SignerKeyID      string `json:"signer_key_id"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	SignatureB64     string `json:"signature_b64"`
}

// Client manages zero-knowledge encrypted synchronization with an untrusted blind vault remote.
type Client struct {
	RemoteBase string // Absolute local directory path OR "ssh://[user@]host[:port]/path"
	StateDir   string // Local trusted state directory (mirrors, decrypted repos, pins, locks)
	Identity   *sfcrypto.DeviceIdentity
	Pins       *pinstore.Store
}

// NewClient constructs a Client for remoteBase + local stateDir.
// Relative local remote paths are converted to absolute paths so Git commands in mirror dirs resolve reliably.
func NewClient(remoteBase, stateDir string, id *sfcrypto.DeviceIdentity) *Client {
	rb := strings.TrimSpace(remoteBase)
	if !strings.HasPrefix(rb, "ssh://") {
		if abs, err := filepath.Abs(rb); err == nil {
			rb = abs
		}
	}
	rb = strings.TrimRight(rb, "/")
	absState := stateDir
	if abs, err := filepath.Abs(stateDir); err == nil {
		absState = abs
	}
	return &Client{
		RemoteBase: rb,
		StateDir:   absState,
		Identity:   id,
		Pins:       pinstore.NewStore(absState),
	}
}

// InitVault initializes a brand-new Zero-Knowledge Vault on the remote and returns
// the offline Recovery Secret Key (shown ONCE to the user; NEVER stored on any server).
func (c *Client) InitVault() (vaultID string, recoverySecret string, err error) {
	return c.InitVaultWithCallback(nil)
}

// InitVaultWithCallback delivers the generated recovery secret via onRecoveryKey BEFORE pushing to
// the remote, so even if network ACK or local pin persistence fails mid-init, the operator never loses it.
func (c *Client) InitVaultWithCallback(onRecoveryKey func(vaultID, recoverySecret string)) (vaultID string, recoverySecret string, err error) {
	if c.Identity == nil {
		return "", "", errors.New("device identity is required")
	}
	unlock, err := c.acquireLock(CatalogBlindID)
	if err != nil {
		return "", "", err
	}
	defer unlock()

	// Refuse overwriting an already-paired remote URL!
	if pinnedID, ok, err := c.Pins.HasURLAssociation(c.remoteRepoURL(CatalogBlindID), CatalogBlindID); err != nil {
		return "", "", err
	} else if ok {
		return "", "", fmt.Errorf("remote %q is already paired with vault %s; refusing to re-initialize", c.RemoteBase, pinnedID)
	}

	vaultID, err = sfcrypto.RandomHex(16)
	if err != nil {
		return "", "", err
	}
	vaultKeyBytes, err := sfcrypto.RandomBytes(sfcrypto.KeySize)
	if err != nil {
		return "", "", err
	}
	catKeyBytes, err := sfcrypto.RandomBytes(sfcrypto.KeySize)
	if err != nil {
		return "", "", err
	}
	recSecret, recPub, err := sfcrypto.GenerateRecoveryIdentity()
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC().Format(time.RFC3339)

	vk := &sfcrypto.VaultKeyset{
		Version:        1,
		VaultID:        vaultID,
		VaultKeyB64:    encodeB64(vaultKeyBytes),
		CatalogKeyB64:  encodeB64(catKeyBytes),
		RecoveryAgePub: recPub,
		KeyEpoch:       1,
		EnrolledDevices: map[string]sfcrypto.DevicePublicRecord{
			c.Identity.DeviceID: c.Identity.PublicRecord(now),
		},
	}

	cat := &Catalog{
		Format:   FormatVersion,
		VaultID:  vaultID,
		Counter:  1,
		SeqFloor: 1,
		Topics:   map[string]TopicEntry{},
	}

	if err := c.ensureRemoteBareRepo(CatalogBlindID); err != nil {
		return "", "", fmt.Errorf("init remote catalog bare repo: %w", err)
	}
	if onRecoveryKey != nil {
		onRecoveryKey(vaultID, recSecret)
	}
	if err := c.writeCatalogOnMirror(vk, cat, true); err != nil {
		return "", "", fmt.Errorf("write initial catalog commit: %w", err)
	}
	return vaultID, recSecret, nil
}

// LoadVault fetches, verifies pinned trust root + anti-rollback pin + Ed25519 signature, and decrypts VaultKeyset & Catalog.
func (c *Client) LoadVault(extraAgeSecrets ...string) (*sfcrypto.VaultKeyset, *Catalog, error) {
	unlock, err := c.acquireLock(CatalogBlindID)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	return c.loadVaultLocked(extraAgeSecrets...)
}

func (c *Client) loadVaultLocked(extraAgeSecrets ...string) (*sfcrypto.VaultKeyset, *Catalog, error) {
	mirrorDir, err := c.syncBlindMirror(CatalogBlindID)
	if err != nil {
		return nil, nil, err
	}
	return c.readCatalogFromMirror(mirrorDir, extraAgeSecrets...)
}

// CreateTopic creates a new per-topic blind encrypted repo on the remote and records it in the encrypted catalog.
func (c *Client) CreateTopic(slug, description string) (*TopicEntry, error) {
	if !validSlugRe.MatchString(slug) {
		return nil, fmt.Errorf("invalid topic slug %q (allowed: alphanumeric, ., _, -, max 64 chars)", slug)
	}
	var initializedBlindID string
	for attempt := 0; attempt < MaxPushRetries; attempt++ {
		unlockCat, err := c.acquireLock(CatalogBlindID)
		if err != nil {
			return nil, err
		}
		vk, cat, err := c.loadVaultLocked()
		if err != nil {
			unlockCat()
			return nil, err
		}
		if existing, ok := cat.Topics[slug]; ok {
			unlockCat()
			return &existing, nil
		}
		vaultKey, err := vk.VaultKeyBytes()
		if err != nil {
			unlockCat()
			return nil, err
		}
		blindID, err := sfcrypto.BlindRepoID(vaultKey, slug)
		if err != nil {
			unlockCat()
			return nil, err
		}

		if initializedBlindID != blindID {
			unlockRepo, err := c.acquireLock(blindID)
			if err != nil {
				unlockCat()
				return nil, err
			}
			// If a previous interrupted attempt already initialized a valid matching repo, reuse it.
			reused := false
			if mirrorDir, serr := c.syncBlindMirror(blindID); serr == nil {
				if _, rk, _, verr := c.readAndVerifyRepoManifest(mirrorDir, vk, blindID); verr == nil && rk.BlindRepoID == blindID && rk.VaultID == vk.VaultID {
					reused = true
				}
			}
			if !reused {
				if err := c.ensureRemoteBareRepo(blindID); err != nil {
					unlockRepo()
					unlockCat()
					return nil, fmt.Errorf("init remote blind repo %s: %w", blindID, err)
				}
				rk, err := sfcrypto.NewRepoKeyset(vk.VaultID, blindID)
				if err != nil {
					unlockRepo()
					unlockCat()
					return nil, err
				}
				rk.CatalogEpoch = vk.KeyEpoch
				manifest := &RepoManifest{
					Format:      FormatVersion,
					VaultID:     vk.VaultID,
					BlindRepoID: blindID,
					Counter:     1,
					SeqFloor:    1,
					Refs:        map[string]string{},
					Bundles:     map[uint64]BundleRecord{},
				}
				if err := c.writeRepoInitCommit(vk, rk, manifest); err != nil {
					unlockRepo()
					unlockCat()
					return nil, fmt.Errorf("init sealed topic repo: %w", err)
				}
			}
			unlockRepo()
			initializedBlindID = blindID
		}

		entry := TopicEntry{
			Slug:        slug,
			BlindRepoID: blindID,
			Description: description,
			CreatedAt:   time.Now().UTC().Format(time.RFC3339),
			CreatedBy:   c.Identity.DeviceID,
		}
		cat.Topics[slug] = entry
		cat.Counter++
		pushErr := c.writeCatalogOnMirror(vk, cat, false)
		unlockCat()
		if pushErr == nil {
			return &entry, nil
		}
		if errors.Is(pushErr, errNonFFPush) {
			continue
		}
		return nil, fmt.Errorf("update encrypted catalog: %w", pushErr)
	}
	return nil, errors.New("create topic failed after concurrent catalog updates")
}

// EnrollDevice adds a new device's public X25519 + Ed25519 keys to the VaultKeyset and every topic RepoKeyset.
// Refuses silent key replacement if device_id is already enrolled with different keys.
func (c *Client) EnrollDevice(rec sfcrypto.DevicePublicRecord) error {
	if strings.TrimSpace(rec.DeviceID) == "" || strings.TrimSpace(rec.AgePublicKey) == "" || strings.TrimSpace(rec.SignPublicB64) == "" {
		return errors.New("enroll requires device_id, age_public_key, and sign_public_b64")
	}
	if rec.EnrolledAt == "" {
		rec.EnrolledAt = time.Now().UTC().Format(time.RFC3339)
	}

	var updatedVK *sfcrypto.VaultKeyset
	var topics map[string]TopicEntry

	for attempt := 0; attempt < MaxPushRetries; attempt++ {
		unlockCat, err := c.acquireLock(CatalogBlindID)
		if err != nil {
			return err
		}
		vk, cat, err := c.loadVaultLocked()
		if err != nil {
			unlockCat()
			return err
		}
		if existing, ok := vk.EnrolledDevices[rec.DeviceID]; ok {
			if existing.AgePublicKey != rec.AgePublicKey || existing.SignPublicB64 != rec.SignPublicB64 {
				unlockCat()
				return fmt.Errorf("device %q is already enrolled with different public keys; refuse silent key overwrite", rec.DeviceID)
			}
			// Idempotent re-enroll with identical keys: ensure all topic keysets are wrapped too.
			updatedVK = vk
			topics = cat.Topics
			unlockCat()
			break
		}
		vk.EnrolledDevices[rec.DeviceID] = rec
		vk.KeyEpoch++
		cat.Counter++
		pushErr := c.writeCatalogOnMirror(vk, cat, false)
		unlockCat()
		if pushErr == nil {
			updatedVK = vk
			topics = cat.Topics
			break
		}
		if errors.Is(pushErr, errNonFFPush) {
			continue
		}
		return fmt.Errorf("update vault keyset for enroll: %w", pushErr)
	}
	if updatedVK == nil {
		return errors.New("enroll failed after concurrent catalog updates")
	}

	// Re-wrap each topic repo's tiny keyset.age using FRESH catalog membership under catalog->topic lock order
	// so concurrent revocations can never be undone with a stale recipient list!
	for _, t := range topics {
		if err := c.rewrapTopicWithFreshCatalog(t.BlindRepoID); err != nil {
			return fmt.Errorf("rewrap keyset for topic %q: %w", t.Slug, err)
		}
	}
	return nil
}

func (c *Client) rewrapTopicWithFreshCatalog(blindID string) error {
	unlockCat, err := c.acquireLock(CatalogBlindID)
	if err != nil {
		return err
	}
	defer unlockCat()
	vk, _, err := c.loadVaultLocked()
	if err != nil {
		return err
	}
	return c.rewrapRepoKeysetWithVerifyVK(vk, vk, blindID, false)
}

// RevokeDevice removes a lost/compromised device from recipients, rotates the independent Catalog encryption key,
// and rotates the DEK epoch on every topic repo. If compact=true, purges superseded bundles via lease-protected compaction.
func (c *Client) RevokeDevice(targetDeviceID string, compact bool) error {
	if targetDeviceID == c.Identity.DeviceID {
		return errors.New("refusing to revoke the currently active device")
	}

	unlockCat, err := c.acquireLock(CatalogBlindID)
	if err != nil {
		return err
	}
	preVK, cat, err := c.loadVaultLocked()
	if err != nil {
		unlockCat()
		return err
	}
	if _, ok := preVK.EnrolledDevices[targetDeviceID]; !ok {
		unlockCat()
		return fmt.Errorf("device %q is not enrolled", targetDeviceID)
	}

	postVK := &sfcrypto.VaultKeyset{
		Version:         preVK.Version,
		VaultID:         preVK.VaultID,
		VaultKeyB64:     preVK.VaultKeyB64,
		CatalogKeyB64:   preVK.CatalogKeyB64,
		RecoveryAgePub:  preVK.RecoveryAgePub,
		KeyEpoch:        preVK.KeyEpoch + 1,
		EnrolledDevices: make(map[string]sfcrypto.DevicePublicRecord, len(preVK.EnrolledDevices)-1),
	}
	for id, rec := range preVK.EnrolledDevices {
		if id != targetDeviceID {
			postVK.EnrolledDevices[id] = rec
		}
	}
	// Independently rotate the catalog encryption key so revoked devices cannot decrypt future catalog updates!
	if err := postVK.RotateCatalogKey(); err != nil {
		unlockCat()
		return fmt.Errorf("rotate catalog key: %w", err)
	}

	// Step 1: Rotate DEK and re-sign every topic repo under our active device key & postVK recipients.
	for _, t := range cat.Topics {
		if err := c.rewrapRepoKeysetWithVerifyVK(preVK, postVK, t.BlindRepoID, true); err != nil {
			unlockCat()
			return fmt.Errorf("rotate DEK for topic %q: %w", t.Slug, err)
		}
	}

	// Step 2: Publish updated vault-keyset.age + newly encrypted catalog.sealed.
	cat.Counter++
	if err := c.writeCatalogOnMirror(postVK, cat, false); err != nil {
		unlockCat()
		return fmt.Errorf("update vault keyset for revoke: %w", err)
	}
	unlockCat()

	// Step 3: Optionally compact every topic repo to purge historical bundles encrypted under old DEKs.
	if compact {
		for _, t := range cat.Topics {
			if err := c.CompactTopic(t.Slug); err != nil {
				return fmt.Errorf("compact topic %q after revoke: %w", t.Slug, err)
			}
		}
	}
	return nil
}

// LocalTopicRepoPath returns the local decrypted git repository directory for a blind topic ID.
func (c *Client) LocalTopicRepoPath(blindRepoID string) string {
	return filepath.Join(c.StateDir, "topics", blindRepoID, "repo")
}

// PullTopic fetches the blind remote, runs the full security verification battery, decrypts unseen bundles,
// and updates the local plaintext Git repo safely without clobbering diverged local branches.
func (c *Client) PullTopic(slug string, extraAgeSecrets ...string) (*TopicEntry, *RepoManifest, string, error) {
	vk, cat, err := c.LoadVault(extraAgeSecrets...)
	if err != nil {
		return nil, nil, "", err
	}
	entry, ok := cat.Topics[slug]
	if !ok {
		return nil, nil, "", fmt.Errorf("topic %q not found in vault catalog", slug)
	}
	unlock, err := c.acquireLock(entry.BlindRepoID)
	if err != nil {
		return nil, nil, "", err
	}
	defer unlock()
	manifest, _, err := c.pullBlindRepoLocked(vk, entry.BlindRepoID, extraAgeSecrets...)
	if err != nil {
		return nil, nil, "", err
	}
	return &entry, manifest, c.LocalTopicRepoPath(entry.BlindRepoID), nil
}

// PushTopic computes an incremental encrypted git bundle for updated local refs and pushes to the blind remote.
func (c *Client) PushTopic(slug string) (*RepoManifest, error) {
	vk, cat, err := c.LoadVault()
	if err != nil {
		return nil, err
	}
	entry, ok := cat.Topics[slug]
	if !ok {
		return nil, fmt.Errorf("topic %q not found in vault catalog", slug)
	}
	unlock, err := c.acquireLock(entry.BlindRepoID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return c.pushBlindRepoLocked(vk, entry.BlindRepoID)
}

// RunTopicTransaction executes pull -> fn(repoDir) -> optional push under ONE continuous cross-process lock
// so concurrent `aghub push` / `aghub attach` / MCP invocations never interleave or corrupt local worktrees.
func (c *Client) RunTopicTransaction(slug string, fetchFirst, pushAfter bool, fn func(entry *TopicEntry, repoDir string) error) (*RepoManifest, string, error) {
	vk, cat, err := c.LoadVault()
	if err != nil {
		return nil, "", err
	}
	entry, ok := cat.Topics[slug]
	if !ok {
		return nil, "", fmt.Errorf("topic %q not found in vault catalog", slug)
	}
	unlock, err := c.acquireLock(entry.BlindRepoID)
	if err != nil {
		return nil, "", err
	}
	defer unlock()

	repoDir := c.LocalTopicRepoPath(entry.BlindRepoID)
	var m *RepoManifest
	if fetchFirst {
		m, _, err = c.pullBlindRepoLocked(vk, entry.BlindRepoID)
		if err != nil {
			return nil, "", err
		}
	} else {
		if err := ensureLocalGitRepo(repoDir); err != nil {
			return nil, "", err
		}
	}
	if fn != nil {
		if err := fn(&entry, repoDir); err != nil {
			return nil, repoDir, err
		}
	}
	if pushAfter {
		m, err = c.pushBlindRepoLocked(vk, entry.BlindRepoID)
		if err != nil {
			return nil, repoDir, err
		}
	}
	return m, repoDir, nil
}

// CompactTopic collapses historical encrypted bundles into one fresh -full bundle under active DEK epoch,
// holding catalog->topic lock order so membership cannot race with concurrent device revocation,
// and refusing to overwrite divergent remote branches.
func (c *Client) CompactTopic(slug string) error {
	for attempt := 0; attempt < MaxPushRetries; attempt++ {
		unlockCat, err := c.acquireLock(CatalogBlindID)
		if err != nil {
			return err
		}
		vk, cat, err := c.loadVaultLocked()
		if err != nil {
			unlockCat()
			return err
		}
		entry, ok := cat.Topics[slug]
		if !ok {
			unlockCat()
			return fmt.Errorf("topic %q not found in vault catalog", slug)
		}
		blindID := entry.BlindRepoID
		unlockRepo, err := c.acquireLock(blindID)
		if err != nil {
			unlockCat()
			return err
		}

		retry, cerr := c.compactTopicLocked(vk, blindID)
		unlockRepo()
		unlockCat()
		if cerr == nil {
			return nil
		}
		if retry {
			continue
		}
		return cerr
	}
	return errors.New("compact failed after concurrent remote updates")
}

func (c *Client) compactTopicLocked(vk *sfcrypto.VaultKeyset, blindID string) (retry bool, err error) {
	manifest, rk, err := c.pullBlindRepoLocked(vk, blindID)
	if err != nil {
		return false, err
	}
	if rk.CatalogEpoch > vk.KeyEpoch {
		return false, fmt.Errorf("SECURITY ALERT: refusing compact with stale catalog epoch %d (repo keyset requires >= %d)", vk.KeyEpoch, rk.CatalogEpoch)
	}
	mirrorDir := c.mirrorPath(blindID)
	baseOID, err := resolveRef(mirrorDir, "HEAD")
	if err != nil {
		return false, fmt.Errorf("resolve compact base OID: %w", err)
	}

	localRepo := c.LocalTopicRepoPath(blindID)
	localRefs, err := listGitHeadRefs(localRepo)
	if err != nil {
		return false, err
	}

	// Build compacted refs strictly from verified remote tips; refuse unresolved divergence!
	compactRefs := make(map[string]string, len(manifest.Refs))
	for refName, remoteSHA := range manifest.Refs {
		if localSHA, exists := localRefs[refName]; exists && localSHA != remoteSHA {
			if !isAncestor(localRepo, remoteSHA, localSHA) {
				return false, fmt.Errorf("refusing to compact while local branch %s (%s) diverges from remote (%s)", refName, localSHA, remoteSHA)
			}
			// Only include strictly fast-forward local updates on our own branch; keep verified remote tip for peers.
			if strings.HasPrefix(refName, "refs/heads/devices/") && refName != "refs/heads/devices/"+c.Identity.DeviceID {
				compactRefs[refName] = remoteSHA
			} else {
				compactRefs[refName] = localSHA
			}
		} else {
			compactRefs[refName] = remoteSHA
		}
	}

	pin, err := c.Pins.Load(vk.VaultID, blindID)
	if err != nil {
		return false, err
	}
	newSeq, err := pinstore.AllocateNextSeq(pin, manifest.SeqFloor, bundleDigestMap(manifest))
	if err != nil {
		return false, err
	}

	bundlesDir := filepath.Join(mirrorDir, BundlesDirName)
	_ = os.RemoveAll(bundlesDir)
	if err := os.MkdirAll(bundlesDir, 0o700); err != nil {
		return false, err
	}

	epoch, dek, err := rk.ActiveDEK()
	if err != nil {
		return false, err
	}
	newBundles := map[uint64]BundleRecord{}
	newSeqFloor := newSeq

	if len(compactRefs) > 0 {
		tmpPath, cleanupTmp, err := c.privateTempFile("compact-*.bundle")
		if err != nil {
			return false, err
		}
		refNames := make([]string, 0, len(compactRefs))
		for r := range compactRefs {
			refNames = append(refNames, r)
		}
		sort.Strings(refNames)
		// Bundle exact verified commit OIDs under their branch ref names using temporary refs if needed.
		args := []string{"bundle", "create", tmpPath}
		for _, r := range refNames {
			shortBranch := strings.TrimPrefix(r, "refs/heads/")
			if localRefs[r] == compactRefs[r] {
				args = append(args, r)
			} else {
				args = append(args, "refs/remotes/vault/"+shortBranch)
			}
		}
		_, berr := runGit(localRepo, args...)
		rawBundle, rerr := os.ReadFile(tmpPath)
		cleanupTmp()
		if berr != nil {
			return false, fmt.Errorf("create compact full bundle: %w", berr)
		}
		if rerr != nil {
			return false, rerr
		}

		aad := sfcrypto.BuildAAD(vk.VaultID, blindID, "bundle", strconv.FormatUint(newSeq, 10), strconv.FormatUint(epoch, 10))
		ct, err := sfcrypto.SealBytes(dek, rawBundle, aad)
		if err != nil {
			return false, err
		}
		bName := bundleFileName(newSeq, true)
		if err := safeWriteFile(filepath.Join(bundlesDir, bName), ct, 0o600); err != nil {
			return false, err
		}
		newBundles[newSeq] = BundleRecord{
			Seq:            newSeq,
			Full:           true,
			DEKEpoch:       epoch,
			CiphertextHash: sfcrypto.SHA256Hex(ct),
			CreatedAt:      time.Now().UTC().Format(time.RFC3339),
			PushedBy:       c.Identity.DeviceID,
		}
		newSeqFloor = newSeq + 1
	}

	// Prune obsolete DEKs older than active epoch and bind CatalogEpoch to current verified VaultKeyset.
	rk.DEKs = map[uint64]string{epoch: rk.DEKs[epoch]}
	rk.CatalogEpoch = vk.KeyEpoch
	keysetAge, err := sfcrypto.MarshalAndEncryptAge(rk, vk.Recipients())
	if err != nil {
		return false, err
	}
	if err := safeWriteFile(filepath.Join(mirrorDir, RepoKeysetFile), keysetAge, 0o600); err != nil {
		return false, err
	}

	manifest.Counter++
	manifest.SeqFloor = newSeqFloor
	manifest.Refs = compactRefs
	manifest.Bundles = newBundles

	manifestCTHash, err := c.writeSignedManifestFiles(mirrorDir, vk, rk, manifest, sfcrypto.SHA256Hex(keysetAge))
	if err != nil {
		return false, err
	}

	if err := forceReplaceMirrorBranchWithLease(mirrorDir, baseOID, "compact"); err != nil {
		if errors.Is(err, errNonFFPush) {
			return true, err
		}
		return false, fmt.Errorf("compact commit & push: %w", err)
	}

	nextPin, err := pinstore.ValidateAndAdvance(pin, toManifestView(manifest), manifestCTHash)
	if err != nil {
		return false, err
	}
	return false, c.Pins.Save(nextPin)
}

// ---- Internal Vault Engine ----

func (c *Client) pullBlindRepoLocked(vk *sfcrypto.VaultKeyset, blindID string, extraAgeSecrets ...string) (*RepoManifest, *sfcrypto.RepoKeyset, error) {
	mirrorDir, err := c.syncBlindMirror(blindID)
	if err != nil {
		return nil, nil, err
	}
	manifest, rk, manifestCTHash, err := c.readAndVerifyRepoManifest(mirrorDir, vk, blindID, extraAgeSecrets...)
	if err != nil {
		return nil, nil, err
	}

	remoteURL := c.remoteRepoURL(blindID)
	if err := c.Pins.CheckURLAssociation(remoteURL, blindID, vk.VaultID); err != nil {
		return nil, nil, err
	}
	prevPin, err := c.Pins.Load(vk.VaultID, blindID)
	if err != nil {
		return nil, nil, err
	}
	nextPin, err := pinstore.ValidateAndAdvance(prevPin, toManifestView(manifest), manifestCTHash)
	if err != nil {
		return nil, nil, err
	}

	localRepo := c.LocalTopicRepoPath(blindID)
	if err := ensureLocalGitRepo(localRepo); err != nil {
		return nil, nil, err
	}

	seqs := make([]uint64, 0, len(manifest.Bundles))
	for seq := range manifest.Bundles {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	for _, seq := range seqs {
		rec := manifest.Bundles[seq]
		bPath := filepath.Join(mirrorDir, BundlesDirName, bundleFileName(seq, rec.Full))
		ct, err := safeReadRegularFile(bPath)
		if err != nil {
			return nil, nil, fmt.Errorf("missing expected bundle %s: %w", bundleFileName(seq, rec.Full), err)
		}
		actualHash := sfcrypto.SHA256Hex(ct)
		if actualHash != rec.CiphertextHash {
			return nil, nil, fmt.Errorf("SECURITY ALERT: bundle %d ciphertext hash mismatch (manifest=%s actual=%s)", seq, rec.CiphertextHash, actualHash)
		}

		alreadyApplied := prevPin != nil && prevPin.SequenceMemory[seq] == rec.CiphertextHash && localHasAllRefs(localRepo, manifest.Refs)
		if alreadyApplied {
			continue
		}

		_, dek, err := rk.DEKForEpoch(rec.DEKEpoch)
		if err != nil {
			return nil, nil, fmt.Errorf("get DEK epoch %d for bundle %d: %w", rec.DEKEpoch, seq, err)
		}
		aad := sfcrypto.BuildAAD(vk.VaultID, blindID, "bundle", strconv.FormatUint(seq, 10), strconv.FormatUint(rec.DEKEpoch, 10))
		rawBundle, err := sfcrypto.OpenBytes(dek, ct, aad)
		if err != nil {
			return nil, nil, fmt.Errorf("decrypt bundle %d: %w", seq, err)
		}
		tmpPath, cleanupTmp, err := c.privateTempFile("unbundle-*.bundle")
		if err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(tmpPath, rawBundle, 0o600); err != nil {
			cleanupTmp()
			return nil, nil, err
		}
		_, uerr := runGit(localRepo, "bundle", "unbundle", tmpPath)
		cleanupTmp()
		if uerr != nil {
			return nil, nil, fmt.Errorf("git bundle unbundle seq=%d: %w", seq, uerr)
		}
	}

	// Safely apply verified refs without clobbering diverged local branches or dirty checked-out HEAD.
	checkedOutRef := currentHeadRef(localRepo)
	for refName, sha := range manifest.Refs {
		if err := validateHeadRefName(refName); err != nil {
			return nil, nil, err
		}
		if _, err := runGit(localRepo, "cat-file", "-e", sha+"^{commit}"); err != nil {
			return nil, nil, fmt.Errorf("manifest ref %s points to missing commit %s", refName, sha)
		}
		// Always record remote state under refs/remotes/vault/<branch>
		shortBranch := strings.TrimPrefix(refName, "refs/heads/")
		_, _ = runGit(localRepo, "update-ref", "refs/remotes/vault/"+shortBranch, sha)

		curSHA, curErr := resolveRef(localRepo, refName)
		if curErr == nil && curSHA == sha {
			continue
		}
		if curErr == nil && isAncestor(localRepo, sha, curSHA) {
			// Local ref is strictly ahead of remote (unpushed commits); keep local ref intact.
			continue
		}
		if curErr == nil && !isAncestor(localRepo, curSHA, sha) {
			// Local and remote truly diverged; preserve local branch and leave remote tip at refs/remotes/vault/<branch>.
			continue
		}
		if checkedOutRef == refName {
			// Checked-out branch: fast-forward cleanly only if working tree is clean.
			if isWorkingTreeClean(localRepo) {
				if _, err := runGit(localRepo, "merge", "--ff-only", sha); err != nil {
					return nil, nil, fmt.Errorf("fast-forward checked-out %s: %w", refName, err)
				}
			}
			continue
		}
		if _, err := runGit(localRepo, "update-ref", refName, sha); err != nil {
			return nil, nil, fmt.Errorf("update-ref %s: %w", refName, err)
		}
	}

	if err := c.Pins.SaveURLAssociation(remoteURL, blindID, vk.VaultID); err != nil {
		return nil, nil, err
	}
	if err := c.Pins.Save(nextPin); err != nil {
		return nil, nil, err
	}
	return manifest, rk, nil
}

func (c *Client) pushBlindRepoLocked(vk *sfcrypto.VaultKeyset, blindID string) (*RepoManifest, error) {
	localRepo := c.LocalTopicRepoPath(blindID)
	if err := ensureLocalGitRepo(localRepo); err != nil {
		return nil, err
	}

	for attempt := 0; attempt < MaxPushRetries; attempt++ {
		manifest, rk, err := c.pullBlindRepoLocked(vk, blindID)
		if err != nil {
			return nil, err
		}
		localRefs, err := listGitHeadRefs(localRepo)
		if err != nil {
			return nil, err
		}

		ownDeviceRef := "refs/heads/devices/" + c.Identity.DeviceID
		changedRefs := make([]string, 0)
		for refName, sha := range localRefs {
			// Single-writer invariant: never push edits to another device's isolated branch.
			if strings.HasPrefix(refName, "refs/heads/devices/") && refName != ownDeviceRef {
				continue
			}
			remoteSHA, exists := manifest.Refs[refName]
			if exists && remoteSHA == sha {
				continue
			}
			if exists && !isAncestor(localRepo, remoteSHA, sha) {
				return nil, fmt.Errorf("refusing non-fast-forward push on diverged branch %s (remote=%s local=%s)", refName, remoteSHA, sha)
			}
			changedRefs = append(changedRefs, refName)
		}
		sort.Strings(changedRefs)
		if len(changedRefs) == 0 {
			return manifest, nil
		}

		pin, err := c.Pins.Load(vk.VaultID, blindID)
		if err != nil {
			return nil, err
		}
		mirrorDir := c.mirrorPath(blindID)
		keysetRaw, err := safeReadRegularFile(filepath.Join(mirrorDir, RepoKeysetFile))
		if err != nil {
			return nil, err
		}
		keysetHash := sfcrypto.SHA256Hex(keysetRaw)

		isFull := len(manifest.Bundles) == 0
		hasNewObjects := isFull
		if !isFull {
			hasNewObjects, err = hasUnpushedCommits(localRepo, changedRefs, manifest.Refs)
			if err != nil {
				return nil, err
			}
		}

		if !hasNewObjects {
			// Ref-only update (all commits already exist in previously pushed bundles).
			manifest.Counter++
			for _, r := range changedRefs {
				manifest.Refs[r] = localRefs[r]
			}
			manifestCTHash, err := c.writeSignedManifestFiles(mirrorDir, vk, rk, manifest, keysetHash)
			if err != nil {
				return nil, err
			}
			if err := commitAndPushMirror(mirrorDir, "sync"); err != nil {
				if errors.Is(err, errNonFFPush) {
					continue
				}
				return nil, err
			}
			nextPin, err := pinstore.ValidateAndAdvance(pin, toManifestView(manifest), manifestCTHash)
			if err != nil {
				return nil, err
			}
			if err := c.Pins.Save(nextPin); err != nil {
				return nil, err
			}
			return manifest, nil
		}

		seq, err := pinstore.AllocateNextSeq(pin, manifest.SeqFloor, bundleDigestMap(manifest))
		if err != nil {
			return nil, err
		}
		tmpPath, cleanupTmp, err := c.privateTempFile("push-*.bundle")
		if err != nil {
			return nil, err
		}
		bundleArgs := []string{"bundle", "create", tmpPath}
		bundleArgs = append(bundleArgs, changedRefs...)
		if !isFull {
			seenBase := make(map[string]struct{})
			for _, baseSHA := range manifest.Refs {
				if baseSHA == "" {
					continue
				}
				if _, dup := seenBase[baseSHA]; dup {
					continue
				}
				seenBase[baseSHA] = struct{}{}
				bundleArgs = append(bundleArgs, "^"+baseSHA)
			}
		}
		_, berr := runGit(localRepo, bundleArgs...)
		rawBundle, rerr := os.ReadFile(tmpPath)
		cleanupTmp()
		if berr != nil {
			return nil, fmt.Errorf("git bundle create: %w", berr)
		}
		if rerr != nil {
			return nil, rerr
		}

		epoch, dek, err := rk.ActiveDEK()
		if err != nil {
			return nil, err
		}
		aad := sfcrypto.BuildAAD(vk.VaultID, blindID, "bundle", strconv.FormatUint(seq, 10), strconv.FormatUint(epoch, 10))
		ct, err := sfcrypto.SealBytes(dek, rawBundle, aad)
		if err != nil {
			return nil, err
		}
		ctHash := sfcrypto.SHA256Hex(ct)

		// Record PENDING binding BEFORE pushing so lost-ACK never allows seq rebinding.
		if pin != nil {
			pin.Pending[seq] = ctHash
			if err := c.Pins.Save(pin); err != nil {
				return nil, fmt.Errorf("persist pending pin before push: %w", err)
			}
		}

		bundlesDir := filepath.Join(mirrorDir, BundlesDirName)
		if err := os.MkdirAll(bundlesDir, 0o700); err != nil {
			return nil, err
		}
		if err := safeWriteFile(filepath.Join(bundlesDir, bundleFileName(seq, isFull)), ct, 0o600); err != nil {
			return nil, err
		}

		manifest.Counter++
		if seq >= manifest.SeqFloor {
			manifest.SeqFloor = seq + 1
		}
		for _, r := range changedRefs {
			manifest.Refs[r] = localRefs[r]
		}
		manifest.Bundles[seq] = BundleRecord{
			Seq:            seq,
			Full:           isFull,
			DEKEpoch:       epoch,
			CiphertextHash: ctHash,
			CreatedAt:      time.Now().UTC().Format(time.RFC3339),
			PushedBy:       c.Identity.DeviceID,
		}

		manifestCTHash, err := c.writeSignedManifestFiles(mirrorDir, vk, rk, manifest, keysetHash)
		if err != nil {
			return nil, err
		}
		if err := commitAndPushMirror(mirrorDir, "sync"); err != nil {
			if errors.Is(err, errNonFFPush) {
				continue
			}
			return nil, err
		}

		nextPin, err := pinstore.ValidateAndAdvance(pin, toManifestView(manifest), manifestCTHash)
		if err != nil {
			return nil, err
		}
		if err := c.Pins.Save(nextPin); err != nil {
			return nil, err
		}
		return manifest, nil
	}
	return nil, errors.New("push failed after max retries due to concurrent remote updates")
}

// writeCatalogOnMirror commits directly onto the already-fetched & validated catalog mirror (never silently re-fetching!).
func (c *Client) writeCatalogOnMirror(vk *sfcrypto.VaultKeyset, cat *Catalog, initial bool) error {
	mirrorDir := c.mirrorPath(CatalogBlindID)
	if initial {
		_ = os.RemoveAll(mirrorDir)
		if err := os.MkdirAll(mirrorDir, 0o700); err != nil {
			return err
		}
		if _, err := runGit(mirrorDir, "init", "-b", "main"); err != nil {
			return err
		}
		if _, err := runGit(mirrorDir, "remote", "add", "origin", c.remoteRepoURL(CatalogBlindID)); err != nil {
			return err
		}
	}

	if err := safeWriteFile(filepath.Join(mirrorDir, FormatFileName), []byte(fmt.Sprintf("%d\n", FormatVersion)), 0o600); err != nil {
		return err
	}
	vkAge, err := sfcrypto.MarshalAndEncryptAge(vk, vk.Recipients())
	if err != nil {
		return err
	}
	vkHash := sfcrypto.SHA256Hex(vkAge)
	if err := safeWriteFile(filepath.Join(mirrorDir, VaultKeysetFile), vkAge, 0o600); err != nil {
		return err
	}

	catKey, err := vk.CatalogKeyBytes()
	if err != nil {
		return err
	}
	catRaw, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		return err
	}
	aad := sfcrypto.BuildAAD(vk.VaultID, CatalogBlindID, "catalog", strconv.FormatUint(vk.KeyEpoch, 10))
	catCT, err := sfcrypto.SealBytes(catKey, catRaw, aad)
	if err != nil {
		return err
	}
	ctHash := sfcrypto.SHA256Hex(catCT)
	priv, err := c.Identity.ParseSignPrivate()
	if err != nil {
		return err
	}
	signInput := buildCatalogSignInput(aad, vkHash, catCT)
	sig := sfcrypto.SignPayload(priv, CatalogSignDom, signInput)
	metaRaw, err := json.MarshalIndent(catalogMeta{
		Format:           FormatVersion,
		KeyEpoch:         vk.KeyEpoch,
		KeysetSHA256:     vkHash,
		SignerKeyID:      signerKeyID(c.Identity.SignPublicB64),
		CiphertextSHA256: ctHash,
		SignatureB64:     sig,
	}, "", "  ")
	if err != nil {
		return err
	}

	if err := safeWriteFile(filepath.Join(mirrorDir, CatalogSealedFile), catCT, 0o600); err != nil {
		return err
	}
	if err := safeWriteFile(filepath.Join(mirrorDir, CatalogMetaFile), metaRaw, 0o600); err != nil {
		return err
	}

	if err := commitAndPushMirror(mirrorDir, "vault"); err != nil {
		return err
	}

	prevPin, err := c.Pins.Load(vk.VaultID, CatalogBlindID)
	if err != nil {
		return err
	}
	nextPin, err := pinstore.ValidateAndAdvance(prevPin, pinstore.ManifestView{
		VaultID:         vk.VaultID,
		BlindRepoID:     CatalogBlindID,
		Format:          cat.Format,
		Counter:         cat.Counter,
		KeyEpoch:        vk.KeyEpoch,
		TrustedSignPubs: enrolledSignPubMap(vk),
		SeqFloor:        cat.SeqFloor,
		Bundles:         map[uint64]string{},
	}, ctHash)
	if err != nil {
		return err
	}
	if err := c.Pins.SaveURLAssociation(c.remoteRepoURL(CatalogBlindID), CatalogBlindID, vk.VaultID); err != nil {
		return err
	}
	return c.Pins.Save(nextPin)
}

func (c *Client) readCatalogFromMirror(mirrorDir string, extraAgeSecrets ...string) (*sfcrypto.VaultKeyset, *Catalog, error) {
	if err := checkFormatHint(mirrorDir); err != nil {
		return nil, nil, err
	}
	remoteURL := c.remoteRepoURL(CatalogBlindID)
	vkAge, err := safeReadRegularFile(filepath.Join(mirrorDir, VaultKeysetFile))
	if err != nil {
		if _, pinned, _ := c.Pins.HasURLAssociation(remoteURL, CatalogBlindID); pinned {
			return nil, nil, pinstore.ErrEmptyRemoteWithPin
		}
		return nil, nil, fmt.Errorf("read vault-keyset.age: %w", err)
	}
	vkHash := sfcrypto.SHA256Hex(vkAge)
	secrets := c.ageSecrets(extraAgeSecrets...)
	var vk sfcrypto.VaultKeyset
	if err := sfcrypto.DecryptAgeAndUnmarshal(vkAge, &vk, secrets...); err != nil {
		return nil, nil, fmt.Errorf("decrypt vault-keyset.age (device not enrolled or wrong key?): %w", err)
	}

	if err := c.Pins.CheckURLAssociation(remoteURL, CatalogBlindID, vk.VaultID); err != nil {
		return nil, nil, err
	}
	prevPin, err := c.Pins.Load(vk.VaultID, CatalogBlindID)
	if err != nil {
		return nil, nil, err
	}

	metaRaw, err := safeReadRegularFile(filepath.Join(mirrorDir, CatalogMetaFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read catalog.meta.json: %w", err)
	}
	var meta catalogMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, nil, fmt.Errorf("parse catalog.meta.json: %w", err)
	}
	if meta.KeysetSHA256 != vkHash {
		return nil, nil, errors.New("SECURITY ALERT: vault-keyset.age hash mismatch against signed catalog metadata")
	}
	if meta.KeyEpoch != vk.KeyEpoch {
		return nil, nil, errors.New("SECURITY ALERT: catalog key_epoch mismatch against vault-keyset.age")
	}

	// CRITICAL FIX (#1 + M3): NEVER verify catalog membership changes solely using the incoming untrusted keyset!
	// Once pinned, the signer MUST exist in prevPin.TrustedSignPubs, OR be reached via a verified
	// first-parent chain of signed membership transitions starting from prevPin.TrustedSignPubs.
	var signerPubB64 string
	if prevPin != nil && len(prevPin.TrustedSignPubs) > 0 {
		if pub, ok := prevPin.TrustedSignPubs[meta.SignerKeyID]; ok {
			signerPubB64 = pub
		} else {
			chainedPubs, chainErr := c.verifyCatalogTrustChain(mirrorDir, vk.VaultID, prevPin, secrets)
			if chainErr != nil {
				return nil, nil, fmt.Errorf("SECURITY ALERT: catalog signed by key %q NOT in pinned trusted signers (chain verification failed: %v)", meta.SignerKeyID, chainErr)
			}
			pub, ok := chainedPubs[meta.SignerKeyID]
			if !ok {
				return nil, nil, fmt.Errorf("SECURITY ALERT: catalog signed by key %q NOT in pinned trusted signers", meta.SignerKeyID)
			}
			signerPubB64 = pub
		}
	} else {
		// First contact (TOFU / initial enroll / disaster recovery): verify signer is present in decrypted keyset.
		signerRec, ok := findEnrolledByKeyID(&vk, meta.SignerKeyID)
		if !ok {
			return nil, nil, fmt.Errorf("SECURITY ALERT: catalog signed by unenrolled key %q", meta.SignerKeyID)
		}
		signerPubB64 = signerRec.SignPublicB64
	}

	catCT, err := safeReadRegularFile(filepath.Join(mirrorDir, CatalogSealedFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read catalog.sealed: %w", err)
	}
	actualHash := sfcrypto.SHA256Hex(catCT)
	if actualHash != meta.CiphertextSHA256 {
		return nil, nil, errors.New("SECURITY ALERT: catalog ciphertext hash mismatch")
	}
	aad := sfcrypto.BuildAAD(vk.VaultID, CatalogBlindID, "catalog", strconv.FormatUint(meta.KeyEpoch, 10))
	signInput := buildCatalogSignInput(aad, vkHash, catCT)
	if err := sfcrypto.VerifyPayload(signerPubB64, CatalogSignDom, signInput, meta.SignatureB64); err != nil {
		return nil, nil, fmt.Errorf("SECURITY ALERT: catalog signature verification failed: %w", err)
	}

	catKey, err := vk.CatalogKeyBytes()
	if err != nil {
		return nil, nil, err
	}
	catPlain, err := sfcrypto.OpenBytes(catKey, catCT, aad)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt catalog.sealed: %w", err)
	}
	var cat Catalog
	if err := json.Unmarshal(catPlain, &cat); err != nil {
		return nil, nil, fmt.Errorf("unmarshal catalog: %w", err)
	}
	if cat.Format != FormatVersion {
		return nil, nil, fmt.Errorf("unsupported catalog format %d", cat.Format)
	}
	if cat.VaultID != vk.VaultID {
		return nil, nil, pinstore.ErrVaultMismatch
	}
	if cat.Topics == nil {
		cat.Topics = map[string]TopicEntry{}
	}

	nextPin, err := pinstore.ValidateAndAdvance(prevPin, pinstore.ManifestView{
		VaultID:         vk.VaultID,
		BlindRepoID:     CatalogBlindID,
		Format:          cat.Format,
		Counter:         cat.Counter,
		KeyEpoch:        vk.KeyEpoch,
		TrustedSignPubs: enrolledSignPubMap(&vk),
		SeqFloor:        cat.SeqFloor,
		Bundles:         map[uint64]string{},
	}, actualHash)
	if err != nil {
		return nil, nil, err
	}
	if err := c.Pins.SaveURLAssociation(remoteURL, CatalogBlindID, vk.VaultID); err != nil {
		return nil, nil, err
	}
	if err := c.Pins.Save(nextPin); err != nil {
		return nil, nil, err
	}
	return &vk, &cat, nil
}

func (c *Client) writeRepoInitCommit(vk *sfcrypto.VaultKeyset, rk *sfcrypto.RepoKeyset, manifest *RepoManifest) error {
	mirrorDir := c.mirrorPath(rk.BlindRepoID)
	_ = os.RemoveAll(mirrorDir)
	if err := os.MkdirAll(mirrorDir, 0o700); err != nil {
		return err
	}
	if _, err := runGit(mirrorDir, "init", "-b", "main"); err != nil {
		return err
	}
	if _, err := runGit(mirrorDir, "remote", "add", "origin", c.remoteRepoURL(rk.BlindRepoID)); err != nil {
		return err
	}
	if err := safeWriteFile(filepath.Join(mirrorDir, FormatFileName), []byte(fmt.Sprintf("%d\n", FormatVersion)), 0o600); err != nil {
		return err
	}
	keysetAge, err := sfcrypto.MarshalAndEncryptAge(rk, vk.Recipients())
	if err != nil {
		return err
	}
	if err := safeWriteFile(filepath.Join(mirrorDir, RepoKeysetFile), keysetAge, 0o600); err != nil {
		return err
	}
	manifestCTHash, err := c.writeSignedManifestFiles(mirrorDir, vk, rk, manifest, sfcrypto.SHA256Hex(keysetAge))
	if err != nil {
		return err
	}
	if err := commitAndPushMirror(mirrorDir, "init"); err != nil {
		return err
	}
	nextPin, err := pinstore.ValidateAndAdvance(nil, toManifestView(manifest), manifestCTHash)
	if err != nil {
		return err
	}
	if err := c.Pins.SaveURLAssociation(c.remoteRepoURL(rk.BlindRepoID), rk.BlindRepoID, vk.VaultID); err != nil {
		return err
	}
	return c.Pins.Save(nextPin)
}

func (c *Client) rewrapRepoKeysetWithVerifyVK(verifyVK, targetVK *sfcrypto.VaultKeyset, blindID string, rotateDEK bool) error {
	unlock, err := c.acquireLock(blindID)
	if err != nil {
		return err
	}
	defer unlock()

	for attempt := 0; attempt < MaxPushRetries; attempt++ {
		mirrorDir, err := c.syncBlindMirror(blindID)
		if err != nil {
			return err
		}
		manifest, rk, manifestCTHash, err := c.readAndVerifyRepoManifest(mirrorDir, verifyVK, blindID)
		if err != nil {
			return err
		}
		// Validate URL association and anti-rollback pin BEFORE modifying/pushing!
		remoteURL := c.remoteRepoURL(blindID)
		if err := c.Pins.CheckURLAssociation(remoteURL, blindID, targetVK.VaultID); err != nil {
			return err
		}
		prevPin, err := c.Pins.Load(targetVK.VaultID, blindID)
		if err != nil {
			return err
		}
		if _, err := pinstore.ValidateAndAdvance(prevPin, toManifestView(manifest), manifestCTHash); err != nil {
			return err
		}

		if rk.CatalogEpoch > targetVK.KeyEpoch {
			return fmt.Errorf("SECURITY ALERT: refusing keyset rewrap with stale catalog epoch %d (repo requires >= %d)", targetVK.KeyEpoch, rk.CatalogEpoch)
		}
		if rotateDEK {
			if _, err := rk.RotateDEK(); err != nil {
				return err
			}
		}
		rk.CatalogEpoch = targetVK.KeyEpoch
		keysetAge, err := sfcrypto.MarshalAndEncryptAge(rk, targetVK.Recipients())
		if err != nil {
			return err
		}
		if err := safeWriteFile(filepath.Join(mirrorDir, RepoKeysetFile), keysetAge, 0o600); err != nil {
			return err
		}
		manifest.Counter++
		newManifestHash, err := c.writeSignedManifestFiles(mirrorDir, targetVK, rk, manifest, sfcrypto.SHA256Hex(keysetAge))
		if err != nil {
			return err
		}
		if err := commitAndPushMirror(mirrorDir, "keyset"); err != nil {
			if errors.Is(err, errNonFFPush) {
				continue
			}
			return err
		}
		nextPin, err := pinstore.ValidateAndAdvance(prevPin, toManifestView(manifest), newManifestHash)
		if err != nil {
			return err
		}
		if err := c.Pins.SaveURLAssociation(remoteURL, blindID, targetVK.VaultID); err != nil {
			return err
		}
		return c.Pins.Save(nextPin)
	}
	return errors.New("rewrap repo keyset failed after concurrent updates")
}

func (c *Client) writeSignedManifestFiles(mirrorDir string, vk *sfcrypto.VaultKeyset, rk *sfcrypto.RepoKeyset, manifest *RepoManifest, keysetHash string) (string, error) {
	epoch, dek, err := rk.ActiveDEK()
	if err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	aad := sfcrypto.BuildAAD(vk.VaultID, manifest.BlindRepoID, "manifest", strconv.FormatUint(epoch, 10))
	ct, err := sfcrypto.SealBytes(dek, raw, aad)
	if err != nil {
		return "", err
	}
	ctHash := sfcrypto.SHA256Hex(ct)
	priv, err := c.Identity.ParseSignPrivate()
	if err != nil {
		return "", err
	}
	signInput := buildManifestSignInput(aad, keysetHash, ct)
	sig := sfcrypto.SignPayload(priv, ManifestSignDom, signInput)
	metaRaw, err := json.MarshalIndent(manifestMeta{
		Format:           manifest.Format,
		DEKEpoch:         epoch,
		KeysetSHA256:     keysetHash,
		SignerKeyID:      signerKeyID(c.Identity.SignPublicB64),
		CiphertextSHA256: ctHash,
		SignatureB64:     sig,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	if err := safeWriteFile(filepath.Join(mirrorDir, ManifestSealed), ct, 0o600); err != nil {
		return "", err
	}
	if err := safeWriteFile(filepath.Join(mirrorDir, ManifestMetaFile), metaRaw, 0o600); err != nil {
		return "", err
	}
	return ctHash, nil
}

func (c *Client) readAndVerifyRepoManifest(mirrorDir string, vk *sfcrypto.VaultKeyset, expectedBlindID string, extraAgeSecrets ...string) (*RepoManifest, *sfcrypto.RepoKeyset, string, error) {
	if err := checkFormatHint(mirrorDir); err != nil {
		return nil, nil, "", err
	}
	keysetAge, err := safeReadRegularFile(filepath.Join(mirrorDir, RepoKeysetFile))
	if err != nil {
		return nil, nil, "", fmt.Errorf("read %s: %w", RepoKeysetFile, err)
	}
	keysetHash := sfcrypto.SHA256Hex(keysetAge)
	var rk sfcrypto.RepoKeyset
	if err := sfcrypto.DecryptAgeAndUnmarshal(keysetAge, &rk, c.ageSecrets(extraAgeSecrets...)...); err != nil {
		return nil, nil, "", fmt.Errorf("decrypt repo keyset (revoked or unenrolled device?): %w", err)
	}
	// Strictly bind decrypted keyset to expected VaultID and BlindRepoID (#13)!
	if rk.VaultID != vk.VaultID || rk.BlindRepoID != expectedBlindID {
		return nil, nil, "", fmt.Errorf("%w: keyset expected (%s,%s), got (%s,%s)", pinstore.ErrRepoMismatch, vk.VaultID, expectedBlindID, rk.VaultID, rk.BlindRepoID)
	}

	metaRaw, err := safeReadRegularFile(filepath.Join(mirrorDir, ManifestMetaFile))
	if err != nil {
		return nil, nil, "", fmt.Errorf("read %s: %w", ManifestMetaFile, err)
	}
	var meta manifestMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, nil, "", fmt.Errorf("parse %s: %w", ManifestMetaFile, err)
	}
	if meta.KeysetSHA256 != keysetHash {
		return nil, nil, "", errors.New("SECURITY ALERT: repo keyset.age hash mismatch against signed manifest metadata")
	}
	signerRec, ok := findEnrolledByKeyID(vk, meta.SignerKeyID)
	if !ok {
		return nil, nil, "", fmt.Errorf("SECURITY ALERT: manifest signed by unenrolled/revoked key %q", meta.SignerKeyID)
	}
	ct, err := safeReadRegularFile(filepath.Join(mirrorDir, ManifestSealed))
	if err != nil {
		return nil, nil, "", fmt.Errorf("read %s: %w", ManifestSealed, err)
	}
	actualHash := sfcrypto.SHA256Hex(ct)
	if actualHash != meta.CiphertextSHA256 {
		return nil, nil, "", errors.New("SECURITY ALERT: manifest ciphertext hash mismatch")
	}
	aad := sfcrypto.BuildAAD(vk.VaultID, expectedBlindID, "manifest", strconv.FormatUint(meta.DEKEpoch, 10))
	signInput := buildManifestSignInput(aad, keysetHash, ct)
	if err := sfcrypto.VerifyPayload(signerRec.SignPublicB64, ManifestSignDom, signInput, meta.SignatureB64); err != nil {
		return nil, nil, "", fmt.Errorf("SECURITY ALERT: manifest signature failed: %w", err)
	}
	_, dek, err := rk.DEKForEpoch(meta.DEKEpoch)
	if err != nil {
		return nil, nil, "", err
	}
	plain, err := sfcrypto.OpenBytes(dek, ct, aad)
	if err != nil {
		return nil, nil, "", fmt.Errorf("decrypt manifest: %w", err)
	}
	var manifest RepoManifest
	if err := json.Unmarshal(plain, &manifest); err != nil {
		return nil, nil, "", fmt.Errorf("unmarshal manifest: %w", err)
	}
	if manifest.Format != FormatVersion {
		return nil, nil, "", fmt.Errorf("unsupported manifest format %d", manifest.Format)
	}
	if manifest.VaultID != vk.VaultID || manifest.BlindRepoID != expectedBlindID {
		return nil, nil, "", pinstore.ErrVaultMismatch
	}
	if manifest.Refs == nil {
		manifest.Refs = map[string]string{}
	}
	if manifest.Bundles == nil {
		manifest.Bundles = map[uint64]BundleRecord{}
	}
	return &manifest, &rk, actualHash, nil
}

// ---- Cross-Process Locking & Private Temp Files ----

func (c *Client) acquireLock(blindID string) (func(), error) {
	lockDir := filepath.Join(c.StateDir, "locks")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(lockDir, blindID+".lock")
	deadline := time.Now().Add(30 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid=%d ts=%d\n", os.Getpid(), time.Now().Unix())
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("acquire lock %s: %w", lockPath, err)
		}
		// Reap stale locks ONLY if the owning PID is dead (or >15 min old without a live PID).
		if info, serr := os.Stat(lockPath); serr == nil {
			ownerPID := readLockPID(lockPath)
			age := time.Since(info.ModTime())
			if (ownerPID > 0 && !isProcessAlive(ownerPID) && age > 2*time.Second) || (ownerPID <= 0 && age > 15*time.Minute) {
				_ = os.Remove(lockPath)
				continue
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for lock %s", lockPath)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// privateTempFile creates a temporary file inside a 0700 private directory under StateDir/tmp
// so plaintext git bundles are NEVER exposed under world-readable /tmp.
func (c *Client) privateTempFile(pattern string) (string, func(), error) {
	tmpRoot := filepath.Join(c.StateDir, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o700); err != nil {
		return "", nil, err
	}
	_ = os.Chmod(tmpRoot, 0o700)
	dir, err := os.MkdirTemp(tmpRoot, "sf-*")
	if err != nil {
		return "", nil, err
	}
	_ = os.Chmod(dir, 0o700)
	name := strings.ReplaceAll(pattern, "*", "data")
	full := filepath.Join(dir, name)
	return full, func() { _ = os.RemoveAll(dir) }, nil
}

// ---- Git & Remote Helpers ----

func (c *Client) ageSecrets(extra ...string) []string {
	var out []string
	if c.Identity != nil && c.Identity.AgeSecretKey != "" {
		out = append(out, c.Identity.AgeSecretKey)
	}
	out = append(out, extra...)
	return out
}

func (c *Client) mirrorPath(blindID string) string {
	remoteHash := sfcrypto.SHA256Hex([]byte(c.RemoteBase))[:12]
	return filepath.Join(c.StateDir, "mirrors", remoteHash, blindID)
}

func (c *Client) remoteRepoURL(blindID string) string {
	if blindID == CatalogBlindID {
		return c.RemoteBase + "/" + CatalogBlindID + ".git"
	}
	return c.RemoteBase + "/repos/" + blindID + ".git"
}

func (c *Client) ensureRemoteBareRepo(blindID string) error {
	if !validBlindIDRe.MatchString(blindID) {
		return fmt.Errorf("invalid blind repo id %q", blindID)
	}
	relPath := CatalogBlindID + ".git"
	if blindID != CatalogBlindID {
		relPath = "repos/" + blindID + ".git"
	}

	if strings.HasPrefix(c.RemoteBase, "ssh://") {
		u, err := url.Parse(c.RemoteBase)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("invalid ssh remote base %q (expected ssh://[user@]host[:port]/path)", c.RemoteBase)
		}
		basePath := u.Path
		if strings.HasPrefix(basePath, "/~/") {
			basePath = strings.TrimPrefix(basePath, "/")
		}
		fullRemote := strings.TrimRight(basePath, "/") + "/" + relPath
		if strings.ContainsAny(fullRemote, "'\"`$;|&<>()\n\r") {
			return fmt.Errorf("unsafe characters in remote path %q", fullRemote)
		}
		parent := posixpath.Dir(fullRemote)
		remoteCmd := fmt.Sprintf("mkdir -p %s && git init --bare -b main %s", shellQuote(parent), shellQuote(fullRemote))
		sshArgs := []string{"-o", "BatchMode=yes"}
		if port := u.Port(); port != "" {
			sshArgs = append(sshArgs, "-p", port)
		}
		target := u.Hostname()
		if u.User != nil && u.User.Username() != "" {
			target = u.User.Username() + "@" + target
		}
		sshArgs = append(sshArgs, "--", target, remoteCmd)
		cmd := exec.Command("ssh", sshArgs...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("ssh init bare repo on %s: %w: %s", target, err, string(out))
		}
		return nil
	}

	fullLocal := filepath.Join(c.RemoteBase, filepath.FromSlash(relPath))
	if err := os.MkdirAll(fullLocal, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(fullLocal, "HEAD")); err == nil {
		return nil
	}
	_, err := runGit(fullLocal, "init", "--bare", "-b", "main")
	return err
}

func (c *Client) syncBlindMirror(blindID string) (string, error) {
	if !validBlindIDRe.MatchString(blindID) {
		return "", fmt.Errorf("invalid blind repo id %q", blindID)
	}
	mirrorDir := c.mirrorPath(blindID)
	remoteURL := c.remoteRepoURL(blindID)

	if _, err := os.Stat(filepath.Join(mirrorDir, ".git")); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(mirrorDir), 0o700); err != nil {
			return "", err
		}
		if _, err := runGit("", "clone", "--branch", "main", remoteURL, mirrorDir); err != nil {
			return "", fmt.Errorf("clone blind mirror %s: %w", blindID, err)
		}
	} else {
		gotOrigin, err := runGit(mirrorDir, "remote", "get-url", "origin")
		if err != nil || strings.TrimSpace(gotOrigin) != remoteURL {
			return "", fmt.Errorf("SECURITY ALERT: cached mirror origin %q does not match configured remote %q", strings.TrimSpace(gotOrigin), remoteURL)
		}
		if _, err := runGit(mirrorDir, "fetch", "--force", "origin", "main"); err != nil {
			return "", fmt.Errorf("fetch blind mirror %s: %w", blindID, err)
		}
		if _, err := runGit(mirrorDir, "reset", "--hard", "FETCH_HEAD"); err != nil {
			return "", fmt.Errorf("reset blind mirror %s: %w", blindID, err)
		}
		if _, err := runGit(mirrorDir, "clean", "-fdx"); err != nil {
			return "", fmt.Errorf("clean blind mirror %s: %w", blindID, err)
		}
	}
	// Reject any symlink (120000) or gitlink (160000) planted by a malicious remote server (#2)!
	if err := verifyMirrorTreeNoSymlinks(mirrorDir); err != nil {
		return "", err
	}
	return mirrorDir, nil
}

func verifyMirrorTreeNoSymlinks(mirrorDir string) error {
	out, err := runGit(mirrorDir, "ls-tree", "-r", "HEAD")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mode := fields[0]
		if mode != "100644" && mode != "100755" {
			return fmt.Errorf("SECURITY ALERT: untrusted remote vault tree contains disallowed entry mode %s (%s)", mode, fields[3])
		}
	}
	return nil
}

func safeReadRegularFile(p string) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("SECURITY ALERT: refusing to read non-regular file %s", p)
	}
	return os.ReadFile(p)
}

func safeWriteFile(p string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(p); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("SECURITY ALERT: refusing to write through non-regular file %s", p)
	}
	return os.WriteFile(p, data, perm)
}

func commitAndPushMirror(mirrorDir, label string) error {
	if _, err := runGit(mirrorDir, "add", "-A"); err != nil {
		return err
	}
	_, err := runGit(mirrorDir,
		"-c", "user.name=vault",
		"-c", "user.email=vault@local",
		"commit", "--allow-empty", "-m", label,
	)
	if err != nil {
		return err
	}
	out, err := runGit(mirrorDir, "push", "--porcelain", "origin", "HEAD:refs/heads/main")
	if err != nil {
		if isPorcelainRejected(out, err) {
			return fmt.Errorf("%w: %v", errNonFFPush, err)
		}
		return err
	}
	return nil
}

func forceReplaceMirrorBranchWithLease(mirrorDir, expectedBaseOID, label string) error {
	if _, err := runGit(mirrorDir, "checkout", "--orphan", "_compact_tmp"); err != nil {
		return err
	}
	if _, err := runGit(mirrorDir, "add", "-A"); err != nil {
		return err
	}
	if _, err := runGit(mirrorDir,
		"-c", "user.name=vault",
		"-c", "user.email=vault@local",
		"commit", "-m", label,
	); err != nil {
		return err
	}
	if _, err := runGit(mirrorDir, "branch", "-M", "_compact_tmp", "main"); err != nil {
		return err
	}
	lease := fmt.Sprintf("--force-with-lease=refs/heads/main:%s", expectedBaseOID)
	out, err := runGit(mirrorDir, "push", "--porcelain", lease, "origin", "HEAD:refs/heads/main")
	if err != nil {
		if isPorcelainRejected(out, err) {
			return fmt.Errorf("%w: %v", errNonFFPush, err)
		}
		return err
	}
	return nil
}

func isPorcelainRejected(stdout string, err error) bool {
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "!\t") {
			return true
		}
	}
	if err != nil {
		low := strings.ToLower(err.Error())
		return strings.Contains(low, "non-fast-forward") || strings.Contains(low, "fetch first") || strings.Contains(low, "stale info") || strings.Contains(low, "rejected")
	}
	return false
}

func hasUnpushedCommits(repoDir string, changedRefs []string, remoteRefs map[string]string) (bool, error) {
	args := []string{"rev-list", "--count"}
	args = append(args, changedRefs...)
	seen := map[string]struct{}{}
	for _, baseSHA := range remoteRefs {
		if baseSHA == "" {
			continue
		}
		if _, dup := seen[baseSHA]; dup {
			continue
		}
		seen[baseSHA] = struct{}{}
		args = append(args, "^"+baseSHA)
	}
	out, err := runGit(repoDir, args...)
	if err != nil {
		return true, nil // Fallback to attempting bundle creation
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return true, nil
	}
	return n > 0, nil
}

func ensureLocalGitRepo(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_, err := runGit(dir, "init", "-b", "main")
	return err
}

// listGitHeadRefs tracks only refs/heads/* branches (preventing non-commit tag issues #20).
func listGitHeadRefs(repoDir string) (map[string]string, error) {
	out, err := runGit(repoDir, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads/")
	if err != nil {
		return nil, err
	}
	res := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) == 2 {
			res[parts[0]] = parts[1]
		}
	}
	return res, nil
}

func currentHeadRef(repoDir string) string {
	out, err := runGit(repoDir, "symbolic-ref", "-q", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func isWorkingTreeClean(repoDir string) bool {
	out, err := runGit(repoDir, "status", "--porcelain")
	return err == nil && strings.TrimSpace(out) == ""
}

func resolveRef(repoDir, refName string) (string, error) {
	out, err := runGit(repoDir, "rev-parse", "--verify", refName)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func isAncestor(repoDir, olderSHA, newerSHA string) bool {
	_, err := runGit(repoDir, "merge-base", "--is-ancestor", olderSHA, newerSHA)
	return err == nil
}

func localHasAllRefs(repoDir string, refs map[string]string) bool {
	for _, sha := range refs {
		if _, err := runGit(repoDir, "cat-file", "-e", sha+"^{commit}"); err != nil {
			return false
		}
	}
	return true
}

func checkFormatHint(mirrorDir string) error {
	raw, err := safeReadRegularFile(filepath.Join(mirrorDir, FormatFileName))
	if err != nil {
		return fmt.Errorf("missing %s in vault tree: %w", FormatFileName, err)
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || v != FormatVersion {
		return fmt.Errorf("unsupported vault format hint %q", strings.TrimSpace(string(raw)))
	}
	return nil
}

func bundleFileName(seq uint64, full bool) string {
	if full {
		return fmt.Sprintf("%d-full.bundle.enc", seq)
	}
	return fmt.Sprintf("%d.bundle.enc", seq)
}

func bundleDigestMap(m *RepoManifest) map[uint64]string {
	out := make(map[uint64]string, len(m.Bundles))
	for seq, rec := range m.Bundles {
		out[seq] = rec.CiphertextHash
	}
	return out
}

func toManifestView(m *RepoManifest) pinstore.ManifestView {
	return pinstore.ManifestView{
		VaultID:     m.VaultID,
		BlindRepoID: m.BlindRepoID,
		Format:      m.Format,
		Counter:     m.Counter,
		SeqFloor:    m.SeqFloor,
		Bundles:     bundleDigestMap(m),
	}
}

func validateHeadRefName(ref string) error {
	if !strings.HasPrefix(ref, "refs/heads/") {
		return fmt.Errorf("disallowed ref namespace %q (only refs/heads/* allowed)", ref)
	}
	if strings.Contains(ref, "..") || strings.ContainsAny(ref, " \t\n\r~^:?*[\\") {
		return fmt.Errorf("invalid ref name %q", ref)
	}
	return nil
}

func runGit(dir string, args ...string) (string, error) {
	fullArgs := append([]string{"-c", "core.symlinks=false"}, args...)
	cmd := exec.Command("git", fullArgs...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func shellQuote(s string) string {
	if strings.HasPrefix(s, "~/") {
		rest := strings.TrimPrefix(s, "~/")
		return `"$HOME/"'` + strings.ReplaceAll(rest, `'`, `'\''`) + `'`
	}
	return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'`
}

func encodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func signerKeyID(signPubB64 string) string {
	return sfcrypto.SHA256Hex([]byte("sf-keyid:" + signPubB64))[:16]
}

func enrolledSignPubMap(vk *sfcrypto.VaultKeyset) map[string]string {
	out := make(map[string]string, len(vk.EnrolledDevices))
	for _, rec := range vk.EnrolledDevices {
		out[signerKeyID(rec.SignPublicB64)] = rec.SignPublicB64
	}
	return out
}

func findEnrolledByKeyID(vk *sfcrypto.VaultKeyset, keyID string) (sfcrypto.DevicePublicRecord, bool) {
	for _, rec := range vk.EnrolledDevices {
		if signerKeyID(rec.SignPublicB64) == keyID {
			return rec, true
		}
	}
	return sfcrypto.DevicePublicRecord{}, false
}

func buildCatalogSignInput(aad []byte, keysetHash string, catCT []byte) []byte {
	var buf bytes.Buffer
	buf.Write(aad)
	buf.WriteString(keysetHash)
	buf.Write(catCT)
	return buf.Bytes()
}

func buildManifestSignInput(aad []byte, keysetHash string, manifestCT []byte) []byte {
	var buf bytes.Buffer
	buf.Write(aad)
	buf.WriteString(keysetHash)
	buf.Write(manifestCT)
	return buf.Bytes()
}

// verifyCatalogTrustChain walks the first-parent commit history of _catalog.git from the pinned
// counter/epoch anchor up to HEAD, verifying every signed membership transition without ever rewinding
// to pre-revocation commits.
func (c *Client) verifyCatalogTrustChain(mirrorDir, expectedVaultID string, prevPin *pinstore.Pin, secrets []string) (map[string]string, error) {
	out, err := runGit(mirrorDir, "rev-list", "--first-parent", "--reverse", "HEAD")
	if err != nil {
		return nil, err
	}
	var commits []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			commits = append(commits, s)
		}
	}
	if len(commits) == 0 {
		return nil, errors.New("empty catalog history")
	}

	curTrusted := make(map[string]string, len(prevPin.TrustedSignPubs))
	for k, v := range prevPin.TrustedSignPubs {
		curTrusted[k] = v
	}
	anchored := false
	prevEpoch := prevPin.KeyEpoch
	prevCounter := prevPin.Counter

	for _, oid := range commits {
		vkAge, err := runGitBytes(mirrorDir, "show", oid+":"+VaultKeysetFile)
		if err != nil {
			if anchored {
				return nil, fmt.Errorf("commit %s missing %s: %w", oid[:8], VaultKeysetFile, err)
			}
			continue
		}
		metaRaw, err := runGitBytes(mirrorDir, "show", oid+":"+CatalogMetaFile)
		if err != nil {
			if anchored {
				return nil, fmt.Errorf("commit %s missing %s: %w", oid[:8], CatalogMetaFile, err)
			}
			continue
		}
		catCT, err := runGitBytes(mirrorDir, "show", oid+":"+CatalogSealedFile)
		if err != nil {
			if anchored {
				return nil, fmt.Errorf("commit %s missing %s: %w", oid[:8], CatalogSealedFile, err)
			}
			continue
		}
		var meta catalogMeta
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			if anchored {
				return nil, fmt.Errorf("commit %s bad meta: %w", oid[:8], err)
			}
			continue
		}
		pub, ok := curTrusted[meta.SignerKeyID]
		if !ok {
			if anchored {
				return nil, fmt.Errorf("commit %s signed by untrusted key %q", oid[:8], meta.SignerKeyID)
			}
			continue
		}
		vkHash := sfcrypto.SHA256Hex(vkAge)
		if meta.KeysetSHA256 != vkHash || meta.CiphertextSHA256 != sfcrypto.SHA256Hex(catCT) {
			if anchored {
				return nil, fmt.Errorf("commit %s hash mismatch", oid[:8])
			}
			continue
		}
		var vk sfcrypto.VaultKeyset
		if err := sfcrypto.DecryptAgeAndUnmarshal(vkAge, &vk, secrets...); err != nil {
			if anchored {
				return nil, fmt.Errorf("commit %s decrypt vault-keyset: %w", oid[:8], err)
			}
			continue
		}
		if vk.VaultID != expectedVaultID || vk.KeyEpoch != meta.KeyEpoch {
			if anchored {
				return nil, fmt.Errorf("commit %s vault/epoch mismatch", oid[:8])
			}
			continue
		}
		// Never anchor on pre-pin commits (prevents rewinding trust to a pre-revocation commit).
		if !anchored && vk.KeyEpoch < prevPin.KeyEpoch {
			continue
		}
		aad := sfcrypto.BuildAAD(vk.VaultID, CatalogBlindID, "catalog", strconv.FormatUint(meta.KeyEpoch, 10))
		signInput := buildCatalogSignInput(aad, vkHash, catCT)
		if err := sfcrypto.VerifyPayload(pub, CatalogSignDom, signInput, meta.SignatureB64); err != nil {
			if anchored {
				return nil, fmt.Errorf("commit %s signature invalid: %w", oid[:8], err)
			}
			continue
		}
		catKey, err := vk.CatalogKeyBytes()
		if err != nil {
			return nil, err
		}
		catPlain, err := sfcrypto.OpenBytes(catKey, catCT, aad)
		if err != nil {
			return nil, fmt.Errorf("commit %s decrypt catalog: %w", oid[:8], err)
		}
		var cat Catalog
		if err := json.Unmarshal(catPlain, &cat); err != nil {
			return nil, err
		}
		if !anchored {
			if cat.Counter < prevPin.Counter {
				continue
			}
			if cat.Counter == prevPin.Counter && sfcrypto.SHA256Hex(catCT) != prevPin.ManifestDigest {
				return nil, fmt.Errorf("commit %s forked at pinned counter %d", oid[:8], prevPin.Counter)
			}
		} else if vk.KeyEpoch < prevEpoch || cat.Counter < prevCounter {
			return nil, fmt.Errorf("commit %s rollback in trust chain", oid[:8])
		}
		anchored = true
		prevEpoch = vk.KeyEpoch
		prevCounter = cat.Counter
		curTrusted = enrolledSignPubMap(&vk)
	}
	if !anchored {
		return nil, errors.New("no commit in catalog history verified against pinned trust root")
	}
	return curTrusted, nil
}

func readLockPID(lockPath string) int {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return 0
	}
	for _, f := range strings.Fields(string(data)) {
		if strings.HasPrefix(f, "pid=") {
			if pid, err := strconv.Atoi(strings.TrimPrefix(f, "pid=")); err == nil {
				return pid
			}
		}
	}
	return 0
}

func runGitBytes(dir string, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-c", "core.symlinks=false"}, args...)
	cmd := exec.Command("git", fullArgs...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
