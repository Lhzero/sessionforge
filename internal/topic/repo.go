package topic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Lhzero/sessionforge/internal/adapters"
	"github.com/Lhzero/sessionforge/internal/device"
	"github.com/Lhzero/sessionforge/internal/index"
	"github.com/Lhzero/sessionforge/internal/ir"
	"github.com/Lhzero/sessionforge/internal/redact"
)

// SourceCursor tracks incremental ingestion byte offset for a native session file.
type SourceCursor struct {
	Agent           ir.AgentKind `json:"agent"`
	NativeThreadRef string       `json:"native_thread_ref"`
	SourcePath      string       `json:"source_path"`
	Offset          int64        `json:"offset"`
	LastSeq         int          `json:"last_seq"`
	HeadHash        string       `json:"head_hash,omitempty"`
	UpdatedAt       string       `json:"updated_at"`
}

// PeerWatermark tracks how far this device has already synced another peer device's branch.
type PeerWatermark struct {
	LastSyncedCommit     string `json:"last_synced_commit"`
	LastSyncedCheckpoint string `json:"last_synced_checkpoint"`
	LastAttachedAt       string `json:"last_attached_at"`
}

// SyncState is stored exclusively on devices/<this_device>/sync_state.json (single-writer, zero conflict).
type SyncState struct {
	DeviceID        string                   `json:"device_id"`
	IngestedSources map[string]SourceCursor  `json:"ingested_sources"`
	PeerWatermarks  map[string]PeerWatermark `json:"peer_watermarks"`
}

// PeerRadarItem summarizes unseen progress on one peer device branch (for <60 token L0 radar).
type PeerRadarItem struct {
	Topic            string   `json:"topic"`
	PeerDeviceID     string   `json:"peer_device_id"`
	PeerOS           string   `json:"peer_os,omitempty"`
	PeerHeadSHA      string   `json:"peer_head_sha"`
	WatermarkSHA     string   `json:"watermark_sha,omitempty"`
	AheadCheckpoints int      `json:"ahead_checkpoints"`
	LatestTitles     []string `json:"latest_titles"`
	LatestUpdatedAt  string   `json:"latest_updated_at"`
}

// DeltaAttachment is the complete output returned by AttachPeerDelta (for CLI & MCP).
type DeltaAttachment struct {
	Topic              string          `json:"topic"`
	LocalDeviceID      string          `json:"local_device_id"`
	PeerDeviceID       string          `json:"peer_device_id"`
	EnvDiff            *device.EnvDiff `json:"env_diff"`
	Checkpoints        []ir.Checkpoint `json:"checkpoints"`
	PreviousWatermark  string          `json:"previous_watermark,omitempty"`
	NewWatermark       string          `json:"new_watermark"`
	RenderedMarkdown   string          `json:"rendered_markdown"`
}

func DeviceBranchName(deviceID string) string {
	return "devices/" + deviceID
}

// LoadSyncState reads this device's sync_state.json from its branch (or returns an initialized state).
func LoadSyncState(repoDir, deviceID string) (*SyncState, error) {
	st := &SyncState{
		DeviceID:        deviceID,
		IngestedSources: map[string]SourceCursor{},
		PeerWatermarks:  map[string]PeerWatermark{},
	}
	raw, err := gitShow(repoDir, DeviceBranchName(deviceID), "sync_state.json")
	if err != nil {
		return st, nil
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("parse sync_state.json: %w", err)
	}
	if st.IngestedSources == nil {
		st.IngestedSources = map[string]SourceCursor{}
	}
	if st.PeerWatermarks == nil {
		st.PeerWatermarks = map[string]PeerWatermark{}
	}
	return st, nil
}

// CommitIngest writes newly ingested, redacted turns and an L0/L1 checkpoint onto devices/<this_device>.
func CommitIngest(
	ctx context.Context,
	repoDir string,
	devManifest *device.Manifest,
	sourcePath string,
	ingest *adapters.IngestResult,
	sumCfg ir.SummarizeConfig,
) (*ir.Checkpoint, error) {
	if devManifest == nil || devManifest.DeviceID == "" {
		return nil, errors.New("device manifest with device_id is required")
	}
	if ingest == nil || len(ingest.Turns) == 0 {
		return nil, errors.New("no new turns to commit")
	}
	branch := DeviceBranchName(devManifest.DeviceID)
	if err := checkoutOrCreateDeviceBranch(repoDir, branch); err != nil {
		return nil, err
	}
	state, err := LoadSyncState(repoDir, devManifest.DeviceID)
	if err != nil {
		return nil, err
	}

	// Write device/manifest.yaml & device/tendency.md
	if err := os.MkdirAll(filepath.Join(repoDir, "device"), 0o700); err != nil {
		return nil, err
	}
	mYAML, err := devManifest.MarshalYAML()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(repoDir, "device", "manifest.yaml"), mYAML, 0o600); err != nil {
		return nil, err
	}
	stagePaths := []string{"device/manifest.yaml"}
	if devManifest.Tendency != "" {
		if err := os.WriteFile(filepath.Join(repoDir, "device", "tendency.md"), []byte(devManifest.Tendency+"\n"), 0o600); err != nil {
			return nil, err
		}
		stagePaths = append(stagePaths, "device/tendency.md")
	}

	// Append compact L2 turns to turns/<agent>_<stable_thread_key>.jsonl
	turnsRel := filepath.ToSlash(filepath.Join("turns", fmt.Sprintf("%s_%s.jsonl", ingest.Agent, stableThreadFileKey(ingest.NativeThreadRef))))
	turnsAbs := filepath.Join(repoDir, filepath.FromSlash(turnsRel))
	if err := os.MkdirAll(filepath.Dir(turnsAbs), 0o700); err != nil {
		return nil, err
	}
	tf, err := os.OpenFile(turnsAbs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	for _, turn := range ingest.Turns {
		line, err := json.Marshal(turn)
		if err != nil {
			_ = tf.Close()
			return nil, err
		}
		if _, err := tf.Write(append(line, '\n')); err != nil {
			_ = tf.Close()
			return nil, err
		}
	}
	if err := tf.Close(); err != nil {
		return nil, err
	}
	stagePaths = append(stagePaths, turnsRel)

	// Build L0/L1 checkpoint
	cleanSrcTitle, _ := redact.SanitizeText(ingest.SourceTitle)
	l0Title, l1Summary, filesTouched, artifacts := ir.BuildCheckpointDigest(ctx, ingest.Turns, cleanSrcTitle, sumCfg)
	now := time.Now().UTC()
	nextNum := maxLocalCheckpointSeq(repoDir) + 1
	cpID := fmt.Sprintf("%04d_%s_%s", nextNum, now.Format("20060102T150405Z"), string(ingest.Agent))

	cp := ir.Checkpoint{
		CheckpointID:     cpID,
		DeviceID:         devManifest.DeviceID,
		OS:               devManifest.OS,
		Agent:            ingest.Agent,
		NativeThreadRef:  ingest.NativeThreadRef,
		SourceTitle:      cleanSrcTitle,
		CreatedAt:        now.Format(time.RFC3339),
		L0Title:          l0Title,
		L1Summary:        l1Summary,
		FilesTouched:     filesTouched,
		Artifacts:        artifacts,
		TurnStartSeq:     ingest.Turns[0].Seq,
		TurnEndSeq:       ingest.Turns[len(ingest.Turns)-1].Seq,
		TurnCount:        len(ingest.Turns),
		TurnsFile:        turnsRel,
		RedactionSummary: redact.FormatSummary(ingest.Findings),
	}

	cpDir := filepath.Join(repoDir, "checkpoints")
	if err := os.MkdirAll(cpDir, 0o700); err != nil {
		return nil, err
	}
	cpJSON, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return nil, err
	}
	cpJSONRel := "checkpoints/" + cpID + ".json"
	cpMDRel := "checkpoints/" + cpID + ".md"
	if err := os.WriteFile(filepath.Join(repoDir, filepath.FromSlash(cpJSONRel)), cpJSON, 0o600); err != nil {
		return nil, err
	}
	cpMD := fmt.Sprintf("# %s\n\n- Device: `%s` (%s)\n- Agent: `%s` (thread `%s`)\n- Created: %s\n- Redaction: `%s`\n\n%s\n",
		cp.L0Title, cp.DeviceID, cp.OS, cp.Agent, cp.NativeThreadRef, cp.CreatedAt, cp.RedactionSummary, cp.L1Summary)
	if err := os.WriteFile(filepath.Join(repoDir, filepath.FromSlash(cpMDRel)), []byte(cpMD), 0o600); err != nil {
		return nil, err
	}
	stagePaths = append(stagePaths, cpJSONRel, cpMDRel)

	// Update incremental source cursor
	srcKey := fmt.Sprintf("%s:%s", ingest.Agent, filepath.ToSlash(sourcePath))
	state.IngestedSources[srcKey] = SourceCursor{
		Agent:           ingest.Agent,
		NativeThreadRef: ingest.NativeThreadRef,
		SourcePath:      sourcePath,
		Offset:          ingest.NextOffset,
		LastSeq:         ingest.NextSeq,
		HeadHash:        ingest.HeadHash,
		UpdatedAt:       now.Format(time.RFC3339),
	}
	stateRaw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(repoDir, "sync_state.json"), stateRaw, 0o600); err != nil {
		return nil, err
	}
	stagePaths = append(stagePaths, "sync_state.json")

	if err := commitBranchPaths(repoDir, devManifest.DeviceID, fmt.Sprintf("checkpoint %s: %s", cpID, l0Title), stagePaths...); err != nil {
		return nil, err
	}
	return &cp, nil
}

// ListPeerDevices returns all device IDs that have a branch refs/heads/devices/<id> in this topic repo.
func ListPeerDevices(repoDir string) ([]string, error) {
	out, err := runGit(repoDir, "for-each-ref", "--format=%(refname:short)", "refs/heads/devices/")
	if err != nil {
		return nil, err
	}
	var devs []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "devices/") {
			devs = append(devs, strings.TrimPrefix(line, "devices/"))
		}
	}
	sort.Strings(devs)
	return devs, nil
}

// PeerRadar computes zero-noise L0 unread counts for every peer device branch in this topic
// WITHOUT switching branches or mutating the working tree.
func PeerRadar(topicSlug, repoDir, thisDeviceID string) ([]PeerRadarItem, error) {
	state, err := LoadSyncState(repoDir, thisDeviceID)
	if err != nil {
		return nil, err
	}
	peers, err := ListPeerDevices(repoDir)
	if err != nil {
		return nil, err
	}
	var items []PeerRadarItem
	for _, peerID := range peers {
		if peerID == thisDeviceID {
			continue
		}
		peerBranch := DeviceBranchName(peerID)
		headSHA, err := resolveBranchSHA(repoDir, peerBranch)
		if err != nil {
			continue
		}
		wm := state.PeerWatermarks[peerID]
		cps, err := readPeerCheckpointsAfter(repoDir, peerBranch, wm.LastSyncedCheckpoint)
		if err != nil {
			continue
		}
		peerOS := ""
		if mBytes, err := gitShow(repoDir, peerBranch, "device/manifest.yaml"); err == nil {
			if pm, err := device.ParseManifestYAML(mBytes); err == nil {
				peerOS = pm.OS
			}
		}
		var titles []string
		latestAt := ""
		for _, cp := range cps {
			titles = append(titles, cp.L0Title)
			if cp.CreatedAt > latestAt {
				latestAt = cp.CreatedAt
			}
		}
		if len(titles) > 3 {
			titles = titles[len(titles)-3:]
		}
		items = append(items, PeerRadarItem{
			Topic:            topicSlug,
			PeerDeviceID:     peerID,
			PeerOS:           peerOS,
			PeerHeadSHA:      headSHA,
			WatermarkSHA:     wm.LastSyncedCommit,
			AheadCheckpoints: len(cps),
			LatestTitles:     titles,
			LatestUpdatedAt:  latestAt,
		})
	}
	return items, nil
}

// FormatRadarHint renders a compact (<60 token) L0 radar status line for SessionStart hooks & MCP.
func FormatRadarHint(items []PeerRadarItem) string {
	var parts []string
	for _, it := range items {
		if it.AheadCheckpoints <= 0 {
			continue
		}
		preview := strings.Join(it.LatestTitles, "; ")
		parts = append(parts, fmt.Sprintf("%s/%s (+%d: %s)", it.Topic, it.PeerDeviceID, it.AheadCheckpoints, preview))
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("[SessionForge] Unread peer updates: %s. Call attach_peer_delta ONLY if you want to sync them into this session.", strings.Join(parts, " | "))
}

// AttachPeerDelta builds an Environment-Aware L1 Delta Context Pack from peerDeviceID's unseen checkpoints,
// optionally advancing this device's watermark and recording the graft on devices/<this_device>.
func AttachPeerDelta(
	topicSlug string,
	repoDir string,
	localManifest *device.Manifest,
	peerDeviceID string,
	mode device.ContinueMode,
	sharedResources []string,
	advanceWatermark bool,
	fullReplay bool,
) (*DeltaAttachment, error) {
	if localManifest == nil || localManifest.DeviceID == "" {
		return nil, errors.New("local device manifest is required")
	}
	peerBranch := DeviceBranchName(peerDeviceID)
	peerHeadSHA, err := resolveBranchSHA(repoDir, peerBranch)
	if err != nil {
		return nil, fmt.Errorf("peer device branch %q not found in topic %q", peerDeviceID, topicSlug)
	}

	var peerManifest *device.Manifest
	if mBytes, err := gitShow(repoDir, peerBranch, "device/manifest.yaml"); err == nil {
		peerManifest, _ = device.ParseManifestYAML(mBytes)
	}
	if peerManifest == nil {
		peerManifest = &device.Manifest{DeviceID: peerDeviceID, OS: "unknown"}
	}

	state, err := LoadSyncState(repoDir, localManifest.DeviceID)
	if err != nil {
		return nil, err
	}
	prevWM := state.PeerWatermarks[peerDeviceID]
	afterCP := prevWM.LastSyncedCheckpoint
	if fullReplay {
		afterCP = ""
	}
	cps, err := readPeerCheckpointsAfter(repoDir, peerBranch, afterCP)
	if err != nil {
		return nil, err
	}

	envDiff := device.ComputeEnvDiff(localManifest, peerManifest, mode, sharedResources)

	var md strings.Builder
	md.WriteString(envDiff.BannerMarkdown)
	md.WriteString("\n---\n\n")
	md.WriteString(fmt.Sprintf("## Synced Delta from `%s` (Topic: `%s`, %d new milestone(s))\n\n", peerDeviceID, topicSlug, len(cps)))
	if len(cps) == 0 {
		md.WriteString("_No new checkpoints since last watermark (`" + prevWM.LastSyncedCheckpoint + "`). Pass `full_replay=true` to inspect all history._\n")
	} else {
		for _, cp := range cps {
			md.WriteString(fmt.Sprintf("### [%s] %s\n", cp.CheckpointID, cp.L0Title))
			md.WriteString(fmt.Sprintf("- **Origin**: `%s` (`%s`, agent=`%s`, time=`%s`, turns=`%d..%d`)\n",
				cp.DeviceID, cp.OS, cp.Agent, cp.CreatedAt, cp.TurnStartSeq, cp.TurnEndSeq))
			md.WriteString("\n" + cp.L1Summary + "\n\n")
		}
	}

	rendered := strings.TrimSpace(md.String())
	lastCPID := prevWM.LastSyncedCheckpoint
	if len(cps) > 0 {
		lastCPID = cps[len(cps)-1].CheckpointID
	}

	if advanceWatermark && len(cps) > 0 {
		localBranch := DeviceBranchName(localManifest.DeviceID)
		if err := checkoutOrCreateDeviceBranch(repoDir, localBranch); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Join(repoDir, "device"), 0o700); err != nil {
			return nil, err
		}
		var stagePaths []string
		if mYAML, err := localManifest.MarshalYAML(); err == nil {
			if err := os.WriteFile(filepath.Join(repoDir, "device", "manifest.yaml"), mYAML, 0o600); err == nil {
				stagePaths = append(stagePaths, "device/manifest.yaml")
			}
		}
		graftDir := filepath.Join(repoDir, "grafts")
		if err := os.MkdirAll(graftDir, 0o700); err != nil {
			return nil, err
		}
		graftName := fmt.Sprintf("from_%s_%s.md", sanitizeSlug(peerDeviceID), sanitizeSlug(lastCPID))
		graftRel := "grafts/" + graftName
		if err := os.WriteFile(filepath.Join(graftDir, graftName), []byte(rendered+"\n"), 0o600); err != nil {
			return nil, err
		}
		stagePaths = append(stagePaths, graftRel)
		state.PeerWatermarks[peerDeviceID] = PeerWatermark{
			LastSyncedCommit:     peerHeadSHA,
			LastSyncedCheckpoint: lastCPID,
			LastAttachedAt:       time.Now().UTC().Format(time.RFC3339),
		}
		stRaw, err := json.MarshalIndent(state, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(repoDir, "sync_state.json"), stRaw, 0o600); err != nil {
			return nil, err
		}
		stagePaths = append(stagePaths, "sync_state.json")
		if err := commitBranchPaths(repoDir, localManifest.DeviceID, fmt.Sprintf("graft %s..%s from %s", prevWM.LastSyncedCheckpoint, lastCPID, peerDeviceID), stagePaths...); err != nil {
			return nil, err
		}
	}

	return &DeltaAttachment{
		Topic:             topicSlug,
		LocalDeviceID:     localManifest.DeviceID,
		PeerDeviceID:      peerDeviceID,
		EnvDiff:           envDiff,
		Checkpoints:       cps,
		PreviousWatermark: prevWM.LastSyncedCheckpoint,
		NewWatermark:      lastCPID,
		RenderedMarkdown:  rendered,
	}, nil
}

// ReadPeerTurn performs lazy L2 drill-down: locates turnID (and optional ±window neighboring turns)
// directly from devices/<peer>/turns/*.jsonl via git plumbing without changing branches.
func ReadPeerTurn(repoDir, peerDeviceID, turnID string, window int) ([]ir.Turn, error) {
	if window < 0 {
		window = 0
	}
	if window > 50 {
		window = 50
	}
	peerBranch := DeviceBranchName(peerDeviceID)
	files, err := gitListTree(repoDir, peerBranch, "turns")
	if err != nil {
		return nil, fmt.Errorf("list turns on %s: %w", peerBranch, err)
	}
	for _, f := range files {
		if !strings.HasSuffix(f, ".jsonl") {
			continue
		}
		raw, err := gitShow(repoDir, peerBranch, f)
		if err != nil {
			continue
		}
		var all []ir.Turn
		matchIdx := -1
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var t ir.Turn
			if json.Unmarshal(sc.Bytes(), &t) == nil {
				if t.TurnID == turnID {
					matchIdx = len(all)
				}
				all = append(all, t)
			}
		}
		if matchIdx >= 0 {
			lo := 0
			if matchIdx > window {
				lo = matchIdx - window
			}
			hi := len(all)
			if len(all)-matchIdx-1 > window {
				hi = matchIdx + window + 1
			}
			return all[lo:hi], nil
		}
	}
	return nil, fmt.Errorf("turn %q not found on device branch %q", turnID, peerDeviceID)
}

// ReindexTopic atomically replaces topicSlug's document set in the strictly local BM25 search index.
func ReindexTopic(topicSlug, repoDir string, idx *index.LocalIndex) (int, error) {
	peers, err := ListPeerDevices(repoDir)
	if err != nil {
		return 0, err
	}
	var docs []index.Document
	for _, devID := range peers {
		branch := DeviceBranchName(devID)
		cps, _ := readPeerCheckpointsAfter(repoDir, branch, "")
		for _, cp := range cps {
			docs = append(docs, index.Document{
				DocID:     fmt.Sprintf("%s:%s:cp:%s", topicSlug, devID, cp.CheckpointID),
				Topic:     topicSlug,
				DeviceID:  devID,
				Agent:     string(cp.Agent),
				Kind:      "checkpoint",
				RefID:     cp.CheckpointID,
				Timestamp: cp.CreatedAt,
				Title:     cp.L0Title,
				Body:      cp.L1Summary,
			})
		}
		turnFiles, _ := gitListTree(repoDir, branch, "turns")
		for _, tf := range turnFiles {
			if !strings.HasSuffix(tf, ".jsonl") {
				continue
			}
			raw, err := gitShow(repoDir, branch, tf)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(bytes.NewReader(raw))
			sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
			for sc.Scan() {
				var t ir.Turn
				if json.Unmarshal(sc.Bytes(), &t) != nil {
					continue
				}
				var body strings.Builder
				body.WriteString(t.Text)
				for _, tool := range t.Tools {
					if tool.Summary != "" {
						body.WriteString(" " + tool.Summary)
					}
					if tool.OutputPreview != "" {
						body.WriteString(" " + tool.OutputPreview)
					}
				}
				if strings.TrimSpace(body.String()) == "" {
					continue
				}
				docs = append(docs, index.Document{
					DocID:     fmt.Sprintf("%s:%s:turn:%s", topicSlug, devID, t.TurnID),
					Topic:     topicSlug,
					DeviceID:  devID,
					Agent:     string(t.Origin.Agent),
					Kind:      "turn",
					RefID:     t.TurnID,
					Timestamp: t.Timestamp,
					Title:     fmt.Sprintf("[%s/%s] %s", devID, t.Origin.Agent, t.Role),
					Body:      body.String(),
				})
			}
		}
	}
	return len(docs), idx.ReplaceTopic(topicSlug, docs)
}

// ---- Git Plumbing Helpers ----

func checkoutOrCreateDeviceBranch(repoDir, branch string) error {
	if statusOut, err := runGit(repoDir, "status", "--porcelain"); err == nil && strings.TrimSpace(statusOut) != "" {
		return fmt.Errorf("local topic repo %s has uncommitted changes; refusing to overwrite worktree", repoDir)
	}
	if _, err := runGit(repoDir, "rev-parse", "--verify", "refs/heads/"+branch); err == nil {
		_, err = runGit(repoDir, "checkout", branch)
		return err
	}
	if _, err := runGit(repoDir, "checkout", "--orphan", branch); err != nil {
		return err
	}
	_, _ = runGit(repoDir, "rm", "-rf", "--ignore-unmatch", ".")
	return nil
}

func commitBranchPaths(repoDir, deviceID, msg string, paths ...string) error {
	if len(paths) == 0 {
		return errors.New("no paths to stage")
	}
	args := append([]string{"add", "--"}, paths...)
	if _, err := runGit(repoDir, args...); err != nil {
		return err
	}
	_, err := runGit(repoDir,
		"-c", "user.name="+deviceID,
		"-c", "user.email="+deviceID+"@sessionforge.local",
		"commit", "--allow-empty", "-m", msg,
	)
	return err
}

func readPeerCheckpointsAfter(repoDir, branch, afterID string) ([]ir.Checkpoint, error) {
	files, err := gitListTree(repoDir, branch, "checkpoints")
	if err != nil {
		return nil, nil
	}
	var out []ir.Checkpoint
	for _, f := range files {
		if !strings.HasSuffix(f, ".json") {
			continue
		}
		raw, err := gitShow(repoDir, branch, f)
		if err != nil {
			continue
		}
		var cp ir.Checkpoint
		if json.Unmarshal(raw, &cp) != nil {
			continue
		}
		if afterID != "" && !checkpointGreater(cp.CheckpointID, afterID) {
			continue
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return checkpointLess(out[i].CheckpointID, out[j].CheckpointID) })
	return out, nil
}

func maxLocalCheckpointSeq(repoDir string) uint64 {
	entries, err := os.ReadDir(filepath.Join(repoDir, "checkpoints"))
	if err != nil {
		return 0
	}
	var maxSeq uint64
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			id := strings.TrimSuffix(e.Name(), ".json")
			if seq := checkpointSeq(id); seq > maxSeq {
				maxSeq = seq
			}
		}
	}
	return maxSeq
}

func checkpointSeq(id string) uint64 {
	prefix := id
	if idx := strings.IndexByte(id, '_'); idx > 0 {
		prefix = id[:idx]
	}
	v, err := strconv.ParseUint(prefix, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func checkpointLess(a, b string) bool {
	sa, sb := checkpointSeq(a), checkpointSeq(b)
	if sa != sb {
		return sa < sb
	}
	return a < b
}

func checkpointGreater(a, b string) bool {
	return checkpointLess(b, a)
}

func resolveBranchSHA(repoDir, branch string) (string, error) {
	out, err := runGit(repoDir, "rev-parse", "--verify", "refs/heads/"+branch)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func gitShow(repoDir, branch, relPath string) ([]byte, error) {
	out, err := runGit(repoDir, "show", fmt.Sprintf("refs/heads/%s:%s", branch, filepath.ToSlash(relPath)))
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

func gitListTree(repoDir, branch, subDir string) ([]string, error) {
	out, err := runGit(repoDir, "ls-tree", "-r", "--name-only", "refs/heads/"+branch, "--", subDir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files, nil
}

func runGit(dir string, args ...string) (string, error) {
	fullArgs := append([]string{"-c", "core.symlinks=false"}, args...)
	cmd := exec.Command("git", fullArgs...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func stableThreadFileKey(s string) string {
	clean := sanitizeSlug(s)
	if len(clean) <= 16 {
		return clean
	}
	sum := sha256.Sum256([]byte(s))
	return clean[:8] + "_" + hex.EncodeToString(sum[:4])
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}
