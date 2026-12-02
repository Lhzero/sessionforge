package device

import (
	"fmt"
	"strings"
)

// ContinueMode explicitly instructs the receiving agent how to treat peer-originated context.
type ContinueMode string

const (
	// ModeLogical continues reasoning, conclusions, design, writing, and analysis without assuming peer OS/paths.
	ModeLogical ContinueMode = "mode_a_logical"
	// ModeLocalReground reproduces or adapts peer work natively on the current device's OS/toolchain.
	ModeLocalReground ContinueMode = "mode_b_local_reground"
	// ModeRemoteBridge delegates peer-specific actions remotely (SSH/guest-bridge) only when peer is online.
	ModeRemoteBridge ContinueMode = "mode_c_remote_bridge"
)

// EnvDiff summarizes concrete differences between the local runtime and a peer session's origin runtime.
type EnvDiff struct {
	LocalDevice      string       `json:"local_device"`
	PeerDevice       string       `json:"peer_device"`
	SameOS           bool         `json:"same_os"`
	PeerOnline       bool         `json:"peer_online"`
	PeerTailscaleIP  string       `json:"peer_tailscale_ip,omitempty"`
	RecommendedMode  ContinueMode `json:"recommended_mode"`
	SharedSSHHosts   []string     `json:"shared_ssh_hosts,omitempty"`
	PeerOnlyTools    []string     `json:"peer_only_tools,omitempty"`
	LocalOnlyTools   []string     `json:"local_only_tools,omitempty"`
	GPUDelta         string       `json:"gpu_delta"`
	BannerMarkdown   string       `json:"banner_markdown"`
}

// ComputeEnvDiff generates the Environment Provenance & Anti-Hallucination Banner.
func ComputeEnvDiff(local, peer *Manifest, requestedMode ContinueMode, sharedResources []string) *EnvDiff {
	diff := &EnvDiff{}
	if local != nil {
		diff.LocalDevice = local.DeviceID
	}
	if peer != nil {
		diff.PeerDevice = peer.DeviceID
	}
	if local != nil && peer != nil {
		diff.SameOS = strings.EqualFold(local.OS, peer.OS)
		diff.PeerOnline, diff.PeerTailscaleIP = local.IsPeerOnline(peer)
		diff.SharedSSHHosts = intersect(local.SSHHosts, peer.SSHHosts)
		diff.PeerOnlyTools = subtract(peer.Tools, local.Tools)
		diff.LocalOnlyTools = subtract(local.Tools, peer.Tools)
		diff.GPUDelta = describeGPUDelta(local.GPUs, peer.GPUs)
	}

	mode := requestedMode
	if mode == "" {
		switch {
		case diff.PeerOnline && !diff.SameOS:
			mode = ModeLogical // Safe default; user can opt into remote bridge explicitly
		case diff.SameOS && len(diff.PeerOnlyTools) == 0:
			mode = ModeLocalReground
		default:
			mode = ModeLogical
		}
	}
	if mode == ModeRemoteBridge && !diff.PeerOnline {
		mode = ModeLogical
	}
	diff.RecommendedMode = mode
	diff.BannerMarkdown = renderBanner(local, peer, diff, sharedResources)
	return diff
}

func renderBanner(local, peer *Manifest, diff *EnvDiff, sharedResources []string) string {
	var b strings.Builder
	b.WriteString("## [SessionForge Environment Provenance & Anti-Hallucination Guardrails]\n\n")
	if local != nil {
		b.WriteString(fmt.Sprintf("- **Current Host (YOU ARE HERE)**: `%s` (`%s/%s`, shell=`%s`, GPUs=%s)\n",
			local.DeviceID, local.OS, local.Arch, local.Shell, formatList(local.GPUs, "none")))
		if local.Tendency != "" {
			b.WriteString(fmt.Sprintf("  - **Current Device Tendency**: %s\n", local.Tendency))
		}
	}
	if peer != nil {
		status := "OFFLINE / UNREACHABLE"
		if diff.PeerOnline {
			status = fmt.Sprintf("ONLINE (Tailscale %s)", diff.PeerTailscaleIP)
		}
		b.WriteString(fmt.Sprintf("- **Imported Context Origin**: `%s` (`%s/%s`, shell=`%s`, GPUs=%s, status=`%s`)\n",
			peer.DeviceID, peer.OS, peer.Arch, peer.Shell, formatList(peer.GPUs, "none"), status))
		if peer.Tendency != "" {
			b.WriteString(fmt.Sprintf("  - **Origin Device Tendency**: %s\n", peer.Tendency))
		}
	}

	b.WriteString(fmt.Sprintf("- **Active Continuation Mode**: `%s`\n", diff.RecommendedMode))
	if diff.GPUDelta != "" {
		b.WriteString(fmt.Sprintf("- **Hardware Delta**: %s\n", diff.GPUDelta))
	}
	if len(diff.PeerOnlyTools) > 0 {
		b.WriteString(fmt.Sprintf("- **Tools Present on Origin Only (NOT locally installed)**: `%s`\n", strings.Join(diff.PeerOnlyTools, "`, `")))
	}
	if len(diff.SharedSSHHosts) > 0 {
		b.WriteString(fmt.Sprintf("- **Shared Reachable Cloud/SSH Hosts**: `%s`\n", strings.Join(diff.SharedSSHHosts, "`, `")))
	}
	if len(sharedResources) > 0 {
		b.WriteString(fmt.Sprintf("- **Topic Shared Resources**: %s\n", strings.Join(sharedResources, "; ")))
	}

	b.WriteString("\n### Mandatory Execution Rules for This Synced Context\n")
	b.WriteString("1. **NEVER assume your local filesystem matches the origin host.** Paths mentioned in imported turns (e.g., ")
	if peer != nil && peer.HomeDir != "" {
		b.WriteString(fmt.Sprintf("`%s/...`", peer.HomeDir))
	} else {
		b.WriteString("origin-host paths")
	}
	b.WriteString(") belong to the origin device unless explicitly listed under Shared Resources.\n")
	switch diff.RecommendedMode {
	case ModeLogical:
		b.WriteString("2. **Mode A (Logical Continuation)**: Reuse conclusions, design decisions, code logic, and data findings directly. Do NOT waste turns checking whether origin-specific Linux/GPU/local services exist on this machine. If an action strictly requires the origin host, draft a concrete handoff command/task for that host instead.\n")
	case ModeLocalReground:
		b.WriteString("2. **Mode B (Local Re-grounding)**: Adapt commands and file paths natively to this machine's OS/shell (`")
		if local != nil {
			b.WriteString(local.OS + "/" + local.Shell)
		}
		b.WriteString("`) rather than replaying raw origin commands verbatim.\n")
	case ModeRemoteBridge:
		b.WriteString(fmt.Sprintf("2. **Mode C (Remote Bridge Available)**: Origin host `%s` is ONLINE. Keep local edits/notes on `%s`, and only invoke remote execution (SSH / guestctl) explicitly when origin-exclusive hardware or files are required.\n", diff.PeerDevice, diff.LocalDevice))
	}
	b.WriteString("3. **Lazy L2 Drill-Down**: The imported section below is an L1 delta summary. If you need exact raw command output, stack traces, or full turns, call `read_peer_turn` via MCP rather than guessing.\n")
	return b.String()
}

func describeGPUDelta(local, peer []string) string {
	switch {
	case len(local) == 0 && len(peer) > 0:
		return fmt.Sprintf("Origin has GPU (%s); current host has NO local GPU", strings.Join(peer, ", "))
	case len(local) > 0 && len(peer) == 0:
		return fmt.Sprintf("Current host has GPU (%s); origin had no local GPU", strings.Join(local, ", "))
	case len(local) == 0 && len(peer) == 0:
		return ""
	case strings.Join(local, ", ") == strings.Join(peer, ", "):
		return ""
	default:
		return fmt.Sprintf("Local GPU=%s vs Origin GPU=%s", strings.Join(local, ", "), strings.Join(peer, ", "))
	}
}

func intersect(a, b []string) []string {
	set := make(map[string]struct{}, len(b))
	for _, x := range b {
		set[x] = struct{}{}
	}
	var out []string
	for _, x := range a {
		if _, ok := set[x]; ok {
			out = append(out, x)
		}
	}
	return out
}

func subtract(a, b []string) []string {
	set := make(map[string]struct{}, len(b))
	for _, x := range b {
		set[x] = struct{}{}
	}
	var out []string
	for _, x := range a {
		if _, ok := set[x]; !ok {
			out = append(out, x)
		}
	}
	return out
}

func formatList(items []string, empty string) string {
	if len(items) == 0 {
		return empty
	}
	return strings.Join(items, ", ")
}
