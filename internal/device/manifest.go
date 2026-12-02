package device

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// PeerNode summarizes another host reachable on the user's Tailscale mesh.
type PeerNode struct {
	HostName string `yaml:"hostname" json:"hostname"`
	OS       string `yaml:"os" json:"os"`
	IP       string `yaml:"ip" json:"ip"`
	Online   bool   `yaml:"online" json:"online"`
}

// Manifest captures a device's runtime environment capabilities and session tendency
// so cross-device agents never hallucinate that a foreign machine matches their local host.
type Manifest struct {
	DeviceID       string     `yaml:"device_id" json:"device_id"`
	Hostname       string     `yaml:"hostname" json:"hostname"`
	OS             string     `yaml:"os" json:"os"`
	Arch           string     `yaml:"arch" json:"arch"`
	Shell          string     `yaml:"shell" json:"shell"`
	HomeDir        string     `yaml:"home_dir" json:"home_dir"`
	GPUs           []string   `yaml:"gpus,omitempty" json:"gpus,omitempty"`
	Tools          []string   `yaml:"tools,omitempty" json:"tools,omitempty"`
	SSHHosts       []string   `yaml:"ssh_hosts,omitempty" json:"ssh_hosts,omitempty"`
	TailscaleIP    string     `yaml:"tailscale_ip,omitempty" json:"tailscale_ip,omitempty"`
	ReachablePeers []PeerNode `yaml:"reachable_peers,omitempty" json:"reachable_peers,omitempty"`
	Workspaces     []string   `yaml:"workspaces,omitempty" json:"workspaces,omitempty"`
	Tendency       string     `yaml:"tendency,omitempty" json:"tendency,omitempty"`
	UpdatedAt      string     `yaml:"updated_at" json:"updated_at"`
}

var probedTools = []string{
	"git", "ssh", "claude", "codex", "agy", "python3", "python",
	"node", "go", "cargo", "docker", "tailscale", "guestctl", "rclone",
}

// Detect builds a Manifest by safely probing non-secret local capabilities.
// It NEVER reads private keys, auth.json, .claude.json, or credentials.
func Detect(deviceID, tendency string, workspaces []string) *Manifest {
	hostname, _ := os.Hostname()
	home, _ := os.UserHomeDir()
	if strings.TrimSpace(deviceID) == "" {
		deviceID = sanitizeDeviceID(hostname)
	}

	shell := "sh"
	if runtime.GOOS == "windows" {
		shell = "powershell"
	} else if sh := os.Getenv("SHELL"); sh != "" {
		shell = filepath.Base(sh)
	}

	var tools []string
	for _, t := range probedTools {
		if _, err := exec.LookPath(t); err == nil {
			tools = append(tools, t)
		}
	}

	gpus := detectGPUs()
	sshHosts := detectSSHHostAliases(home)
	tsIP, peers := detectTailscale()

	if tendency == "" {
		tendency = defaultTendency(runtime.GOOS, len(gpus) > 0)
	}

	return &Manifest{
		DeviceID:       deviceID,
		Hostname:       hostname,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		Shell:          shell,
		HomeDir:        home,
		GPUs:           gpus,
		Tools:          tools,
		SSHHosts:       sshHosts,
		TailscaleIP:    tsIP,
		ReachablePeers: peers,
		Workspaces:     workspaces,
		Tendency:       tendency,
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
	}
}

// MarshalYAML serializes the Manifest cleanly for storage on devices/<device_id>/device/manifest.yaml.
func (m *Manifest) MarshalYAML() ([]byte, error) {
	return yaml.Marshal(m)
}

// ParseManifestYAML parses a Manifest from YAML bytes.
func ParseManifestYAML(data []byte) (*Manifest, error) {
	var m Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// IsPeerOnline checks whether peerHostname or peerDeviceID appears online in local Tailscale status.
func (m *Manifest) IsPeerOnline(peer *Manifest) (online bool, tailscaleIP string) {
	if m == nil || peer == nil {
		return false, ""
	}
	pHost := strings.ToLower(strings.TrimSpace(peer.Hostname))
	pDev := strings.ToLower(strings.TrimSpace(peer.DeviceID))
	pIP := strings.TrimSpace(peer.TailscaleIP)
	for _, n := range m.ReachablePeers {
		nh := strings.ToLower(strings.TrimSpace(n.HostName))
		if (pIP != "" && n.IP == pIP) || (pHost != "" && nh == pHost) || (pDev != "" && nh == pDev) {
			return n.Online, n.IP
		}
	}
	return false, ""
}

func defaultTendency(goos string, hasGPU bool) string {
	switch {
	case goos == "linux" && hasGPU:
		return "Linux GPU workstation: suited for training, simulation, heavy builds, and server operations."
	case goos == "linux":
		return "Linux host: suited for server automation, backend development, and CLI workflows."
	case goos == "windows":
		return "Windows workstation/laptop: suited for reading, writing, slides/docs, research, cross-platform code work, and remote monitoring."
	default:
		return "General workstation: logical continuation and cross-platform development."
	}
}

func detectGPUs() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var gpus []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			gpus = append(gpus, line)
		}
	}
	return gpus
}

// detectSSHHostAliases extracts ONLY Host alias names from ~/.ssh/config (never keys or host IPs).
func detectSSHHostAliases(home string) []string {
	if home == "" {
		return nil
	}
	f, err := os.Open(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := make(map[string]struct{})
	var hosts []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Host") {
			for _, h := range fields[1:] {
				if strings.ContainsAny(h, "*?!") {
					continue
				}
				if _, ok := seen[h]; !ok {
					seen[h] = struct{}{}
					hosts = append(hosts, h)
				}
			}
		}
	}
	sort.Strings(hosts)
	return hosts
}

func detectTailscale() (selfIP string, peers []PeerNode) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "tailscale", "status", "--json")
	out, err := cmd.Output()
	if err != nil {
		return "", nil
	}
	var raw struct {
		Self struct {
			TailscaleIPs []string `json:"TailscaleIPs"`
		} `json:"Self"`
		Peer map[string]struct {
			HostName     string   `json:"HostName"`
			OS           string   `json:"OS"`
			TailscaleIPs []string `json:"TailscaleIPs"`
			Online       bool     `json:"Online"`
		} `json:"Peer"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return "", nil
	}
	if len(raw.Self.TailscaleIPs) > 0 {
		selfIP = raw.Self.TailscaleIPs[0]
	}
	for _, p := range raw.Peer {
		ip := ""
		if len(p.TailscaleIPs) > 0 {
			ip = p.TailscaleIPs[0]
		}
		peers = append(peers, PeerNode{
			HostName: p.HostName,
			OS:       p.OS,
			IP:       ip,
			Online:   p.Online,
		})
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].HostName < peers[j].HostName })
	return selfIP, peers
}

func sanitizeDeviceID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '.' || r == ' ' {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return runtime.GOOS + "-device"
	}
	return b.String()
}
