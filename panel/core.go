// core.go — «هسته جونی» (jooony-core) integration: binary manager, per-tunnel
// config generation matching core/src/config.rs, and isolated
// jc-tun-<id>.service units under $SB_DIR/core-tunnels/<id>/.
// Nothing here touches sb-tun-* services or the sing-box tunnel engine.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	coreTagDefault  = "core-v0.6.2"
	coreSNIDefault  = "www.microsoft.com"
	coreWSDefault   = "/jooony"
	coreALPNDefault = "http/1.1"
	// Bind IPv4 wildcard explicitly: "[::]" relies on net.ipv6.bindv6only=0,
	// and on hosts with bindv6only=1 (or IPv6 disabled) IPv4 peers get
	// connection refused while the unit still looks healthy (sessions: 0).
	coreListenHost = "0.0.0.0"
	coreFwdListen  = "0.0.0.0"
	// coreProfileDefault is used only for newly created tunnels; existing
	// tunnels keep whatever profile is stored in their meta.json.
	coreProfileDefault = "adaptive"
	// default concurrent mux lanes for new tunnels (1..=8)
	coreStripeLanesDefault = 4
)

var (
	jcUnitRe  = regexp.MustCompile(`^jc-tun-[a-z0-9][a-z0-9_-]{0,31}\.service$`)
	coreTagRe = regexp.MustCompile(`^core-v[0-9A-Za-z._-]{1,32}$`)
)

func jcBin() string          { return binPath("jooony-core") }
func jcRoot() string         { return sbDir() + "/core-tunnels" }
func jcDir(id string) string { return jcRoot() + "/" + id }
func jcUnitName(id string) string {
	return "jc-tun-" + id + ".service"
}
func jcMetaPath(id string) string { return jcDir(id) + "/meta.json" }

// jcMeta is the panel-side bookkeeping record (never sent to the core as config).
type jcMeta struct {
	ID                string  `json:"id"`
	Name              string  `json:"name"`
	Role              string  `json:"role"`                   // entry (Iran) | exit (foreign)
	Mode              string  `json:"mode"`                   // direct | reverse
	Transport         string  `json:"transport"`              // auto | tcp | httpupgrade | kcp (legacy: tls | ws | httpupgrade_tls | quic)
	Tls               bool    `json:"tls,omitempty"`          // unified TLS flag: TLS over httpupgrade
	Profile           string  `json:"profile"`                // adaptive | balanced | ultra_speed | gaming (legacy aliases normalized)
	TunnelPort        string  `json:"tunnel_port"`            // tunnel listen port on the listener side
	Ports             string  `json:"ports"`                  // forwarded ports spec on the dialer side
	Protocol          string  `json:"protocol,omitempty"`     // always "both" (TCP+UDP); legacy tcp/udp tolerated
	StripeLanes       int     `json:"stripe_lanes,omitempty"` // concurrent mux lanes 1..=8 (0 = auto)
	RatioBalance      bool    `json:"ratio_balance,omitempty"`
	TargetRxRatio     float64 `json:"target_rx_ratio,omitempty"`
	RatioCapMBPerHour int     `json:"ratio_cap_mb_per_hour,omitempty"`
	Sni               string  `json:"sni,omitempty"`
	CdnIP             string  `json:"cdn_ip,omitempty"` // clean Cloudflare IP the dialer connects to (SNI stays Sni)
	WsPath            string  `json:"ws_path,omitempty"`
	PeerIP            string  `json:"peer_ip,omitempty"` // other side's IP (dialer peer)
	Key               string  `json:"key"`
	PeerKey           string  `json:"peer_key"`
	Psk               string  `json:"psk"`
	HealthPort        int     `json:"health_port,omitempty"`
	Unit              string  `json:"unit"`
	PeerNodeID        string  `json:"peer_node_id,omitempty"`
	PeerNodeIP        string  `json:"peer_node_ip,omitempty"`
	PeerPaired        bool    `json:"peer_paired,omitempty"`
	Created           string  `json:"created"`
	Updated           string  `json:"updated"`
	Version           string  `json:"version,omitempty"`
	RemoteTunnel      string  `json:"remote_tunnel_id,omitempty"`
	RemotePair        bool    `json:"remote_pair,omitempty"`
	EntryNode         string  `json:"entry_node,omitempty"`
	ExitNode          string  `json:"exit_node,omitempty"`
	// ProxyProtocol: HAProxy PROXY Protocol v2 (binary) header on each new
	// upstream TCP connection from the exit side (real client IP for 3x-ui /
	// Pasargad). core-v0.6.2+ only; default false = zero extra bytes.
	ProxyProtocol bool `json:"proxy_protocol,omitempty"`
}

// jcConfig mirrors core/src/config.rs Config exactly (field names + defaults).
type jcConfig struct {
	Role      string   `json:"role"`
	Mode      string   `json:"mode"`
	Transport string   `json:"transport"`
	Chain     []string `json:"chain,omitempty"`
	Profile   string   `json:"profile"`
	Listen    string   `json:"listen"`
	Peer      string   `json:"peer"`
	Key       string   `json:"key"`
	PeerKey   string   `json:"peer_key"`
	Psk       string   `json:"psk"`
	FwdPorts  string   `json:"fwd_ports"`
	FwdListen string   `json:"fwd_listen"`
	Protocol  string   `json:"protocol,omitempty"`
	Sni       string   `json:"sni"`
	WsPath    string   `json:"ws_path"`
	Alpn      string   `json:"alpn"`
	// HttpupgradeTLS wraps the httpupgrade HTTP in TLS (SNI/Host = sni) so
	// Cloudflare orange-cloud/CDN HTTPS ports can terminate and forward it.
	HttpupgradeTLS    bool    `json:"httpupgrade_tls,omitempty"`
	Tls               bool    `json:"tls,omitempty"` // unified TLS flag (0.5.0): explicit toggle for httpupgrade
	HealthListen      string  `json:"health_listen"`
	StateDir          string  `json:"state_dir,omitempty"`
	StripeLanes       int     `json:"stripe_lanes,omitempty"`
	RatioBalance      bool    `json:"ratio_balance,omitempty"`
	TargetRxRatio     float64 `json:"target_rx_ratio,omitempty"`
	RatioCapMBPerHour int     `json:"ratio_cap_mb_per_hour,omitempty"`
	// ProxyProtocol: v2 PROXY header once per new upstream TCP conn (core-v0.6.2+)
	ProxyProtocol bool `json:"proxy_protocol,omitempty"`
}

// jcNormOptions validates/normalizes optional 0.3.0 tuning fields:
// stripe_lanes 0 = auto (core picks per profile), 1..=8 manual; ratio_balance
// defaults off, with target_rx_ratio 1.0 and ratio_cap_mb_per_hour 25 when
// enabled.
func jcNormOptions(m *jcMeta) error {
	if m.StripeLanes < 0 || m.StripeLanes > 8 {
		return fmt.Errorf("stripe_lanes must be between 1 and 8 (0 = auto)")
	}
	if m.RatioBalance {
		if m.TargetRxRatio == 0 {
			m.TargetRxRatio = 1.0
		}
		if m.RatioCapMBPerHour == 0 {
			m.RatioCapMBPerHour = 25
		}
		if !(m.TargetRxRatio >= 0.1 && m.TargetRxRatio <= 5.0) {
			return fmt.Errorf("target_rx_ratio must be between 0.1 and 5")
		}
		if m.RatioCapMBPerHour < 1 || m.RatioCapMBPerHour > 100 {
			return fmt.Errorf("ratio_cap_mb_per_hour must be between 1 and 100")
		}
	} else {
		m.TargetRxRatio = 0
		m.RatioCapMBPerHour = 0
	}
	return nil
}

func readJCMeta(id string) (jcMeta, error) {
	var m jcMeta
	if !tunIDRe.MatchString(id) {
		return m, fmt.Errorf("invalid tunnel id")
	}
	b, err := os.ReadFile(jcMetaPath(id))
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "[jooony-panel] warning: orphan core tunnel %q: meta.json missing at %s\n", id, jcMetaPath(id))
		}
		return m, fmt.Errorf("jooony-core tunnel not found")
	}
	err = json.Unmarshal(b, &m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[jooony-panel] warning: corrupt meta.json for %q at %s: %v\n", id, jcMetaPath(id), err)
		return m, fmt.Errorf("jooony-core tunnel not found")
	}
	return m, nil
}

func saveJCMeta(m jcMeta) error {
	if !tunIDRe.MatchString(m.ID) {
		return fmt.Errorf("invalid tunnel id")
	}
	if err := os.MkdirAll(jcDir(m.ID), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := jcMetaPath(m.ID) + ".part"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, jcMetaPath(m.ID))
}

func listJCMetas() []jcMeta {
	ents, err := os.ReadDir(jcRoot())
	if err != nil {
		return nil
	}
	var out []jcMeta
	for _, e := range ents {
		if !e.IsDir() || !tunIDRe.MatchString(e.Name()) {
			continue
		}
		if m, err := readJCMeta(e.Name()); err == nil {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created != out[j].Created {
			return out[i].Created < out[j].Created
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// jcDialer reports whether this side dials the tunnel transport:
// direct → entry dials exit; reverse → exit dials entry.
// Forward listening is role-based, not mode-based: entry always binds
// fwd_ports, exit always dials 127.0.0.1:<port> (see core/src/proxy.rs).
func jcDialer(role, mode string) bool {
	return (role == "entry" && mode == "direct") || (role == "exit" && mode == "reverse")
}

// udpOnlyTransport reports whether the tunnel carries no TCP control port, so
// a TCP dial to the tunnel port is meaningless and would always report
// "connection refused" (kcp, plus legacy quic metas). For those, the health
// session count is the truth.
func udpOnlyTransport(tr string) bool {
	switch strings.ToLower(strings.TrimSpace(tr)) {
	case "kcp", "quic":
		return true
	}
	return false
}

// coreProfileAliases maps legacy profile names onto the 4 core-v0.6.0
// profiles so old meta.json files keep working after the upgrade.
var coreProfileAliases = map[string]string{
	"throughput":  "ultra_speed",
	"low_latency": "gaming",
	"fast":        "gaming",
	"extreme":     "ultra_speed",
	"stealth":     "balanced",
}

// normalizeCoreProfile resolves legacy aliases; unknown names pass through
// unchanged so validCoreProfile can reject them.
func normalizeCoreProfile(profile string) string {
	p := strings.ToLower(strings.TrimSpace(profile))
	if p == "" {
		return coreProfileDefault
	}
	if c, ok := coreProfileAliases[p]; ok {
		return c
	}
	return p
}

// validCoreProfile reports whether the profile name is accepted by the core
// (adaptive + 3 manual profiles; legacy aliases normalize onto them).
func validCoreProfile(profile string) bool {
	switch normalizeCoreProfile(profile) {
	case "adaptive", "balanced", "ultra_speed", "gaming":
		return true
	}
	return false
}

func coreTagNorm(tag string) string {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return coreTagDefault
	}
	if !strings.HasPrefix(tag, "core-v") {
		tag = "core-v" + strings.TrimPrefix(tag, "v")
	}
	return tag
}

func coreAssetURL(arch, tag string) string {
	if arch != "arm64" {
		arch = "amd64"
	}
	return fmt.Sprintf("https://github.com/%s/releases/download/%s/jooony-core-linux-%s", githubRepo, coreTagNorm(tag), arch)
}

func runCoreBin(args ...string) (string, error) {
	ctxBin := jcBin()
	if _, err := os.Stat(ctxBin); err != nil {
		return "", fmt.Errorf("jooony-core not installed (%s)", ctxBin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, ctxBin, args...).CombinedOutput()
	txt := strings.TrimSpace(string(out))
	if err != nil {
		return txt, fmt.Errorf("jooony-core %s failed: %v (%s)", strings.Join(args, " "), err, txt)
	}
	return txt, nil
}

func coreInstalledVersion() string {
	out, err := runCoreBin("version")
	if err != nil {
		return ""
	}
	out = strings.TrimSpace(strings.Split(out, "\n")[0])
	if !regexp.MustCompile(`^\d+\.\d+\.\d+`).MatchString(out) {
		return ""
	}
	return out
}

// cfHTTPSPorts are the ports Cloudflare's edge accepts HTTPS/WebSocket on.
// Cloudflare always dials the ORIGIN on 443 unless a dashboard Origin Rule
// rewrites the destination port, so 443 is the only zero-config choice.
var cfHTTPSPorts = map[int]bool{443: true, 2053: true, 2083: true, 2087: true, 2096: true, 8443: true}

// jcValidCDNSNI reports whether sni can be used as the Cloudflare TLS SNI and
// HTTP Host: it must be the orange-cloud domain — never blank (buildJCConfig
// would silently fall back to www.microsoft.com) and never a bare IP.
func jcValidCDNSNI(sni string) bool {
	sni = strings.TrimSpace(sni)
	if sni == "" || net.ParseIP(sni) != nil {
		return false
	}
	if strings.ContainsAny(sni, " /\\:") {
		return false
	}
	return strings.Contains(sni, ".")
}

// jcCDNRuleError returns a human error when the Cloudflare CDN fields cannot
// work end to end, else "". Called by the create/update handler whenever a
// cdn_ip is set: auto serves tcp on the listener, reverse puts the origin on
// the Iran side, and the origin port must be a Cloudflare HTTPS port.
func jcCDNRuleError(mode, transport string, port int, sni string) string {
	if strings.ToLower(strings.TrimSpace(transport)) != "httpupgrade" {
		return "با CDN فقط ترنسپورت httpupgrade کار می‌کند (auto روی listener فقط tcp سرو می‌کند)"
	}
	if strings.ToLower(strings.TrimSpace(mode)) != "direct" {
		return "حالت CDN فقط با جهت direct کار می‌کند"
	}
	if !cfHTTPSPorts[port] {
		return "پورت تانل با CDN باید یکی از پورت‌های HTTPS کلودفلر باشد: 443، 2053، 2083، 2087، 2096، 8443"
	}
	if !jcValidCDNSNI(sni) {
		return "با CDN فیلد SNI باید دامنهٔ ابر نارنجی باشد (خالی یا IP مجاز نیست)"
	}
	return ""
}

// buildJCConfig converts a jcMeta into the exact core/src/config.rs JSON.
func buildJCConfig(m jcMeta, healthPort int) jcConfig {
	tr := strings.ToLower(strings.TrimSpace(m.Transport))
	if tr == "quic" {
		// core-v0.6.0 removed quic; legacy quic metas keep running over kcp.
		tr = "kcp"
	}
	cfg := jcConfig{
		Role:      m.Role,
		Mode:      m.Mode,
		Transport: tr,
		Profile:   normalizeCoreProfile(m.Profile),
		Key:       m.Key,
		PeerKey:   m.PeerKey,
		Psk:       m.Psk,
		FwdListen: coreFwdListen,
		// v1.8.7: every tunnel forwards TCP + UDP together (core-v0.6.0
		// default "both"); legacy meta tcp/udp values are ignored.
		Protocol: "both",
		Sni:      m.Sni,
		WsPath:   m.WsPath,
		Alpn:     coreALPNDefault,
		// core-v0.6.2: optional v2 PROXY header (default false = legacy bytes)
		ProxyProtocol: m.ProxyProtocol,
	}
	// CDN (orange cloud) serves TLS on its HTTPS ports: whenever SNI is set
	// the httpupgrade/auto listener speaks TLS to Cloudflare (SNI + Host =
	// domain) even with no clean CDN IP (domain-only — Cloudflare resolves
	// the IP itself). httpupgrade without SNI stays plaintext.
	if strings.TrimSpace(m.Sni) != "" && (cfg.Transport == "httpupgrade" || cfg.Transport == "auto") {
		cfg.HttpupgradeTLS = true
	}
	if cfg.Transport == "" {
		cfg.Transport = "tcp"
	}
	if cfg.Transport == "auto" {
		cfg.Chain = []string{"tcp", "tls", "httpupgrade", "ws"}
	}
	if m.Tls {
		cfg.Tls = true
	}
	// SNI on httpupgrade/auto forces the listener into TLS (preserves the
	// 0.4.x behaviour where an SNI meant Cloudflare HTTPS termination).
	if strings.TrimSpace(m.Sni) != "" && (cfg.Transport == "httpupgrade" || cfg.Transport == "auto") {
		cfg.Tls = true
	}
	if cfg.Profile == "" {
		cfg.Profile = coreProfileDefault
	}
	if cfg.Sni == "" {
		cfg.Sni = coreSNIDefault
	}
	if cfg.WsPath == "" {
		cfg.WsPath = coreWSDefault
	}
	if jcDialer(m.Role, m.Mode) {
		// CDN mode (httpupgrade/auto behind Cloudflare): dial the clean CDN IP
		// while TLS SNI + HTTP Host stay the orange-cloud domain in `sni`.
		dialHost := m.PeerIP
		if ip := strings.TrimSpace(m.CdnIP); ip != "" {
			dialHost = ip
		}
		cfg.Peer = net.JoinHostPort(dialHost, m.TunnelPort)
	} else {
		cfg.Listen = net.JoinHostPort(coreListenHost, m.TunnelPort)
	}
	// Forward listeners always bind on entry (Iran), in both direct and reverse.
	// Exit never binds fwd_ports (3x-ui/local services own them there).
	if m.Role == "entry" {
		cfg.FwdPorts = m.Ports
	}
	if healthPort > 0 {
		cfg.HealthListen = fmt.Sprintf("127.0.0.1:%d", healthPort)
	}
	if m.ID != "" {
		// Learning state (adaptive-state.json) lives inside the tunnel dir.
		cfg.StateDir = jcDir(m.ID)
	}
	if m.StripeLanes > 0 {
		cfg.StripeLanes = m.StripeLanes
	}
	// 0 = auto: leave stripe_lanes unset so core picks per profile (gaming 1,
	// others 4).
	if m.RatioBalance {
		cfg.RatioBalance = true
		t := m.TargetRxRatio
		if t == 0 {
			t = 1.0
		}
		cfg.TargetRxRatio = t
		c := m.RatioCapMBPerHour
		if c == 0 {
			c = 25
		}
		cfg.RatioCapMBPerHour = c
	}
	return cfg
}

func freeLoopbackPort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return p
}

func jcUnitBody(m jcMeta, id string) string {
	return fmt.Sprintf(`[Unit]
Description=jooony-core jc-tun-%s.service (%s %s / %s %s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=%s
ExecStart=%s run -c %s
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, id, m.Role, m.Mode, m.Transport, m.Profile, jcDir(id), jcBin(), jcDir(id)+"/config.json")
}

// applyJCLocal writes config.json + meta.json and the jc-tun-<id>.service unit,
// then (live only) daemon-reloads and starts it. Returns the health port.
func applyJCLocal(id string, m jcMeta) (int, error) {
	if !tunIDRe.MatchString(id) {
		return 0, fmt.Errorf("invalid tunnel id")
	}
	if coreInstalledVersion() == "" {
		return 0, fmt.Errorf("jooony-core نصب نیست؛ ابتدا از تب «هسته جونی» نصب کنید")
	}
	m.ID = id
	m.Unit = jcUnitName(id)
	if m.Created == "" {
		m.Created = time.Now().UTC().Format(time.RFC3339)
	}
	m.Updated = time.Now().UTC().Format(time.RFC3339)
	m.Version = coreInstalledVersion()
	if m.HealthPort == 0 {
		m.HealthPort = freeLoopbackPort()
	}
	cfg := buildJCConfig(m, m.HealthPort)
	if err := os.MkdirAll(jcDir(id), 0700); err != nil {
		return 0, err
	}
	cb, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(jcDir(id), "config.json"), cb, 0600); err != nil {
		return 0, err
	}
	if err := saveJCMeta(m); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(unitDir(), 0700); err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(unitDir(), m.Unit), []byte(jcUnitBody(m, id)), 0644); err != nil {
		return 0, err
	}
	if isLiveServer() {
		if out, err := systemctlWithTimeout(20*time.Second, "daemon-reload"); err != nil {
			return 0, fmt.Errorf("systemctl daemon-reload failed: %s", strings.TrimSpace(string(out)))
		}
		if out, err := systemctlWithTimeout(20*time.Second, "enable", m.Unit); err != nil {
			return 0, fmt.Errorf("systemctl enable %s failed: %s", m.Unit, strings.TrimSpace(string(out)))
		}
		// Re-applying an existing tunnel (edit / re-apply) must restart the
		// active unit; `enable --now` leaves an already-active unit on its
		// stale config.
		if systemdUnitActive(m.Unit) == "active" {
			if out, err := systemctlWithTimeout(20*time.Second, "restart", m.Unit); err != nil {
				return 0, fmt.Errorf("systemctl restart %s failed: %s", m.Unit, strings.TrimSpace(string(out)))
			}
		} else if out, err := systemctlWithTimeout(20*time.Second, "start", m.Unit); err != nil {
			return 0, fmt.Errorf("systemctl start %s failed: %s", m.Unit, strings.TrimSpace(string(out)))
		}
	}
	return m.HealthPort, nil
}

// removeJCLocal stops and deletes only the jc-tun-<id> unit + config dir.
func removeJCLocal(id string) error {
	if !tunIDRe.MatchString(id) {
		return fmt.Errorf("invalid tunnel id")
	}
	unit := jcUnitName(id)
	if isLiveServer() {
		systemctlWithTimeout(20*time.Second, "disable", "--now", unit)
		systemctlWithTimeout(20*time.Second, "stop", unit)
	}
	_ = os.Remove(filepath.Join(unitDir(), unit))
	if isLiveServer() {
		systemctlWithTimeout(20*time.Second, "daemon-reload")
	}
	return os.RemoveAll(jcDir(id))
}

// installCoreLocal downloads the prebuilt jooony-core binary from GitHub
// Releases (never compiled locally), verifies it with `version`, then swaps it
// into place.
func installCoreLocal(tag string) (map[string]interface{}, error) {
	tag = coreTagNorm(tag)
	if !coreTagRe.MatchString(tag) {
		return nil, fmt.Errorf("bad core release tag %q", tag)
	}
	url := coreAssetURL(runtime.GOARCH, tag)
	client := &http.Client{Timeout: 180 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("download failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: HTTP %d from %s", resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if len(body) < 4 || body[0] != 0x7f || body[1] != 'E' || body[2] != 'L' || body[3] != 'F' {
		return nil, fmt.Errorf("downloaded file is not an ELF binary")
	}
	if err := os.MkdirAll(filepath.Dir(jcBin()), 0755); err != nil {
		return nil, err
	}
	tmp := jcBin() + ".new"
	if err := os.WriteFile(tmp, body, 0755); err != nil {
		return nil, err
	}
	verOut, err := exec.Command(tmp, "version").CombinedOutput()
	ver := strings.TrimSpace(string(verOut))
	if err != nil || ver == "" {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("downloaded binary failed version check: %s", strings.TrimSpace(string(verOut)+" "+err.Error()))
	}
	if err := os.Rename(tmp, jcBin()); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return map[string]interface{}{
		"ok": true, "version": ver, "tag": tag, "url": url,
		"bin_path": jcBin(), "arch": runtime.GOARCH, "bytes": len(body),
	}, nil
}

// coreProfiles returns jooony-core --list-profiles output, or a static fallback
// identical to core/src/profiles.rs list_json() when the binary is missing.
func coreProfiles() map[string]interface{} {
	if out, err := runCoreBin("--list-profiles"); err == nil {
		var j map[string]interface{}
		if json.Unmarshal([]byte(out), &j) == nil {
			if arr, _ := j["profiles"].([]interface{}); len(arr) == 4 {
				j["source"] = "binary"
				return j
			}
		}
	}
	var j map[string]interface{}
	_ = json.Unmarshal([]byte(coreProfilesFallback), &j)
	j["source"] = "fallback"
	return j
}

// Same shape as core/src/profiles.rs list_json() (used before install).
const coreProfilesFallback = `{
  "core": "0.6.2",
  "profiles": [
    {"name":"adaptive","label_en":"Adaptive","label_fa":"هوشمند (تطبیقی)","padding":{"min":16,"max":96},"fragmentation":{"chunk":0,"jitter_ms":0},"chaff":{"min_ms":0,"max_ms":0},"sessions":2,"frame_size":32768,"mux":{"stream_q":128,"out_q":512,"max_data":32768},"recommended":{"iran":{"vcpu":1,"ram_mb":512},"exit":{"vcpu":1,"ram_mb":512}}},
    {"name":"balanced","label_en":"Balanced","label_fa":"عادی","padding":{"min":16,"max":96},"fragmentation":{"chunk":0,"jitter_ms":0},"chaff":{"min_ms":0,"max_ms":0},"sessions":2,"frame_size":32768,"mux":{"stream_q":128,"out_q":512,"max_data":32768},"recommended":{"iran":{"vcpu":1,"ram_mb":512},"exit":{"vcpu":1,"ram_mb":512}}},
    {"name":"ultra_speed","label_en":"Ultra Speed","label_fa":"اولترا اسپید","padding":{"min":4,"max":16},"fragmentation":{"chunk":0,"jitter_ms":0},"chaff":{"min_ms":0,"max_ms":0},"sessions":4,"frame_size":60000,"mux":{"stream_q":256,"out_q":1024,"max_data":65536},"recommended":{"iran":{"vcpu":2,"ram_mb":1024},"exit":{"vcpu":2,"ram_mb":1024}}},
    {"name":"gaming","label_en":"Gaming","label_fa":"گیمینگ / پینگ پایین","padding":{"min":8,"max":8},"fragmentation":{"chunk":0,"jitter_ms":0},"chaff":{"min_ms":0,"max_ms":0},"sessions":2,"frame_size":16384,"mux":{"stream_q":128,"out_q":512,"max_data":16384},"recommended":{"iran":{"vcpu":1,"ram_mb":512},"exit":{"vcpu":1,"ram_mb":512}}}
  ],
  "aliases": {"throughput": "ultra_speed", "low_latency": "gaming"}
}`

// coreGenKey runs the real `jooony-core genkey` and returns its JSON.
func coreGenKey() (map[string]string, error) {
	out, err := runCoreBin("genkey")
	if err != nil {
		return nil, err
	}
	var raw struct {
		Key    string `json:"key"`
		Public string `json:"public"`
		Psk    string `json:"psk"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("genkey output is not JSON: %v", err)
	}
	if raw.Key == "" || raw.Public == "" || raw.Psk == "" {
		return nil, fmt.Errorf("genkey returned incomplete key material")
	}
	return map[string]string{"key": raw.Key, "public": raw.Public, "psk": raw.Psk}, nil
}

func jcHealthURL(port int) string {
	if port <= 0 {
		return ""
	}
	return fmt.Sprintf("http://127.0.0.1:%d/", port)
}

// jcSystemState returns the systemd state of a jc unit ("inactive" in dry-run).
func jcSystemState(id string) (bool, string) {
	unit := jcUnitName(id)
	if !isLiveServer() {
		if _, err := os.Stat(filepath.Join(unitDir(), unit)); err == nil {
			return false, "dry-run"
		}
		return false, "missing"
	}
	st := systemdUnitActive(unit)
	if st == "" {
		st = "inactive"
	}
	return st == "active", st
}

// jcExtractGovAdaptive pulls the Resource Governor and adaptive summary
// objects out of a core health payload (nil when the core predates 0.2.0).
func jcExtractGovAdaptive(hj map[string]interface{}) (map[string]interface{}, map[string]interface{}) {
	if hj == nil {
		return nil, nil
	}
	gov, _ := hj["governor"].(map[string]interface{})
	ad, _ := hj["adaptive"].(map[string]interface{})
	return gov, ad
}

func jcMetaLanes(m jcMeta) int {
	return m.StripeLanes // 0 = auto (core picks per profile)
}

// jcExtractLiveExtras copies the 0.3.0 health fields (lanes, traffic, ratio,
// rekeys, replays_dropped) that exist in the payload; absent keys are skipped
// so older core versions keep working.
func jcExtractLiveExtras(hj map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for _, k := range []string{"lanes", "traffic", "ratio", "rekeys", "replays_dropped"} {
		if v, ok := hj[k]; ok {
			out[k] = v
		}
	}
	return out
}

// jcListenerRole returns which side LISTENS for the given mode: exit on direct
// (entry dials), entry on reverse (exit dials).
func jcListenerRole(mode string) string {
	if mode == "reverse" {
		return "entry"
	}
	return "exit"
}

// jcWaitListenerReady polls a remote node's tunnel ping until the listener side
// accepts (tcp_ok, or waiting_peer/ok verdict) so the dialer is never started
// before the listener is up. Bounded by maxWait; an unreachable or old remote
// just burns maxWait instead of losing the wait entirely.
func jcWaitListenerReady(node map[string]interface{}, id string, maxWait time.Duration) {
	if node == nil {
		return
	}
	deadline := time.Now().Add(maxWait)
	for {
		if pj, perr := nodeGetJSONTimeout(node, "/api/core/tunnels/ping?id="+id, 1500*time.Millisecond); perr == "" {
			if ok, _ := pj["tcp_ok"].(bool); ok {
				return
			}
			if v, _ := pj["verdict"].(string); v == "ok" || v == "waiting_peer" {
				return
			}
		}
		if !time.Now().Before(deadline) {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func jcFetchHealth(port int) (map[string]interface{}, string) {
	u := jcHealthURL(port)
	if u == "" {
		return nil, "no health port"
	}
	client := &http.Client{Timeout: 1200 * time.Millisecond}
	resp, err := client.Get(u)
	if err != nil {
		return nil, err.Error()
	}
	defer resp.Body.Close()
	var j map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&j); err != nil {
		return nil, err.Error()
	}
	return j, ""
}

// jcTunnelPorts collects every local port a core tunnel occupies.
func jcTunnelPorts(m jcMeta) map[int]bool {
	out := map[int]bool{}
	if n, err := strconv.Atoi(strings.TrimSpace(m.TunnelPort)); err == nil && n > 0 {
		out[n] = true
	}
	for p := range parsePortSet(m.Ports) {
		out[p] = true
	}
	if m.HealthPort > 0 {
		out[m.HealthPort] = true
	}
	return out
}

// portListening reports whether something accepts TCP on loopback:<p> now.
func portListening(p int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), 400*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// jcCheckConflicts rejects tunnel/fwd ports already used by another core
// tunnel, an active sb-tun tunnel on this host, or the panel itself. The
// tunnel being edited (excludeID) is skipped so its own ports never conflict.
func jcCheckConflicts(excludeID string, tunnelPort int, portsSpec string) error {
	used := map[int]bool{}
	for _, p := range []int{22, atoiSafe(getPanelPort())} {
		if p > 0 {
			used[p] = true
		}
	}
	// 80/443 are reserved only when something is actually listening right now:
	// Cloudflare always dials the ORIGIN on 443, so a free 443 must stay
	// available to a CDN tunnel (a blanket reserve made the default CF setup
	// impossible from the UI).
	for _, p := range []int{80, 443} {
		if portListening(p) {
			used[p] = true
		}
	}
	for _, m := range listJCMetas() {
		if m.ID == excludeID {
			continue
		}
		for p := range jcTunnelPorts(m) {
			used[p] = true
		}
	}
	for _, m := range listTunnelMetas() {
		if tunnelActive(m) != "active" {
			continue
		}
		set := tunnelListenPortsRole(m.Role, m.Port, m.Ports)
		expandSNIPorts(set, m.Port, m.SNIList, m.Role, m.Mode)
		for p := range set {
			used[p] = true
		}
	}
	cand := map[int]bool{tunnelPort: true}
	for p := range parsePortSet(portsSpec) {
		cand[p] = true
	}
	var hits []int
	for p := range cand {
		if used[p] {
			hits = append(hits, p)
		}
	}
	if len(hits) > 0 {
		sort.Ints(hits)
		parts := make([]string, 0, len(hits))
		for _, p := range hits {
			parts = append(parts, strconv.Itoa(p))
		}
		return fmt.Errorf("پورت‌های تکراری با تانل/پنل دیگر: %s", strings.Join(parts, ", "))
	}
	return nil
}

// jcValidPeerIP rejects loopback/unspecified IPs for the remote peer: dialing
// 127.0.0.1 yields sessions: 0 on every transport while everything looks up.
func jcValidPeerIP(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" || strings.EqualFold(ip, "localhost") {
		return false
	}
	p := net.ParseIP(ip)
	if p == nil {
		return strings.Contains(ip, ".") // allow hostnames, reject garbage singleton
	}
	return !p.IsLoopback() && !p.IsUnspecified()
}

// ---------- HTTP handlers ----------

func apiCoreDispatch(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "core":
		apiCoreInfoHandler(w, r)
	case "core/install":
		apiCoreInstallHandler(w, r)
	case "core/install-targets":
		apiCoreInstallTargetsHandler(w, r)
	case "core/tunnels":
		apiCoreTunnelsHandler(w, r)
	case "core/tunnels/create":
		apiCoreCreateHandler(w, r)
	case "core/tunnels/apply":
		apiCoreApplyHandler(w, r)
	case "core/tunnels/action":
		apiCoreActionHandler(w, r)
	case "core/tunnels/update":
		apiCoreCreateHandler(w, r)
	case "core/tunnels/delete":
		apiCoreDeleteHandler(w, r)
	case "core/tunnels/ping":
		apiCorePingHandler(w, r)
	case "core/cdn-scan":
		apiCoreCDNScanHandler(w, r)
	case "core/health":
		apiCoreHealthHandler(w, r)
	default:
		http.NotFound(w, r)
	}
}

func apiCoreHandler(w http.ResponseWriter, r *http.Request) {
	apiCoreDispatch(w, r, strings.TrimPrefix(r.URL.Path, "/api/"))
}

// GET /api/core — binary + profiles status.
func apiCoreInfoHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	ver := coreInstalledVersion()
	pr := coreProfiles()
	writeJSON(w, map[string]interface{}{
		"ok": true, "installed": ver != "", "version": ver, "bin_path": jcBin(),
		"arch": runtime.GOARCH, "tag": coreTagDefault,
		"asset_url": coreAssetURL(runtime.GOARCH, coreTagDefault),
		"profiles":  pr["profiles"], "core": pr["core"], "profiles_source": pr["source"],
	})
}

// GET /api/core/install-targets — list valid install/update targets for
// jooony-core: local self + registered (legacy SSH) servers + online Node v2
// agent servers. Self appears exactly once. Each entry carries the installed
// core version when known. Node v2 targets are addressable as "v2:<id>".
type coreInstallTarget struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	IP      string `json:"ip"`
	Label   string `json:"label"`
	Version string `json:"version"`
	IsSelf  bool   `json:"is_self"`
	IsV2    bool   `json:"is_v2"`
	Online  bool   `json:"online"`
}

func buildCoreInstallTargets() []coreInstallTarget {
	out := []coreInstallTarget{}
	out = append(out, coreInstallTarget{
		ID: selfNodeID, Name: getHostname(), IP: localOrchIP(),
		Label:   getHostname() + " (" + localOrchIP() + ")",
		Version: coreInstalledVersion(), IsSelf: true, Online: true,
	})
	res := readServers()
	nodes, _ := res["nodes"].([]map[string]interface{})
	for _, n := range nodes {
		if isSelfNode(n) {
			continue
		}
		id := nodeStr(n, "id")
		if id == "" {
			continue
		}
		name := nodeStr(n, "name")
		if name == "" {
			name = nodeStr(n, "ip")
		}
		ip := nodeStr(n, "ip")
		out = append(out, coreInstallTarget{
			ID: id, Name: name, IP: ip,
			Label:   name + " (" + ip + ")",
			Version: "", IsSelf: false, IsV2: false, Online: true,
		})
	}
	if globalNodeV2 != nil && globalNodeV2.hub != nil {
		for _, n := range globalNodeV2.hub.List() {
			id := nodeStr(n, "id")
			if id == "" {
				continue
			}
			name := nodeStr(n, "name")
			if name == "" {
				name = id
			}
			ip := nodeStr(n, "ip")
			online, _ := n["online"].(bool)
			if !online {
				continue
			}
			out = append(out, coreInstallTarget{
				ID: "v2:" + id, Name: name, IP: ip,
				Label:   name + " (" + ip + ")",
				Version: nodeStr(n, "core_version"), IsSelf: false, IsV2: true, Online: true,
			})
		}
	}
	return out
}

func apiCoreInstallTargetsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "targets": buildCoreInstallTargets()})
}
func apiCoreInstallHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		Tag      string `json:"tag"`
		ServerID string `json:"server_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	tag := coreTagNorm(body.Tag)
	sid := strings.TrimSpace(body.ServerID)
	if sid != "" && sid != selfNodeID {
		// Node v2 agent servers are reached via the agent WS RPC, not the
		// panel's own HTTP endpoint.
		if strings.HasPrefix(sid, "v2:") || strings.HasPrefix(sid, "node:") {
			id := strings.TrimPrefix(strings.TrimPrefix(sid, "v2:"), "node:")
			var nh *orchNode
			if globalNodeV2 != nil && globalNodeV2.hub != nil {
				nh, _ = globalNodeV2.hub.handle(id)
			}
			if nh == nil {
				w.WriteHeader(http.StatusNotFound)
				writeJSON(w, map[string]interface{}{"ok": false, "error": "node not found"})
				return
			}
			j, err := nh.Exec("core_install", map[string]interface{}{"tag": tag})
			if err != nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error(), "node": nh.Name})
				return
			}
			j["node"] = nh.Name
			writeJSON(w, j)
			return
		}
		node := findRegisteredNode(sid, "")
		if node == nil {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "node not found"})
			return
		}
		j, errStr := nodePostJSONTimeout(node, "/api/core/install", map[string]interface{}{"tag": tag}, 90*time.Second)
		if errStr != "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": errStr, "node": nodeStr(node, "name")})
			return
		}
		j["node"] = nodeStr(node, "name")
		writeJSON(w, j)
		return
	}
	res, err := installCoreLocal(tag)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, res)
}

// GET /api/core/tunnels — list local jooony-core tunnels with state.
func apiCoreTunnelsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	out := []map[string]interface{}{}
	serversRaw := readServers()
	nodes, _ := serversRaw["nodes"].([]map[string]interface{})
	nodeByID := func(id string) map[string]interface{} {
		for _, n := range nodes {
			if nodeStr(n, "id") == id {
				return n
			}
		}
		return nil
	}
	nodeName := func(id string) string {
		if n := nodeByID(id); n != nil {
			return nodeStr(n, "name")
		}
		if id == selfNodeID {
			return getHostname()
		}
		if globalNodeV2 != nil {
			if r := globalNodeV2.hub.record(id); r != nil {
				return r.Name
			}
		}
		return ""
	}
	nodeIP := func(id string) string {
		if n := nodeByID(id); n != nil {
			return nodeStr(n, "ip")
		}
		if id == selfNodeID {
			return localOrchIP()
		}
		if globalNodeV2 != nil {
			if r := globalNodeV2.hub.record(id); r != nil {
				return r.IP
			}
		}
		return ""
	}
	for _, m := range listJCMetas() {
		active, st := jcSystemState(m.ID)
		activeTransport, activeProfile, sessions := "", "", 0
		var gov, adaptive map[string]interface{}
		var live map[string]interface{}
		if active && m.HealthPort > 0 {
			if hj, herr := jcFetchHealth(m.HealthPort); herr == "" {
				if v, ok := hj["active_transport"].(string); ok {
					activeTransport = v
				}
				if v, ok := hj["active_profile"].(string); ok {
					activeProfile = v
				}
				if v, ok := hj["sessions"].(float64); ok {
					sessions = int(v)
				}
				gov, adaptive = jcExtractGovAdaptive(hj)
				live = jcExtractLiveExtras(hj)
			}
		}
		// remote_pair tunnels have no local unit/health port; aggregate the
		// per-tunnel health of BOTH remote nodes (entry + exit) so the card
		// reflects the real sessions/transport/profile instead of guessing.
		if m.RemotePair && m.EntryNode != "" && m.ExitNode != "" {
			entryNode := nodeByID(m.EntryNode)
			exitNode := nodeByID(m.ExitNode)
			for _, np := range []struct {
				node  map[string]interface{}
				label string
			}{{entryNode, "entry"}, {exitNode, "exit"}} {
				if np.node == nil {
					continue
				}
				hj, herr := nodeGetJSONTimeout(np.node, "/api/core/health?id="+m.ID, 2000*time.Millisecond)
				if herr != "" {
					continue
				}
				if ndActive, _ := hj["active"].(bool); ndActive {
					active = true
					st = "active"
				}
				if h, ok := hj["health"].(map[string]interface{}); ok {
					if v, ok := h["active_transport"].(string); ok && v != "" && activeTransport == "" {
						activeTransport = v
					}
					if v, ok := h["active_profile"].(string); ok && v != "" && activeProfile == "" {
						activeProfile = v
					}
					if v, ok := h["sessions"].(float64); ok && int(v) > sessions {
						sessions = int(v)
					}
					if gov == nil {
						if g, a := jcExtractGovAdaptive(h); g != nil {
							gov, adaptive = g, a
						}
					}
					if len(live) == 0 {
						if x := jcExtractLiveExtras(h); len(x) > 0 {
							live = x
						}
					}
				}
			}
		}
		row := map[string]interface{}{
			"id": m.ID, "name": m.Name, "role": m.Role, "mode": m.Mode,
			"transport": m.Transport, "active_transport": activeTransport, "active_profile": activeProfile, "sessions": sessions,
			"profile": m.Profile, "tunnel_port": m.TunnelPort,
			"ports": m.Ports, "sni": m.Sni, "cdn_ip": m.CdnIP, "ws_path": m.WsPath, "peer_ip": m.PeerIP,
			"protocol":     m.Protocol,
			"peer_node_id": m.PeerNodeID, "peer_node_ip": m.PeerNodeIP, "peer_paired": m.PeerPaired,
			"remote_pair": m.RemotePair, "entry_node": m.EntryNode, "exit_node": m.ExitNode,
			"entry_node_name": nodeName(m.EntryNode), "exit_node_name": nodeName(m.ExitNode),
			"entry_ip": nodeIP(m.EntryNode), "exit_ip": nodeIP(m.ExitNode),
			"health_port": m.HealthPort, "unit": jcUnitName(m.ID), "active": active, "state": st,
			"updated": m.Updated, "created": m.Created,
			"stripe_lanes": jcMetaLanes(m), "ratio_balance": m.RatioBalance,
			"target_rx_ratio": m.TargetRxRatio, "ratio_cap_mb_per_hour": m.RatioCapMBPerHour,
			"proxy_protocol": m.ProxyProtocol,
			}
		for k, v := range live {
			row[k] = v
		}
		if gov != nil {
			row["governor"] = gov
		}
		if adaptive != nil {
			row["adaptive"] = adaptive
		}
		out = append(out, row)
	}
	writeJSON(w, map[string]interface{}{"ok": true, "tunnels": out})
}

// POST /api/core/tunnels/create — mother-side paired creation. Passing "id"
// edits that tunnel in place (same id + keys unless regen_keys is true).
func apiCoreCreateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var req struct {
		ID                string  `json:"id"`
		Name              string  `json:"name"`
		Mode              string  `json:"mode"`
		Transport         string  `json:"transport"`
		Profile           string  `json:"profile"`
		TunnelPort        string  `json:"tunnel_port"`
		Ports             string  `json:"ports"`
		Sni               string  `json:"sni"`
		CdnIP             string  `json:"cdn_ip"`
		WsPath            string  `json:"ws_path"`
		EntryID           string  `json:"entry_id"`
		ExitID            string  `json:"exit_id"`
		RegenKeys         bool    `json:"regen_keys"`
		StripeLanes       *int    `json:"stripe_lanes"`
		RatioBalance      bool    `json:"ratio_balance"`
		TargetRxRatio     float64 `json:"target_rx_ratio"`
		RatioCapMBPerHour int     `json:"ratio_cap_mb_per_hour"`
		Protocol          string  `json:"protocol"`
		Tls               bool    `json:"tls"`
		ProxyProtocol     bool    `json:"proxy_protocol"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "direct" && mode != "reverse" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "mode must be direct or reverse"})
		return
	}
	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	switch transport {
	case "", "tcp", "auto", "httpupgrade", "kcp",
		// legacy values accepted for existing tunnels / old clients
		"tls", "ws", "httpupgrade_tls", "quic":
	default:
		writeJSON(w, map[string]interface{}{"ok": false, "error": "transport must be auto|tcp|httpupgrade|kcp"})
		return
	}
	profile := normalizeCoreProfile(req.Profile)
	if !validCoreProfile(profile) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "profile must be adaptive|balanced|ultra_speed|gaming"})
		return
	}
	// v1.8.7: forwarding protocol is no longer a user choice — every tunnel
	// runs TCP + UDP together. Legacy tcp/udp/"" fields are tolerated.
	if p := strings.ToLower(strings.TrimSpace(req.Protocol)); p != "" && p != "tcp" && p != "udp" && p != "both" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "protocol must be tcp|udp|both"})
		return
	}
	protocol := "both"
	portNum, err := strconv.Atoi(strings.TrimSpace(req.TunnelPort))
	if err != nil || portNum < 1 || portNum > 65535 {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "پورت تانل نامعتبر است"})
		return
	}
	ports, err := normPorts(req.Ports)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	wsPath := strings.TrimSpace(req.WsPath)
	if wsPath != "" && !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}
	cdnIP := strings.TrimSpace(req.CdnIP)
	if cdnIP != "" {
		if net.ParseIP(cdnIP) == nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "آی‌پی تمیز کلودفلر نامعتبر است"})
			return
		}
		if msg := jcCDNRuleError(mode, transport, portNum, req.Sni); msg != "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": msg})
			return
		}
	}
	entryID := strings.TrimSpace(req.EntryID)
	exitID := strings.TrimSpace(req.ExitID)
	if entryID == "" || exitID == "" || entryID == exitID {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "سرور ایران و سرور خارج را انتخاب کنید"})
		return
	}
	editID := strings.TrimSpace(req.ID)
	var oldLocal jcMeta
	if editID != "" {
		if !tunIDRe.MatchString(editID) {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid tunnel id"})
			return
		}
		om, oerr := readJCMeta(editID)
		if oerr != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "jooony-core tunnel not found"})
			return
		}
		oldLocal = om
	}
	opt := jcMeta{
		RatioBalance:  req.RatioBalance,
		TargetRxRatio: req.TargetRxRatio, RatioCapMBPerHour: req.RatioCapMBPerHour,
		Protocol:      "both",
		ProxyProtocol: req.ProxyProtocol,
	}
	if req.StripeLanes != nil {
		opt.StripeLanes = *req.StripeLanes // 0 = auto
	}
	// Editing through an older client that omits the new fields keeps the
	// existing values instead of resetting them.
	if editID != "" && req.StripeLanes == nil && !opt.RatioBalance &&
		opt.TargetRxRatio == 0 && opt.RatioCapMBPerHour == 0 {
		opt = jcMeta{
			StripeLanes: oldLocal.StripeLanes, RatioBalance: oldLocal.RatioBalance,
			TargetRxRatio: oldLocal.TargetRxRatio, RatioCapMBPerHour: oldLocal.RatioCapMBPerHour,
			Protocol: "both", ProxyProtocol: oldLocal.ProxyProtocol,
		}
	}
	if err := jcNormOptions(&opt); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	if err := jcCheckConflicts(editID, portNum, ports); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	entry, _ := findNode(nodes, entryID, "")
	exit, _ := findNode(nodes, exitID, "")
	nodeMu.Unlock()
	if entry == nil || exit == nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "node not found"})
		return
	}
	entrySelf, exitSelf := isSelfNode(entry), isSelfNode(exit)
	remotePair := !entrySelf && !exitSelf
	if entrySelf && exitSelf {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "do not select this panel as both entry and exit"})
		return
	}
	entryIP, exitIP := nodeStr(entry, "ip"), nodeStr(exit, "ip")
	if entryIP == "" || exitIP == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "node ip missing"})
		return
	}
	// The dialing side dials its peer's IP; a loopback/unspecified peer is
	// always a misconfiguration (self-IP detection fallback) → sessions: 0.
	dialPeerIP, dialPeerName := exitIP, "خارج"
	if !jcDialer("entry", mode) {
		dialPeerIP, dialPeerName = entryIP, "ایران"
	}
	if !jcValidPeerIP(dialPeerIP) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": fmt.Sprintf(
			"آی‌پی سرور %s (%s) لوکال/نامعتبر است؛ در تب سرورها آی‌پی عمومی سرور را اصلاح کنید", dialPeerName, dialPeerIP)})
		return
	}
	id := editID
	regen := editID == "" || req.RegenKeys
	var entryKey, entryPub, exitKey, exitPub, psk string
	if regen {
		kEntry, err := coreGenKey()
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		kExit, err := coreGenKey()
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		entryKey, entryPub, exitKey, exitPub, psk = kEntry["key"], kEntry["public"], kExit["key"], kExit["public"], kEntry["psk"]
	}
	if id == "" {
		id = allocJCID(req.Name)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = id
	}
	common := jcMeta{
		Name: name, Mode: mode, Transport: transport, Profile: profile, Protocol: protocol,
		TunnelPort: strings.TrimSpace(req.TunnelPort), Ports: ports,
		Sni: strings.TrimSpace(req.Sni), CdnIP: cdnIP, WsPath: wsPath, Psk: psk,
		PeerPaired:  true,
		Tls:         req.Tls,
		StripeLanes: opt.StripeLanes, RatioBalance: opt.RatioBalance,
		TargetRxRatio: opt.TargetRxRatio, RatioCapMBPerHour: opt.RatioCapMBPerHour,
		ProxyProtocol: opt.ProxyProtocol,
	}
	entryM := common
	entryM.ID, entryM.Role, entryM.Key, entryM.PeerKey = id, "entry", entryKey, exitPub
	entryM.PeerIP, entryM.PeerNodeID, entryM.PeerNodeIP = exitIP, exitID, exitIP
	exitM := common
	exitM.ID, exitM.Role, exitM.Key, exitM.PeerKey = id, "exit", exitKey, entryPub
	exitM.PeerIP, exitM.PeerNodeID, exitM.PeerNodeIP = entryIP, entryID, entryIP

	if !remotePair {
		// Existing local <-> remote path: exactly one side is this panel.
		var localMeta, remoteMeta jcMeta
		var remoteNode map[string]interface{}
		if entrySelf {
			localMeta, remoteMeta, remoteNode = entryM, exitM, exit
		} else {
			localMeta, remoteMeta, remoteNode = exitM, entryM, entry
		}
		if editID != "" {
			localMeta.Created, localMeta.HealthPort = oldLocal.Created, oldLocal.HealthPort
			if localMeta.Role != oldLocal.Role {
				writeJSON(w, map[string]interface{}{"ok": false, "error": "نقش سرور محلی برای این تانل قابل تغییر نیست"})
				return
			}
			if !regen {
				// Preserve keys; the remote side keeps its own keypair because the
				// incoming Key/PeerKey are empty and apiCoreApplyHandler merges them.
				localMeta.Key, localMeta.PeerKey, localMeta.Psk = oldLocal.Key, oldLocal.PeerKey, oldLocal.Psk
				remoteMeta.Key, remoteMeta.PeerKey, remoteMeta.Psk = "", "", oldLocal.Psk
			}
		}
		// Apply the LISTENER side first (exit on direct, entry on reverse),
		// wait for it to accept, then start the dialer so the dialer never
		// races into Connection refused.
		localIsListener := localMeta.Role == jcListenerRole(mode)
		applyRemote := func() (map[string]interface{}, string) {
			backoffs := []time.Duration{2 * time.Second, 6 * time.Second}
			var rj map[string]interface{}
			var rerr string
			for attempt := 0; attempt <= len(backoffs); attempt++ {
				rj, rerr = nodePostJSONTimeout(remoteNode, "/api/core/tunnels/apply",
					map[string]interface{}{"id": id, "meta": remoteMeta}, 25*time.Second)
				if rerr == "" {
					break
				}
				if attempt < len(backoffs) {
					time.Sleep(backoffs[attempt])
				}
			}
			return rj, rerr
		}
		var rj map[string]interface{}
		var rerr string
		if localIsListener {
			if _, err := applyJCLocal(id, localMeta); err != nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			time.Sleep(2 * time.Second) // let the local listener bind before the dialer starts
			rj, rerr = applyRemote()
			if rerr != "" {
				if editID == "" {
					_ = removeJCLocal(id)
				} else {
					_, _ = applyJCLocal(id, oldLocal)
				}
				writeJSON(w, map[string]interface{}{
					"ok":          false,
					"error":       "peer out of sync: remote node apply failed after retries: " + rerr,
					"id":          id,
					"remote_node": nodeStr(remoteNode, "name"),
				})
				return
			}
		} else {
			rj, rerr = applyRemote()
			if rerr != "" {
				writeJSON(w, map[string]interface{}{
					"ok":          false,
					"error":       "peer out of sync: remote node apply failed after retries: " + rerr,
					"id":          id,
					"remote_node": nodeStr(remoteNode, "name"),
				})
				return
			}
			jcWaitListenerReady(remoteNode, id, 3*time.Second)
			if _, err := applyJCLocal(id, localMeta); err != nil {
				// best-effort: undo the remote side already applied
				if editID == "" {
					_, _ = nodePostJSONTimeout(remoteNode, "/api/core/tunnels/delete",
						map[string]interface{}{"id": id, "local_only": true}, 2500*time.Millisecond)
				} else {
					oldRemote := oldLocal
					oldRemote.Role = remoteMeta.Role
					oldRemote.Key, oldRemote.PeerKey = oldLocal.PeerKey, oldLocal.Key
					oldRemote.PeerIP, oldRemote.PeerNodeID, oldRemote.PeerNodeIP = remoteMeta.PeerIP, remoteMeta.PeerNodeID, remoteMeta.PeerNodeIP
					_, _ = nodePostJSONTimeout(remoteNode, "/api/core/tunnels/apply",
						map[string]interface{}{"id": id, "meta": oldRemote}, 25*time.Second)
				}
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
		}
		_ = rj
		writeJSON(w, map[string]interface{}{
			"ok": true, "id": id, "unit": jcUnitName(id), "role": localMeta.Role,
			"mode": mode, "transport": transport, "profile": profile,
			"remote_node": nodeStr(remoteNode, "name"), "peer_ip": remoteMeta.PeerIP,
			"edit": editID != "",
		})
		return
	}

	// v1.8.9: remote node-to-node orchestration. Neither entry nor exit is
	// this panel; Mother applies each side via the remote node's own
	// /api/core/tunnels/apply API and keeps a lightweight local record.
	entryM.RemotePair = true
	entryM.EntryNode = entryID
	entryM.ExitNode = exitID
	exitM.RemotePair = true
	exitM.EntryNode = entryID
	exitM.ExitNode = exitID

	if editID != "" {
		entryM.Created, entryM.HealthPort = oldLocal.Created, oldLocal.HealthPort
		exitM.Created, exitM.HealthPort = oldLocal.Created, oldLocal.HealthPort
		if !regen {
			entryM.Key, entryM.PeerKey, entryM.Psk = oldLocal.Key, oldLocal.PeerKey, oldLocal.Psk
			exitM.Key, exitM.PeerKey, exitM.Psk = "", "", oldLocal.Psk
		}
	}

	// Pre-check reachability of both nodes before mutating either.
	if online, _ := pingNode(entry); !online {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "remote entry node unreachable: " + nodeStr(entry, "name")})
		return
	}
	if online, _ := pingNode(exit); !online {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "remote exit node unreachable: " + nodeStr(exit, "name")})
		return
	}

	// Apply the LISTENER side first (exit on direct, entry on reverse), wait
	// until it accepts, then apply the dialer so a restart never races into
	// Connection refused.
	backoffs := []time.Duration{2 * time.Second, 6 * time.Second}
	applied := []map[string]interface{}{}
	rollback := func() {
		for _, rolled := range applied {
			_, _ = nodePostJSONTimeout(rolled, "/api/core/tunnels/delete",
				map[string]interface{}{"id": id, "local_only": true}, 2500*time.Millisecond)
		}
	}
	sides := []struct {
		node map[string]interface{}
		meta jcMeta
		name string
	}{{exit, exitM, "exit"}, {entry, entryM, "entry"}}
	if jcListenerRole(mode) == "entry" {
		sides[0], sides[1] = sides[1], sides[0]
	}
	for i, np := range sides {
		if i == 1 {
			jcWaitListenerReady(sides[0].node, id, 3*time.Second)
		}
		var rerr string
		for attempt := 0; attempt <= len(backoffs); attempt++ {
			_, rerr = nodePostJSONTimeout(np.node, "/api/core/tunnels/apply",
				map[string]interface{}{"id": id, "meta": np.meta}, 25*time.Second)
			if rerr == "" {
				break
			}
			if attempt < len(backoffs) {
				time.Sleep(backoffs[attempt])
			}
		}
		if rerr != "" {
			rollback()
			if editID != "" {
				// best-effort: restore previous meta on the node(s) already applied
				oldExitM := oldLocal
				oldExitM.Role = "exit"
				oldExitM.Key = oldLocal.PeerKey
				oldExitM.PeerKey = oldLocal.Key
				oldExitM.PeerIP = entryIP
				oldExitM.PeerNodeID = entryID
				oldExitM.PeerNodeIP = entryIP
				if np.name == "exit" {
					_, _ = nodePostJSONTimeout(np.node, "/api/core/tunnels/apply",
						map[string]interface{}{"id": id, "meta": oldExitM}, 25*time.Second)
				}
			}
			writeJSON(w, map[string]interface{}{
				"ok":    false,
				"error": "peer out of sync: remote node apply failed after retries: " + rerr,
				"id":    id,
			})
			return
		}
		applied = append(applied, np.node)
	}

	// Persist the lightweight Mother-side record (no local core unit for remote_pair).
	if err := saveJCMeta(entryM); err != nil {
		rollback()
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	writeJSON(w, map[string]interface{}{
		"ok": true, "id": id, "role": entryM.Role, "mode": mode, "transport": transport, "profile": profile,
		"remote_pair": true, "entry_node": entryID, "exit_node": exitID,
		"entry_node_name": nodeStr(entry, "name"), "exit_node_name": nodeStr(exit, "name"),
		"peer_ip": entryM.PeerIP, "edit": editID != "",
	})
}

func allocJCID(name string) string {
	base := sanitizeTunID(name)
	if base == "" {
		base = fmt.Sprintf("jc%d", time.Now().Unix()%100000)
	}
	id := base
	for i := 1; ; i++ {
		if _, err := os.Stat(jcDir(id)); os.IsNotExist(err) {
			return id
		}
		id = fmt.Sprintf("%s-%d", base, i)
	}
}

// POST /api/core/tunnels/apply — write config + unit for a supplied meta
// (used by mother→node pairing; node token or session auth).
func apiCoreApplyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var req struct {
		ID   string `json:"id"`
		Meta jcMeta `json:"meta"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if !tunIDRe.MatchString(req.ID) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid tunnel id"})
		return
	}
	m := req.Meta
	m.ID = req.ID
	if old, oerr := readJCMeta(req.ID); oerr == nil {
		// Edit without key regeneration arrives with empty Key/PeerKey/Psk;
		// keep the peer's existing keypair and identity.
		if m.Created == "" {
			m.Created = old.Created
		}
		if m.HealthPort == 0 {
			m.HealthPort = old.HealthPort
		}
		if strings.TrimSpace(m.Key) == "" {
			m.Key = old.Key
		}
		if strings.TrimSpace(m.PeerKey) == "" {
			m.PeerKey = old.PeerKey
		}
		if strings.TrimSpace(m.Psk) == "" {
			m.Psk = old.Psk
		}
		if m.Transport == "" {
			m.Transport = old.Transport
		}
		if m.Profile == "" {
			m.Profile = old.Profile
		}
		// stripe_lanes (0 = auto) and ratio_balance (false = off) are NOT
		// merged from old: an explicit reset back to the default must reach
		// the remote node instead of silently keeping the previous tuning.
	}
	// v1.8.7: applied configs always run TCP + UDP together.
	m.Protocol = "both"
	if m.Mode != "direct" && m.Mode != "reverse" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "bad mode"})
		return
	}
	if m.Role != "entry" && m.Role != "exit" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "bad role"})
		return
	}
	if _, err := normPorts(m.Ports); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	hp, err := applyJCLocal(req.ID, m)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": req.ID, "unit": jcUnitName(req.ID), "health_port": hp})
}

// POST /api/core/tunnels/action {id, action} — start/stop/restart a jc unit.
func apiCoreActionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	switch body.Action {
	case "start", "stop", "restart":
	default:
		writeJSON(w, map[string]interface{}{"ok": false, "error": "action must be start, stop or restart"})
		return
	}
	meta, err := readJCMeta(body.ID)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "jooony-core tunnel not found"})
		return
	}
	// v1.8.9 / v1.9.3: remote_pair tunnels have no local unit on Mother.
	// If this node is the Mother orchestrator (both entry and exit nodes are
	// registered here), forward the action to both remote endpoints so each
	// executes it as a LOCAL single-node tunnel. Otherwise this node IS one of
	// the remote endpoints (its registry is empty of Mother's pair IDs) -- do
	// NOT re-resolve entry_node/exit_node against the empty registry; just run
	// the action on this node's own unit below.
	if meta.RemotePair && meta.EntryNode != "" && meta.ExitNode != "" {
		entryNode := findRegisteredNode(meta.EntryNode, "")
		exitNode := findRegisteredNode(meta.ExitNode, "")
		if entryNode != nil && exitNode != nil {
			// Mother orchestrator: forward to both endpoints. For start and
			// restart the LISTENER side goes first (exit on direct, entry on
			// reverse) and we wait until it accepts before starting the dialer,
			// so the dialer never races into Connection refused.
			sides := []struct {
				node map[string]interface{}
				name string
			}{{entryNode, "entry"}, {exitNode, "exit"}}
			ordered := body.Action == "start" || body.Action == "restart"
			if ordered && jcListenerRole(meta.Mode) == "exit" {
				sides[0], sides[1] = sides[1], sides[0]
			}
			var errs []string
			for i, np := range sides {
				if i == 1 && ordered {
					jcWaitListenerReady(sides[0].node, body.ID, 3*time.Second)
				}
				_, rerr := nodePostJSONTimeout(np.node, "/api/core/tunnels/action",
					map[string]interface{}{"id": body.ID, "action": body.Action}, 2500*time.Millisecond)
				if rerr != "" {
					errs = append(errs, np.name+": "+rerr)
				}
			}
			if len(errs) > 0 {
				writeJSON(w, map[string]interface{}{"ok": false, "error": strings.Join(errs, "; ")})
				return
			}
			writeJSON(w, map[string]interface{}{"ok": true, "id": body.ID, "action": body.Action, "remote_pair": true})
			return
		}
		// Remote endpoint: fall through to execute locally on this node's unit.
	}
	unit := jcUnitName(body.ID)
	if !jcUnitRe.MatchString(unit) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "unit not allowed"})
		return
	}
	if isLiveServer() {
		if out, err := systemctlWithTimeout(20*time.Second, body.Action, unit); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": strings.TrimSpace(string(out))})
			return
		}
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": body.ID, "action": body.Action, "unit": unit})
}

// POST /api/core/tunnels/delete {id} — deletes ONLY this host's side (never
// contacts the peer, so a dead peer can never block cleanup).
func apiCoreDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		ID    string `json:"id"`
		Local bool   `json:"local_only"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if !tunIDRe.MatchString(body.ID) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid tunnel id"})
		return
	}
	meta, _ := readJCMeta(body.ID)
	// v1.8.9: remote_pair tunnels forward delete to both remote nodes, then
	// drop Mother's lightweight record.
	if meta.RemotePair && meta.EntryNode != "" && meta.ExitNode != "" {
		entryNode := findRegisteredNode(meta.EntryNode, "")
		exitNode := findRegisteredNode(meta.ExitNode, "")
		if entryNode != nil && exitNode != nil {
			// Mother orchestrator: forward delete to both remote endpoints,
			// then drop Mother's lightweight record.
			var errs []string
			for _, np := range []struct {
				node map[string]interface{}
				name string
			}{{entryNode, "entry"}, {exitNode, "exit"}} {
				if _, errStr := nodePostJSONTimeout(np.node, "/api/core/tunnels/delete",
					map[string]interface{}{"id": body.ID, "local_only": true}, 2500*time.Millisecond); errStr != "" {
					errs = append(errs, np.name+": "+errStr)
				}
			}
			if err := removeJCLocal(body.ID); err != nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			if len(errs) > 0 {
				writeJSON(w, map[string]interface{}{"ok": false, "error": strings.Join(errs, "; "), "id": body.ID})
				return
			}
			writeJSON(w, map[string]interface{}{"ok": true, "id": body.ID, "remote_pair": true})
			return
		}
		// Remote endpoint: execute local delete only. Do NOT re-resolve
		// Mother's entry_node/exit_node IDs against this node's (empty)
		// node registry.
		if err := removeJCLocal(body.ID); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "id": body.ID, "remote_pair": true})
		return
	}
	if err := removeJCLocal(body.ID); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	out := map[string]interface{}{"ok": true, "id": body.ID}
	// Mother-side paired cleanup: best-effort remote delete with a short timeout.
	if !body.Local && meta.PeerPaired && meta.PeerNodeID != "" && meta.PeerNodeID != selfNodeID {
		node := findRegisteredNode(meta.PeerNodeID, meta.PeerNodeIP)
		if node == nil {
			out["remote_ok"] = false
			out["remote_error"] = "paired node not found (local cleanup done)"
		} else if _, errStr := nodePostJSONTimeout(node, "/api/core/tunnels/delete",
			map[string]interface{}{"id": body.ID, "local_only": true}, 2500*time.Millisecond); errStr != "" {
			out["remote_ok"] = false
			out["remote_node"] = nodeStr(node, "name")
			out["remote_error"] = errStr
		} else {
			out["remote_ok"] = true
			out["remote_node"] = nodeStr(node, "name")
		}
	}
	writeJSON(w, out)
}

// GET /api/core/health?id= — systemd state + loopback health_listen JSON.
func apiCoreHealthHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	id := r.URL.Query().Get("id")
	meta, err := readJCMeta(id)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "jooony-core tunnel not found"})
		return
	}
	// v1.8.9 / v1.9.3: remote_pair tunnels forward health to both remote nodes
	// when this node is the Mother orchestrator. Otherwise this node IS one of
	// the remote endpoints -- return its own local health instead of re-resolving
	// Mother's entry_node/exit_node IDs against an empty registry.
	if meta.RemotePair && meta.EntryNode != "" && meta.ExitNode != "" {
		entryNode := findRegisteredNode(meta.EntryNode, "")
		exitNode := findRegisteredNode(meta.ExitNode, "")
		if entryNode != nil && exitNode != nil {
			var results []map[string]interface{}
			var errs []string
			for _, np := range []struct {
				node map[string]interface{}
				name string
			}{{entryNode, "entry"}, {exitNode, "exit"}} {
				hj, herr := nodeGetJSONTimeout(np.node, "/api/core/health?id="+id, 4*time.Second)
				if herr != "" {
					errs = append(errs, nodeStr(np.node, "name")+": "+herr)
					continue
				}
				hj["node"] = nodeStr(np.node, "name")
				results = append(results, hj)
			}
			out := map[string]interface{}{
				"ok": true, "id": id, "remote_pair": true,
				"entry_node": meta.EntryNode, "exit_node": meta.ExitNode,
				"nodes": results,
			}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			writeJSON(w, out)
			return
		}
		// Remote endpoint: fall through to return this node's own local health.
	}
	active, state := jcSystemState(id)
	out := map[string]interface{}{
		"ok": true, "id": id, "unit": jcUnitName(id), "active": active, "state": state,
		"health_port": meta.HealthPort,
	}
	if active && meta.HealthPort > 0 {
		if hj, herr := jcFetchHealth(meta.HealthPort); herr != "" {
			out["health_error"] = herr
		} else {
			out["health"] = hj
		}
	}
	writeJSON(w, out)
}

// GET /api/core/tunnels/ping?id= — combines the loopback health session
// count with a quick TCP reachability probe so users can tell a firewall/
// reachability problem apart from a handshake problem.
func apiCorePingHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	id := r.URL.Query().Get("id")
	meta, err := readJCMeta(id)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "jooony-core tunnel not found"})
		return
	}
	// v1.8.9 / v1.9.3: remote_pair tunnels forward ping to both remote nodes
	// when this node is the Mother orchestrator. Otherwise this node IS one of
	// the remote endpoints -- return its own local ping instead of re-resolving
	// Mother's entry_node/exit_node IDs against an empty registry.
	if meta.RemotePair && meta.EntryNode != "" && meta.ExitNode != "" {
		entryNode := findRegisteredNode(meta.EntryNode, "")
		exitNode := findRegisteredNode(meta.ExitNode, "")
		if entryNode != nil && exitNode != nil {
			var results []map[string]interface{}
			var errs []string
			for _, np := range []struct {
				node map[string]interface{}
				name string
			}{{entryNode, "entry"}, {exitNode, "exit"}} {
				pj, perr := nodeGetJSONTimeout(np.node, "/api/core/tunnels/ping?id="+id, 4*time.Second)
				if perr != "" {
					errs = append(errs, nodeStr(np.node, "name")+": "+perr)
					continue
				}
				pj["node"] = nodeStr(np.node, "name")
				results = append(results, pj)
			}
			out := map[string]interface{}{
				"ok": true, "id": id, "remote_pair": true,
				"entry_node": meta.EntryNode, "exit_node": meta.ExitNode,
				"nodes": results,
			}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			writeJSON(w, out)
			return
		}
		// Remote endpoint: fall through to return this node's own local ping.
	}
	active, state := jcSystemState(id)
	out := map[string]interface{}{
		"ok": true, "id": id, "active": active, "state": state,
		"role": meta.Role, "mode": meta.Mode, "transport": meta.Transport,
		"profile": meta.Profile, "tunnel_port": meta.TunnelPort,
		"peer_ip": meta.PeerIP,
	}
	sessions := 0
	if active && meta.HealthPort > 0 {
		if hj, herr := jcFetchHealth(meta.HealthPort); herr != "" {
			out["health_error"] = herr
		} else {
			out["health"] = hj
			if v, ok := hj["sessions"].(float64); ok {
				sessions = int(v)
			}
		}
	}
	out["sessions"] = sessions
	dialer := jcDialer(meta.Role, meta.Mode)
	// kcp/quic carry no TCP control port: a TCP dial to the tunnel port
	// always fails ("connection refused"), so skip it and trust health.
	udpOnly := udpOnlyTransport(meta.Transport)
	var tcpOK bool
	var tcpErr string
	if dialer && !udpOnly {
		// With a CDN IP the real dial target is cdn_ip:tunnel_port, not the
		// exit's raw IP — probing PeerIP flipped ping red/amber whenever
		// cdn_ip was toggled, even though the tunnel dials the CDN.
		dialHost := meta.PeerIP
		if ip := strings.TrimSpace(meta.CdnIP); ip != "" {
			dialHost = ip
			out["cdn_ip"] = ip
		}
		target := net.JoinHostPort(dialHost, meta.TunnelPort)
		out["target"] = target
		if dialHost == "" || meta.TunnelPort == "" {
			tcpErr = "peer address unknown"
		} else if conn, err := net.DialTimeout("tcp", target, 2*time.Second); err != nil {
			tcpErr = err.Error()
		} else {
			_ = conn.Close()
			tcpOK = true
		}
	} else if !udpOnly {
		local := net.JoinHostPort("127.0.0.1", meta.TunnelPort)
		out["target"] = local
		if conn, err := net.DialTimeout("tcp", local, 2*time.Second); err != nil {
			tcpErr = err.Error()
		} else {
			_ = conn.Close()
			tcpOK = true
		}
		out["local_listen"] = tcpOK
	}
	out["tcp_ok"] = tcpOK
	if tcpErr != "" {
		out["tcp_error"] = tcpErr
	}
	verdict := "stopped"
	if active {
		if udpOnly {
			// kcp/quic have no TCP control port: the health session count is
			// the truth; a TCP dial would always report refused.
			if sessions > 0 {
				verdict = "ok"
			}
		} else {
			switch {
			case sessions > 0:
				verdict = "ok"
			case dialer && tcpOK:
				verdict = "handshake"
			case dialer:
				verdict = "unreachable"
			case tcpOK:
				verdict = "waiting_peer"
			default:
				verdict = "listen_failed"
			}
		}
	}
	out["verdict"] = verdict
	if active && verdict != "ok" {
		switch {
		case meta.CdnIP != "" && verdict == "handshake":
			out["hint"] = "CDN: در کلودفلر SSL/TLS را Full بگذارید و پورت مبدأ 443 باشد (یا Origin Rule برای پورت تانل) — SNI باید همان دامنهٔ ابر نارنجی باشد"
		case meta.CdnIP != "" && verdict == "unreachable":
			out["hint"] = "CDN: اتصال به آی‌پی تمیز کلودفلر برقرار نشد؛ آی‌پی/پورت را با تست CDN بررسی کنید"
		}
	}
	writeJSON(w, out)
}
