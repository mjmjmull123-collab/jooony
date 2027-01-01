// engines.go — v2.0.0 engine builders for jooony-panel.
// Mirrors jooony.sh gen_* functions, connect-code formats, flags and systemd
// layout exactly (sing-box / BackPack / SNI-Spoofing-Go / WS).
// argv-only exec, strict input validation, zero shell interpolation.

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

// ---------- binary versions (same as jooony.sh) ----------

const (
	verSB       = "1.14.9"
	verBP       = "2.0.0"
	verSGO      = "0.7.2"
	verSlipstrm = "0.1.1"
)

const defaultSNIList = "www.bing.com,www.cloudflare.com,cdn.jsdelivr.net"
const defaultSGOList = "hcaptcha.com,www.cloudflare.com,cdn.jsdelivr.net,www.bing.com"
const defaultFakeSNI = "hcaptcha.com"

// ---------- validation ----------

var (
	portRe  = regexp.MustCompile(`^[0-9]{1,5}$`)
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	keyRe   = regexp.MustCompile(`^[A-Za-z0-9+/=_.-]{8,512}$`)
	mapRe   = regexp.MustCompile(`^[0-9]{1,5}=[A-Za-z0-9._:-]{1,253}$`)
)

func validPortNum(s string) bool {
	if !portRe.MatchString(s) {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func validHostName(s string) bool { return hostRe.MatchString(s) }

// maxForwardPorts caps the total expanded forwarded ports per tunnel.
const maxForwardPorts = 64

var plainPortRe = regexp.MustCompile(`^[0-9]{1,5}$`)

// parseForwardPorts parses a port/range spec: "2340", "2083,2340,8990",
// "2000-2005", or mixed "2083, 2000-2005". It trims whitespace, deduplicates,
// sorts ascending and caps the expanded count at maxForwardPorts.
func parseForwardPorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("حداقل یک پورت فوروارد لازم است")
	}
	seen := map[int]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if i := strings.IndexByte(t, '-'); i >= 0 {
			// Exactly one dash, digits on both sides (reject 2000-2005-3000, -5, 2000-).
			a, b := t[:i], t[i+1:]
			if strings.HasPrefix(t, "-") || strings.Contains(b, "-") || !plainPortRe.MatchString(a) || !plainPortRe.MatchString(b) {
				return nil, fmt.Errorf("بازهٔ پورت نامعتبر است: %q (مثال: 2000-2005)", t)
			}
			an, _ := strconv.Atoi(a)
			bn, _ := strconv.Atoi(b)
			if an < 1 || an > 65535 || bn < 1 || bn > 65535 {
				return nil, fmt.Errorf("پورت خارج از بازهٔ مجاز (1 تا 65535): %q", t)
			}
			if bn < an {
				return nil, fmt.Errorf("بازهٔ پورت معکوس است: %q (شروع باید کوچک‌تر از پایان باشد)", t)
			}
			for n := an; n <= bn; n++ {
				if !seen[n] {
					seen[n] = true
					if len(seen) > maxForwardPorts {
						return nil, fmt.Errorf("تعداد پورت‌ها بیش از حد مجاز است (حداکثر %d پورت در هر تانل)", maxForwardPorts)
					}
				}
			}
			continue
		}
		if !plainPortRe.MatchString(t) {
			return nil, fmt.Errorf("پورت نامعتبر: %q (مثال: 2340 یا 2083,2340 یا 2000-2005)", t)
		}
		n, _ := strconv.Atoi(t)
		if n < 1 || n > 65535 {
			return nil, fmt.Errorf("پورت خارج از بازهٔ مجاز (1 تا 65535): %q", t)
		}
		if !seen[n] {
			seen[n] = true
			if len(seen) > maxForwardPorts {
				return nil, fmt.Errorf("تعداد پورت‌ها بیش از حد مجاز است (حداکثر %d پورت در هر تانل)", maxForwardPorts)
			}
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("حداقل یک پورت فوروارد لازم است")
	}
	out := make([]int, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

// normPorts normalises "443,8443 10000-10005 443=127.0.0.1:2096" into the
// space-separated token list jooony.sh keeps in state.conf PORTS.
// Plain ports/ranges are deduplicated, sorted ascending and capped at 64;
// legacy listen=host:port mappings are preserved (sorted by listen port).
func normPorts(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("حداقل یک پورت فوروارد لازم است")
	}
	var mappingTokens []string
	var numericPart []string
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "=") {
			if !mapRe.MatchString(tok) {
				return "", fmt.Errorf("نگاشت پورت نامعتبر است: %q", tok)
			}
			parts := strings.SplitN(tok, "=", 2)
			if !validPortNum(parts[0]) {
				return "", fmt.Errorf("پورت شنود در نگاشت نامعتبر است: %q", tok)
			}
			tp := parts[1]
			if i := strings.LastIndexByte(parts[1], ':'); i >= 0 {
				tp = parts[1][i+1:]
			}
			if !validPortNum(tp) {
				return "", fmt.Errorf("پورت مقصد در نگاشت نامعتبر است: %q", tok)
			}
			mappingTokens = append(mappingTokens, tok)
			continue
		}
		numericPart = append(numericPart, tok)
	}
	var out []string
	seen := map[string]bool{}
	if len(numericPart) > 0 {
		ports, err := parseForwardPorts(strings.Join(numericPart, ","))
		if err != nil {
			return "", err
		}
		if len(ports)+len(mappingTokens) > maxForwardPorts {
			return "", fmt.Errorf("تعداد پورت‌ها بیش از حد مجاز است (حداکثر %d پورت در هر تانل)", maxForwardPorts)
		}
		for _, n := range ports {
			t := strconv.Itoa(n)
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	} else if len(mappingTokens) > maxForwardPorts {
		return "", fmt.Errorf("تعداد پورت‌ها بیش از حد مجاز است (حداکثر %d پورت در هر تانل)", maxForwardPorts)
	}
	sort.SliceStable(mappingTokens, func(i, j int) bool {
		a, _ := strconv.Atoi(strings.SplitN(mappingTokens[i], "=", 2)[0])
		b, _ := strconv.Atoi(strings.SplitN(mappingTokens[j], "=", 2)[0])
		return a < b
	})
	for _, m := range mappingTokens {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("حداقل یک پورت فوروارد لازم است")
	}
	return strings.Join(out, " "), nil
}

// validateFwdPortsForMode normalises the forwarded-port spec and rejects
// multi-port lists for engines that can only forward one port cleanly
// (sni-spoof).
func validateFwdPortsForMode(mode, raw string) (string, error) {
	norm, err := normPorts(raw)
	if err != nil {
		return "", err
	}
	if panelMode(mode) == "sni-spoof" {
		if len(strings.Fields(norm)) > 1 {
			return "", fmt.Errorf("موتور sni-spoof فقط از یک پورت فوروارد پشتیبانی می‌کند؛ لطفاً یک پورت وارد کنید (مثال: 2340)")
		}
	}
	return norm, nil
}

// sniPort: Reality/SNI-Spoof inbound port for a given SNI (PORT + index).
func sniPort(port, list, sni string) string {
	base, err := strconv.Atoi(port)
	if err != nil {
		return port
	}
	for i, s := range strings.Split(list, ",") {
		if strings.TrimSpace(s) == sni {
			return strconv.Itoa(base + i)
		}
	}
	return port
}

// panelMode maps state.conf MODE (jooony.sh names) to panel mode names.
func panelMode(m string) string {
	switch m {
	case "hy2", "hysteria2":
		return "hysteria2"
	case "sgo", "sni-spoof":
		return "sni-spoof"
	case "ws", "httpupgrade":
		return m
	}
	return m
}

// stateMode maps panel mode names to jooony.sh MODE values.
func stateMode(m string) string {
	switch m {
	case "hysteria2", "hy2":
		return "hy2"
	case "sni-spoof", "sgo":
		return "sgo"
	case "ws", "httpupgrade":
		return m
	}
	return m
}

// ---------- files / units ----------

func sbPath(name string) string {
	// Shared root artifacts stay in $SB_DIR; per-tunnel configs/state go to
	// $SB_DIR/tunnels/<id>/ while a multi-tunnel apply is in progress.
	if curTun != nil && name != "cert.pem" && name != "key.pem" && name != "sing-box" {
		return tunnelDir(curTun.id) + "/" + name
	}
	return sbDir() + "/" + name
}

func binPath(name string) string { return sbDir() + "/bin/" + name }

func unitDir() string {
	if isLiveServer() {
		return "/etc/systemd/system"
	}
	d := sbDir() + "/units"
	_ = os.MkdirAll(d, 0700)
	return d
}

func writeUnitFile(name, content string) (string, error) {
	// Isolated tunnels get their own sb-tun-<id>.service written by finalizeTunnel.
	if curTun != nil {
		return filepath.Join(tunnelDir(curTun.id), strings.TrimSuffix(name, ".service")+".unit"), nil
	}
	if err := os.MkdirAll(sbDir(), 0700); err != nil {
		return "", err
	}
	p := filepath.Join(unitDir(), name)
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		return "", fmt.Errorf("write %s: %w", name, err)
	}
	return p, nil
}

var allUnits = []string{
	"sb-tunnel.service",
	"sb-tunnel-sgo.service",
	"sb-tunnel-udp.service",
}

// restartUnits enables+restarts the given units and disables the rest.
// Every systemctl call runs under a hard 20s timeout so a unit that never
// reaches "active" (e.g. sing-box failing to start) can never block the
// panel HTTP handler / Step 5 UI forever. Dry-run (SB_DIR override) never
// touches systemd. On restart failure the exact stderr plus a journalctl
// tail is returned so the caller can report an honest per-side error.
func restartUnits(want ...string) error {
	if curTun != nil {
		return nil
	}
	if !isLiveServer() {
		return nil
	}
	if err := ensureTunnelUnit(); err != nil {
		return err
	}
	if out, err := systemctlWithTimeout(20*time.Second, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %s", strings.TrimSpace(string(out)))
	}
	keep := map[string]bool{}
	for _, u := range want {
		keep[u] = true
	}
	for _, u := range allUnits {
		if keep[u] {
			continue
		}
		systemctlWithTimeout(20*time.Second, "disable", "--now", u)
	}
	for _, u := range want {
		systemctlWithTimeout(20*time.Second, "enable", u)
		if out, err := systemctlWithTimeout(20*time.Second, "restart", u); err != nil {
			return fmt.Errorf("systemctl restart %s failed: %s%s", u, strings.TrimSpace(string(out)), journalTail(u))
		}
	}
	return nil
}

// systemctlWithTimeout runs a systemctl subcommand under a hard timeout.
func systemctlWithTimeout(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
}

// journalTail returns the last few journal lines for a unit, or "" if none.
// NOTE: journalctl takes -u (systemctl does NOT — passing "journalctl" via
// systemctlWithTimeout ran `systemctl journalctl -u ...` and failed with
// "systemctl: invalid option -- 'u'"). Exec journalctl directly.
func journalTail(unit string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", "10", "--no-pager").CombinedOutput()
	if len(out) == 0 {
		return ""
	}
	return "\n--- journal " + unit + " ---\n" + strings.TrimSpace(string(out))
}

// ensureTunnelUnit creates /etc/systemd/system/sb-tunnel.service if it is
// missing, then daemon-reloads and enables it so tunnel restarts never fail
// with "Unit sb-tunnel.service not found". Live servers only; dry-run no-op.
// If a unit file already exists (possibly customized), it is left untouched.
// TimeoutStartSec=15 keeps systemd from blocking ~90s when sing-box cannot
// reach active state (bad config / missing binary / firewall).
func ensureTunnelUnit() error {
	if !isLiveServer() {
		return nil
	}
	if _, err := os.Stat(filepath.Join(unitDir(), "sb-tunnel.service")); err == nil {
		systemctlWithTimeout(20*time.Second, "enable", "sb-tunnel.service")
		return nil
	}
	unit := fmt.Sprintf(`[Unit]
Description=sb-tunnel (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=%s
ExecStart=%s run -c %s/config.json
Restart=on-failure
RestartSec=3
TimeoutStartSec=15

[Install]
WantedBy=multi-user.target
`, sbDir(), binPath("sing-box"), sbDir())
	if _, err := writeUnitFile("sb-tunnel.service", unit); err != nil {
		return err
	}
	if out, err := systemctlWithTimeout(20*time.Second, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %s", strings.TrimSpace(string(out)))
	}
	systemctlWithTimeout(20*time.Second, "enable", "sb-tunnel.service")
	return nil
}

// restartForMode restarts whichever units the given state.conf MODE needs.
func restartForMode(mode string) error {
	sc := getStateConf()
	switch mode {
	case "sgo":
		return restartUnits("sb-tunnel.service", "sb-tunnel-sgo.service")
	case "ws", "httpupgrade":
		return restartUnits("sb-tunnel.service")
	case "backpack":
		if sc["BP_UDP"] == "true" {
			return restartUnits("sb-tunnel.service", "sb-tunnel-udp.service")
		}
		return restartUnits("sb-tunnel.service")
	}
	return restartUnits("sb-tunnel.service")
}

// ---------- core binaries (portable, no apt) ----------

type coreSpec struct {
	asset, kind, url, inner string
}

func archTag() (string, error) {
	switch runtime.GOARCH {
	case "amd64":
		return "amd64", nil
	case "arm64":
		return "arm64", nil
	}
	return "", fmt.Errorf("architecture %s not supported (amd64/arm64 only)", runtime.GOARCH)
}

func coreSpecFor(name string) (coreSpec, string, error) {
	a, err := archTag()
	if err != nil {
		return coreSpec{}, "", err
	}
	switch name {
	case "sing-box":
		asset := fmt.Sprintf("sing-box-%s-linux-%s.tar.gz", verSB, a)
		return coreSpec{
			asset: asset, kind: "tar", inner: "sing-box",
			url: "https://github.com/SagerNet/sing-box/releases/download/v" + verSB + "/" + asset,
		}, binPath("sing-box"), nil
	case "backpack":
		asset := "backpack_linux_" + a + ".tar.gz"
		return coreSpec{
			asset: asset, kind: "tar", inner: "backpack",
			url: "https://github.com/AminMGMT/BackPack/releases/download/v" + verBP + "/" + asset,
		}, binPath("backpack"), nil
	case "sni-spoofing":
		asset := "sni-spoofing-linux-" + a
		return coreSpec{
			asset: asset, kind: "plain", inner: "sni-spoofing",
			url: "https://github.com/aleskxyz/SNI-Spoofing-Go/releases/download/v" + verSGO + "/" + asset,
		}, binPath("sni-spoofing"), nil
	case "dnstt-server", "dnstt-client":
		asset := name + "-linux-" + a
		return coreSpec{
			asset: asset, kind: "plain", inner: name,
			url: "https://github.com/net2share/dnstt/releases/download/latest/" + asset,
		}, binPath(name), nil
	case "slipstream-server", "slipstream-client":
		sa := "x86_64"
		if a == "arm64" {
			sa = "arm64"
		}
		asset := name + "-" + verSlipstrm + "-linux-" + sa
		return coreSpec{
			asset: asset, kind: "plain", inner: name,
			url: "https://github.com/EndPositive/slipstream/releases/download/v" + verSlipstrm + "/" + asset,
		}, binPath(name), nil
	}
	return coreSpec{}, "", fmt.Errorf("unknown core %q", name)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// fetchAsset downloads asset from the GitHub URL with mirror fallbacks
// (ghfast.top / gh-proxy.com), same chain jooony.sh uses.
func fetchAsset(asset, kind, url, dest, inner string) error {
	tmp, err := os.MkdirTemp("", "sb-fetch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	cands := []string{url, "https://ghfast.top/" + url, "https://gh-proxy.com/" + url}
	var last error
	for _, c := range cands {
		part := filepath.Join(tmp, "part")
		_ = os.Remove(part)
		if out, err := exec.Command("curl", "-fsSL", "--max-time", "30", "-o", part, c).CombinedOutput(); err != nil {
			last = fmt.Errorf("%s: %s", c, strings.TrimSpace(string(out)))
			continue
		}
		if kind == "tar" {
			ex := filepath.Join(tmp, "x")
			_ = os.RemoveAll(ex)
			if err := os.MkdirAll(ex, 0755); err != nil {
				last = err
				continue
			}
			if out, err := exec.Command("tar", "-xzf", part, "-C", ex).CombinedOutput(); err != nil {
				last = fmt.Errorf("tar: %s", strings.TrimSpace(string(out)))
				continue
			}
			found := ""
			_ = filepath.Walk(ex, func(p string, fi os.FileInfo, werr error) error {
				if werr == nil && !fi.IsDir() && fi.Name() == inner && found == "" {
					found = p
				}
				return nil
			})
			if found == "" {
				last = fmt.Errorf("%s not found in archive", inner)
				continue
			}
			if err := copyFile(found, dest, 0755); err != nil {
				last = err
				continue
			}
			return nil
		}
		fi, err := os.Stat(part)
		if err != nil || fi.Size() < 500000 {
			last = fmt.Errorf("%s: download too small", c)
			continue
		}
		if err := copyFile(part, dest, 0755); err != nil {
			last = err
			continue
		}
		return nil
	}
	if last == nil {
		last = fmt.Errorf("no mirror available")
	}
	return fmt.Errorf("download %s failed: %v", asset, last)
}

// ensureCore installs a core binary when missing (live servers only).
// Dry-run never downloads.
func ensureCore(name string) error {
	dest, err := coreDest(name)
	if err != nil {
		return err
	}
	if fi, err := os.Stat(dest); err == nil && fi.Size() > 0 {
		return nil
	}
	if !isLiveServer() {
		return nil
	}
	spec, dest, err := coreSpecFor(name)
	if err != nil {
		return err
	}
	return fetchAsset(spec.asset, spec.kind, spec.url, dest, spec.inner)
}

func coreDest(name string) (string, error) {
	_, dest, err := coreSpecFor(name)
	return dest, err
}

func ensureCert(cn string) error {
	if _, err := os.Stat(sbPath("cert.pem")); err == nil {
		if _, err := os.Stat(sbPath("key.pem")); err == nil {
			return nil
		}
	}
	if cn == "" || !hostRe.MatchString(cn) {
		cn = "www.bing.com"
	}
	if err := os.MkdirAll(sbDir(), 0700); err != nil {
		return err
	}
	out, err := exec.Command("openssl", "req", "-x509", "-newkey", "ec",
		"-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "3650", "-nodes",
		"-keyout", sbPath("key.pem"), "-out", sbPath("cert.pem"),
		"-subj", "/CN="+cn, "-addext", "subjectAltName=DNS:"+cn).CombinedOutput()
	if err != nil {
		return fmt.Errorf("TLS certificate generation failed: %s", strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(sbPath("key.pem"), 0600)
	_ = os.Chmod(sbPath("cert.pem"), 0600)
	return nil
}

// ---------- request / result ----------

type tunnelReq struct {
	ID          string `json:"id"`
	Mode        string `json:"mode"`
	Role        string `json:"role"`
	Port        string `json:"port"`
	SNI         string `json:"sni"`
	SNIList     string `json:"sni_list"`
	Peer        string `json:"peer"`
	ConnectCode string `json:"connect_code"`
	Ports       string `json:"ports"`

	// Multi-node pairing
	EntryIP string `json:"entry_ip"`
	ExitIP  string `json:"exit_ip"`
	EntryID string `json:"entry_id"`
	ExitID  string `json:"exit_id"`
	TunName string `json:"tun_name"`

	// BackPack
	Token     string `json:"token"`
	Transport string `json:"transport"`
	BPSNI     string `json:"bp_sni"`
	BPUDP     bool   `json:"bp_udp"`

	// SNI-Spoofing-Go
	ConnectIP string `json:"connect_ip"` // clean Cloudflare IP (optional connect target)
	SGOPort   string `json:"sgo_port"`
	FakeSNI   string `json:"fake_sni"`
	SGOList   string `json:"sgo_list"`
	Fragment  string `json:"fragment"`

	// Hysteria2 / AnyTLS engine-specific hints (stored; applyDirect reads crypto from state.conf)
	Obfs      string `json:"obfs"`
	Password  string `json:"password"`
	BW        string `json:"bw"`
	TLS       string `json:"tls"`
	Padding   bool   `json:"padding"`
	SpoofPort string `json:"spoof_port"`

	// Forward UDP alongside TCP (port +1 for each forwarded port)
	FwdUdp bool `json:"fwd_udp"`

	// Auto-failover toggle carried from Step 3
	AutoSNI bool `json:"auto_sni"`

	// sing-box ws / httpupgrade (Direct: Foreign=Side1, Iran=Side2)
	WSPath string `json:"ws_path"`
	WSHost string `json:"ws_host"`
}

func setState(entries map[string]string) error {
	for k, v := range entries {
		if v == "" {
			continue
		}
		if err := writeStateConfEntry(k, v); err != nil {
			return err
		}
	}
	return nil
}

func credsFrom(sc map[string]string) (uuid, priv, pub, sid, hypass, obfs string) {
	uuid, priv, pub = sc["UUID"], sc["PRIV"], sc["PUB"]
	sid, hypass, obfs = sc["SID"], sc["HYPASS"], sc["OBFS"]
	if uuid == "" {
		uuid = genUUID()
	}
	if priv == "" || pub == "" {
		priv, pub = genRealityKeypair()
	}
	if sid == "" {
		sid = genRandomHex(8)
	}
	if hypass == "" {
		hypass = genRandomHex(32)
	}
	if obfs == "" {
		obfs = genRandomHex(32)
	}
	return
}

func localIP() string {
	ri := getRoleInfo()
	if ri.IPv4 != "" {
		return ri.IPv4
	}
	return ""
}

// applyTunnel is the single create/switch entry point for all 6 engines.
// Returns the API response map, an HTTP status on error, and the error.
func applyTunnel(req *tunnelReq) (map[string]interface{}, int, error) {
	if !validModes[req.Mode] {
		return nil, 400, fmt.Errorf("invalid mode: %s", req.Mode)
	}
	if req.Role != "iran" && req.Role != "foreign" {
		return nil, 400, fmt.Errorf("role must be 'iran' or 'foreign'")
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	// Multi-tunnel isolation: every apply gets its own id/dir/unit.
	id := strings.TrimSpace(req.ID)
	reuse := false
	if id != "" {
		if !tunIDRe.MatchString(id) {
			return nil, 400, bad("invalid tunnel id %q", id)
		}
		if _, serr := os.Stat(tunnelDir(id)); serr == nil {
			reuse = true
		}
	} else {
		id = allocTunID(req.TunName)
	}
	if cf := checkTunnelPortConflicts(id, req.Mode, req.Port, normPortsLoose(req.Ports), req.SNIList, req.Role); len(cf) > 0 {
		return nil, 409, bad("%s", strings.Join(cf, "; "))
	}
	var backup map[string][]byte
	if reuse {
		backup = backupTunnelDir(id)
	}
	if err := os.MkdirAll(tunnelDir(id), 0700); err != nil {
		return nil, 500, fmt.Errorf("create tunnel dir: %w", err)
	}
	curTun = &tunCtx{id: id, mode: req.Mode}
	restoreOnErr := func() {
		rollbackRestore()
		if reuse {
			restoreTunnelDir(id, backup)
		} else {
			stopRemoveTunnelUnits(id)
			_ = os.RemoveAll(tunnelDir(id))
		}
	}
	snapshotFiles()
	var (
		res map[string]interface{}
		err error
	)
	switch req.Mode {
	case "reality", "hysteria2":
		res, err = applyDirect(req)
	case "anytls":
		res, err = applyAnyTLS(req)
	case "sni-spoof":
		res, err = applySGO(req)
	case "ws", "httpupgrade":
		res, err = applyWS(req)
	case "backpack":
		res, err = applyBackpack(req)
	default:
		return nil, 400, fmt.Errorf("unsupported mode: %s", req.Mode)
	}
	if err != nil {
		restoreOnErr()
		curTun = nil
		code := 500
		if _, ok := err.(badRequest); ok {
			code = 400
		}
		return nil, code, err
	}
	// Persist tunnel meta for edit prefill + respect Step-3 auto-failover toggle.
	meta := map[string]string{"TUN_ID": id}
	if req.TunName != "" {
		meta["TUN_NAME"] = req.TunName
	}
	if req.EntryIP != "" {
		meta["ENTRY_IP"] = req.EntryIP
	}
	if req.ExitIP != "" {
		meta["EXIT_IP"] = req.ExitIP
	}
	if req.AutoSNI {
		SetAutoSNI(true)
	}
	_ = setState(meta)
	units, ferr := finalizeTunnel(id, req.Mode)
	if ferr != nil {
		restoreOnErr()
		curTun = nil
		return nil, 500, ferr
	}
	sc := getStateConf()
	now := time.Now().UTC().Format(time.RFC3339)
	tm := tunnelMeta{
		ID: id, Name: req.TunName, Mode: panelMode(req.Mode), Role: sc["ROLE"],
		Port: sc["PORT"], SNI: sc["SNI"], SNIList: sc["SNI_LIST"], Ports: sc["PORTS"],
		Peer: sc["PEER"], EntryIP: sc["ENTRY_IP"], ExitIP: sc["EXIT_IP"],
		FakeSNI: sc["FAKE_SNI"], ConnectIP: sc["CONNECT_IP"], SGOPort: sc["SGO_PORT"],
		Fragment: sc["FRAGMENT"], ConnectCode: sc["SB2"], Unit: tunUnit(id),
		Created: now, Updated: now,
	}
	if old, oerr := readTunnelMeta(id); oerr == nil {
		tm.Created = old.Created
		if tm.Name == "" {
			tm.Name = old.Name
		}
		tm.RemoteNodeID = old.RemoteNodeID
		tm.RemoteNodeIP = old.RemoteNodeIP
		tm.RemoteTunnelID = old.RemoteTunnelID
		tm.AutoRestart = old.AutoRestart
		tm.Watchdog = old.Watchdog
		tm.WatchdogMode = old.WatchdogMode
	}
	if tm.Name == "" {
		tm.Name = id
	}
	_ = saveTunnelMeta(tm)
	mirrorTunnelToRoot(id)
	res["tunnel_id"] = id
	res["id"] = id
	res["unit"] = tunUnit(id)
	res["units"] = units
	res["name"] = tm.Name
	res["rollback"] = false
	// Legacy unnamed creates keep the 45s auto-rollback contract; isolated
	// tunnels are never auto-removed (other tunnels must stay untouched).
	if req.TunName == "" && req.ID == "" && curTun != nil {
		rollback.mu.Lock()
		rollback.pending = true
		if rollback.timer != nil {
			rollback.timer.Stop()
		}
		rollback.timer = time.AfterFunc(45*time.Second, func() {
			rollback.mu.Lock()
			if rollback.pending {
				rollbackRestore()
				fmt.Println("[rollback] 45s expired, auto-restored previous config")
			}
			rollback.mu.Unlock()
		})
		rollback.mu.Unlock()
		res["rollback"] = true
	}
	curTun = nil
	return res, 200, nil
}

func b64decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// buildForwardInbounds builds the Iran-side direct forward inbounds from PORTS.
// Bare token = listen p → 127.0.0.1:p; mapping p=host:port overrides target.
// When fwdUdp is true, an additional UDP direct inbound is added on port+1
// for each forwarded port (matching the "Forward UDP too (port +1)" toggle).
func buildForwardInbounds(ports string, fwdUdp bool) ([]map[string]interface{}, error) {
	var inbounds []map[string]interface{}
	if strings.TrimSpace(ports) == "" {
		return inbounds, nil
	}
	normed, nerr := normPorts(ports)
	if nerr != nil {
		return nil, nerr
	}
	ports = normed
	usedListen := map[int]bool{}
	// Pre-mark every base listen port so multi-port ranges with fwdUdp never
	// emit two inbounds on the same listen port (companion p+1 of port p would
	// otherwise collide with base port p+1).
	for _, p := range strings.Fields(ports) {
		ls := p
		if eq := strings.IndexByte(p, '='); eq >= 0 {
			ls = p[:eq]
		}
		if n, err := strconv.Atoi(ls); err == nil {
			usedListen[n] = true
		}
	}
	// We still need to know whether a companion port is itself a base port.
	baseListen := map[int]bool{}
	for k, v := range usedListen {
		if v {
			baseListen[k] = true
		}
	}
	// usedListen tracks ports actually emitted; start empty, base ports added below.
	usedListen = map[int]bool{}
	add := func(ln, tp int, addr string, udp bool) error {
		if usedListen[ln] {
			return nil
		}
		usedListen[ln] = true
		tag := "fwd-" + strconv.Itoa(ln)
		if udp {
			tag += "-udp"
		}
		inb := map[string]interface{}{
			"type":             "direct",
			"tag":              tag,
			"listen":           "::",
			"listen_port":      ln,
			"override_address": addr,
			"override_port":    tp,
		}
		inbounds = append(inbounds, inb)
		return nil
	}
	for _, p := range strings.Fields(ports) {
		if eq := strings.IndexByte(p, '='); eq >= 0 {
			listen := p[:eq]
			target := p[eq+1:]
			addr, tgtPort := "127.0.0.1", target
			if cs := strings.LastIndexByte(target, ':'); cs >= 0 {
				addr = target[:cs]
				tgtPort = target[cs+1:]
			}
			ln, errL := strconv.Atoi(listen)
			tp, errT := strconv.Atoi(tgtPort)
			if errL != nil || errT != nil || ln < 1 || ln > 65535 || tp < 1 || tp > 65535 {
				return nil, fmt.Errorf("invalid port mapping %q: must be 1-65535", p)
			}
			if err := add(ln, tp, addr, false); err != nil {
				return nil, err
			}
			if fwdUdp {
				u := tp + 1
				if u > 65535 {
					return nil, fmt.Errorf("udp forward port %d exceeds 65535", u)
				}
				if !baseListen[ln+1] {
					if err := add(ln+1, u, addr, true); err != nil {
						return nil, err
					}
				}
			}
		} else {
			ln, errL := strconv.Atoi(p)
			if errL != nil || ln < 1 || ln > 65535 {
				return nil, fmt.Errorf("invalid forwarded port %q: must be 1-65535", p)
			}
			if err := add(ln, ln, "127.0.0.1", false); err != nil {
				return nil, err
			}
			if fwdUdp {
				u := ln + 1
				if u > 65535 {
					return nil, fmt.Errorf("udp forward port %d exceeds 65535", u)
				}
				if !baseListen[ln+1] {
					if err := add(ln+1, ln+1, "127.0.0.1", true); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	return inbounds, nil
}

// badRequest marks validation failures (HTTP 400) versus runtime failures (500).
type badRequest struct{ msg string }

func (b badRequest) Error() string { return b.msg }

func bad(format string, a ...interface{}) error { return badRequest{fmt.Sprintf(format, a...)} }

// ---------- Direct: Reality / Hysteria2 ----------

func applyDirect(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	mode := req.Mode

	if req.Role == "foreign" {
		port := req.Port
		if port == "" {
			port = sc["PORT"]
		}
		if port == "" {
			port = "8443"
		}
		if !validPortNum(port) {
			return nil, bad("invalid port %q", port)
		}
		sniList := req.SNIList
		if sniList == "" {
			sniList = sc["SNI_LIST"]
		}
		if sniList == "" {
			sniList = defaultSNIList
		}
		names := []string{}
		for _, s := range strings.Split(sniList, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if !validSNI(s) {
				return nil, bad("invalid SNI in list: %s", s)
			}
			names = append(names, s)
		}
		if len(names) == 0 {
			return nil, bad("SNI list is empty")
		}
		sniList = strings.Join(names, ",")
		sni := req.SNI
		if sni == "" {
			sni = names[0]
		}
		if !validSNI(sni) {
			return nil, bad("invalid SNI: %s", sni)
		}
		// If the chosen SNI is not in the list, include it so the Exit emits a
		// matching inbound and the SB2/port mapping stays consistent.
		if mode == "reality" || mode == "sni-spoof" {
			found := false
			for _, n := range names {
				if n == sni {
					found = true
					break
				}
			}
			if !found {
				names = append(names, sni)
				sniList = strings.Join(names, ",")
			}
		}
		fwdPorts := strings.TrimSpace(req.Ports)
		if fwdPorts == "" {
			fwdPorts = sc["PORTS"]
		}
		if fwdPorts != "" {
			var perr error
			fwdPorts, perr = validateFwdPortsForMode(mode, fwdPorts)
			if perr != nil {
				return nil, bad("%s", perr.Error())
			}
		}
		ip := strings.TrimSpace(req.ExitIP)
		if ip == "" {
			ip = sc["IP"]
		}
		if ip == "" {
			ip = localIP()
		}
		uuid, priv, pub, sid, hypass, obfs := credsFrom(sc)
		if mode == "hysteria2" {
			// Honor panel-entered credentials so the displayed values match
			// what the server enforces (fall back to state/random when empty).
			if v := strings.TrimSpace(req.Password); v != "" {
				hypass = v
			}
			if v := strings.TrimSpace(req.Obfs); v != "" {
				obfs = v
			}
		}
		if err := ensureCore("sing-box"); err != nil {
			return nil, err
		}
		cfg, err := buildForeignConfig(mode, port, uuid, priv, pub, sid, sniList, hypass, obfs)
		if err != nil {
			return nil, err
		}
		if err := ensureCert(names[0]); err != nil {
			return nil, err
		}
		if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
			return nil, err
		}
		if err := writeConfigJSON(cfg); err != nil {
			return nil, fmt.Errorf("failed to write config.json")
		}
		if err := setState(map[string]string{
			"MODE": stateMode(mode), "ROLE": "foreign", "PORT": port, "SNI": sni,
			"SNI_LIST": sniList, "UUID": uuid, "PRIV": priv, "PUB": pub, "SID": sid,
			"HYPASS": hypass, "OBFS": obfs, "IP": ip, "PORTS": fwdPorts,
			"ENTRY_IP": req.EntryIP, "EXIT_IP": ip,
		}); err != nil {
			return nil, err
		}
		code := buildConnectCode(mode, ip, "", port, uuid, priv, pub, sid, sni, sniList, hypass, obfs,
			"", "", "", "", "", "", "")
		_ = writeStateConfEntry("SB2", code)
		if err := restartUnits("sb-tunnel.service"); err != nil {
			return nil, err
		}
		return directResult(mode, "foreign", port, sni, code, []string{sbPath("config.json")}), nil
	}

	// Iran side: decode the pasted SB2 code
	cf, err := parseSB2Code(req.ConnectCode)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	ports := req.Ports
	if ports == "" {
		ports = sc["PORTS"]
	}
	if ports != "" {
		ports, err = validateFwdPortsForMode(mode, ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
	}
	if err := ensureCore("sing-box"); err != nil {
		return nil, err
	}
	cfg, err := buildIranConfig(mode, cf["IP"], cf["PORT"], cf["UUID"], cf["PUB"], cf["SID"],
		cf["SNI_FIRST"], cf["SNI_LIST"], cf["HYPASS"], cf["OBFS"], ports, "", req.FwdUdp)
	if err != nil {
		return nil, err
	}
	if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
		return nil, err
	}
	if err := writeConfigJSON(cfg); err != nil {
		return nil, fmt.Errorf("failed to write config.json")
	}
	if err := setState(map[string]string{
		"MODE": stateMode(mode), "ROLE": "iran", "PORT": cf["PORT"], "PEER": cf["IP"],
		"UUID": cf["UUID"], "PUB": cf["PUB"], "SID": cf["SID"], "HYPASS": cf["HYPASS"],
		"OBFS": cf["OBFS"], "SNI": cf["SNI_FIRST"], "SNI_LIST": cf["SNI_LIST"],
		"PORTS": ports, "SB2": req.ConnectCode,
	}); err != nil {
		return nil, err
	}
	if err := restartUnits("sb-tunnel.service"); err != nil {
		return nil, err
	}
	return directResult(mode, "iran", cf["PORT"], cf["SNI_FIRST"], req.ConnectCode,
		[]string{sbPath("config.json")}), nil
}

func directResult(mode, role, port, sni, code string, files []string) map[string]interface{} {
	return map[string]interface{}{
		"ok": true, "mode": mode, "role": role, "port": port, "sni": sni,
		"connect_code": code, "files": files, "rollback": curTun != nil, "rollback_s": 45,
	}
}

// ---------- SNI-Spoofing-Go (Direct: Foreign=Side1, Iran=Side2) ----------

func validSNIOrIP(s string) bool {
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	return validSNI(s)
}

func buildSGOIni(peer, connPort, fakeSNI, fragment, sgoPort string) string {
	return fmt.Sprintf(`listen = 127.0.0.1:%s
connect = %s
fake-sni = %s
utls = chrome
fake-repeat = 1
fake-delay = 2ms
ack-timeout = 2s
injector = active
enable-fragment = %s
fragment-delay = 500ms
sni-chunk = 3
`, sgoPort, net.JoinHostPort(peer, connPort), fakeSNI, fragment)
}

func applySGO(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	if req.Role == "foreign" {
		// Foreign side is a plain Reality server (same inbounds as Reality mode).
		// sni-spoof itself only supports one forwarded port cleanly.
		sub := *req
		sub.Mode = "reality"
		fwdRaw := strings.TrimSpace(sub.Ports)
		if fwdRaw == "" {
			fwdRaw = strings.TrimSpace(sc["PORTS"])
		}
		if fwdRaw != "" {
			norm, perr := validateFwdPortsForMode("sni-spoof", fwdRaw)
			if perr != nil {
				return nil, bad("%s", perr.Error())
			}
			sub.Ports = norm
		}
		res, err := applyDirect(&sub)
		if err != nil {
			return nil, err
		}
		if err := setState(map[string]string{
			"MODE": "sgo", "FAKE_SNI": req.FakeSNI, "CONNECT_IP": getStateConf()["IP"],
		}); err != nil {
			return nil, err
		}
		res["mode"] = "sni-spoof"
		return res, nil
	}

	cf, err := parseSB2Code(req.ConnectCode)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	ports := req.Ports
	if ports == "" {
		ports = sc["PORTS"]
	}
	if ports != "" {
		ports, err = validateFwdPortsForMode("sni-spoof", ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
	}
	sgoPort := req.SGOPort
	if sgoPort == "" {
		sgoPort = req.SpoofPort
	}
	if sgoPort == "" {
		sgoPort = sc["SGO_PORT"]
	}
	if sgoPort == "" {
		sgoPort = "40443"
	}
	if !validPortNum(sgoPort) {
		return nil, bad("invalid local helper port %q", sgoPort)
	}
	// Always align sniPort with the Exit SNI_LIST so port indices match the
	// per-SNI reality inbounds even if an old SGO_LIST had a different order.
	sniList := cf["SNI_LIST"]
	if sniList == "" {
		sniList = cf["SNI_FIRST"]
	}
	if sniList == "" {
		sniList = defaultSGOList
	}
	// Only inherit persisted sni-spoof fields when editing this tunnel's own
	// state; a brand-new tunnel keeps the hcaptcha.com default (never another
	// tunnel's mirrored legacy state).
	ownState := curTun != nil && fileExists(tunnelDir(curTun.id)+"/state.conf")
	fakeSNI := req.FakeSNI
	if fakeSNI == "" && ownState {
		fakeSNI = sc["FAKE_SNI"]
	}
	if fakeSNI == "" {
		fakeSNI = defaultFakeSNI
	}
	if !validSNIOrIP(fakeSNI) {
		return nil, bad("invalid fake SNI %q", fakeSNI)
	}
	// Connect to the real Exit peer by default. A manual override is only used
	// when explicitly supplied (advanced field); never inherit an old value.
	connectHost := strings.TrimSpace(req.ConnectIP)
	if connectHost == "" {
		connectHost = cf["IP"]
	}
	if !validSNIOrIP(connectHost) {
		return nil, bad("invalid connect IP %q", connectHost)
	}
	// sni-spoofing only accepts an IPv4 literal in `connect` (a hostname makes
	// it exit: "CONNECT_IP must be an IPv4 address" → unit crash-loops).
	if ip := net.ParseIP(connectHost); ip == nil || ip.To4() == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip4", connectHost)
		cancel()
		if lerr != nil || len(ips) == 0 {
			return nil, bad("connect IP %q is not IPv4 and does not resolve to an IPv4", connectHost)
		}
		connectHost = ips[0].To4().String()
	}
	fragment := req.Fragment
	if fragment == "" {
		fragment = sc["FRAGMENT"]
	}
	if fragment == "" {
		fragment = "true"
	}
	if fragment != "true" && fragment != "false" {
		return nil, bad("fragment must be true or false")
	}
	if err := ensureCore("sing-box"); err != nil {
		return nil, err
	}
	if err := ensureCore("sni-spoofing"); err != nil {
		return nil, err
	}
	cfg, err := buildIranConfig("sni-spoof", cf["IP"], cf["PORT"], cf["UUID"], cf["PUB"],
		cf["SID"], cf["SNI_FIRST"], cf["SNI_LIST"], cf["HYPASS"], cf["OBFS"], ports, sgoPort, req.FwdUdp)
	if err != nil {
		return nil, err
	}
	if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
		return nil, err
	}
	if err := writeConfigJSON(cfg); err != nil {
		return nil, fmt.Errorf("failed to write config.json")
	}
	ini := buildSGOIni(connectHost, sniPort(cf["PORT"], cf["SNI_LIST"], cf["SNI_FIRST"]), fakeSNI, fragment, sgoPort)
	if err := os.WriteFile(sbPath("sgo.ini"), []byte(ini), 0600); err != nil {
		return nil, fmt.Errorf("failed to write sgo.ini")
	}
	// finalizeTunnel writes + starts the isolated sb-tun-<id>.service and
	// sb-tun-<id>-sgo.service; no legacy sb-tunnel-sgo.service here.
	up := sbPath("sgo.ini")
	if err := setState(map[string]string{
		"MODE": "sgo", "ROLE": "iran", "PORT": cf["PORT"], "PEER": cf["IP"],
		"UUID": cf["UUID"], "PUB": cf["PUB"], "SID": cf["SID"], "HYPASS": cf["HYPASS"],
		"OBFS": cf["OBFS"], "SNI": cf["SNI_FIRST"], "SNI_LIST": sniList,
		"SGO_LIST": sniList, "FAKE_SNI": fakeSNI, "FRAGMENT": fragment,
		"SGO_PORT": sgoPort, "PORTS": ports, "SB2": req.ConnectCode,
		"CONNECT_IP": connectHost,
	}); err != nil {
		return nil, err
	}
	var sgoUnits []string
	if curTun != nil {
		sgoUnits = []string{tunUnit(curTun.id), tunHelperUnit(curTun.id, "sgo")}
	} else {
		sgoUnits = []string{"sb-tunnel.service", "sb-tunnel-sgo.service"}
	}
	if err := restartUnits(sgoUnits...); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"ok": true, "mode": "sni-spoof", "role": "iran", "port": cf["PORT"],
		"sni": cf["SNI_FIRST"], "fake_sni": fakeSNI, "fragment": fragment, "connect_ip": connectHost,
		"sgo_port": sgoPort, "connect_code": req.ConnectCode,
		"files":    []string{sbPath("config.json"), sbPath("sgo.ini"), up},
		"units":    []string{"sb-tunnel.service", "sb-tunnel-sgo.service"},
		"rollback": curTun != nil, "rollback_s": 45,
	}, nil
}

// ---------- sing-box WS / HTTPUpgrade (Direct: Foreign=Side1, Iran=Side2) ----------

func wsTransport(path, host string) map[string]interface{} {
	tr := map[string]interface{}{"type": "ws", "path": path}
	if host != "" && host != "*" {
		tr["headers"] = map[string]interface{}{"Host": host}
	}
	return tr
}

func buildWSConfig(isForeign bool, peer, port, uuid, path, host, forwardPorts string) ([]byte, error) {
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: must be 1-65535", port)
	}
	if path == "" {
		path = "/"
	}
	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": "warn", "timestamp": true},
		"outbounds": []map[string]interface{}{{"type": "direct", "tag": "direct"}},
	}
	if isForeign {
		cfg["inbounds"] = []map[string]interface{}{{
			"type":        "vless",
			"tag":         "ws-in",
			"listen":      "::",
			"listen_port": portNum,
			"users":       []map[string]interface{}{{"name": "sb", "uuid": uuid}},
			"transport":   wsTransport(path, host),
		}}
	} else {
		inbounds, err := buildForwardInbounds(forwardPorts, false)
		if err != nil {
			return nil, err
		}
		cfg["inbounds"] = inbounds
		cfg["outbounds"] = []map[string]interface{}{{
			"type":        "vless",
			"tag":         "tunnel",
			"server":      peer,
			"server_port": portNum,
			"uuid":        uuid,
			"users":       []map[string]interface{}{{"name": "sb", "uuid": uuid}},
			"transport":   wsTransport(path, host),
		}}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func parseWSCode(code string) (peer, port, uuid, path, host, ports string, err error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, "WS:") {
		err = fmt.Errorf("connect code must start with WS:")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(code, "WS:"))
	if err != nil {
		err = fmt.Errorf("connect code is not valid base64")
		return
	}
	f := strings.Split(string(raw), "|")
	if len(f) != 8 || f[0] != "WS" {
		err = fmt.Errorf("connect code must have 8 WS fields, got %d", len(f))
		return
	}
	peer, port, uuid, path, host, ports = f[2], f[3], f[4], f[5], f[6], f[7]
	return
}

func applyWS(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	mode := req.Mode
	if req.Role == "foreign" {
		port := req.Port
		if port == "" {
			port = sc["PORT"]
		}
		if port == "" {
			port = "8443"
		}
		if !validPortNum(port) {
			return nil, bad("invalid port %q", port)
		}
		path := req.WSPath
		if path == "" {
			path = sc["WS_PATH"]
		}
		if path == "" {
			path = "/"
		}
		host := req.WSHost
		if host == "" {
			host = sc["WS_HOST"]
		}
		uuid := sc["UUID"]
		if uuid == "" {
			uuid = genUUID()
		}
		cfg, err := buildWSConfig(true, "", port, uuid, path, host, "")
		if err != nil {
			return nil, err
		}
		if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
			return nil, err
		}
		if err := writeConfigJSON(cfg); err != nil {
			return nil, fmt.Errorf("failed to write config.json")
		}
		if err := setState(map[string]string{
			"MODE":    stateMode(mode),
			"ROLE":    "foreign",
			"PORT":    port,
			"UUID":    uuid,
			"WS_PATH": path,
			"WS_HOST": host,
			"IP":      sc["IP"],
		}); err != nil {
			return nil, err
		}
		ip := sc["IP"]
		if ip == "" {
			ip = localIP()
			_ = setState(map[string]string{"IP": ip})
		}
		code := buildConnectCode(mode, ip, ip, port, uuid, "", "", "", "", "", "", "", "", "", "", "", "", path, host)
		_ = writeStateConfEntry("WS", code)
		if err := restartUnits("sb-tunnel.service"); err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"ok":           true,
			"mode":         mode,
			"role":         "foreign",
			"port":         port,
			"ws_path":      path,
			"ws_host":      host,
			"connect_code": code,
			"files":        []string{sbPath("config.json")},
			"units":        []string{"sb-tunnel.service"},
			"rollback":     curTun != nil, "rollback_s": 45,
		}, nil
	}

	code := strings.TrimSpace(req.ConnectCode)
	if !strings.HasPrefix(code, "WS:") {
		return nil, bad("connect code must start with WS:")
	}
	peer, port, uuid, path, host, ports, err := parseWSCode(code)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	if !validHostName(peer) || !validPortNum(port) {
		return nil, bad("connect code peer/port is invalid")
	}
	if uuid == "" {
		return nil, bad("connect code uuid is invalid")
	}
	if req.Ports != "" {
		ports, err = normPorts(req.Ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
	} else if sc["PORTS"] != "" {
		ports = sc["PORTS"]
	}
	cfg, err := buildWSConfig(false, peer, port, uuid, path, host, ports)
	if err != nil {
		return nil, err
	}
	if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
		return nil, err
	}
	if err := writeConfigJSON(cfg); err != nil {
		return nil, fmt.Errorf("failed to write config.json")
	}
	if err := setState(map[string]string{
		"MODE":    stateMode(mode),
		"ROLE":    "iran",
		"PEER":    peer,
		"PORT":    port,
		"UUID":    uuid,
		"WS_PATH": path,
		"WS_HOST": host,
		"PORTS":   ports,
		"WS":      code,
	}); err != nil {
		return nil, err
	}
	if err := restartUnits("sb-tunnel.service"); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"ok":           true,
		"mode":         mode,
		"role":         "iran",
		"port":         port,
		"peer":         peer,
		"ws_path":      path,
		"ws_host":      host,
		"connect_code": code,
		"files":        []string{sbPath("config.json")},
		"units":        []string{"sb-tunnel.service"},
		"rollback":     curTun != nil, "rollback_s": 45,
	}, nil
}

// ---------- BackPack (Reverse: Iran=Side1, Foreign=Side2) ----------

func bpPortsJSON(ports string) string {
	var b []string
	for _, p := range strings.Fields(ports) {
		b = append(b, "\""+p+"\"")
	}
	return strings.Join(b, ",")
}

func buildBPServer(port, transport, token, ports string) string {
	tls := ""
	if transport == "wssmux" {
		tls = fmt.Sprintf("\ntls_cert = \"%s\"\ntls_key = \"%s\"\n", sbPath("cert.pem"), sbPath("key.pem"))
	}
	return fmt.Sprintf(`[server]
bind_addr = "0.0.0.0:%s"
transport = "%s"
accept_udp = false
token = "%s"
nodelay = true
keepalive_period = 75
channel_size = 2048
log_level = "info"
ports = [%s]%s
`, port, transport, token, bpPortsJSON(ports), tls)
}

func buildBPServerUDP(port, token, ports string) string {
	up, _ := strconv.Atoi(port)
	return fmt.Sprintf(`[server]
bind_addr = "0.0.0.0:%d"
transport = "tcp"
accept_udp = true
token = "%s"
nodelay = true
keepalive_period = 75
channel_size = 2048
log_level = "info"
ports = [%s]
`, up+1, token, bpPortsJSON(ports))
}

func buildBPClient(remote, transport, token string) string {
	return fmt.Sprintf(`[client]
remote_addr = "%s"
transport = "%s"
token = "%s"
connection_pool = 8
retry_interval = 3
nodelay = true
log_level = "info"
`, remote, transport, token)
}

func bpUnit(conf string, desc string) string {
	return fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s -c %s
WorkingDirectory=%s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, desc, binPath("backpack"), conf, sbDir())
}

func validTransport(t string) bool {
	switch t {
	case "tcpmux", "stealth", "wssmux", "":
		return true
	}
	return false
}

func applyBackpack(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	if err := ensureCore("backpack"); err != nil {
		return nil, err
	}

	if req.Role == "iran" {
		// Side 1: listener + token
		ip := req.Peer
		if ip == "" {
			ip = sc["IP"]
		}
		if ip == "" {
			ip = localIP()
		}
		if ip == "" || !validHostName(ip) {
			return nil, bad("public IP of this Iran server is required")
		}
		port := req.Port
		if port == "" {
			port = sc["PORT"]
		}
		if port == "" {
			port = "8443"
		}
		if !validPortNum(port) {
			return nil, bad("invalid tunnel port %q", port)
		}
		transport := req.Transport
		if transport == "" {
			transport = sc["BP_TRANSPORT"]
		}
		if transport == "" {
			transport = "tcpmux"
		}
		if !validTransport(transport) {
			return nil, bad("invalid transport %q (tcpmux | stealth | wssmux)", transport)
		}
		bpSNI := req.BPSNI
		if bpSNI == "" {
			bpSNI = sc["BP_SNI"]
		}
		if bpSNI != "" && !validHostName(bpSNI) {
			return nil, bad("invalid host/SNI %q", bpSNI)
		}
		token := strings.TrimSpace(req.Token)
		if token == "" {
			token = genRandomHex(64)
		} else if !tokenRe.MatchString(token) {
			return nil, bad("invalid token (8-128 chars: A-Z a-z 0-9 _ -)")
		}
		ports, err := normPorts(req.Ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
		if err := os.MkdirAll(sbDir(), 0700); err != nil {
			return nil, err
		}
		if transport == "wssmux" {
			if err := ensureCert(bpSNI); err != nil {
				return nil, err
			}
		}
		if err := os.WriteFile(sbPath("backpack.toml"), []byte(buildBPServer(port, transport, token, ports)), 0600); err != nil {
			return nil, fmt.Errorf("failed to write backpack.toml")
		}
		units := []string{"sb-tunnel.service"}
		if req.BPUDP {
			up, _ := strconv.Atoi(port)
			if !validPortNum(strconv.Itoa(up + 1)) {
				return nil, bad("UDP companion port out of range")
			}
			if err := os.WriteFile(sbPath("backpack-udp.toml"), []byte(buildBPServerUDP(port, token, ports)), 0600); err != nil {
				return nil, fmt.Errorf("failed to write backpack-udp.toml")
			}
			if _, err := writeUnitFile("sb-tunnel-udp.service", bpUnit(sbPath("backpack-udp.toml"), "sb-tunnel BackPack UDP (companion)")); err != nil {
				return nil, err
			}
			units = append(units, "sb-tunnel-udp.service")
		}
		if _, err := writeUnitFile("sb-tunnel.service", bpUnit(sbPath("backpack.toml"), "sb-tunnel BackPack reverse server")); err != nil {
			return nil, err
		}
		bpUDP := "false"
		if req.BPUDP {
			bpUDP = "true"
		}
		if err := setState(map[string]string{
			"MODE": "backpack", "ROLE": "iran", "IP": ip, "PEER": ip, "PORT": port,
			"BP_TRANSPORT": transport, "BP_TOKEN": token, "BP_SNI": bpSNI,
			"BP_UDP": bpUDP, "PORTS": ports,
		}); err != nil {
			return nil, err
		}
		code := buildConnectCode("backpack", ip, ip, port, "", "", "", "", "", "",
			"", "", token, transport, bpSNI, ports, bpUDP, "", "")
		_ = writeStateConfEntry("SB3R", code)
		if err := restartUnits(units...); err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"ok": true, "mode": "backpack", "role": "iran", "port": port, "ip": ip,
			"token": token, "transport": transport, "connect_code": code,
			"files":    []string{sbPath("backpack.toml")},
			"units":    units,
			"rollback": curTun != nil, "rollback_s": 45,
		}, nil
	}

	// Side 2 (foreign): paste the SB3R reverse code
	code := strings.TrimSpace(req.ConnectCode)
	if !strings.HasPrefix(code, "SB3R:") {
		return nil, bad("reverse code must start with SB3R:")
	}
	raw, err := b64decode(strings.TrimPrefix(code, "SB3R:"))
	if err != nil {
		return nil, bad("reverse code is not valid base64")
	}
	f := strings.Split(string(raw), "|")
	if len(f) != 8 || f[0] != "SB3R" {
		return nil, bad("reverse code must have 8 SB3R fields, got %d", len(f))
	}
	peer, port, transport, token, bpSNI, ports, bpUDP := f[1], f[2], f[3], f[4], f[5], f[6], f[7]
	if !validHostName(peer) || !validPortNum(port) {
		return nil, bad("reverse code peer/port is invalid")
	}
	if !validTransport(transport) {
		return nil, bad("reverse code transport is invalid")
	}
	if !tokenRe.MatchString(token) {
		return nil, bad("reverse code token is invalid")
	}
	if bpSNI != "" && !validHostName(bpSNI) {
		return nil, bad("reverse code host/SNI is invalid")
	}
	remote := peer + ":" + port
	if bpSNI != "" {
		remote = bpSNI + ":" + port
	}
	if err := os.MkdirAll(sbDir(), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(sbPath("backpack.toml"), []byte(buildBPClient(remote, transport, token)), 0600); err != nil {
		return nil, fmt.Errorf("failed to write backpack.toml")
	}
	units := []string{"sb-tunnel.service"}
	if bpUDP == "true" {
		up, _ := strconv.Atoi(port)
		remoteUDP := peer + ":" + strconv.Itoa(up+1)
		if bpSNI != "" {
			remoteUDP = bpSNI + ":" + strconv.Itoa(up+1)
		}
		if err := os.WriteFile(sbPath("backpack-udp.toml"), []byte(buildBPClient(remoteUDP, "tcp", token)), 0600); err != nil {
			return nil, fmt.Errorf("failed to write backpack-udp.toml")
		}
		if _, err := writeUnitFile("sb-tunnel-udp.service", bpUnit(sbPath("backpack-udp.toml"), "sb-tunnel BackPack UDP (companion)")); err != nil {
			return nil, err
		}
		units = append(units, "sb-tunnel-udp.service")
	}
	if _, err := writeUnitFile("sb-tunnel.service", bpUnit(sbPath("backpack.toml"), "sb-tunnel BackPack reverse client")); err != nil {
		return nil, err
	}
	if err := setState(map[string]string{
		"MODE": "backpack", "ROLE": "foreign", "PEER": peer, "PORT": port,
		"BP_TRANSPORT": transport, "BP_TOKEN": token, "BP_SNI": bpSNI,
		"BP_UDP": bpUDP, "PORTS": ports, "SB3R": code,
	}); err != nil {
		return nil, err
	}
	if err := restartUnits(units...); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"ok": true, "mode": "backpack", "role": "foreign", "port": port,
		"connect_code": code, "files": []string{sbPath("backpack.toml")},
		"units": units, "rollback": curTun != nil, "rollback_s": 45,
	}, nil
}

// ---------- AnyTLS (sing-box) ----------

// buildAnyTLSForeignConfig builds a sing-box anytls inbound (foreign/exit side).
// listen_port is a JSON integer. TLS uses cert.pem/key.pem.
func buildAnyTLSForeignConfig(port, uuid, password, obfs, sni string) ([]byte, error) {
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: must be 1-65535", port)
	}
	inbounds := []map[string]interface{}{
		{
			"type":        "anytls",
			"tag":         "anytls-in",
			"listen":      "::",
			"listen_port": portNum,
			"users":       []map[string]interface{}{{"name": "sb", "password": password}},
			"tls": map[string]interface{}{
				"enabled":          true,
				"server_name":      sni,
				"certificate_path": sbDir() + "/cert.pem",
				"key_path":         sbDir() + "/key.pem",
			},
		},
	}
	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": "warn", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": []map[string]interface{}{{"type": "direct", "tag": "direct"}},
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return b, err
}

// buildAnyTLSIranConfig builds a sing-box anytls outbound (Iran/entry side).
// Forward inbounds from PORTS; anytls outbound dials the peer.
func buildAnyTLSIranConfig(peer, port, uuid, sid, sni, password, obfs, ports string, fwdUdp bool) ([]byte, error) {
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: must be 1-65535", port)
	}
	inbounds, err := buildForwardInbounds(ports, fwdUdp)
	if err != nil {
		return nil, err
	}
	outbounds := []map[string]interface{}{
		{
			"type":        "anytls",
			"tag":         "tunnel",
			"server":      peer,
			"server_port": portNum,
			"password":    password,
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": sni,
				"insecure":    true,
			},
		},
	}
	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": "warn", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return b, err
}

// applyAnyTLS is the create/switch entry point for the anytls engine.
// Foreign side creates the listen port + SB2 code; Iran side pastes the SB2 code.
func applyAnyTLS(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	mode := req.Mode

	if req.Role == "foreign" {
		port := req.Port
		if port == "" {
			port = sc["PORT"]
		}
		if port == "" {
			port = "8443"
		}
		if !validPortNum(port) {
			return nil, bad("invalid port %q", port)
		}
		sniList := req.SNIList
		if sniList == "" {
			sniList = sc["SNI_LIST"]
		}
		if sniList == "" {
			sniList = defaultSNIList
		}
		names := []string{}
		for _, s := range strings.Split(sniList, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if !validSNI(s) {
				return nil, bad("invalid SNI in list: %s", s)
			}
			names = append(names, s)
		}
		if len(names) == 0 {
			return nil, bad("SNI list is empty")
		}
		sniList = strings.Join(names, ",")
		sni := req.SNI
		if sni == "" {
			sni = names[0]
		}
		if !validSNI(sni) {
			return nil, bad("invalid SNI: %s", sni)
		}
		fwdPorts := strings.TrimSpace(req.Ports)
		if fwdPorts == "" {
			fwdPorts = sc["PORTS"]
		}
		if fwdPorts != "" {
			var perr error
			fwdPorts, perr = validateFwdPortsForMode(mode, fwdPorts)
			if perr != nil {
				return nil, bad("%s", perr.Error())
			}
		}
		ip := strings.TrimSpace(req.ExitIP)
		if ip == "" {
			ip = sc["IP"]
		}
		if ip == "" {
			ip = localIP()
		}
		_, priv, pub, sid, hypass, obfs := credsFrom(sc)
		if err := ensureCore("sing-box"); err != nil {
			return nil, err
		}
		cfg, err := buildAnyTLSForeignConfig(port, "", hypass, obfs, sni)
		if err != nil {
			return nil, err
		}
		if err := ensureCert(sni); err != nil {
			return nil, err
		}
		if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
			return nil, err
		}
		if err := writeConfigJSON(cfg); err != nil {
			return nil, fmt.Errorf("failed to write config.json")
		}
		if err := setState(map[string]string{
			"MODE": stateMode(mode), "ROLE": "foreign", "PORT": port, "SNI": sni,
			"SNI_LIST": sniList, "UUID": "", "PRIV": priv, "PUB": pub, "SID": sid,
			"HYPASS": hypass, "OBFS": obfs, "IP": ip, "PORTS": fwdPorts,
			"ENTRY_IP": req.EntryIP, "EXIT_IP": ip,
		}); err != nil {
			return nil, err
		}
		code := buildConnectCode(mode, ip, "", port, "", priv, pub, sid, sni, sniList, hypass, obfs,
			"", "", "", "", "", "", "")
		_ = writeStateConfEntry("SB2", code)
		if err := restartUnits("sb-tunnel.service"); err != nil {
			return nil, err
		}
		return directResult(mode, "foreign", port, sni, code, []string{sbPath("config.json")}), nil
	}

	// Iran side: decode the pasted SB2 code
	cf, err := parseSB2Code(req.ConnectCode)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	ports := req.Ports
	if ports == "" {
		ports = sc["PORTS"]
	}
	if ports != "" {
		ports, err = validateFwdPortsForMode(mode, ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
	}
	if err := ensureCore("sing-box"); err != nil {
		return nil, err
	}
	cfg, err := buildAnyTLSIranConfig(cf["IP"], cf["PORT"], cf["UUID"], cf["SID"], cf["SNI_FIRST"],
		cf["HYPASS"], cf["OBFS"], ports, req.FwdUdp)
	if err != nil {
		return nil, err
	}
	if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
		return nil, err
	}
	if err := writeConfigJSON(cfg); err != nil {
		return nil, fmt.Errorf("failed to write config.json")
	}
	if err := setState(map[string]string{
		"MODE": stateMode(mode), "ROLE": "iran", "PORT": cf["PORT"], "PEER": cf["IP"],
		"UUID": cf["UUID"], "PUB": cf["PUB"], "SID": cf["SID"], "HYPASS": cf["HYPASS"],
		"OBFS": cf["OBFS"], "SNI": cf["SNI_FIRST"], "SNI_LIST": cf["SNI_LIST"],
		"PORTS": ports, "SB2": req.ConnectCode,
	}); err != nil {
		return nil, err
	}
	if err := restartUnits("sb-tunnel.service"); err != nil {
		return nil, err
	}
	return directResult(mode, "iran", cf["PORT"], cf["SNI_FIRST"], req.ConnectCode,
		[]string{sbPath("config.json")}), nil
}
