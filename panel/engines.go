// engines.go — v2.0.0 engine builders for jooony-panel.
// Mirrors jooony.sh gen_* functions, connect-code formats, flags and systemd
// layout exactly (sing-box / BackPack / SNI-Spoofing-Go / SMTP / DNS).
// argv-only exec, strict input validation, zero shell interpolation.

package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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

// normPorts normalises "443,8443 10000-10005 443=127.0.0.1:2096" into the
// space-separated token list jooony.sh keeps in state.conf PORTS.
func normPorts(raw string) (string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(t string) {
		if seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "=") {
			if !mapRe.MatchString(tok) {
				return "", fmt.Errorf("invalid port mapping %q", tok)
			}
			parts := strings.SplitN(tok, "=", 2)
			if !validPortNum(parts[0]) {
				return "", fmt.Errorf("invalid listen port in %q", tok)
			}
			tgt, tp := parts[1], parts[1]
			if i := strings.LastIndexByte(parts[1], ':'); i >= 0 {
				tp = parts[1][i+1:]
			}
			if !validPortNum(tp) {
				return "", fmt.Errorf("invalid target port in %q", tok)
			}
			_ = tgt
			add(tok)
			continue
		}
		if i := strings.IndexByte(tok, '-'); i > 0 {
			a, b := tok[:i], tok[i+1:]
			if !validPortNum(a) || !validPortNum(b) {
				return "", fmt.Errorf("invalid port range %q", tok)
			}
			an, _ := strconv.Atoi(a)
			bn, _ := strconv.Atoi(b)
			if bn < an || bn-an > 1000 {
				return "", fmt.Errorf("invalid port range %q", tok)
			}
			for n := an; n <= bn; n++ {
				add(strconv.Itoa(n))
			}
			continue
		}
		if !validPortNum(tok) {
			return "", fmt.Errorf("invalid port %q", tok)
		}
		add(tok)
	}
	if len(out) == 0 {
		return "", fmt.Errorf("at least one forwarded port is required")
	}
	return strings.Join(out, " "), nil
}

func firstPort(ports string) string {
	f := strings.Fields(ports)
	if len(f) == 0 {
		return "443"
	}
	p := f[0]
	if i := strings.IndexByte(p, '='); i >= 0 {
		p = p[:i]
	}
	return p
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
	}
	return m
}

// ---------- files / units ----------

func sbPath(name string) string { return sbDir() + "/" + name }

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
	"sb-tunnel-smtp.service",
	"sb-tunnel-dns.service",
}

// restartUnits enables+restarts the given units and disables the rest.
// Dry-run (SB_DIR override) never touches systemd.
func restartUnits(want ...string) error {
	if !isLiveServer() {
		return nil
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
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
		_ = exec.Command("systemctl", "disable", "--now", u).Run()
	}
	for _, u := range want {
		_ = exec.Command("systemctl", "enable", u).Run()
		if out, err := exec.Command("systemctl", "restart", u).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl restart %s failed: %s", u, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// restartForMode restarts whichever units the given state.conf MODE needs.
func restartForMode(mode string) error {
	sc := getStateConf()
	switch mode {
	case "sgo":
		return restartUnits("sb-tunnel.service", "sb-tunnel-sgo.service")
	case "smtp":
		return restartUnits("sb-tunnel-smtp.service")
	case "dns":
		return restartUnits("sb-tunnel-dns.service")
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
		}, sbPath("sing-box"), nil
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
		if out, err := exec.Command("curl", "-fsSL", "--max-time", "180", "-o", part, c).CombinedOutput(); err != nil {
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
	Mode        string `json:"mode"`
	Role        string `json:"role"`
	Port        string `json:"port"`
	SNI         string `json:"sni"`
	SNIList     string `json:"sni_list"`
	Peer        string `json:"peer"`
	ConnectCode string `json:"connect_code"`
	Ports       string `json:"ports"`

	// BackPack
	Token     string `json:"token"`
	Transport string `json:"transport"`
	BPSNI     string `json:"bp_sni"`
	BPUDP     bool   `json:"bp_udp"`

	// SMTP
	SMTPPort string `json:"smtp_port"`

	// DNS
	DNSType   string `json:"dns_type"`
	DNSDomain string `json:"dns_domain"`
	DNSPubkey string `json:"dns_pubkey"`

	// SNI-Spoofing-Go
	SGOPort  string `json:"sgo_port"`
	FakeSNI  string `json:"fake_sni"`
	Fragment string `json:"fragment"`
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
	snapshotFiles()
	var (
		res map[string]interface{}
		err error
	)
	switch req.Mode {
	case "reality", "hysteria2":
		res, err = applyDirect(req)
	case "sni-spoof":
		res, err = applySGO(req)
	case "backpack":
		res, err = applyBackpack(req)
	case "smtp":
		res, err = applySMTP(req)
	case "dns":
		res, err = applyDNS(req)
	default:
		return nil, 400, fmt.Errorf("unsupported mode: %s", req.Mode)
	}
	if err != nil {
		rollbackRestore()
		code := 500
		if _, ok := err.(badRequest); ok {
			code = 400
		}
		return nil, code, err
	}
	// 45s auto-rollback timer (same contract as before)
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
	return res, 200, nil
}

func b64decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// buildForwardInbounds builds the Iran-side direct forward inbounds from PORTS.
// Bare token = listen p → 127.0.0.1:p; mapping p=host:port overrides target.
func buildForwardInbounds(ports string) ([]map[string]interface{}, error) {
	var inbounds []map[string]interface{}
	if ports == "" {
		return inbounds, nil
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
			inbounds = append(inbounds, map[string]interface{}{
				"type":             "direct",
				"tag":              "fwd-" + listen,
				"listen":           "::",
				"listen_port":      ln,
				"override_address": addr,
				"override_port":    tp,
			})
		} else {
			ln, errL := strconv.Atoi(p)
			if errL != nil || ln < 1 || ln > 65535 {
				return nil, fmt.Errorf("invalid forwarded port %q: must be 1-65535", p)
			}
			inbounds = append(inbounds, map[string]interface{}{
				"type":             "direct",
				"tag":              "fwd-" + p,
				"listen":           "::",
				"listen_port":      ln,
				"override_address": "127.0.0.1",
				"override_port":    ln,
			})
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
		uuid, priv, pub, sid, hypass, obfs := credsFrom(sc)
		if err := ensureCore("sing-box"); err != nil {
			return nil, err
		}
		cfg, err := buildForeignConfig(port, uuid, priv, pub, sid, sniList, hypass, obfs)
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
			"HYPASS": hypass, "OBFS": obfs, "IP": sc["IP"],
		}); err != nil {
			return nil, err
		}
		ip := sc["IP"]
		if ip == "" {
			ip = localIP()
			_ = setState(map[string]string{"IP": ip})
		}
		code := buildConnectCode(mode, ip, "", port, uuid, priv, pub, sid, sni, sniList, hypass, obfs,
			"", "", "", "", "", "", "", "", "")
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
		ports, err = normPorts(ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
	}
	if err := ensureCore("sing-box"); err != nil {
		return nil, err
	}
	cfg, err := buildIranConfig(mode, cf["IP"], cf["PORT"], cf["UUID"], cf["PUB"], cf["SID"],
		cf["SNI_FIRST"], cf["HYPASS"], cf["OBFS"], ports, "")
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
		"connect_code": code, "files": files, "rollback": true, "rollback_s": 45,
	}
}

// ---------- SNI-Spoofing-Go (Direct: Foreign=Side1, Iran=Side2) ----------

func buildSGOIni(peer, port, sni, sniList, fakeSNI, fragment, sgoPort string) string {
	connPort := sniPort(port, sniList, sni)
	return fmt.Sprintf(`listen = 127.0.0.1:%s
connect = %s:%s
fake-sni = %s
utls = chrome
fake-repeat = 1
fake-delay = 2ms
ack-timeout = 2s
injector = active
enable-fragment = %s
fragment-delay = 500ms
sni-chunk = 3
`, sgoPort, peer, connPort, fakeSNI, fragment)
}

func applySGO(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	if req.Role == "foreign" {
		// Foreign side is a plain Reality server (same inbounds as Reality mode).
		sub := *req
		sub.Mode = "reality"
		res, err := applyDirect(&sub)
		if err != nil {
			return nil, err
		}
		if err := setState(map[string]string{"MODE": "sgo", "FAKE_SNI": ""}); err != nil {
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
		ports, err = normPorts(ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
	}
	sgoPort := req.SGOPort
	if sgoPort == "" {
		sgoPort = sc["SGO_PORT"]
	}
	if sgoPort == "" {
		sgoPort = "40443"
	}
	if !validPortNum(sgoPort) {
		return nil, bad("invalid local helper port %q", sgoPort)
	}
	sniList := cf["SNI_LIST"]
	if sniList == "" {
		sniList = cf["SNI_FIRST"]
	}
	fakeSNI := req.FakeSNI
	if fakeSNI == "" {
		fakeSNI = sc["FAKE_SNI"]
	}
	if fakeSNI == "" {
		fakeSNI = "www.bing.com" // v2.0.0 default (NOT hcaptcha.com)
	}
	if !validSNI(fakeSNI) {
		return nil, bad("invalid fake SNI %q", fakeSNI)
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
		cf["SID"], cf["SNI_FIRST"], cf["HYPASS"], cf["OBFS"], ports, sgoPort)
	if err != nil {
		return nil, err
	}
	if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
		return nil, err
	}
	if err := writeConfigJSON(cfg); err != nil {
		return nil, fmt.Errorf("failed to write config.json")
	}
	ini := buildSGOIni(cf["IP"], cf["PORT"], cf["SNI_FIRST"], sniList, fakeSNI, fragment, sgoPort)
	if err := os.WriteFile(sbPath("sgo.ini"), []byte(ini), 0600); err != nil {
		return nil, fmt.Errorf("failed to write sgo.ini")
	}
	unit := fmt.Sprintf(`[Unit]
Description=sb-tunnel SNI-Spoofing helper
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=%s
ExecStart=%s -config %s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, sbDir(), binPath("sni-spoofing"), sbPath("sgo.ini"))
	up, err := writeUnitFile("sb-tunnel-sgo.service", unit)
	if err != nil {
		return nil, err
	}
	if err := setState(map[string]string{
		"MODE": "sgo", "ROLE": "iran", "PORT": cf["PORT"], "PEER": cf["IP"],
		"UUID": cf["UUID"], "PUB": cf["PUB"], "SID": cf["SID"], "HYPASS": cf["HYPASS"],
		"OBFS": cf["OBFS"], "SNI": cf["SNI_FIRST"], "SNI_LIST": sniList,
		"SGO_LIST": sniList, "FAKE_SNI": fakeSNI, "FRAGMENT": fragment,
		"SGO_PORT": sgoPort, "PORTS": ports, "SB2": req.ConnectCode,
	}); err != nil {
		return nil, err
	}
	if err := restartUnits("sb-tunnel.service", "sb-tunnel-sgo.service"); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"ok": true, "mode": "sni-spoof", "role": "iran", "port": cf["PORT"],
		"sni": cf["SNI_FIRST"], "fake_sni": fakeSNI, "fragment": fragment,
		"sgo_port": sgoPort, "connect_code": req.ConnectCode,
		"files":   []string{sbPath("config.json"), sbPath("sgo.ini"), up},
		"units":   []string{"sb-tunnel.service", "sb-tunnel-sgo.service"},
		"rollback": true, "rollback_s": 45,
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
			"", "", token, transport, bpSNI, ports, bpUDP, "", "", "", "")
		_ = writeStateConfEntry("SB3R", code)
		if err := restartUnits(units...); err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"ok": true, "mode": "backpack", "role": "iran", "port": port, "ip": ip,
			"token": token, "transport": transport, "connect_code": code,
			"files":   []string{sbPath("backpack.toml")},
			"units":   units,
			"rollback": true, "rollback_s": 45,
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
		"units": units, "rollback": true, "rollback_s": 45,
	}, nil
}

// ---------- SMTP (Direct: Foreign=Side1, Iran=Side2) ----------

func smtpUnit(role, port, ports, peer string) string {
	return fmt.Sprintf(`[Unit]
Description=sb-tunnel SMTP Session Spoof
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment="SMTP_ROLE=%s"
Environment="SMTP_PORT=%s"
Environment="PORTS=%s"
Environment="PEER=%s"
ExecStart=/usr/bin/python3 %s
WorkingDirectory=%s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, role, port, ports, peer, sbPath("smtp_tunnel.py"), sbDir())
}

func applySMTP(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	if err := os.MkdirAll(sbDir(), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(sbPath("smtp_tunnel.py"), []byte(smtpTunnelPy), 0755); err != nil {
		return nil, fmt.Errorf("failed to write smtp_tunnel.py")
	}
	if req.Role == "foreign" {
		port := req.SMTPPort
		if port == "" {
			port = req.Port
		}
		if port == "" {
			port = sc["SMTP_PORT"]
		}
		if port == "" {
			port = "587"
		}
		if !validPortNum(port) {
			return nil, bad("invalid SMTP port %q", port)
		}
		ports, err := normPorts(req.Ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
		if err := ensureCert("mx.example.com"); err != nil {
			return nil, err
		}
		if _, err := writeUnitFile("sb-tunnel-smtp.service", smtpUnit("server", port, ports, "")); err != nil {
			return nil, err
		}
		ip := sc["IP"]
		if ip == "" {
			ip = localIP()
		}
		if err := setState(map[string]string{
			"MODE": "smtp", "ROLE": "foreign", "SMTP_ROLE": "server",
			"SMTP_PORT": port, "PORT": port, "PORTS": ports, "IP": ip,
		}); err != nil {
			return nil, err
		}
		code := buildConnectCode("smtp", ip, "", port, "", "", "", "", "", "",
			"", "", "", "", "", ports, "", "", "", "", port)
		_ = writeStateConfEntry("SMTP", code)
		if err := restartUnits("sb-tunnel-smtp.service"); err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"ok": true, "mode": "smtp", "role": "foreign", "port": port,
			"connect_code": code, "files": []string{sbPath("smtp_tunnel.py")},
			"units": []string{"sb-tunnel-smtp.service"}, "rollback": true, "rollback_s": 45,
		}, nil
	}

	code := strings.TrimSpace(req.ConnectCode)
	if !strings.HasPrefix(code, "SMTP:") {
		return nil, bad("connect code must start with SMTP:")
	}
	raw, err := b64decode(strings.TrimPrefix(code, "SMTP:"))
	if err != nil {
		return nil, bad("connect code is not valid base64")
	}
	f := strings.Split(string(raw), "|")
	if len(f) != 4 || f[0] != "SMTP" {
		return nil, bad("connect code must have 4 SMTP fields, got %d", len(f))
	}
	peer, port, ports := f[1], f[2], f[3]
	if !validHostName(peer) || !validPortNum(port) {
		return nil, bad("connect code peer/port is invalid")
	}
	if ports != "" {
		if ports, err = normPorts(ports); err != nil {
			return nil, bad("%s", err.Error())
		}
	}
	if _, err := writeUnitFile("sb-tunnel-smtp.service", smtpUnit("client", port, ports, peer)); err != nil {
		return nil, err
	}
	if err := setState(map[string]string{
		"MODE": "smtp", "ROLE": "iran", "SMTP_ROLE": "client", "SMTP_PORT": port,
		"PORT": port, "PEER": peer, "PORTS": ports, "SMTP": code,
	}); err != nil {
		return nil, err
	}
	if err := restartUnits("sb-tunnel-smtp.service"); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"ok": true, "mode": "smtp", "role": "iran", "port": port,
		"connect_code": code, "files": []string{sbPath("smtp_tunnel.py")},
		"units": []string{"sb-tunnel-smtp.service"}, "rollback": true, "rollback_s": 45,
	}, nil
}

// ---------- DNS (Direct: Foreign=Side1, Iran=Side2) ----------

func validDNSType(t string) bool {
	switch t {
	case "slipstream", "dnstt", "noizdns":
		return true
	}
	return false
}

func dnsCoreFor(t string) []string {
	if t == "slipstream" {
		return []string{"slipstream-server", "slipstream-client"}
	}
	return []string{"dnstt-server", "dnstt-client"}
}

// genDNSKey runs the real binary (-gen-key) and returns pubkey, privkey.
func genDNSKey(dnsType string) (pub, priv string, err error) {
	var bin string
	if dnsType == "slipstream" {
		bin = binPath("slipstream-server")
	} else {
		bin = binPath("dnstt-server")
	}
	if _, serr := os.Stat(bin); serr != nil {
		return "", "", fmt.Errorf("%s binary missing — install the DNS core first", filepath.Base(bin))
	}
	out, err := exec.Command(bin, "-gen-key").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("%s -gen-key failed: %s", filepath.Base(bin), strings.TrimSpace(string(out)))
	}
	txt := string(out)
	if dnsType == "slipstream" {
		for _, line := range strings.Split(txt, "\n") {
			if i := strings.Index(strings.ToLower(line), "public key:"); i >= 0 {
				pub = strings.TrimSpace(line[i+len("public key:"):])
				pub = strings.Fields(pub)[0]
			}
			if i := strings.Index(strings.ToLower(line), "private key:"); i >= 0 {
				priv = strings.TrimSpace(line[i+len("private key:"):])
				priv = strings.Fields(priv)[0]
			}
		}
	} else {
		for _, line := range strings.Split(txt, "\n") {
			fs := strings.Fields(line)
			if len(fs) < 2 {
				continue
			}
			switch strings.ToLower(fs[0]) {
			case "pubkey":
				pub = fs[1]
			case "privkey":
				priv = fs[1]
			}
		}
	}
	if pub == "" {
		return "", "", fmt.Errorf("failed to parse %s -gen-key output", filepath.Base(bin))
	}
	return pub, priv, nil
}

func dnsUnit(role, dnsType, domain, pubkey, privkey, ports string) string {
	var execCmd string
	if role == "foreign" {
		if dnsType == "slipstream" {
			execCmd = fmt.Sprintf("%s -listen :53 -key %s %s", binPath("slipstream-server"), privkey, domain)
		} else {
			execCmd = fmt.Sprintf("%s -udp :53 -privkey %s %s 127.0.0.1:%s",
				binPath("dnstt-server"), privkey, domain, firstPort(ports))
		}
	} else {
		if dnsType == "slipstream" {
			execCmd = fmt.Sprintf("%s -pubkey %s %s", binPath("slipstream-client"), pubkey, domain)
		} else {
			execCmd = fmt.Sprintf("%s -doh https://1.1.1.1/dns-query -pubkey %s %s 127.0.0.1:%s",
				binPath("dnstt-client"), pubkey, domain, firstPort(ports))
		}
	}
	return fmt.Sprintf(`[Unit]
Description=sb-tunnel DNS Tunnel (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
WorkingDirectory=%s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, dnsType, execCmd, sbDir())
}

func applyDNS(req *tunnelReq) (map[string]interface{}, error) {
	sc := getStateConf()
	if err := os.MkdirAll(sbDir(), 0700); err != nil {
		return nil, err
	}
	if req.Role == "foreign" {
		dnsType := req.DNSType
		if dnsType == "" {
			dnsType = sc["DNS_TYPE"]
		}
		if dnsType == "" {
			dnsType = "dnstt"
		}
		if !validDNSType(dnsType) {
			return nil, bad("invalid DNS variant %q (slipstream | dnstt | noizdns)", dnsType)
		}
		domain := strings.TrimSpace(req.DNSDomain)
		if domain == "" {
			domain = sc["DNS_DOMAIN"]
		}
		if !validSNI(domain) {
			return nil, bad("invalid tunnel domain %q", domain)
		}
		ports, err := normPorts(req.Ports)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
		for _, c := range dnsCoreFor(dnsType) {
			if err := ensureCore(c); err != nil {
				return nil, err
			}
		}
		pub, priv, err := genDNSKey(dnsType)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(sbPath("dns-privkey.txt"), []byte(priv+"\n"), 0600); err != nil {
			return nil, fmt.Errorf("failed to write dns-privkey.txt")
		}
		if _, err := writeUnitFile("sb-tunnel-dns.service", dnsUnit("foreign", dnsType, domain, pub, priv, ports)); err != nil {
			return nil, err
		}
		ip := sc["IP"]
		if ip == "" {
			ip = localIP()
		}
		if err := setState(map[string]string{
			"MODE": "dns", "ROLE": "foreign", "DNS_TYPE": dnsType,
			"DNS_DOMAIN": domain, "DNS_PUBKEY": pub, "PORT": "53",
			"PORTS": ports, "IP": ip,
		}); err != nil {
			return nil, err
		}
		code := buildConnectCode("dns", ip, "", "53", "", "", "", "", "", "",
			"", "", "", "", "", ports, "", dnsType, domain, pub, "")
		_ = writeStateConfEntry("DNS", code)
		if err := restartUnits("sb-tunnel-dns.service"); err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"ok": true, "mode": "dns", "role": "foreign", "port": "53",
			"dns_type": dnsType, "dns_domain": domain, "dns_pubkey": pub,
			"connect_code": code, "files": []string{sbPath("dns-privkey.txt")},
			"units": []string{"sb-tunnel-dns.service"}, "rollback": true, "rollback_s": 45,
		}, nil
	}

	code := strings.TrimSpace(req.ConnectCode)
	if !strings.HasPrefix(code, "DNS:") {
		return nil, bad("connect code must start with DNS:")
	}
	raw, err := b64decode(strings.TrimPrefix(code, "DNS:"))
	if err != nil {
		return nil, bad("connect code is not valid base64")
	}
	f := strings.Split(string(raw), "|")
	if len(f) != 6 || f[0] != "DNS" {
		return nil, bad("connect code must have 6 DNS fields, got %d", len(f))
	}
	dnsType, peer, domain, pubkey, ports := f[1], f[2], f[3], f[4], f[5]
	if !validDNSType(dnsType) {
		return nil, bad("connect code DNS variant is invalid")
	}
	if !validHostName(peer) || !validSNI(domain) {
		return nil, bad("connect code peer/domain is invalid")
	}
	if !keyRe.MatchString(pubkey) {
		return nil, bad("connect code public key is invalid")
	}
	if ports != "" {
		if ports, err = normPorts(ports); err != nil {
			return nil, bad("%s", err.Error())
		}
	}
	for _, c := range dnsCoreFor(dnsType) {
		if err := ensureCore(c); err != nil {
			return nil, err
		}
	}
	if _, err := writeUnitFile("sb-tunnel-dns.service", dnsUnit("iran", dnsType, domain, pubkey, "", ports)); err != nil {
		return nil, err
	}
	if err := setState(map[string]string{
		"MODE": "dns", "ROLE": "iran", "DNS_TYPE": dnsType, "PEER": peer,
		"DNS_DOMAIN": domain, "DNS_PUBKEY": pubkey, "PORT": "53",
		"PORTS": ports, "DNS": code,
	}); err != nil {
		return nil, err
	}
	if err := restartUnits("sb-tunnel-dns.service"); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"ok": true, "mode": "dns", "role": "iran", "port": "53",
		"connect_code": code, "files": []string{sbPath("smtp_tunnel.py")},
		"units": []string{"sb-tunnel-dns.service"}, "rollback": true, "rollback_s": 45,
	}, nil
}

// ---------- SMTP helper script (exact v2.0.0 logic) ----------

const smtpTunnelPy = `#!/usr/bin/env python3
"""SMTP Session Spoof Tunnel - disguises traffic as SMTP STARTTLS session"""
import asyncio, ssl, socket, sys, os

ROLE = os.getenv("SMTP_ROLE", "server")
PORT = int(os.getenv("SMTP_PORT", "587"))
PORTS = os.getenv("PORTS", "443").split()
PEER = os.getenv("PEER", "")

async def handle_client(r, w):
    try:
        if ROLE == "server":
            w.write(b"220 mx.example.com ESMTP ready\r\n"); await w.drain()
            line = await asyncio.wait_for(r.readuntil(b"\r\n"), 10)
            if b"EHLO" not in line and b"HELO" not in line: return
            w.write(b"250-mx.example.com\r\n250 STARTTLS\r\n"); await w.drain()
            line = await asyncio.wait_for(r.readuntil(b"\r\n"), 10)
            if not line.startswith(b"STARTTLS"): return
            w.write(b"220 Ready to start TLS\r\n"); await w.drain()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain("/opt/sb-tunnel/cert.pem", "/opt/sb-tunnel/key.pem")
            await w.start_tls(ctx)
            line = await asyncio.wait_for(r.readuntil(b"\r\n"), 10)
            if not line.startswith(b"AUTH PLAIN"): return
            w.write(b"235 Authentication successful\r\n"); await w.drain()
            port_map = {}
            for p in PORTS:
                if "=" in p:
                    l, t = p.split("=", 1); port_map[int(l)] = t
                else:
                    port_map[int(p)] = f"127.0.0.1:{p}"
            hdr = await r.readexactly(2); dport = int.from_bytes(hdr, 'big')
            tgt = port_map.get(dport, f"127.0.0.1:{dport}")
            addr, tp = (tgt.split(":", 1) if ":" in tgt else (tgt, str(dport)))
            tr, tw = await asyncio.open_connection(addr, int(tp))
            await asyncio.gather(pump(r, tw), pump(tr, w))
        else:
            tr, tw = await asyncio.open_connection(PEER, PORT)
            line = await asyncio.wait_for(tr.readuntil(b"\r\n"), 10)
            if not line.startswith(b"220 "): return
            tw.write(b"EHLO client.local\r\n"); await tw.drain()
            await asyncio.wait_for(tr.readuntil(b"250 STARTTLS\r\n"), 10)
            tw.write(b"STARTTLS\r\n"); await tw.drain()
            line = await asyncio.wait_for(tr.readuntil(b"\r\n"), 10)
            if not line.startswith(b"220 "): return
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            await tw.start_tls(ctx, server_hostname=PEER)
            tw.write(b"AUTH PLAIN\r\n"); await tw.drain()
            line = await asyncio.wait_for(tr.readuntil(b"\r\n"), 10)
            if not line.startswith(b"235 "): return
            port = int(w.get_extra_info("sockname")[1])
            tw.write(port.to_bytes(2, 'big')); await tw.drain()
            await asyncio.gather(pump(r, tw), pump(tr, w))
    except: pass
    finally:
        try: w.close()
        except: pass

async def pump(r, w):
    try:
        while True:
            d = await r.read(8192)
            if not d: break
            w.write(d); await w.drain()
    except: pass
    finally:
        try:
            if w.can_write_eof(): w.write_eof()
            else: w.close()
        except: pass

async def main():
    if ROLE == "server":
        s = await asyncio.start_server(handle_client, host="0.0.0.0", port=PORT)
        print(f"SMTP server listen on {PORT}", flush=True)
        async with s: await s.serve_forever()
    else:
        pm = {}
        servers = []
        for p in PORTS:
            pl = int(p.split("=")[0]) if "=" in p else int(p)
            s = await asyncio.start_server(handle_client, host="0.0.0.0", port=pl)
            servers.append(s)
        print(f"SMTP client forwarding {[int(p.split('=')[0]) if '=' in p else int(p) for p in PORTS]}", flush=True)
        await asyncio.gather(*[s.serve_forever() for s in servers])

if __name__ == "__main__": asyncio.run(main())
`
