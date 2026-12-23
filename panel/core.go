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
	coreTagDefault  = "core-v0.1.0"
	coreSNIDefault  = "www.microsoft.com"
	coreWSDefault   = "/jooony"
	coreALPNDefault = "http/1.1"
	coreFwdListen   = "::"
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
	ID           string `json:"id"`
	Name         string `json:"name"`
	Role         string `json:"role"`        // entry (Iran) | exit (foreign)
	Mode         string `json:"mode"`        // direct | reverse
	Transport    string `json:"transport"`   // tcp | tls | httpupgrade | ws | auto
	Profile      string `json:"profile"`     // balanced | fast | stealth | extreme
	TunnelPort   string `json:"tunnel_port"` // tunnel listen port on the listener side
	Ports        string `json:"ports"`       // forwarded ports spec on the dialer side
	Sni          string `json:"sni,omitempty"`
	WsPath       string `json:"ws_path,omitempty"`
	PeerIP       string `json:"peer_ip,omitempty"` // other side's IP (dialer peer)
	Key          string `json:"key"`
	PeerKey      string `json:"peer_key"`
	Psk          string `json:"psk"`
	HealthPort   int    `json:"health_port,omitempty"`
	Unit         string `json:"unit"`
	PeerNodeID   string `json:"peer_node_id,omitempty"`
	PeerNodeIP   string `json:"peer_node_ip,omitempty"`
	PeerPaired   bool   `json:"peer_paired,omitempty"`
	Created      string `json:"created"`
	Updated      string `json:"updated"`
	Version      string `json:"version,omitempty"`
	RemoteTunnel string `json:"remote_tunnel_id,omitempty"`
}

// jcConfig mirrors core/src/config.rs Config exactly (field names + defaults).
type jcConfig struct {
	Role         string   `json:"role"`
	Mode         string   `json:"mode"`
	Transport    string   `json:"transport"`
	Chain        []string `json:"chain,omitempty"`
	Profile      string   `json:"profile"`
	Listen       string   `json:"listen"`
	Peer         string   `json:"peer"`
	Key          string   `json:"key"`
	PeerKey      string   `json:"peer_key"`
	Psk          string   `json:"psk"`
	FwdPorts     string   `json:"fwd_ports"`
	FwdListen    string   `json:"fwd_listen"`
	Sni          string   `json:"sni"`
	WsPath       string   `json:"ws_path"`
	Alpn         string   `json:"alpn"`
	HealthListen string   `json:"health_listen"`
}

func readJCMeta(id string) (jcMeta, error) {
	var m jcMeta
	if !tunIDRe.MatchString(id) {
		return m, fmt.Errorf("invalid tunnel id")
	}
	b, err := os.ReadFile(jcMetaPath(id))
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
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

// jcDialer reports whether this side dials the tunnel (and listens on fwd_ports):
// direct → entry dials exit; reverse → exit dials entry.
func jcDialer(role, mode string) bool {
	return (role == "entry" && mode == "direct") || (role == "exit" && mode == "reverse")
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

// buildJCConfig converts a jcMeta into the exact core/src/config.rs JSON.
func buildJCConfig(m jcMeta, healthPort int) jcConfig {
	cfg := jcConfig{
		Role:      m.Role,
		Mode:      m.Mode,
		Transport: strings.ToLower(strings.TrimSpace(m.Transport)),
		Profile:   strings.ToLower(strings.TrimSpace(m.Profile)),
		Key:       m.Key,
		PeerKey:   m.PeerKey,
		Psk:       m.Psk,
		FwdListen: coreFwdListen,
		Sni:       m.Sni,
		WsPath:    m.WsPath,
		Alpn:      coreALPNDefault,
	}
	if cfg.Transport == "" {
		cfg.Transport = "tcp"
	}
	if cfg.Transport == "auto" {
		cfg.Chain = []string{"tcp", "tls", "httpupgrade", "ws"}
	}
	if cfg.Profile == "" {
		cfg.Profile = "balanced"
	}
	if cfg.Sni == "" {
		cfg.Sni = coreSNIDefault
	}
	if cfg.WsPath == "" {
		cfg.WsPath = coreWSDefault
	}
	if jcDialer(m.Role, m.Mode) {
		cfg.Peer = net.JoinHostPort(m.PeerIP, m.TunnelPort)
		cfg.FwdPorts = m.Ports
	} else {
		cfg.Listen = net.JoinHostPort("::", m.TunnelPort)
	}
	if healthPort > 0 {
		cfg.HealthListen = fmt.Sprintf("127.0.0.1:%d", healthPort)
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
		if out, err := systemctlWithTimeout(20*time.Second, "enable", "--now", m.Unit); err != nil {
			return 0, fmt.Errorf("systemctl enable --now %s failed: %s", m.Unit, strings.TrimSpace(string(out)))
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
  "core": "0.1.0",
  "profiles": [
    {"name":"balanced","label_en":"Balanced","label_fa":"عادی","padding":{"min":16,"max":96},"fragmentation":{"chunk":0,"jitter_ms":0},"chaff":{"min_ms":0,"max_ms":0},"sessions":2,"frame_size":32768,"recommended":{"iran":{"vcpu":1,"ram_mb":512},"exit":{"vcpu":1,"ram_mb":512}}},
    {"name":"fast","label_en":"Fast","label_fa":"پرسرعت","padding":{"min":0,"max":0},"fragmentation":{"chunk":0,"jitter_ms":0},"chaff":{"min_ms":0,"max_ms":0},"sessions":2,"frame_size":60000,"recommended":{"iran":{"vcpu":1,"ram_mb":512},"exit":{"vcpu":1,"ram_mb":512}}},
    {"name":"stealth","label_en":"Stealth","label_fa":"ضد-DPI","padding":{"min":32,"max":192},"fragmentation":{"chunk":512,"jitter_ms":5},"chaff":{"min_ms":15000,"max_ms":45000},"sessions":2,"frame_size":16384,"recommended":{"iran":{"vcpu":2,"ram_mb":1024},"exit":{"vcpu":2,"ram_mb":1024}}},
    {"name":"extreme","label_en":"Extreme","label_fa":"حداکثر قدرت","padding":{"min":64,"max":384},"fragmentation":{"chunk":256,"jitter_ms":12},"chaff":{"min_ms":4000,"max_ms":12000},"sessions":4,"frame_size":16384,"recommended":{"iran":{"vcpu":2,"ram_mb":2048},"exit":{"vcpu":4,"ram_mb":2048}}}
  ]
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

// ---------- HTTP handlers ----------

func apiCoreDispatch(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "core":
		apiCoreInfoHandler(w, r)
	case "core/install":
		apiCoreInstallHandler(w, r)
	case "core/tunnels":
		apiCoreTunnelsHandler(w, r)
	case "core/tunnels/create":
		apiCoreCreateHandler(w, r)
	case "core/tunnels/apply":
		apiCoreApplyHandler(w, r)
	case "core/tunnels/action":
		apiCoreActionHandler(w, r)
	case "core/tunnels/delete":
		apiCoreDeleteHandler(w, r)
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

// POST /api/core/install {tag?, server_id?} — install locally or on a remote node.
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
	for _, m := range listJCMetas() {
		active, st := jcSystemState(m.ID)
		out = append(out, map[string]interface{}{
			"id": m.ID, "name": m.Name, "role": m.Role, "mode": m.Mode,
			"transport": m.Transport, "profile": m.Profile, "tunnel_port": m.TunnelPort,
			"ports": m.Ports, "sni": m.Sni, "ws_path": m.WsPath, "peer_ip": m.PeerIP,
			"peer_node_id": m.PeerNodeID, "peer_node_ip": m.PeerNodeIP, "peer_paired": m.PeerPaired,
			"health_port": m.HealthPort, "unit": jcUnitName(m.ID), "active": active, "state": st,
			"updated": m.Updated, "created": m.Created,
		})
	}
	writeJSON(w, map[string]interface{}{"ok": true, "tunnels": out})
}

// POST /api/core/tunnels/create — mother-side paired creation.
func apiCoreCreateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var req struct {
		Name       string `json:"name"`
		Mode       string `json:"mode"`
		Transport  string `json:"transport"`
		Profile    string `json:"profile"`
		TunnelPort string `json:"tunnel_port"`
		Ports      string `json:"ports"`
		Sni        string `json:"sni"`
		WsPath     string `json:"ws_path"`
		EntryID    string `json:"entry_id"`
		ExitID     string `json:"exit_id"`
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
	case "", "tcp", "tls", "httpupgrade", "ws", "auto":
	default:
		writeJSON(w, map[string]interface{}{"ok": false, "error": "transport must be tcp|tls|httpupgrade|ws|auto"})
		return
	}
	profile := strings.ToLower(strings.TrimSpace(req.Profile))
	switch profile {
	case "", "balanced", "fast", "stealth", "extreme":
	default:
		writeJSON(w, map[string]interface{}{"ok": false, "error": "profile must be balanced|fast|stealth|extreme"})
		return
	}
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
	entryID := strings.TrimSpace(req.EntryID)
	exitID := strings.TrimSpace(req.ExitID)
	if entryID == "" || exitID == "" || entryID == exitID {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "سرور ایران و سرور خارج را انتخاب کنید"})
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
	if entrySelf == exitSelf {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "یکی از دو سرور باید همین پنل باشد"})
		return
	}
	entryIP, exitIP := nodeStr(entry, "ip"), nodeStr(exit, "ip")
	if entryIP == "" || exitIP == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "node ip missing"})
		return
	}
	// Both keypairs are generated locally with the real `jooony-core genkey`.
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
	id := allocJCID(req.Name)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = id
	}
	common := jcMeta{
		Name: name, Mode: mode, Transport: transport, Profile: profile,
		TunnelPort: strings.TrimSpace(req.TunnelPort), Ports: ports,
		Sni: strings.TrimSpace(req.Sni), WsPath: wsPath, Psk: kEntry["psk"],
		PeerPaired: true,
	}
	entryM := common
	entryM.ID, entryM.Role, entryM.Key, entryM.PeerKey = id, "entry", kEntry["key"], kExit["public"]
	entryM.PeerIP, entryM.PeerNodeID, entryM.PeerNodeIP = exitIP, exitID, exitIP
	exitM := common
	exitM.ID, exitM.Role, exitM.Key, exitM.PeerKey = id, "exit", kExit["key"], kEntry["public"]
	exitM.PeerIP, exitM.PeerNodeID, exitM.PeerNodeIP = entryIP, entryID, entryIP

	var localMeta, remoteMeta jcMeta
	var remoteNode map[string]interface{}
	if entrySelf {
		localMeta, remoteMeta, remoteNode = entryM, exitM, exit
	} else {
		localMeta, remoteMeta, remoteNode = exitM, entryM, entry
	}
	if _, err := applyJCLocal(id, localMeta); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	rj, rerr := nodePostJSONTimeout(remoteNode, "/api/core/tunnels/apply",
		map[string]interface{}{"id": id, "meta": remoteMeta}, 25*time.Second)
	if rerr != "" {
		_ = removeJCLocal(id)
		writeJSON(w, map[string]interface{}{
			"ok": false, "error": "remote node: " + rerr, "id": id,
			"remote_node": nodeStr(remoteNode, "name"),
		})
		return
	}
	if rj != nil {
		if rm, ok := rj["meta"].(map[string]interface{}); ok && rm["id"] != nil {
			remoteMeta.HealthPort = int(parseFloatSafe(fmt.Sprint(rm["health_port"])))
		}
	}
	writeJSON(w, map[string]interface{}{
		"ok": true, "id": id, "unit": jcUnitName(id), "role": localMeta.Role,
		"mode": mode, "transport": transport, "profile": profile,
		"remote_node": nodeStr(remoteNode, "name"), "peer_ip": remoteMeta.PeerIP,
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
	if _, err := readJCMeta(body.ID); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "jooony-core tunnel not found"})
		return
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
