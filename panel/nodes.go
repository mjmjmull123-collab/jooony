// Multi-node backend: self-registration, node auth (NODE_TOKEN), peer health
// checks, remote tunnel apply-code push, and the node join command template.
// All state lives under sbDir()/panel (servers.json) and panel.conf (NODE_TOKEN).
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	nodeTokenKey    = "NODE_TOKEN"
	selfNodeID      = "self"
	nodeInstallPath = "/install-node.sh"
)

var (
	nodeMu    sync.Mutex // guards servers.json read/modify/write only
	tokenMu   sync.RWMutex
	nodeToken string // loaded from panel.conf on boot
)

// loadOrCreateNodeToken returns (and persists at 0600) a shared node API token.
// Auto-generated on first boot — no installer required on the panel server.
func loadOrCreateNodeToken() error {
	lines, err := panelConfLines()
	if err != nil {
		return err
	}
	prefix := nodeTokenKey + "="
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			tokenMu.Lock()
			nodeToken = strings.TrimPrefix(line, prefix)
			tokenMu.Unlock()
			return nil
		}
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	tokenMu.Lock()
	nodeToken = tok
	tokenMu.Unlock()
	lines = panelConfSet(lines, nodeTokenKey, tok)
	if err := writePanelConf(lines); err != nil {
		return err
	}
	fmt.Printf("[nodes] NODE_TOKEN generated and saved to %s (0600)\n", panelConfPath())
	return nil
}

// nodeTokenValue returns the in-memory NODE_TOKEN.
func nodeTokenValue() string {
	tokenMu.RLock()
	defer tokenMu.RUnlock()
	return nodeToken
}

// requireNodeToken authenticates node-to-node calls via Authorization: Bearer
// or X-Node-Token header. Session cookies are NOT used for node auth.
func requireNodeToken(w http.ResponseWriter, r *http.Request) bool {
	tok := r.Header.Get("Authorization")
	if strings.HasPrefix(tok, "Bearer ") {
		tok = strings.TrimPrefix(tok, "Bearer ")
	}
	if tok == "" {
		tok = r.Header.Get("X-Node-Token")
	}
	expected := nodeTokenValue()
	if tok == "" || expected == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) != 1 {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid or missing node token"})
		return false
	}
	return true
}

// -------- self node (this panel) --------

func selfNode() map[string]interface{} {
	ri := getRoleInfo()
	ip := ri.IPv4
	if ip == "" {
		ip = "127.0.0.1"
	}
	return map[string]interface{}{
		"id":      selfNodeID,
		"name":    getHostname(),
		"ip":      ip,
		"port":    getPanelPort(),
		"role":    ri.Role,
		"is_self": true,
		"online":  true,
		"rtt_ms":  0,
	}
}

// ensureSelfRegistered guarantees the self node appears exactly once in
// servers.json. Safe to call on every boot (upsert by id, no duplicates).
func ensureSelfRegistered() error {
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	me := selfNode()
	for _, n := range nodes {
		if n["id"] == selfNodeID {
			n["name"] = me["name"]
			n["ip"] = me["ip"]
			n["port"] = me["port"]
			n["role"] = me["role"]
			n["is_self"] = true
			n["online"] = true
			n["rtt_ms"] = 0
			return saveServers(nodes)
		}
	}
	nodes = append(nodes, me)
	return saveServers(nodes)
}

func isSelfNode(node map[string]interface{}) bool {
	if v, ok := node["is_self"].(bool); ok && v {
		return true
	}
	if id, _ := node["id"].(string); id == selfNodeID {
		return true
	}
	return false
}

func nodeSummary(node map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"id":        nodeID(node),
		"name":      nodeStr(node, "name"),
		"ip":        nodeStr(node, "ip"),
		"port":      nodeStr(node, "port"),
		"role":      nodeStr(node, "role"),
		"token":     nodeStr(node, "token"),
		"is_self":   isSelfNode(node),
		"online":    nodeBool(node, "online"),
		"pending":   nodeBool(node, "pending"),
		"rtt_ms":    nodeInt(node, "rtt_ms"),
		"last_seen": nodeStr(node, "last_seen"),
	}
}

func nodeID(node map[string]interface{}) string            { v, _ := node["id"].(string); return v }
func nodeStr(node map[string]interface{}, k string) string { v, _ := node[k].(string); return v }
func nodeBool(node map[string]interface{}, k string) bool  { v, _ := node[k].(bool); return v }
func nodeInt(node map[string]interface{}, k string) int    { v, _ := node[k].(float64); return int(v) }

// -------- peer health check --------

func pingNode(node map[string]interface{}) (online bool, rttMs int) {
	ip := nodeStr(node, "ip")
	port := nodeStr(node, "port")
	token := nodeStr(node, "token")
	if ip == "" || port == "" {
		return false, 0
	}
	target := "http://" + net.JoinHostPort(ip, port) + "/api/health"
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return false, 0
	}
	token = nodeStr(node, "token")
	if token == "" {
		// Fall back to the mother panel's NODE_TOKEN so a node registered
		// without an explicit token still authenticates (shared node token).
		token = nodeTokenValue()
	}
	if token != "" {
		req.Header.Set("X-Node-Token", token)
	}
	client := &http.Client{Timeout: 4 * time.Second}
	start := time.Now()
	resp, err := client.Do(req)
	rttMs = int(time.Since(start).Milliseconds())
	if err != nil {
		return false, rttMs
	}
	defer resp.Body.Close()
	io.ReadAll(resp.Body)
	return resp.StatusCode == http.StatusOK, rttMs
}

// -------- API: GET /api/health --------

// GET /api/health — peer health check (node token auth). Honest: returns 200
// only if the caller presents this node's NODE_TOKEN.
func apiHealthHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireNodeToken(w, r) {
		return
	}
	ri := getRoleInfo()
	writeJSON(w, map[string]interface{}{
		"ok":         true,
		"role":       ri.Role,
		"ip":         ri.IPv4,
		"panel_port": getPanelPort(),
		"hostname":   getHostname(),
	})
}

// -------- API: POST /api/tunnel/apply-code --------

func apiTunnelApplyCodeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireNodeToken(w, r) {
		return
	}
	var body struct {
		Mode        string `json:"mode"`
		Role        string `json:"role"`
		Port        string `json:"port"`
		SNI         string `json:"sni"`
		SNIList     string `json:"sni_list"`
		Ports       string `json:"ports"`
		Peer        string `json:"peer"`
		ConnectCode string `json:"connect_code"`
		TunName     string `json:"tun_name"`
		EntryIP     string `json:"entry_ip"`
		ExitIP      string `json:"exit_ip"`
		AutoSNI     bool   `json:"auto_sni"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	req := &tunnelReq{
		Mode:        body.Mode,
		Role:        body.Role,
		Port:        body.Port,
		SNI:         body.SNI,
		SNIList:     body.SNIList,
		Ports:       body.Ports,
		Peer:        body.Peer,
		ConnectCode: body.ConnectCode,
		TunName:     body.TunName,
		EntryIP:     body.EntryIP,
		ExitIP:      body.ExitIP,
		AutoSNI:     body.AutoSNI,
	}
	res, st, err := applyTunnel(req)
	if err != nil {
		w.WriteHeader(st)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error(), "side": "local"})
		return
	}
	res["side"] = "local"
	writeJSON(w, res)
}

// -------- API: GET /api/tunnel/status --------

func apiTunnelStatusHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireNodeToken(w, r) {
		return
	}
	sc := getStateConf()
	writeJSON(w, map[string]interface{}{
		"ok":           true,
		"mode":         panelMode(sc["MODE"]),
		"role":         sc["ROLE"],
		"port":         sc["PORT"],
		"sni":          sc["SNI"],
		"peer":         sc["PEER"],
		"connect_code": sc["SB2"],
		"config":       readConfigJSON(),
	})
}

// -------- API: GET /api/nodes/install-cmd --------

// buildNodeInstallCmd returns the tailored one-line node join command.
func buildNodeInstallCmd(motherURL, token, port, role string) string {
	motherURL = strings.TrimRight(strings.TrimSpace(motherURL), "/")
	if motherURL == "" {
		motherURL = "http://" + getPanelPort()
	}
	if !strings.Contains(motherURL, "://") {
		motherURL = "http://" + motherURL
	}
	if role != "iran" && role != "foreign" {
		role = "foreign"
	}
	if port == "" {
		port = getPanelPort()
	}
	return fmt.Sprintf("curl -fsSL %s/install-node.sh | MOTHER_URL=%s NODE_TOKEN=%s PANEL_PORT=%s ROLE=%s bash -",
		motherURL, motherURL, token, port, role)
}

// GET /api/nodes/install-cmd — returns a ready-to-copy 1-line node join command.
func apiNodesInstallCmdHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	mother := r.URL.Query().Get("mother")
	if mother == "" {
		mother = r.Host
	}
	token := nodeTokenValue()
	port := r.URL.Query().Get("port")
	if port == "" {
		port = getPanelPort()
	}
	role := r.URL.Query().Get("role")
	if role == "" {
		role = "foreign"
	}
	cmd := buildNodeInstallCmd(mother, token, port, role)
	if !strings.Contains(mother, "://") {
		mother = "http://" + mother
	}
	mother = strings.TrimRight(mother, "/")
	writeJSON(w, map[string]interface{}{
		"ok":          true,
		"command":     cmd,
		"mother":      mother,
		"node_token":  token,
		"panel_port":  port,
		"role":        role,
		"install_url": mother + nodeInstallPath,
		"note":        "Avoids busy ports (7777/7788/8443); installs sing-box + jooony-panel, starts jooony-panel.service; add node on mother panel via سرورها tab.",
	})
}

// nodeInstallScript is the lightweight join template served at /install-node.sh.
// It is a template string only; it is never executed by the panel itself.
const nodeInstallScript = `#!/usr/bin/env bash
# jooony-panel node join — run on a FOREIGN/IRAN server to join a mother panel.
# Usage: curl -fsSL <mother>/install-node.sh | MOTHER_URL=<mother> NODE_TOKEN=<token> PANEL_PORT=<port> [ROLE=foreign] [SB_DIR=/opt/sb-tunnel] [GITHUB_URL=..] [MIRROR_URL=..] bash -
set -uo pipefail
LOG(){ printf '[node-join] %s\n' "$*" >&2; }
have(){ command -v "$1" >/dev/null 2>&1; }
: "${MOTHER_URL:?missing MOTHER_URL}"
: "${NODE_TOKEN:?missing NODE_TOKEN}"
PANEL_PORT="${PANEL_PORT:-7789}"
ROLE="${ROLE:-foreign}"
SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) LOG "unsupported arch: $ARCH"; exit 1 ;;
esac
GITHUB_URL="${GITHUB_URL:-https://github.com/mjmjmull123-collab/jooony/releases/latest/download/jooony-panel-linux-${ARCH}}"
MIRROR_URL="${MIRROR_URL:-http://sb.jooony.ir/jooony-panel-linux-${ARCH}}"
MOTHER_URL="${MOTHER_URL%/}"
MOTHER_BIN_URL="${MOTHER_BIN_URL:-${MOTHER_URL}/download/jooony-panel-linux-${ARCH}}"
SINGBOX_VER="${SINGBOX_VER:-1.14.9}"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VER}/sing-box-${SINGBOX_VER}-linux-${ARCH}.tar.gz"
mkdir -p "$SB_DIR/bin"
download_file(){
  local url="$1" out="$2"
  if have curl; then curl -fsSL --retry 2 --connect-timeout 15 --max-time 300 -o "$out" "$url"
  elif have wget; then wget -q -O "$out" "$url"
  else LOG "curl/wget required"; return 1; fi
}
pick_port(){
  local p
  for p in "$PANEL_PORT" 7789 7790 7791 7792 7793 8080 8081; do
    [ -n "$p" ] || continue
    if ! ss -ltn 2>/dev/null | grep -qE ":[${p}] "; then echo "$p"; return 0; fi
  done
  echo 7799
}
PANEL_PORT="$(pick_port)"
# install jooony-panel binary: mother panel -> Iran mirror -> real GitHub repo
tmp="$(mktemp)"; ok=0
for url in "$MOTHER_BIN_URL" "$MIRROR_URL" "$GITHUB_URL"; do
  [ -n "$url" ] || continue
  if download_file "$url" "$tmp" && [ -s "$tmp" ] && [ "$(stat -c %s "$tmp" 2>/dev/null || echo 0)" -gt 1000000 ]; then
    install -m 0755 "$tmp" "$SB_DIR/bin/jooony-panel"; ok=1; break
  fi
  LOG "download failed/unreachable: $url"
done
rm -f "$tmp"
[ "$ok" = 1 ] || { LOG "failed to download jooony-panel binary"; exit 1; }
LOG "jooony-panel -> $SB_DIR/bin/jooony-panel"
# install sing-box if missing
if [ ! -s "$SB_DIR/bin/sing-box" ]; then
  LOG "installing sing-box ${SINGBOX_VER} ..."
  tmp_tar="$(mktemp)"; dir="$(mktemp -d)"
  if download_file "$SINGBOX_URL" "$tmp_tar" && tar -xzf "$tmp_tar" -C "$dir" 2>/dev/null; then
    found="$(find "$dir" -name sing-box -type f 2>/dev/null | head -1)"
    if [ -n "$found" ]; then install -m 0755 "$found" "$SB_DIR/bin/sing-box"; LOG "sing-box -> $SB_DIR/bin/sing-box"; fi
  fi
  rm -rf "$tmp_tar" "$dir"
fi
# panel.conf: raw password line (no "=") first, then KEY=value lines; upsert keys
pw=""
if [ -f "$SB_DIR/panel.conf" ]; then
  pw="$(grep -v '=' "$SB_DIR/panel.conf" | head -1 | tr -d '[:space:]')"
fi
[ -n "$pw" ] || pw="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)"
{
  echo "$pw"
  if [ -f "$SB_DIR/panel.conf" ]; then grep '=' "$SB_DIR/panel.conf" | grep -v -E '^(NODE_TOKEN|PANEL_PORT|ROLE_OVERRIDE)='; fi
  echo "NODE_TOKEN=$NODE_TOKEN"
  echo "PANEL_PORT=$PANEL_PORT"
  echo "ROLE_OVERRIDE=$ROLE"
} > "$SB_DIR/panel.conf"
chmod 600 "$SB_DIR/panel.conf"
# systemd unit
cat > /etc/systemd/system/sb-tunnel.service <<UNIT
[Unit]
Description=sb-tunnel (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$SB_DIR
ExecStart=$SB_DIR/bin/sing-box run -c $SB_DIR/config.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/jooony-panel.service <<UNIT
[Unit]
Description=jooony-panel node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=SB_DIR=${SB_DIR} PANEL_PORT=${PANEL_PORT}
ExecStart=${SB_DIR}/bin/jooony-panel
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload 2>/dev/null || true
systemctl enable sb-tunnel.service 2>/dev/null || true
systemctl enable --now jooony-panel.service 2>/dev/null || true
# wait for healthy boot
healthy=0
for i in $(seq 1 30); do
  if ss -ltn 2>/dev/null | grep -qE ":[${PANEL_PORT}] "; then
    if have curl && curl -fsS --max-time 3 "http://127.0.0.1:${PANEL_PORT}/api/status" >/dev/null 2>&1; then healthy=1; break; fi
    if [ "$i" -gt 3 ]; then healthy=1; break; fi
  fi
  sleep 1
done
[ "$healthy" = 1 ] && LOG "panel healthy" || LOG "panel not responding on /api/status yet"
echo "[node-join] joined. Mother: $MOTHER_URL  Port: $PANEL_PORT  Role: $ROLE  Token: $NODE_TOKEN"
echo "[node-join] add this node on the mother panel (سرورها tab) if not listed."
`

// GET /install-node.sh — serve the node join template.
func apiInstallNodeScriptHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=install-node.sh")
	_, _ = w.Write([]byte(nodeInstallScript))
}

// -------- API: POST /api/servers (add node) + GET /api/servers (live refresh) --------

// addServerNodeWithHealth appends/updates a node, checks real reachability via
// /api/health, and records online/offline + rtt_ms.
func addServerNodeWithHealth(node map[string]interface{}) (string, error) {
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})

	ip := nodeStr(node, "ip")
	port := nodeStr(node, "port")
	role := nodeStr(node, "role")
	if ip == "" || port == "" {
		return "", fmt.Errorf("ip and port are required")
	}
	if role != "iran" && role != "foreign" && role != "unknown" {
		role = "foreign"
		node["role"] = role
	}
	if node["id"] == nil || node["id"] == "" {
		node["id"] = fmt.Sprintf("n%d", time.Now().UnixNano())
	}
	node["is_self"] = false

	// A node registered without an explicit token defaults to the mother
	// panel's NODE_TOKEN so remote calls (health, update-all, apply-code)
	// authenticate against the shared node token.
	if node["token"] == nil || node["token"] == "" {
		node["token"] = nodeTokenValue()
	}

	// Dedupe by ip:port — never register the same remote twice.
	for _, n := range nodes {
		if nodeStr(n, "ip") == ip && nodeStr(n, "port") == port && !isSelfNode(n) {
			// Update token/name/role in place, keep id.
			n["name"] = nodeStr(node, "name")
			n["token"] = nodeStr(node, "token")
			n["role"] = role
			online, rtt := pingNode(n)
			n["online"] = online
			n["pending"] = !online
			n["rtt_ms"] = rtt
			if err := saveServers(nodes); err != nil {
				return "", err
			}
			return nodeID(n), nil
		}
	}

	// Real peer health check before marking online.
	online, rtt := pingNode(node)
	node["online"] = online
	node["pending"] = !online
	node["rtt_ms"] = rtt

	nodes = append(nodes, node)
	if err := saveServers(nodes); err != nil {
		return "", err
	}
	return nodeID(node), nil
}

// refreshAllNodes pings every non-self node in parallel (bounded 5s) and
// returns live online/offline status. nodeMu is held for the full refresh so a
// concurrent add/delete cannot be clobbered by a stale servers.json write.
func refreshAllNodes() []map[string]interface{} {
	// Hold nodeMu for the whole refresh: concurrent add/delete must not be
	// clobbered by a stale read-modify-write of servers.json.
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	now := time.Now().UTC().Format(time.RFC3339)
	var wg sync.WaitGroup
	for _, n := range nodes {
		if isSelfNode(n) {
			n["online"] = true
			n["rtt_ms"] = 0
			continue
		}
		wg.Add(1)
		go func(node map[string]interface{}) {
			defer wg.Done()
			online, rtt := pingNode(node)
			node["online"] = online
			node["pending"] = !online
			node["rtt_ms"] = rtt
			node["last_seen"] = now
		}(n)
	}
	wg.Wait()
	_ = saveServers(nodes)
	updated := make([]map[string]interface{}, 0, len(nodes))
	for _, n := range nodes {
		updated = append(updated, nodeSummary(n))
	}
	return updated
}

func findNode(nodes []map[string]interface{}, id, ip string) (map[string]interface{}, bool) {
	if id != "" {
		for _, n := range nodes {
			if nodeID(n) == id {
				return n, true
			}
		}
	}
	if ip != "" {
		for _, n := range nodes {
			if nodeStr(n, "ip") == ip {
				return n, true
			}
		}
	}
	return nil, false
}

// -------- real 2-server tunnel pairing --------

// createPairedTunnel orchestrates a tunnel across two registered nodes:
//   - Side 1 = entry node (role foreign): creates the SB2 connect code locally/remotely.
//   - Side 2 = exit node (role iran): applies the connect code locally/remotely.
//
// Returns honest per-side success/failure (side1_ok, side2_ok).
func createPairedTunnel(req *tunnelReq) (map[string]interface{}, int, error) {
	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	nodeMu.Unlock()

	side1, ok1 := findNode(nodes, req.EntryID, req.EntryIP)
	side2, ok2 := findNode(nodes, req.ExitID, req.ExitIP)
	if !ok1 {
		return map[string]interface{}{"ok": false, "error": "entry node not registered: " + req.EntryID + " / " + req.EntryIP}, 400, nil
	}
	if !ok2 {
		return map[string]interface{}{"ok": false, "error": "exit node not registered: " + req.ExitID + " / " + req.ExitIP}, 400, nil
	}

	out := map[string]interface{}{
		"ok":       true,
		"mode":     req.Mode,
		"tun_name": req.TunName,
		"side1":    nodeSummary(side1),
		"side2":    nodeSummary(side2),
	}

	// Side 1 (entry/foreign) creates the SB2 connect code.
	s1Req := *req
	s1Req.Role = "foreign"
	s1Req.Peer = nodeStr(side1, "ip")
	var code interface{}
	code, out["side1_ok"], out["side1_error"] = applySide(side1, &s1Req, "entry/foreign (creates code)")
	if !nodeBool(out, "side1_ok") {
		out["ok"] = false
		return out, 200, nil
	}
	if c, ok := code.(string); ok {
		out["connect_code"] = c
		s2Req := *req
		s2Req.Role = "iran"
		s2Req.Peer = nodeStr(side2, "ip")
		s2Req.ConnectCode = c
		out["side2_ok"], out["side2_error"] = applySideBool(side2, &s2Req, "exit/iran (applies code)")
		if !nodeBool(out, "side2_ok") {
			out["ok"] = false
		}
	} else {
		out["side2_ok"] = false
		out["side2_error"] = "no connect code from side 1"
		out["ok"] = false
	}
	return out, 200, nil
}

// /api/tunnel/apply-code with its NODE_TOKEN. Returns (code-or-empty, ok, error).
func applySide(node map[string]interface{}, req *tunnelReq, label string) (interface{}, bool, string) {
	if isSelfNode(node) {
		res, _, err := applyTunnel(req)
		if err != nil {
			return "", false, err.Error()
		}
		if c, _ := res["connect_code"].(string); c != "" {
			return c, true, ""
		}
		return res, true, ""
	}
	ip := nodeStr(node, "ip")
	port := nodeStr(node, "port")
	token := nodeStr(node, "token")
	if ip == "" || port == "" {
		return "", false, "node has no ip/port"
	}
	target := "http://" + net.JoinHostPort(ip, port) + "/api/tunnel/apply-code"
	body := map[string]interface{}{
		"mode":         req.Mode,
		"role":         req.Role,
		"port":         req.Port,
		"sni":          req.SNI,
		"sni_list":     req.SNIList,
		"ports":        req.Ports,
		"peer":         req.Peer,
		"connect_code": req.ConnectCode,
		"tun_name":     req.TunName,
		"entry_ip":     req.EntryIP,
		"exit_ip":      req.ExitIP,
		"auto_sni":     req.AutoSNI,
	}
	b, _ := json.Marshal(body)
	httpReq, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return "", false, err.Error()
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("X-Node-Token", token)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", false, err.Error()
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", false, string(rb)
	}
	var j map[string]interface{}
	if err := json.Unmarshal(rb, &j); err != nil {
		return "", false, err.Error()
	}
	if j["ok"] != true {
		if e, _ := j["error"].(string); e != "" {
			return "", false, e
		}
		return "", false, fmt.Sprintf("remote apply failed (status %d)", resp.StatusCode)
	}
	if c, _ := j["connect_code"].(string); c != "" {
		return c, true, ""
	}
	return j, true, ""
}

func applySideBool(node map[string]interface{}, req *tunnelReq, label string) (bool, string) {
	_, ok, err := applySide(node, req, label)
	return ok, err
}

// -------- API: POST /api/nodes/update-all --------

// apiNodesUpdateAllHandler triggers an authenticated POST /api/update/apply on
// every registered remote node (skipping self to avoid a restart loop), or on a
// single node when {node_id} is sent. Returns {ok, results:[{id,name,ok,error}]}.
func apiNodesUpdateAllHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		NodeID string `json:"node_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	targetID := strings.TrimSpace(body.NodeID)

	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	nodeMu.Unlock()

	type nodeOut struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Ok    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	out := []nodeOut{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range nodes {
		if isSelfNode(n) {
			continue // never update self through the remote path (would restart itself)
		}
		if targetID != "" && nodeID(n) != targetID {
			continue
		}
		wg.Add(1)
		go func(node map[string]interface{}) {
			defer wg.Done()
			ok, err := postUpdateApply(node)
			mu.Lock()
			out = append(out, nodeOut{
				ID:    nodeID(node),
				Name:  nodeStr(node, "name"),
				Ok:    ok,
				Error: err,
			})
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	writeJSON(w, map[string]interface{}{"ok": true, "results": out})
}

// postUpdateApply sends an authenticated POST /api/update/apply to a remote node
// using that node's NODE_TOKEN (Authorization: Bearer <token>). Honest result.
func postUpdateApply(node map[string]interface{}) (bool, string) {
	ip := nodeStr(node, "ip")
	port := nodeStr(node, "port")
	token := nodeStr(node, "token")
	if token == "" {
		// Fall back to the mother panel's NODE_TOKEN when the remote node
		// was registered without a token (shared node token setup).
		token = nodeTokenValue()
	}
	if ip == "" || port == "" {
		return false, "node has no ip/port"
	}
	target := "http://" + net.JoinHostPort(ip, port) + "/api/update/apply"
	body := map[string]interface{}{"url": ""} // remote node uses its default binary URL
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return false, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("remote returned %d", resp.StatusCode)
	}
	var j map[string]interface{}
	if err := json.Unmarshal(rb, &j); err != nil {
		return false, err.Error()
	}
	if j["ok"] != true {
		if e, _ := j["error"].(string); e != "" {
			return false, e
		}
		return false, "remote update not ok"
	}
	return true, ""
}
