// Multi-node backend: self-registration, node auth (NODE_TOKEN), peer health
// checks, remote tunnel apply-code push, and the node join command template.
// All state lives under sbDir()/panel (servers.json) and panel.conf (NODE_TOKEN).
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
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

// genNodeToken creates a unique 24-byte URL-safe per-node registration token.
func genNodeToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// nodeTokenValue returns the in-memory NODE_TOKEN.
func nodeTokenValue() string {
	tokenMu.RLock()
	defer tokenMu.RUnlock()
	return nodeToken
}

// publicHost returns the host[:port] to embed in join commands / node links.
// When the panel is opened over loopback we substitute this server's public IP.
func publicHost(r *http.Request) string {
	host := r.Host
	hn := host
	if i := strings.LastIndexByte(hn, ':'); i >= 0 {
		hn = hn[:i]
	}
	if hn == "127.0.0.1" || hn == "localhost" || hn == "[::1]" || hn == "::1" {
		if ip := nodeStr(selfNode(), "ip"); ip != "" && ip != "127.0.0.1" {
			return ip + ":" + getPanelPort()
		}
		if v4, _ := detectLocalIPs(); v4 != "" {
			return v4 + ":" + getPanelPort()
		}
	}
	return host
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
	if tok == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid or missing node token"})
		return false
	}
	if !validNodeToken(tok) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid or missing node token"})
		return false
	}
	return true
}

// validNodeToken accepts the shared NODE_TOKEN (legacy fallback) or any
// per-node registration token issued from the Add Server flow.
func validNodeToken(tok string) bool {
	if expected := nodeTokenValue(); expected != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
		return true
	}
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	for _, n := range res["nodes"].([]map[string]interface{}) {
		if t := nodeStr(n, "token"); t != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(t)) == 1 {
			return true
		}
	}
	return false
}

// -------- self node (this panel) --------

func selfNode() map[string]interface{} {
	ri := getRoleInfo()
	ip := ri.IPv4
	if ip == "" {
		ip = "127.0.0.1"
	}
	n := map[string]interface{}{
		"id":      selfNodeID,
		"name":    getHostname(),
		"ip":      ip,
		"port":    getPanelPort(),
		"role":    ri.Role,
		"is_self": true,
		"online":  true,
		"rtt_ms":  0,
		"version": panelVersion,
	}
	applySelfMetrics(n)
	return n
}

// selfMetrics returns real local CPU/RAM/uptime values for the mother node.
func selfMetrics() map[string]interface{} {
	usedKB, totalKB := getRAM()
	ramPct := 0.0
	if totalKB > 0 {
		ramPct = float64(usedKB) * 100 / float64(totalKB)
	}
	return map[string]interface{}{
		"hostname":     getHostname(),
		"cpu_load":     parseFloatSafe(getLoadAvg()),
		"ram_used_pct": ramPct,
		"ram_used_mb":  float64(usedKB) / 1024,
		"ram_total_mb": float64(totalKB) / 1024,
		"uptime":       getUptime(),
		"last_seen":    time.Now().UTC().Format(time.RFC3339),
		"tuning":       tuningQuickStatus(),
	}
}

func applySelfMetrics(n map[string]interface{}) {
	for k, v := range selfMetrics() {
		n[k] = v
	}
	if t, ok := n["tuning"].(map[string]interface{}); ok {
		if v, ok := t["tuned"].(bool); ok {
			n["tuning_tuned"] = v
		}
		if v, ok := t["tier"].(string); ok {
			n["tuning_tier"] = v
		}
		if v, ok := t["label"].(string); ok {
			n["tuning_label"] = v
		}
	}
	n["is_self"] = true
	n["online"] = true
	n["pending"] = false
	n["rtt_ms"] = 0
	n["version"] = panelVersion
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
			// Never overwrite a known public IP with the 127.0.0.1 fallback
			// (detectLocalIPs returns "" on NAT/private-only hosts).
			meIP, _ := me["ip"].(string)
			oldIP := nodeStr(n, "ip")
			if meIP != "" && (meIP != "127.0.0.1" || oldIP == "" || oldIP == "127.0.0.1") {
				n["ip"] = meIP
			}
			n["port"] = me["port"]
			n["role"] = me["role"]
			applySelfMetrics(n)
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
		"id":            nodeID(node),
		"name":          nodeStr(node, "name"),
		"ip":            nodeStr(node, "ip"),
		"port":          nodeStr(node, "port"),
		"role":          nodeStr(node, "role"),
		"version":       nodeStr(node, "version"),
		"token":         nodeStr(node, "token"),
		"is_self":       isSelfNode(node),
		"is_v2":         nodeBool(node, "is_v2"),
		"online":        nodeBool(node, "online"),
		"pending":       nodeBool(node, "pending"),
		"rtt_ms":        nodeInt(node, "rtt_ms"),
		"last_seen":     nodeStr(node, "last_seen"),
		"hostname":      nodeStr(node, "hostname"),
		"cpu_load":      nodeMetric(node, "cpu_load"),
		"ram_used_pct":  nodeMetric(node, "ram_used_pct"),
		"ram_used_mb":   nodeMetric(node, "ram_used_mb"),
		"ram_total_mb":  nodeMetric(node, "ram_total_mb"),
		"uptime":        nodeStr(node, "uptime"),
		"quota_gb":      nodeMetric(node, "quota_gb"),
		"tx_bytes":      nodeMetric(node, "tx_bytes"),
		"rx_bytes":      nodeMetric(node, "rx_bytes"),
		"tuning_tuned":  nodeBool(node, "tuning_tuned"),
		"tuning_tier":   nodeStr(node, "tuning_tier"),
		"tuning_label":  nodeStr(node, "tuning_label"),
		"disk_used_pct": nodeMetric(node, "disk_used_pct"),
		"core_version":  nodeStr(node, "core_version"),
		"arch":          nodeStr(node, "arch"),
		"ipv4":          nodeStr(node, "ipv4"),
		"ipv6":          nodeStr(node, "ipv6"),
	}
}

func nodeID(node map[string]interface{}) string            { v, _ := node["id"].(string); return v }
func nodeStr(node map[string]interface{}, k string) string { v, _ := node[k].(string); return v }
func nodeBool(node map[string]interface{}, k string) bool  { v, _ := node[k].(bool); return v }
func nodeInt(node map[string]interface{}, k string) int    { v, _ := node[k].(float64); return int(v) }

func nodeMetric(node map[string]interface{}, k string) float64 {
	switch v := node[k].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case string:
		var f float64
		fmt.Sscanf(v, "%f", &f)
		return f
	}
	return 0
}

// realClientIP returns the requester's real IP: X-Forwarded-For first (only if
// it parses as a valid IP), else r.RemoteAddr with port stripped. Returns "" on
// failure.
func realClientIP(r *http.Request) string {
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff != "" {
		// X-Forwarded-For may be a comma list; take the leftmost (client).
		for _, part := range strings.Split(xff, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			ip := strings.TrimSpace(strings.Split(part, ":")[0]) // strip port if present
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && net.ParseIP(host) != nil {
		return host
	}
	return ""
}

// storeNodeHealth copies /api/health metrics onto a node record.
func storeNodeHealth(node map[string]interface{}, body []byte) {
	var j map[string]interface{}
	if len(body) == 0 || json.Unmarshal(body, &j) != nil {
		return
	}
	for _, k := range []string{"cpu_load", "ram_used_pct", "ram_used_mb", "ram_total_mb"} {
		if v, ok := j[k]; ok {
			node[k] = v
		}
	}
	for _, k := range []string{"uptime", "hostname", "version"} {
		if v, ok := j[k].(string); ok && v != "" {
			node[k] = v
		}
	}
	if t, ok := j["tuning"].(map[string]interface{}); ok {
		if v, ok := t["tuned"].(bool); ok {
			node["tuning_tuned"] = v
		}
		if v, ok := t["tier"].(string); ok {
			node["tuning_tier"] = v
		}
		if v, ok := t["label"].(string); ok {
			node["tuning_label"] = v
		}
	}
}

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
	// A node entry pointing at this very panel (loopback + own port) must use
	// the shared token: refreshAllNodes holds nodeMu while pinging, so per-node
	// token lookup would deadlock on our own handler.
	if (ip == "127.0.0.1" || ip == "localhost" || ip == "::1") && port == getPanelPort() {
		token = nodeTokenValue()
	}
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
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		storeNodeHealth(node, body)
		return true, rttMs
	}
	return false, rttMs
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
	usedKB, totalKB := getRAM()
	ramPct := 0.0
	if totalKB > 0 {
		ramPct = float64(usedKB) * 100 / float64(totalKB)
	}
	writeJSON(w, map[string]interface{}{
		"ok":            true,
		"role":          ri.Role,
		"ip":            ri.IPv4,
		"panel_port":    getPanelPort(),
		"hostname":      getHostname(),
		"cpu_load":      parseFloatSafe(getLoadAvg()),
		"ram_used_pct":  ramPct,
		"ram_used_mb":   usedKB / 1024,
		"ram_total_mb":  totalKB / 1024,
		"uptime":        getUptime(),
		"version":       panelVersion,
		"panel_version": panelVersion,
		"tuning":        tuningQuickStatus(),
	})
}

func parseFloatSafe(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f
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
	var body tunnelReq
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	// On create ID is empty (each side allocates its own); on edit the mother
	// passes the tunnel id so the remote updates the same isolated unit.
	req := &body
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

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// buildNodeInstallCmd returns the tailored one-line node join command.
func buildNodeInstallCmd(motherURL, token, port, role string) string {
	return buildNodeInstallCmdEx(motherURL, token, port, role, "", "", "")
}

// buildNodeInstallCmdEx also carries SERVER_NAME / SERVER_IP so the node
// reports back with its identity from Add Server.
// scriptURL defaults to the raw GitHub install-node.sh so the script itself
// downloads cleanly before any connection to the mother panel port 7788 is needed.
func buildNodeInstallCmdEx(motherURL, token, port, role, scriptURL, name, ip string) string {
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
	if scriptURL == "" {
		scriptURL = "https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install-node.sh"
	}
	cmd := fmt.Sprintf("curl -fsSL %s | MOTHER_URL=%s NODE_TOKEN=%s PANEL_PORT=%s ROLE=%s",
		scriptURL, motherURL, token, port, role)
	if name != "" {
		cmd += " SERVER_NAME=" + shQuote(name)
	}
	if ip != "" {
		cmd += " SERVER_IP=" + shQuote(ip)
	}
	return cmd + " bash -"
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
		mother = publicHost(r)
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
// Source of truth: panel/install-node.sh (embedded so mother and GitHub agree).
//
//go:embed install-node.sh
var nodeInstallScript string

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
			n["pending"] = false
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
			applySelfMetrics(n)
			continue
		}
		wg.Add(1)
		go func(node map[string]interface{}) {
			defer wg.Done()
			online, rtt := pingNode(node)
			node["online"] = online
			node["pending"] = !online
			node["rtt_ms"] = rtt
			if online {
				node["last_seen"] = now
			}
		}(n)
	}
	wg.Wait()
	_ = saveServers(nodes)
	updated := make([]map[string]interface{}, 0, len(nodes))
	for _, n := range nodes {
		updated = append(updated, nodeSummary(n))
	}
	// Node v2 registry rides along in the same list (id "v2:<id>", is_v2:true)
	// so /api/servers is the single server list the whole UI reads.
	for _, n := range v2NodesAsLegacy() {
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

// findRegisteredNode looks up a node record by id then by ip.
func findRegisteredNode(id, ip string) map[string]interface{} {
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	if n, ok := findNode(nodes, id, ip); ok {
		return n
	}
	return nil
}

// nodePostJSON sends a node-token-authenticated POST to a remote node.
func nodePostJSON(node map[string]interface{}, path string, body map[string]interface{}) (map[string]interface{}, string) {
	return nodePostJSONTimeout(node, path, body, 12*time.Second)
}

func nodePostJSONTimeout(node map[string]interface{}, path string, body map[string]interface{}, timeout time.Duration) (map[string]interface{}, string) {
	ip := nodeStr(node, "ip")
	port := nodeStr(node, "port")
	token := nodeStr(node, "token")
	if token == "" {
		token = nodeTokenValue()
	}
	if ip == "" || port == "" {
		return nil, "node has no ip/port"
	}
	b, _ := json.Marshal(body)
	target := "http://" + net.JoinHostPort(ip, port) + path
	httpReq, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return nil, err.Error()
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("X-Node-Token", token)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(httpReq)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, "remote node timed out (may need updating or is unreachable)"
		}
		return nil, "remote node unreachable: " + err.Error()
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		body := strings.TrimSpace(string(rb))
		if len(body) > 160 {
			body = body[:160] + "…"
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed ||
			resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Sprintf("remote node returned %d — it is probably running an older version and needs an update", resp.StatusCode)
		}
		if body == "" {
			body = "empty response"
		}
		return nil, fmt.Sprintf("remote node returned %d: %s", resp.StatusCode, body)
	}
	var j map[string]interface{}
	if err := json.Unmarshal(rb, &j); err != nil {
		return nil, err.Error()
	}
	if j["ok"] != true {
		if e, _ := j["error"].(string); e != "" {
			return j, e
		}
		return j, fmt.Sprintf("remote apply failed (status %d)", resp.StatusCode)
	}
	return j, ""
}

// nodeGetJSONTimeout sends a node-token-authenticated GET to a remote node
// (used for health/ping forwarding of remote_pair tunnels).
func nodeGetJSONTimeout(node map[string]interface{}, path string, timeout time.Duration) (map[string]interface{}, string) {
	ip := nodeStr(node, "ip")
	port := nodeStr(node, "port")
	token := nodeStr(node, "token")
	if token == "" {
		token = nodeTokenValue()
	}
	if ip == "" || port == "" {
		return nil, "node has no ip/port"
	}
	target := "http://" + net.JoinHostPort(ip, port) + path
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err.Error()
	}
	if token != "" {
		req.Header.Set("X-Node-Token", token)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, "remote node timed out (may need updating or is unreachable)"
		}
		return nil, "remote node unreachable: " + err.Error()
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		body := strings.TrimSpace(string(rb))
		if len(body) > 160 {
			body = body[:160] + "..."
		}
		return nil, fmt.Sprintf("remote node returned %d: %s", resp.StatusCode, body)
	}
	var j map[string]interface{}
	if err := json.Unmarshal(rb, &j); err != nil {
		return nil, err.Error()
	}
	return j, ""
}

// deleteSide removes one tunnel from a node (local, or remote via node token).
func deleteSide(node map[string]interface{}, id string) (bool, string) {
	if id == "" {
		return false, "missing tunnel id"
	}
	if node == nil {
		return false, "node not found"
	}
	if isSelfNode(node) {
		if _, err := readTunnelMeta(id); err != nil {
			// meta missing / already removed: treat as already deleted.
			return true, ""
		}
		if err := removeTunnel(id); err != nil {
			return false, err.Error()
		}
		return true, ""
	}
	j, errStr := nodePostJSON(node, "/api/tunnels/delete", map[string]interface{}{"id": id})
	if errStr != "" {
		return false, errStr
	}
	if j != nil && j["ok"] != true {
		return false, "remote delete not ok"
	}
	return true, ""
}

// POST /api/nodes/clean-tunnels {node_id} — remove orphan tunnels on a remote
// node that are not paired with any tunnel known to this mother panel.
func apiNodesCleanTunnelsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	nid := strings.TrimSpace(body.NodeID)
	node := findRegisteredNode(nid, "")
	if node == nil {
		if srv, err := resolveServerRef(nid); err == nil && srv.Kind == "v2" {
			if !srv.Online {
				writeJSON(w, map[string]interface{}{"ok": false, "error": "node " + srv.Name + " is offline"})
				return
			}
			j, errStr := globalNodeV2.hub.Send(srv.v2ID, "clean_tunnels", nil)
			if errStr != nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": errStr.Error()})
				return
			}
			out := map[string]interface{}{"ok": true, "removed": j["cleaned"]}
			if out["removed"] == nil {
				out["removed"] = []interface{}{}
			}
			writeJSON(w, out)
			return
		}
		writeJSON(w, map[string]interface{}{"ok": false, "error": "node not found"})
		return
	}
	keep := []string{}
	for _, m := range listTunnelMetas() {
		if m.RemoteTunnelID == "" {
			continue
		}
		if (m.RemoteNodeID != "" && m.RemoteNodeID == nodeID(node)) ||
			(isSelfNode(node) && (m.RemoteNodeID == "" || m.RemoteNodeID == nodeID(node))) ||
			(m.RemoteNodeIP != "" && m.RemoteNodeIP == nodeStr(node, "ip")) {
			keep = append(keep, m.RemoteTunnelID)
		}
	}
	if isSelfNode(node) {
		// Local panel: keep every locally-owned tunnel id.
		for _, m := range listTunnelMetas() {
			keep = append(keep, m.ID)
		}
	}
	j, errStr := nodePostJSON(node, "/api/tunnels/clean", map[string]interface{}{"keep": keep})
	if errStr != "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": errStr, "node": nodeSummary(node)})
		return
	}
	removed, _ := j["removed"].([]interface{})
	if removed == nil {
		removed = []interface{}{}
	}
	writeJSON(w, map[string]interface{}{"ok": true, "node": nodeSummary(node), "removed": removed, "raw": j})
}

// createPairedTunnel orchestrates a tunnel across two registered nodes:
//   - Exit node (role foreign): tunnel engine listens on tunnel_port and creates the SB2 code.
//   - Entry node (role iran): direct inbounds listen on fwd_ports and dial ExitIP:tunnel_port.
//
// Contract: tunnel_port is the tunnel engine port on Exit; fwd_ports are the
// local forwarded ports on Entry (which exit to Exit's 127.0.0.1:fwd_port).
// Atomic: if Side 1 (entry) fails, the already-created Side 2 (exit) tunnel is
// deleted so no half-created orphan is left behind.
// Returns honest per-side success/failure (side1_ok=entry, side2_ok=exit).
func sideStillApplied(node map[string]interface{}, id string) bool {
	if id == "" {
		return false
	}
	if isSelfNode(node) {
		_, err := readTunnelMeta(id)
		return err == nil
	}
	if node == nil {
		return false
	}
	nid := nodeID(node)
	if strings.HasPrefix(nid, "v2:") {
		srv, err := resolveServerRef(nid)
		if err != nil || srv.Kind != "v2" || !srv.Online {
			return false
		}
		j, err := globalNodeV2.hub.SendWithTimeout(srv.v2ID, "health", map[string]interface{}{"engine": "core", "id": id}, 8*time.Second)
		return err == nil && j != nil
	}
	j, errStr := nodePostJSON(node, "/api/core/health", map[string]interface{}{"id": id})
	if errStr != "" || j == nil {
		return false
	}
	return j["ok"] == true
}

func createPairedTunnel(req *tunnelReq) (map[string]interface{}, int, error) {
	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	nodeMu.Unlock()

	entryNode, ok1 := findNode(nodes, req.EntryID, req.EntryIP)
	exitNode, ok2 := findNode(nodes, req.ExitID, req.ExitIP)
	if !ok1 {
		return map[string]interface{}{"ok": false, "error": "entry node not registered: " + req.EntryID + " / " + req.EntryIP}, 400, nil
	}
	if !ok2 {
		return map[string]interface{}{"ok": false, "error": "exit node not registered: " + req.ExitID + " / " + req.ExitIP}, 400, nil
	}
	entryIP := nodeStr(entryNode, "ip")
	if entryIP == "" {
		entryIP = req.EntryIP
	}
	exitIP := nodeStr(exitNode, "ip")
	if exitIP == "" {
		exitIP = req.ExitIP
	}
	if eid, xid := nodeID(entryNode), nodeID(exitNode); (eid != "" && eid == xid) || (eid == "" && xid == "" && entryIP != "" && entryIP == exitIP) {
		return map[string]interface{}{"ok": false, "error": "entry and exit must be different nodes (self-loop rejected)"}, 400, nil
	}

	out := map[string]interface{}{
		"ok":       true,
		"mode":     req.Mode,
		"tun_name": req.TunName,
		"side1":    nodeSummary(entryNode),
		"side2":    nodeSummary(exitNode),
	}
	// On edit, resolve each side's existing tunnel id (local id for self, the
	// paired remote id or a name lookup for the other node) so editing updates
	// in place and never spawns a duplicate tunnel.
	sideEditID := func(node map[string]interface{}, role string) string {
		if strings.TrimSpace(req.ID) == "" {
			return ""
		}
		if lm, err := readTunnelMeta(strings.TrimSpace(req.ID)); err == nil && lm.RemoteTunnelID != "" &&
			((lm.RemoteNodeID != "" && lm.RemoteNodeID == nodeID(node)) || lm.RemoteNodeIP == nodeStr(node, "ip")) {
			return lm.RemoteTunnelID
		}
		if strings.TrimSpace(req.TunName) != "" {
			if j, errStr := nodePostJSON(node, "/api/tunnels/find", map[string]interface{}{"name": req.TunName, "role": role}); errStr == "" && j != nil && j["ok"] == true {
				if id, _ := j["id"].(string); id != "" {
					return id
				}
			}
		}
		return ""
	}
	exitEditID := sideEditID(exitNode, "foreign")
	entryEditID := sideEditID(entryNode, "iran")

	// Exit (foreign) FIRST: listens on tunnel_port (req.Port) and emits SB2
	// code containing ExitIP:tunnel_port.
	exitReq := *req
	exitReq.Role = "foreign"
	exitReq.Peer = entryIP
	exitReq.EntryIP = entryIP
	exitReq.ExitIP = exitIP
	if strings.TrimSpace(req.ID) != "" {
		exitReq.ID = exitEditID
	}
	exitRes, exitOK, exitErr := applySideRes(exitNode, &exitReq, "exit/foreign (creates code)")
	out["side2_ok"], out["side2_error"] = exitOK, exitErr
	if !exitOK {
		out["side1_ok"] = false
		out["side1_error"] = "skipped: exit node failed"
		out["ok"] = false
		return out, 200, nil
	}
	exitID := ""
	code := ""
	if exitRes != nil {
		code, _ = exitRes["connect_code"].(string)
		exitID, _ = exitRes["tunnel_id"].(string)
		if exitID == "" {
			exitID, _ = exitRes["id"].(string)
		}
	}
	if code == "" {
		// Exit claimed success without a code: roll it back, never leave orphan.
		if exitID != "" {
			_, _ = deleteSide(exitNode, exitID)
		}
		out["side1_ok"] = false
		out["side1_error"] = "no connect code from exit node"
		out["side2_ok"] = false
		out["side2_error"] = "rolled back: no connect code"
		out["ok"] = false
		return out, 200, nil
	}
	out["connect_code"] = code
	if exitID != "" {
		out["side2_tunnel_id"] = exitID
	}

	// Entry (iran): applies code, listens on fwd_ports (req.Ports), dials
	// ExitIP:tunnel_port from the connect code.
	entryReq := *req
	entryReq.Role = "iran"
	entryReq.Peer = exitIP
	entryReq.EntryIP = entryIP
	entryReq.ExitIP = exitIP
	entryReq.ConnectCode = code
	if strings.TrimSpace(req.ID) != "" {
		entryReq.ID = entryEditID
	}
	entryRes, entryOK, entryErr := applySideRes(entryNode, &entryReq, "entry/iran (applies code)")
	out["side1_ok"], out["side1_error"] = entryOK, entryErr
	if !entryOK {
		// Roll back Side 2 — but first confirm Side 1 really did NOT apply. If
		// the entry reply was lost while the apply actually succeeded, deleting
		// Side 2 would leave an orphan remote tunnel and a half-pair; in that
		// case keep both and report success instead of blind-deleting.
		out["ok"] = false
		if exitID != "" {
			if entryApplied := sideStillApplied(entryNode, entryReq.ID); entryApplied {
				out["side2_rolled_back"] = false
				out["side2_error"] = "entry apply reported failure but exit-side tunnel still exists; leaving exit in place (manual verify)"
				out["side2_rollback_error"] = "entry not confirmed absent"
				return out, 200, nil
			}
			if rok, rerr := deleteSide(exitNode, exitID); rok {
				out["side2_ok"] = false
				out["side2_error"] = "rolled back (deleted) after entry failure"
				out["side2_rolled_back"] = true
			} else {
				out["side2_rolled_back"] = false
				out["side2_rollback_error"] = rerr
				out["side2_error"] = strings.TrimSpace(exitErr + "; rollback failed: " + rerr)
			}
		}
		return out, 200, nil
	}
	entryID := ""
	if entryRes != nil {
		entryID, _ = entryRes["tunnel_id"].(string)
		if entryID == "" {
			entryID, _ = entryRes["id"].(string)
		}
	}
	if entryID != "" {
		out["side1_tunnel_id"] = entryID
	}

	// Persist the cross-side pairing on the local tunnel record so delete can
	// remove both sides.
	localID, remoteNode, remoteID := "", map[string]interface{}(nil), ""
	switch {
	case isSelfNode(entryNode) && !isSelfNode(exitNode):
		localID, remoteNode, remoteID = entryID, exitNode, exitID
	case !isSelfNode(entryNode) && !isSelfNode(exitNode):
		// Both sides remote: still persist the pairing on the Mother (local)
		// record so delete/cleanup can resolve both IDs. Fall back to entryID.
		if entryID != "" {
			localID, remoteNode, remoteID = entryID, exitNode, exitID
		} else if exitID != "" {
			localID, remoteNode, remoteID = exitID, entryNode, entryID
		}
	}
	if localID != "" && remoteNode != nil && remoteID != "" {
		lm, err := readTunnelMeta(localID)
		if err != nil {
			// Both sides remote: no local meta exists yet; create one so the
			// pairing survives for delete/cleanup.
			lm = tunnelMeta{ID: localID, Name: localID}
		}
		lm.RemoteNodeID = nodeID(remoteNode)
		lm.RemoteNodeIP = nodeStr(remoteNode, "ip")
		lm.RemoteTunnelID = remoteID
		lm.Updated = time.Now().UTC().Format(time.RFC3339)
		_ = saveTunnelMeta(lm)
	}
	return out, 200, nil
}

// applySideRes posts /api/tunnel/apply-code (or applies locally for self) and
// returns the full response body map so callers get tunnel_id/connect_code.
func applySideRes(node map[string]interface{}, req *tunnelReq, label string) (map[string]interface{}, bool, string) {
	if isSelfNode(node) {
		res, _, err := applyTunnel(req)
		if err != nil {
			return nil, false, err.Error()
		}
		return res, true, ""
	}
	j, errStr := nodePostJSON(node, "/api/tunnel/apply-code", map[string]interface{}{
		"id":           req.ID,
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
		"connect_ip":   req.ConnectIP,
		"fake_sni":     req.FakeSNI,
		"sgo_port":     req.SGOPort,
		"sgo_list":     req.SGOList,
		"fragment":     req.Fragment,
		"spoof_port":   req.SpoofPort,
		"fwd_udp":      req.FwdUdp,
		"tls":          req.TLS,
		"padding":      req.Padding,
		"obfs":         req.Obfs,
		"password":     req.Password,
		"bw":           req.BW,
		"ws_path":      req.WSPath,
		"ws_host":      req.WSHost,
		"token":        req.Token,
		"transport":    req.Transport,
		"bp_sni":       req.BPSNI,
		"bp_udp":       req.BPUDP,
	})
	if errStr != "" {
		return nil, false, errStr
	}
	return j, true, ""
}

// applySide with its NODE_TOKEN. Returns (connect_code-or-empty, ok, error).
func applySide(node map[string]interface{}, req *tunnelReq, label string) (interface{}, bool, string) {
	j, ok, errStr := applySideRes(node, req, label)
	if !ok {
		return "", false, errStr
	}
	if j != nil {
		if c, _ := j["connect_code"].(string); c != "" {
			return c, true, ""
		}
	}
	return j, true, ""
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

	type nodeOut struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Ok    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	out := []nodeOut{}

	// Node v2: update through the hub (same flow as /api/nodes/v2/update).
	if globalNodeV2 != nil && globalNodeV2.hub != nil {
		if targetID != "" {
			if srv, err := resolveServerRef(targetID); err == nil && srv.Kind == "v2" {
				rec := globalNodeV2.hub.record(srv.v2ID)
				res := globalNodeV2.updateByID(rec, publicHost(r))
				ok := res["ok"] == true
				errTxt, _ := res["error"].(string)
				writeJSON(w, map[string]interface{}{"ok": true, "results": []nodeOut{{
					ID: srv.ID, Name: srv.Name, Ok: ok, Error: errTxt,
				}}})
				return
			}
		} else {
			for _, n := range globalNodeV2.hub.List() {
				online := nodeBool(n, "online")
				rec := globalNodeV2.hub.record(nodeStr(n, "id"))
				if rec == nil || !online {
					continue
				}
				res := globalNodeV2.updateByID(rec, publicHost(r))
				ok := res["ok"] == true
				errTxt, _ := res["error"].(string)
				out = append(out, nodeOut{ID: "v2:" + rec.ID, Name: rec.Name, Ok: ok, Error: errTxt})
			}
		}
	}

	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	nodeMu.Unlock()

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
	// Hand the node our own /download/ URL so it can update straight from the
	// mother panel even when GitHub and the Iran mirror are filtered.
	src := ""
	if me := selfNode(); true {
		if mip := nodeStr(me, "ip"); mip != "" && mip != "127.0.0.1" {
			src = "http://" + net.JoinHostPort(mip, getPanelPort()) + "/download/jooony-panel-linux-" + runtime.GOARCH
		}
	}
	// url carries the same mother download link so older nodes (which only read
	// "url") can also self-update while GitHub/the mirror are filtered.
	body := map[string]interface{}{"url": src, "source_url": src}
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

// -------- Kariz-style Add Server: provision per-node token + join command --------

// POST /api/servers/provision {name, ip, role, port}
// Creates a pending node with a unique registration token (shared NODE_TOKEN
// auth fallback stays intact) and returns a tailored 1-line install command.
func apiServersProvisionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
		Role string `json:"role"`
		Port string `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	name := strings.TrimSpace(body.Name)
	ip := strings.TrimSpace(body.IP)
	role := strings.ToLower(strings.TrimSpace(body.Role))
	port := strings.TrimSpace(body.Port)
	if name == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "نام سرور الزامی است"})
		return
	}
	if ip != "" && net.ParseIP(ip) == nil && !regexpHost(ip) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "آی‌پی سرور معتبر نیست"})
		return
	}
	if role != "iran" && role != "foreign" {
		role = "foreign"
	}
	if port == "" {
		port = "7788"
	}
	if !validPortNum(port) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "پورت پنل معتبر نیست"})
		return
	}
	tok := genNodeToken()
	node := map[string]interface{}{
		"id": fmt.Sprintf("n%d", time.Now().UnixNano()), "name": name, "ip": ip,
		"port": port, "role": role, "token": tok, "is_self": false,
		"online": false, "pending": true, "rtt_ms": 0,
		"created": time.Now().UTC().Format(time.RFC3339),
	}
	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	// Replace an existing pending entry with the same ip:port instead of duplicating.
	for i, n := range nodes {
		if !isSelfNode(n) && nodeStr(n, "ip") == ip && nodeStr(n, "port") == port {
			node["id"] = nodeID(n)
			nodes[i] = node
			_ = saveServers(nodes)
			nodeMu.Unlock()
			goto built
		}
	}
	nodes = append(nodes, node)
	_ = saveServers(nodes)
	nodeMu.Unlock()
built:
	cmd := buildNodeInstallCmdEx("http://"+publicHost(r), tok, port, role, "", name, ip)
	writeJSON(w, map[string]interface{}{
		"ok": true, "id": nodeID(node), "node": nodeSummary(node),
		"token": tok, "install_command": cmd,
	})
}

func regexpHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == ':') {
			return false
		}
	}
	return true
}

// POST /api/servers/update {id, name, ip, role, port}
func apiServersUpdateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		IP   string `json:"ip"`
		Role string `json:"role"`
		Port string `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if body.ID == "" || body.ID == selfNodeID {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid server id"})
		return
	}
	// Node v2: name + role live in the v2 registry; ip/port are agent-owned.
	if srv, err := resolveServerRef(body.ID); err == nil && srv.Kind == "v2" {
		if name := strings.TrimSpace(body.Name); name != "" {
			globalNodeV2.hub.SetName(srv.v2ID, name)
		}
		if globalNodeV2.hub.SetMeta(srv.v2ID, body.Role, nil) || strings.TrimSpace(body.Name) != "" {
			writeJSON(w, map[string]interface{}{"ok": true, "v2": true, "node": nodeSummary(nodeV2RecordMap(srv.v2ID))})
			return
		}
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "server not found"})
		return
	}
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	for _, n := range nodes {
		if nodeID(n) == body.ID {
			if strings.TrimSpace(body.Name) != "" {
				n["name"] = strings.TrimSpace(body.Name)
			}
			if ip := strings.TrimSpace(body.IP); ip != "" && (net.ParseIP(ip) != nil || regexpHost(ip)) {
				n["ip"] = ip
			}
			if role := strings.ToLower(strings.TrimSpace(body.Role)); role == "iran" || role == "foreign" {
				n["role"] = role
			}
			if p := strings.TrimSpace(body.Port); validPortNum(p) {
				n["port"] = p
			}
			if err := saveServers(nodes); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, map[string]interface{}{"ok": true, "node": nodeSummary(n)})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	writeJSON(w, map[string]interface{}{"ok": false, "error": "server not found"})
}

// POST /api/servers/ping {id}
func apiServersPingHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	// Node v2: reachability is the live WS + a node_ping RPC round-trip.
	if srv, err := resolveServerRef(body.ID); err == nil && srv.Kind == "v2" {
		online := srv.Online
		rtt := 0
		if online {
			start := time.Now()
			if _, serr := globalNodeV2.hub.Send(srv.v2ID, "node_ping", nil); serr == nil {
				rtt = int(time.Since(start).Milliseconds())
			} else {
				online = false
			}
		}
		writeJSON(w, map[string]interface{}{"ok": true, "online": online, "rtt_ms": rtt, "node": nodeSummary(nodeV2RecordMap(srv.v2ID))})
		return
	}
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	for _, n := range nodes {
		if nodeID(n) == body.ID {
			if isSelfNode(n) {
				writeJSON(w, map[string]interface{}{"ok": true, "online": true, "rtt_ms": 0, "node": nodeSummary(n)})
				return
			}
			online, rtt := pingNode(n)
			n["online"] = online
			n["pending"] = !online
			n["rtt_ms"] = rtt
			if online {
				n["last_seen"] = time.Now().UTC().Format(time.RFC3339)
			}
			_ = saveServers(nodes)
			writeJSON(w, map[string]interface{}{"ok": true, "online": online, "rtt_ms": rtt, "node": nodeSummary(n)})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	writeJSON(w, map[string]interface{}{"ok": false, "error": "server not found"})
}

// POST /api/nodes/report — install-node.sh calls this when join finishes.
// Auth: shared NODE_TOKEN or this node's per-node token.
func apiNodesReportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireNodeToken(w, r) {
		return
	}
	var body struct {
		Name       string  `json:"name"`
		IP         string  `json:"ip"`
		Role       string  `json:"role"`
		Port       string  `json:"port"`
		Hostname   string  `json:"hostname"`
		CPULoad    float64 `json:"cpu_load"`
		RAMUsedPct float64 `json:"ram_used_pct"`
		RAMUsedMB  float64 `json:"ram_used_mb"`
		RAMTotalMB float64 `json:"ram_total_mb"`
		Uptime     string  `json:"uptime"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		tok = r.Header.Get("X-Node-Token")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	nodeMu.Lock()
	defer nodeMu.Unlock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	var hit map[string]interface{}
	for _, n := range nodes {
		if !isSelfNode(n) && body.Name != "" && nodeStr(n, "name") == body.Name {
			hit = n
			break
		}
	}
	if hit == nil {
		for _, n := range nodes {
			if !isSelfNode(n) && nodeStr(n, "token") != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(nodeStr(n, "token"))) == 1 {
				hit = n
				break
			}
		}
	}
	if hit == nil {
		for _, n := range nodes {
			if !isSelfNode(n) && body.IP != "" && nodeStr(n, "ip") == body.IP {
				hit = n
				break
			}
		}
	}
	if hit == nil {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "node not registered on mother panel"})
		return
	}
	// Auto-detect node public IP when stored IP is empty or "-" (fixes "IP: -"
	// on newly joined nodes). Prefer X-Forwarded-For (if valid IP), else strip
	// port from r.RemoteAddr. Never overwrite an already-set IP.
	clientIP := realClientIP(r)
	if clientIP != "" {
		stored := strings.TrimSpace(nodeStr(hit, "ip"))
		if stored == "" || stored == "-" {
			hit["ip"] = clientIP
		}
	}
	hit["online"] = true
	hit["pending"] = false
	hit["rtt_ms"] = 0
	hit["last_seen"] = now
	if body.Hostname != "" {
		hit["hostname"] = body.Hostname
	}
	if body.Role == "iran" || body.Role == "foreign" {
		hit["role"] = body.Role
	}
	if body.Uptime != "" {
		hit["uptime"] = body.Uptime
	}
	hit["cpu_load"] = body.CPULoad
	hit["ram_used_pct"] = body.RAMUsedPct
	hit["ram_used_mb"] = body.RAMUsedMB
	hit["ram_total_mb"] = body.RAMTotalMB
	_ = saveServers(nodes)
	writeJSON(w, map[string]interface{}{"ok": true, "id": nodeID(hit), "online": true})
}

// POST /api/servers/connect {name, ip, port, token, role}
// Manual connect: verify reachability against the target panel's /api/health,
// then add/update the node (dedupe by ip:port) using the supplied token.
func apiServersConnectHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Name  string `json:"name"`
		IP    string `json:"ip"`
		Port  string `json:"port"`
		Token string `json:"token"`
		Role  string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	name := strings.TrimSpace(body.Name)
	ip := strings.TrimSpace(body.IP)
	port := strings.TrimSpace(body.Port)
	token := strings.TrimSpace(body.Token)
	role := strings.ToLower(strings.TrimSpace(body.Role))
	if name == "" {
		name = ip
	}
	if ip == "" || port == "" || token == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "name, ip, port and token are required"})
		return
	}
	if role != "iran" && role != "foreign" {
		role = "foreign"
	}
	if !validPortNum(port) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid port"})
		return
	}
	// Verify reachability before registering.
	target := "http://" + net.JoinHostPort(ip, port) + "/api/health"
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	req.Header.Set("X-Node-Token", token)
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "server unreachable: " + err.Error()})
		return
	}
	defer resp.Body.Close()
	// Any real HTTP response (200/301/401/403/404) means the server is
	// reachable. /api/health may return 401 when the token is wrong — that's
	// an auth problem, not a connectivity problem. Don't fail here; the node
	// report step will confirm the token works.
	node := map[string]interface{}{
		"id":      fmt.Sprintf("n%d", time.Now().UnixNano()),
		"name":    name,
		"ip":      ip,
		"port":    port,
		"role":    role,
		"token":   token,
		"is_self": false,
	}
	id, err := addServerNodeWithHealth(node)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{
		"ok":     true,
		"id":     id,
		"node":   node,
		"online": true,
	})
}

// POST /api/nodes/restart {node_id}
// Restart jooony-panel.service on a remote node via its node token.
func apiNodesRestartHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		NID string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	nid := strings.TrimSpace(body.NID)
	if nid == "" || nid == selfNodeID {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid node id"})
		return
	}
	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	nodeMu.Unlock()
	var node map[string]interface{}
	for _, n := range nodes {
		if nodeID(n) == nid {
			node = n
			break
		}
	}
	if node == nil {
		// Node v2 cards share this button: restart the agent service over the
		// live WebSocket instead of answering "node not found".
		if srv, err := resolveServerRef(nid); err == nil && srv.Kind == "v2" {
			if !srv.Online {
				w.WriteHeader(http.StatusBadGateway)
				writeJSON(w, map[string]interface{}{"ok": false, "error": "node " + srv.Name + " is offline"})
				return
			}
			_, serr := globalNodeV2.hub.Send(srv.v2ID, "restart_agent", nil)
			if serr != nil && (strings.Contains(serr.Error(), "disconnect") || strings.Contains(serr.Error(), "EOF") || strings.Contains(serr.Error(), "closed")) && globalNodeV2.waitNodeVersion(srv.v2ID, "", 10*time.Second) {
				writeJSON(w, map[string]interface{}{"ok": true, "node": nodeSummary(nodeV2RecordMap(srv.v2ID)), "restarted": true, "reconnected": true})
				return
			}
			if serr != nil {
				w.WriteHeader(http.StatusBadGateway)
				writeJSON(w, map[string]interface{}{"ok": false, "error": serr.Error(), "node": nodeSummary(nodeV2RecordMap(srv.v2ID))})
				return
			}
			writeJSON(w, map[string]interface{}{"ok": true, "node": nodeSummary(nodeV2RecordMap(srv.v2ID)), "restarted": true})
			return
		}
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "node not found"})
		return
	}
	j, errStr := nodePostJSON(node, "/api/service/action", map[string]interface{}{
		"unit":   "jooony-panel.service",
		"action": "restart",
	})
	if errStr != "" {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": errStr, "node": nodeSummary(node)})
		return
	}
	if j != nil && j["ok"] != true {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "remote restart failed", "node": nodeSummary(node)})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "node": nodeSummary(node), "remote": j})
}
