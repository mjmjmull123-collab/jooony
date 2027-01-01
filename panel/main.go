package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

//go:embed web/index.html
var pageHTML string

//go:embed web/jooony-login.webp
var loginLogo []byte

//go:embed web/favicon-32.png
var favicon32 []byte

//go:embed web/favicon-64.png
var favicon64 []byte

// Decoy page: clean neutral HTML, zero mention of Jooony/tunnel/login
const decoyHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Site Under Maintenance</title>
<style>
body{display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;
font-family:system-ui,-apple-system,sans-serif;background:#f5f5f5;color:#333}
.box{text-align:center;padding:40px;max-width:400px}
h1{font-size:1.4rem;margin:0 0 12px}
p{color:#666;font-size:.95rem;line-height:1.6}
</style>
</head>
<body>
<div class="box">
<h1>Site Under Maintenance</h1>
<p>This website is temporarily unavailable. Please check back later.</p>
</div>
</body>
</html>`

type PanelConfig struct {
	Password string
}

var (
	config   PanelConfig
	sessMu   sync.Mutex
	sessions = map[string]time.Time{}
	// sbDirOverride: set via SB_DIR env, empty = default /opt/sb-tunnel
	sbDirOverride string
	// globalNodeV2 is the live Node v2 server, used by probe/sing-box helpers
	// to resolve v2 agents. Nil before boot (and in isolated unit tests).
	globalNodeV2 *nodeV2Server
)

const sessionTTL = 24 * time.Hour

// panelVersion is compared against the GitHub releases/latest tag (semver).
const panelVersion = "2.2.3"
const githubRepo = "mjmjmull123-collab/jooony"

func sbDir() string {
	if sbDirOverride != "" {
		return sbDirOverride
	}
	if env := os.Getenv("SB_DIR"); env != "" {
		return env
	}
	return "/opt/sb-tunnel"
}

// allowed sb-tunnel systemd units: strict whitelist, zero shell interpolation
var unitRe = regexp.MustCompile(`^sb-tunnel(-[a-z0-9]+)?\.service$`)

func isAllowedUnit(name string) bool {
	return serviceUnitAllowed(name)
}

func getHostname() string {
	out, err := exec.Command("hostname").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func getBBR() string {
	out, err := exec.Command("sysctl", "-n", "net.ipv4.tcp_congestion_control").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func getPanelPort() string {
	if p := os.Getenv("PANEL_PORT"); p != "" {
		return p
	}
	if p := panelConfGet("PANEL_PORT"); p != "" {
		return p
	}
	return "7788"
}

func sslInfo() map[string]interface{} {
	out := map[string]interface{}{"cert": false}
	b, err := os.ReadFile(sbDir() + "/cert.pem")
	if err != nil {
		return out
	}
	out["cert"] = true
	block, _ := pem.Decode(b)
	if block != nil {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			out["cn"] = cert.Subject.CommonName
			out["expires"] = cert.NotAfter.Format("2006-01-02")
		}
	}
	return out
}

// --- Role / IP detection ---

type RoleInfo struct {
	Role    string `json:"role"`   // iran | foreign | unknown
	Source  string `json:"source"` // geoip | state.conf | manual | unknown
	IPv4    string `json:"ipv4"`
	IPv6    string `json:"ipv6"`
	Country string `json:"country"` // ISO-2 or ""
	City    string `json:"city"`
}

// panelConfPath resolves the panel.conf file, honoring SB_DIR for dry-run
// isolation so tests never write to the live /opt/sb-tunnel tree.
func panelConfPath() string {
	dir := sbDir()
	if dir == "/opt/sb-tunnel" {
		return "/opt/sb-tunnel/panel.conf"
	}
	return dir + "/panel.conf"
}

// panelConfLines returns non-empty trimmed lines of panel.conf.
// panel.conf format: a raw password line (no "=") plus KEY=value lines
// such as ROLE_OVERRIDE= and PANEL_PORT=.
func panelConfLines() ([]string, error) {
	b, err := os.ReadFile(panelConfPath())
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	var lines []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func writePanelConf(lines []string) error {
	out := strings.Join(lines, "\n") + "\n"
	return os.WriteFile(panelConfPath(), []byte(out), 0600)
}

// panelConfGet returns the value for KEY from panel.conf, "" if absent.
func panelConfGet(key string) string {
	lines, err := panelConfLines()
	if err != nil {
		return ""
	}
	prefix := key + "="
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	return ""
}

// panelConfSet upserts a KEY=value line, keeping all other lines intact.
func panelConfSet(lines []string, key, val string) []string {
	prefix := key + "="
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			lines[i] = prefix + val
			return lines
		}
	}
	return append(lines, prefix+val)
}

// panelConfSetPassword replaces the raw password line (lines without "=")
// with the new password, preserving KEY=value lines (ROLE_OVERRIDE=, PANEL_PORT=, ...).
func panelConfSetPassword(lines []string, pw string) []string {
	var out []string
	for _, line := range lines {
		if strings.Contains(line, "=") {
			out = append(out, line)
		}
	}
	return append([]string{pw}, out...)
}

func readRoleOverride() string {
	data, err := os.ReadFile(panelConfPath())
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ROLE_OVERRIDE=") {
			v := strings.TrimSpace(strings.TrimPrefix(line, "ROLE_OVERRIDE="))
			if v == "iran" || v == "foreign" {
				return v
			}
			return ""
		}
	}
	return ""
}

func writeRoleOverride(role string) error {
	data, _ := os.ReadFile(panelConfPath())
	var lines []string
	if data != nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "ROLE_OVERRIDE=") {
				continue
			}
			lines = append(lines, line)
		}
	}
	lines = append(lines, "ROLE_OVERRIDE="+role)
	out := strings.Join(lines, "\n") + "\n"
	return os.WriteFile(panelConfPath(), []byte(out), 0600)
}

func getRoleInfo() RoleInfo {
	ri := RoleInfo{}
	// Manual override wins
	if ov := readRoleOverride(); ov != "" {
		ri.Role = ov
		ri.Source = "manual"
	}
	// IPs
	ri.IPv4, ri.IPv6 = detectLocalIPs()
	// GeoIP lookup on public IPv4 (fallback chain, 2s each)
	if ri.IPv4 != "" {
		if cc, city, ok := geoIPLookup(ri.IPv4); ok {
			ri.Country = cc
			ri.City = city
			if ri.Source == "" {
				if cc == "IR" {
					ri.Role = "iran"
				} else {
					ri.Role = "foreign"
				}
				ri.Source = "geoip"
			}
		}
	}
	// state.conf ROLE fallback
	if ri.Role == "" {
		if role := getStateConf()["ROLE"]; role != "" {
			ri.Role = role
			ri.Source = "state.conf"
		}
	}
	if ri.Role == "" {
		ri.Role = "unknown"
		if ri.Source == "" {
			ri.Source = "unknown"
		}
	}
	return ri
}

func detectLocalIPs() (ipv4, ipv6 string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip.To4() != nil {
				// skip docker/private ranges
				v4 := ip.To4()
				if v4[0] == 10 || v4[0] == 172 && (v4[1] >= 16 && v4[1] <= 31) || v4[0] == 192 && v4[1] == 168 {
					continue
				}
				if ipv4 == "" {
					ipv4 = ip.String()
				}
			} else if ip.To16() != nil && ipv6 == "" {
				if ip.IsLinkLocalMulticast() {
					continue
				}
				if filterPrivateIPv6(ip) {
					continue
				}
				ipv6 = ip.String()
			}
		}
	}
	return
}

type geoEntry struct {
	cc, city string
	ok       bool
	at       time.Time
}

var (
	geoMu    sync.Mutex
	geoCache = map[string]geoEntry{}
)

// geoIPLookup caches results for 6h: /api/status is polled every 5s and each
// uncached lookup can block up to 3x2s.
func geoIPLookup(ip string) (string, string, bool) {
	geoMu.Lock()
	if e, ok := geoCache[ip]; ok && time.Since(e.at) < 6*time.Hour {
		geoMu.Unlock()
		return e.cc, e.city, e.ok
	}
	geoMu.Unlock()
	cc, city, ok := geoIPLookupLive(ip)
	if ok {
		geoMu.Lock()
		geoCache[ip] = geoEntry{cc, city, ok, time.Now()}
		geoMu.Unlock()
	}
	return cc, city, ok
}

func geoIPLookupLive(ip string) (string, string, bool) {
	type res struct{ country, city, cc, cityV string }
	endpoints := []struct {
		url string
		f   func([]byte) res
	}{
		{"https://ipapi.co", func(b []byte) res {
			var d struct {
				CountryCode string `json:"country_code"`
				City        string `json:"city"`
			}
			_ = json.Unmarshal(b, &d)
			return res{cc: d.CountryCode, city: d.City}
		}},
		{"https://ipinfo.io", func(b []byte) res {
			var d struct {
				Country string `json:"country"`
				City    string `json:"city"`
			}
			_ = json.Unmarshal(b, &d)
			return res{cc: d.Country, city: d.City}
		}},
		{"https://ip-api.com", func(b []byte) res {
			var d struct {
				CountryCode string `json:"countryCode"`
				City        string `json:"city"`
			}
			_ = json.Unmarshal(b, &d)
			return res{cc: d.CountryCode, city: d.City}
		}},
	}
	client := &http.Client{Timeout: 2 * time.Second}
	for _, ep := range endpoints {
		urlStr := fmt.Sprintf("%s/%s", ep.url, ip)
		resp, err := client.Get(urlStr)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		r := ep.f(b)
		if r.cc != "" {
			// normalize: ipinfo uses 2-letter country; ip-api uses 2-letter; ipapi uses 2-letter
			return r.cc, r.city, true
		}
	}
	return "", "", false
}

func getUptime() string {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "0"
	}
	f := strings.Fields(string(b))
	if len(f) < 1 {
		return "0"
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	seconds := int64(v)
	days := seconds / 86400
	hours := (seconds % 86400) / 3600
	mins := (seconds % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%d d %02d:%02d", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", hours, mins, seconds%60)
	}
	return fmt.Sprintf("%d m", seconds/60)
}

func getLoadAvg() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "0.00"
	}
	f := strings.Fields(string(b))
	if len(f) < 1 {
		return "0.00"
	}
	return f[0]
}

func getRAM() (usedKB, totalKB int64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var avail int64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			totalKB = v
		case "MemAvailable:":
			avail = v
		}
	}
	if totalKB > 0 {
		usedKB = totalKB - avail
	}
	return
}

func getDisk() (used, total int64) {
	out, err := exec.Command("df", "-B1", "/").Output()
	if err != nil {
		return 0, 0
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return 0, 0
	}
	f := strings.Fields(lines[len(lines)-1])
	if len(f) >= 3 {
		total, _ = strconv.ParseInt(f[1], 10, 64)
		used, _ = strconv.ParseInt(f[2], 10, 64)
	}
	return
}

func getUnits() []map[string]interface{} {
	// Active units from list-units
	if !isLiveServer() {
		units := []map[string]interface{}{}
		ents, _ := os.ReadDir(unitDir())
		for _, e := range ents {
			if e.IsDir() || !serviceUnitAllowed(e.Name()) {
				continue
			}
			units = append(units, map[string]interface{}{
				"name": e.Name(), "load": "loaded", "active": "inactive",
				"sub": "dead", "description": "dry-run",
			})
		}
		return units
	}
	out, err := exec.Command("systemctl", "list-units", "sb-tun*", "--all", "--no-pager", "--no-legend", "--plain").Output()
	byName := map[string]map[string]interface{}{}
	ordered := []string{}
	if err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			desc := ""
			if len(f) > 4 {
				desc = strings.Join(f[4:], " ")
			}
			u := map[string]interface{}{
				"name":        f[0],
				"load":        f[1],
				"active":      f[2],
				"sub":         f[3],
				"description": desc,
			}
			byName[f[0]] = u
			ordered = append(ordered, f[0])
		}
	}
	// Enabled but stopped units: list-unit-files gives the full set
	fileOut, err := exec.Command("systemctl", "list-unit-files", "sb-tun*.service", "--no-pager", "--no-legend").Output()
	if err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(fileOut)), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || !strings.HasSuffix(f[0], ".service") {
				continue
			}
			if _, ok := byName[f[0]]; ok {
				continue
			}
			statusOut, _ := exec.Command("systemctl", "is-active", f[0]).Output()
			state := strings.TrimSpace(string(statusOut))
			if state == "" {
				state = "unknown"
			}
			byName[f[0]] = map[string]interface{}{
				"name":        f[0],
				"load":        "loaded",
				"active":      state,
				"sub":         state,
				"description": "enabled",
			}
			ordered = append(ordered, f[0])
		}
	}
	// Explicit check on sb-tunnel.service if not seen — only when systemd
	// actually has the unit (fresh servers have none; never invent one).
	if _, ok := byName["sb-tunnel.service"]; !ok {
		if b, rerr := os.ReadFile("/etc/systemd/system/sb-tunnel.service"); rerr == nil && len(b) > 0 {
			statusOut, _ := exec.Command("systemctl", "is-active", "sb-tunnel.service").Output()
			state := strings.TrimSpace(string(statusOut))
			if state == "" {
				state = "unknown"
			}
			byName["sb-tunnel.service"] = map[string]interface{}{
				"name":        "sb-tunnel.service",
				"load":        "loaded",
				"active":      state,
				"sub":         state,
				"description": "sb-tunnel",
			}
			ordered = append(ordered, "sb-tunnel.service")
		}
	}
	units := []map[string]interface{}{}
	for _, n := range ordered {
		units = append(units, byName[n])
	}
	return units
}

func getStateConf() map[string]string {
	if curTun != nil {
		p := tunnelDir(curTun.id) + "/state.conf"
		if _, err := os.Stat(p); err == nil {
			return readStateConf(p)
		}
	}
	return readStateConf(sbDir() + "/state.conf")
}

// readStateConf parses a KEY=VALUE state file from an explicit path.
func readStateConf(path string) map[string]string {
	res := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return res
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) == 2 {
			res[strings.TrimSpace(kv[0])] = strings.Trim(strings.TrimSpace(kv[1]), "\"'")
		}
	}
	return res
}

// summaryForAPI masks sensitive values and drops empty keys
func summaryForAPI() map[string]interface{} {
	maskRe := regexp.MustCompile(`(?i)(priv|token|pass|secret|key|obfs)$`)
	out := map[string]interface{}{}
	for k, v := range getStateConf() {
		if v == "" {
			continue
		}
		if maskRe.MatchString(k) {
			if len(v) <= 4 {
				out[k] = "••••"
			} else {
				out[k] = v[:2] + "••••••" + v[len(v)-2:]
			}
			continue
		}
		out[k] = v
	}
	return out
}

func newSession() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := base64.RawURLEncoding.EncodeToString(b)
	sessMu.Lock()
	sessions[tok] = time.Now().Add(sessionTTL)
	sessMu.Unlock()
	return tok
}

func validSession(r *http.Request) bool {
	c, err := r.Cookie("session")
	if err != nil {
		return false
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	exp, ok := sessions[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(sessions, c.Value)
		return false
	}
	return true
}

func requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if !validSession(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return false
	}
	return true
}

// requireAuthOrNodeToken allows either a panel session cookie (browser UI) or a
// node API token (Authorization: Bearer <token> / X-Node-Token) so a mother
// panel can trigger authenticated actions on remote nodes machine-to-machine.
func requireAuthOrNodeToken(w http.ResponseWriter, r *http.Request) bool {
	if validSession(r) {
		return true
	}
	return requireNodeToken(w, r)
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(pageHTML))
		return
	}
	var pw string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		pw = body.Password
	} else {
		pw = r.FormValue("password")
	}
	if subtle.ConstantTimeCompare([]byte(pw), []byte(config.Password)) != 1 || pw == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid password"}`))
		return
	}
	tok := newSession()
	cookie := http.Cookie{
		Name:     "session",
		Value:    tok,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Path:     "/",
		MaxAge:   86400,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
	}
	http.SetCookie(w, &cookie)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		sessMu.Lock()
		delete(sessions, c.Value)
		sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name: "session", Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func apiStatusHandler(w http.ResponseWriter, r *http.Request) {
	if !requireAuth(w, r) {
		return
	}
	cpuLoad, _ := strconv.ParseFloat(getLoadAvg(), 64)
	ramUsed, ramTotal := getRAM()
	diskUsed, diskTotal := getDisk()
	var diskPct int64
	if diskTotal > 0 {
		diskPct = diskUsed * 100 / diskTotal
	}
	var ramPct int64
	if ramTotal > 0 {
		ramPct = ramUsed * 100 / ramTotal
	}
	combined := map[string]interface{}{
		"stats": map[string]interface{}{
			"bbl":           getBBR(),
			"hostname":      getHostname(),
			"uptime":        getUptime(),
			"cpu_load":      cpuLoad,
			"ram_used_mb":   ramUsed / 1024,
			"ram_total_mb":  ramTotal / 1024,
			"ram_used_pct":  ramPct,
			"disk_used_pct": diskPct,
			"disk_total_gb": diskTotal / 1024 / 1024 / 1024,
		},
		"role":    getRoleInfo(),
		"tunnel":  map[string]interface{}{"units": getUnits()},
		"net":     netStats(),
		"summary": summaryForAPI(),
		"panel": map[string]interface{}{
			"port":         getPanelPort(),
			"password_set": config.Password != "",
		},
		"ssl": sslInfo(),
	}
	writeJSON(w, combined)
}

// ---------- optional HTTPS (Let's Encrypt via autocert) ----------
//
// The HTTPS listener is purely additive: the HTTP listener on PANEL_PORT is
// never stopped or replaced. Any failure (no domain, DNS mismatch, ACME
// failure, :443 unavailable) leaves the panel fully reachable on HTTP and a
// Persian error is shown in Settings.

var (
	httpsMu      sync.Mutex
	httpsServer  *http.Server
	panelHTTPMux *http.ServeMux
	netStatsMu   sync.Mutex
)

// netStatsMu guards the in-memory traffic accumulators. GET /api/net/stats is
// read-only with respect to panel.conf: it samples counters in memory and
// persists at most once every 30s (background ticker or on reset), so a 3s UI
// poll cannot rewrite panel.conf every poll.
var netLastRx, netLastTx, netLastTs, netTotalRx, netTotalTx, netLastPersist int64

func netIfaceCounters() (string, int64, int64) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return "", 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		if !strings.HasSuffix(f[0], ":") {
			continue
		}
		iface := strings.TrimSuffix(f[0], ":")
		if iface == "lo" || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "br-") || strings.HasPrefix(iface, "veth") {
			continue
		}
		rx, _ := strconv.ParseInt(f[1], 10, 64)
		tx, _ := strconv.ParseInt(f[9], 10, 64)
		return iface, rx, tx
	}
	return "", 0, 0
}

func netStatsPersistLocked() {
	lines, _ := panelConfLines()
	lines = panelConfSet(lines, "NET_RX_LAST", strconv.FormatInt(netLastRx, 10))
	lines = panelConfSet(lines, "NET_TX_LAST", strconv.FormatInt(netLastTx, 10))
	lines = panelConfSet(lines, "NET_RX_TIME", strconv.FormatInt(netLastTs, 10))
	lines = panelConfSet(lines, "NET_TX_TIME", strconv.FormatInt(netLastTs, 10))
	lines = panelConfSet(lines, "NET_RX_TOTAL", strconv.FormatInt(netTotalRx, 10))
	lines = panelConfSet(lines, "NET_TX_TOTAL", strconv.FormatInt(netTotalTx, 10))
	_ = os.MkdirAll(filepath.Dir(panelConfPath()), 0755)
	_ = writePanelConf(lines)
}

func netStats() map[string]interface{} {
	netStatsMu.Lock()
	defer netStatsMu.Unlock()

	out := map[string]interface{}{
		"iface":    "",
		"rx_bytes": int64(0),
		"tx_bytes": int64(0),
		"rx_total": int64(0),
		"tx_total": int64(0),
		"rx_rate":  int64(0),
		"tx_rate":  int64(0),
	}
	// v2.1.3: Iran-only aggregate for the dashboard slim bar. Always present so
	// the UI never falls back to showing Mother's local eth0 totals.
	defer func() { out["iran"] = iranTrafficSummary() }()
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return out
	}
	var curIf string
	var curRx, curTx int64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		// Interface lines in /proc/net/dev start with "<name>:"; skip header
		// lines (e.g. " face |bytes |...") where the first field has no colon.
		if !strings.HasSuffix(f[0], ":") {
			continue
		}
		iface := strings.TrimSuffix(f[0], ":")
		if iface == "lo" || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "br-") || strings.HasPrefix(iface, "veth") {
			continue
		}
		rx, _ := strconv.ParseInt(f[1], 10, 64)
		tx, _ := strconv.ParseInt(f[9], 10, 64)
		curIf = iface
		curRx = rx
		curTx = tx
		break
	}
	if curIf == "" {
		return out
	}
	out["iface"] = curIf
	out["rx_bytes"] = curRx
	out["tx_bytes"] = curTx

	// Delta accumulation in memory; panel.conf is written at most once per
	// 30s so the 3s dashboard poll never writes on every request.
	now := time.Now().Unix()
	lastRx, lastTx, lastTs := netLastRx, netLastTx, netLastTs
	totalRx, totalTx := netTotalRx, netTotalTx

	var deltaRx, deltaTx int64
	if lastTs > 0 {
		if curRx >= lastRx {
			deltaRx = curRx - lastRx
		} else {
			deltaRx = curRx // counter reset/wrap
		}
		if curTx >= lastTx {
			deltaTx = curTx - lastTx
		} else {
			deltaTx = curTx
		}
		totalRx += deltaRx
		totalTx += deltaTx
		out["rx_rate"] = deltaRx
		out["tx_rate"] = deltaTx
	} else {
		out["rx_rate"] = 0
		out["tx_rate"] = 0
	}
	netLastRx, netLastTx, netLastTs = curRx, curTx, now
	netTotalRx, netTotalTx = totalRx, totalTx
	out["rx_total"] = totalRx
	out["tx_total"] = totalTx

	if now-netLastPersist >= 30 {
		netLastPersist = now
		netStatsPersistLocked()
	}
	return out
}

// iranTrafficSummary aggregates TX/RX/quota ONLY over servers tagged "iran"
// (legacy nodes.json + Node v2 records). With zero Iran servers it returns
// zeroes and an empty iface, so Mother's own traffic never leaks into the
// "مصرف سرورهای ایران" slim bar.
func iranTrafficSummary() map[string]interface{} {
	count := 0
	var tx, rx int64
	var quota float64
	iface := ""
	trafficKnown := true
	res := readServers()
	if nodes, ok := res["nodes"].([]map[string]interface{}); ok {
		for _, n := range nodes {
			if normalizeRole(nodeStr(n, "role")) != "iran" {
				continue
			}
			count++
			if _, ok := n["tx_bytes"]; !ok {
				trafficKnown = false
			}
			if _, ok := n["rx_bytes"]; !ok {
				trafficKnown = false
			}
			tx += int64(nodeMetric(n, "tx_bytes"))
			rx += int64(nodeMetric(n, "rx_bytes"))
			if q := nodeMetric(n, "quota_gb"); q > 0 {
				quota += q
			}
		}
	}
	if globalNodeV2 != nil && globalNodeV2.hub != nil {
		hub := globalNodeV2.hub
		hub.mu.Lock()
		for _, rec := range hub.nodes {
			if rec.Role != "iran" {
				continue
			}
			count++
			if rec.Telemetry != nil {
				if v := metricFloat(rec.Telemetry["tx_bytes"]); v > 0 {
					tx += int64(v)
				}
				if v := metricFloat(rec.Telemetry["rx_bytes"]); v > 0 {
					rx += int64(v)
				}
				if iface == "" {
					if s, ok := rec.Telemetry["iface"].(string); ok && s != "" {
						iface = s
					}
				}
			}
			if rec.QuotaGB > 0 {
				quota += float64(rec.QuotaGB)
			}
		}
		hub.mu.Unlock()
	}
	if count == 0 {
		iface = ""
	}
	return map[string]interface{}{
		"servers":        count,
		"tx_total":       tx,
		"rx_total":       rx,
		"quota_total_gb": quota,
		"iface":          iface,
		"traffic_known":  trafficKnown,
	}
}

func metricFloat(v interface{}) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case string:
		var f float64
		fmt.Sscanf(x, "%f", &f)
		return f
	}
	return 0
}

func panelConfGetI(key string, def int) int {
	v := panelConfGet(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func dnsMatchesLocal(domain string) bool {
	ips, err := net.LookupIP(domain)
	if err != nil || len(ips) == 0 {
		return false
	}
	ipv4, ipv6 := detectLocalIPs()
	for _, ip := range ips {
		if ip.String() == ipv4 || ip.String() == ipv6 {
			return true
		}
	}
	return false
}

func stopHTTPSListenerLocked() {
	if httpsServer != nil {
		_ = httpsServer.Close()
		httpsServer = nil
	}
}

// startHTTPSListener serves the panel mux over TLS on :443 with a Let's
// Encrypt certificate managed by autocert (cached under sbDir/https/acme).
// Never blocks HTTP; bind/cert errors are logged and the panel stays on HTTP.
func startHTTPSListener(domain string) error {
	httpsMu.Lock()
	defer httpsMu.Unlock()
	stopHTTPSListenerLocked()
	m := autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Cache:  autocert.DirCache(filepath.Join(sbDir(), "https", "acme")),
		HostPolicy: func(_ context.Context, host string) error {
			if strings.EqualFold(host, domain) {
				return nil
			}
			return http.ErrAbortHandler
		},
	}
	srv := &http.Server{
		Addr:      ":443",
		TLSConfig: &tls.Config{GetCertificate: m.GetCertificate},
		Handler:   panelHTTPMux,
	}
	go func() {
		if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			fmt.Printf("jooony-panel HTTPS listener: %v\n", err)
		}
	}()
	httpsServer = srv
	return nil
}

func stopHTTPSListener() {
	httpsMu.Lock()
	defer httpsMu.Unlock()
	stopHTTPSListenerLocked()
}

// GET /api/settings — consolidated settings panel data.
func apiSettingsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !requireAuth(w, r) {
		return
	}
	httpsMu.Lock()
	enabled := httpsServer != nil
	domain := panelConfGet("HTTPS_DOMAIN")
	httpsMu.Unlock()
	writeJSON(w, map[string]interface{}{
		"https": map[string]interface{}{
			"enabled": enabled,
			"domain":  domain,
		},
		"netThreshold": panelConfGetI("NET_UPLOAD_THRESHOLD", 90),
		"ssl":          sslInfo(),
		"panel": map[string]interface{}{
			"port":         getPanelPort(),
			"password_set": config.Password != "",
		},
	})
}

// POST /api/settings/https — enable/disable optional Let's Encrypt HTTPS.
// Safe failure: a Persian error is returned and HTTP keeps working.
func apiSettingsHTTPSHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !requireAuth(w, r) {
		return
	}
	var p struct {
		Enable bool   `json:"enable"`
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "درخواست نامعتبر است"})
		return
	}
	if p.Enable {
		domain := strings.ToLower(strings.TrimSpace(p.Domain))
		if domain == "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "نام دامنه الزامی است"})
			return
		}
		if !httpsDomainValid(domain) {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "نام دامنه نامعتبر است"})
			return
		}
		if !dnsMatchesLocal(domain) {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "دامنه به آی‌پی این سرور اشاره نمی‌کند (DNS)"})
			return
		}
		if err := startHTTPSListener(domain); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "فعال‌سازی HTTPS شکست خورد: " + err.Error()})
			return
		}
		lines, _ := panelConfLines()
		lines = panelConfSet(lines, "HTTPS_ENABLED", "true")
		lines = panelConfSet(lines, "HTTPS_DOMAIN", domain)
		_ = writePanelConf(lines)
		writeJSON(w, map[string]interface{}{"ok": true, "domain": domain})
		return
	}
	stopHTTPSListener()
	lines, _ := panelConfLines()
	lines = panelConfSet(lines, "HTTPS_ENABLED", "false")
	lines = panelConfSet(lines, "HTTPS_DOMAIN", "")
	_ = writePanelConf(lines)
	writeJSON(w, map[string]interface{}{"ok": true})
}

func httpsDomainValid(domain string) bool {
	if domain == "" || strings.ContainsAny(domain, " /\\") {
		return false
	}
	if net.ParseIP(domain) != nil {
		return true
	}
	for i, c := range domain {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
		if (c == '-' || c == '.') && (i == 0 || i == len(domain)-1) {
			return false
		}
	}
	return strings.Contains(domain, ".")
}

// POST /api/settings/net-threshold — asymmetric upload warning threshold (0-100).
func apiSettingsNetThresholdHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !requireAuth(w, r) {
		return
	}
	var p struct {
		Threshold int `json:"threshold"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "درخواست نامعتبر است"})
		return
	}
	if p.Threshold < 0 {
		p.Threshold = 0
	}
	if p.Threshold > 100 {
		p.Threshold = 100
	}
	lines, _ := panelConfLines()
	lines = panelConfSet(lines, "NET_UPLOAD_THRESHOLD", strconv.Itoa(p.Threshold))
	_ = writePanelConf(lines)
	writeJSON(w, map[string]interface{}{"ok": true, "threshold": p.Threshold})
}

// POST /api/net/stats — live counters for the primary interface (mother).
func apiNetStatsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !requireAuth(w, r) {
		return
	}
	writeJSON(w, netStats())
}

// POST /api/net/stats/reset — reset accumulated TX/RX totals to zero (monthly reset).
func apiNetStatsResetHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !requireAuth(w, r) {
		return
	}
	netStatsMu.Lock()
	defer netStatsMu.Unlock()
	// Also tell every online Node v2 Iran node to reset its own counters so
	// the aggregated quota is clean across Mother + all iran nodes.
	resetTrafficNodeV2()
	// Re-seed the in-memory baseline to the current counters so the UI does not
	// show a huge jump after reset, then zero the totals (and persist).
	if iface, rx, tx := netIfaceCounters(); iface != "" {
		netLastRx, netLastTx, netLastTs = rx, tx, time.Now().Unix()
	}
	netTotalRx, netTotalTx = 0, 0
	lines, _ := panelConfLines()
	lines = panelConfSet(lines, "NET_RX_TOTAL", "0")
	lines = panelConfSet(lines, "NET_TX_TOTAL", "0")
	lines = panelConfSet(lines, "NET_RX_LAST", "0")
	lines = panelConfSet(lines, "NET_TX_LAST", "0")
	lines = panelConfSet(lines, "NET_RX_TIME", "0")
	lines = panelConfSet(lines, "NET_TX_TIME", "0")
	_ = writePanelConf(lines)
	writeJSON(w, map[string]interface{}{"ok": true})
}

func resetTrafficNodeV2() {
	if globalNodeV2 == nil || globalNodeV2.hub == nil {
		return
	}
	globalNodeV2.hub.mu.Lock()
	ids := []string{}
	for id, rec := range globalNodeV2.hub.nodes {
		if rec.Role == "iran" {
			ids = append(ids, id)
		}
	}
	globalNodeV2.hub.mu.Unlock()
	for _, id := range ids {
		if srv, err := resolveServerRef(id); err == nil && srv.Kind == "v2" && srv.Online {
			// best-effort; timeout via sendRPC default; ignore failure
			globalNodeV2.hub.Send(id, "reset_traffic", nil)
		}
	}
}

// POST /api/role {role:"iran"|"foreign"} — manual override, persisted to panel.conf
func apiRoleHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Role string `json:"role"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Role != "iran" && body.Role != "foreign" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "role must be 'iran' or 'foreign'"})
		return
	}
	if err := writeRoleOverride(body.Role); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "role": body.Role})
}

// POST /api/settings/password — verify current password, save new one to panel.conf
// Body: {current_password, new_password}
func apiSettingsPasswordHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if strings.TrimSpace(body.Current) == "" || strings.TrimSpace(body.New) == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "current and new password required"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(body.Current), []byte(config.Password)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "current password is wrong"})
		return
	}
	if len([]rune(body.New)) < 6 {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "new password must be at least 6 characters"})
		return
	}
	lines, err := panelConfLines()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	lines = panelConfSetPassword(lines, strings.TrimSpace(body.New))
	if err := writePanelConf(lines); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	// Keep the running panel in sync so the new password works immediately,
	// and invalidate every pre-existing session (old passwords must not keep
	// logged-in sessions alive).
	config.Password = strings.TrimSpace(body.New)
	sessMu.Lock()
	for k := range sessions {
		delete(sessions, k)
	}
	sessMu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true})
}

// POST /api/settings/port — validate 1024-65535, persist PANEL_PORT to panel.conf.
// Takes effect on panel restart; client should show a restart notice.
// Body: {port}
func apiSettingsPortHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Port string `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	p, err := strconv.Atoi(strings.TrimSpace(body.Port))
	if err != nil || p < 1024 || p > 65535 {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "port must be between 1024 and 65535"})
		return
	}
	lines, err := panelConfLines()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	lines = panelConfSet(lines, "PANEL_PORT", strconv.Itoa(p))
	if err := writePanelConf(lines); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "restart": true, "port": strconv.Itoa(p)})
}

// GET /api/session — lightweight auth probe that always answers 200 so the
// login screen never produces a failed (401) request in the browser console.
func apiSessionHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{"ok": true, "authed": validSession(r)})
}

// GET /api/update/check — auth-gated. Reads ONLY the GitHub releases/latest
// endpoint (no mirror manifest) and reports has_update only when the release
// tag is strictly newer than panelVersion (never offers a downgrade).
func apiUpdateCheckHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	out := map[string]interface{}{
		"ok":              false,
		"current_version": panelVersion,
	}
	client := &http.Client{Timeout: 8 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+githubRepo+"/releases/latest", nil)
	if err != nil {
		out["error"] = "GitHub update check failed"
		writeJSON(w, out)
		return
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "jooony-panel/"+panelVersion)
	resp, err := client.Do(req)
	if err != nil {
		out["error"] = "GitHub update check failed"
		out["mirror_down"] = true
		writeJSON(w, out)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		out["error"] = "GitHub update check failed (HTTP " + strconv.Itoa(resp.StatusCode) + ")"
		writeJSON(w, out)
		return
	}
	var rel struct {
		TagName string `json:"tag_name"`
		Body    string `json:"body"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err := json.Unmarshal(body, &rel); err != nil {
		out["error"] = "GitHub update check failed: bad response"
		writeJSON(w, out)
		return
	}
	latest := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	if latest == "" {
		out["error"] = "GitHub update check failed: empty tag"
		writeJSON(w, out)
		return
	}
	// Reject stale pre-1.0.0 history tags (3.0.x/2.x) that are numerically
	// higher than the current 1.x line but are not a real update path.
	if !validUpdateTag(latest) {
		out["error"] = "latest GitHub release tag is not a valid update target: " + latest
		writeJSON(w, out)
		return
	}
	writeJSON(w, map[string]interface{}{
		"ok":              true,
		"current_version": panelVersion,
		"latest_version":  latest,
		"has_update":      isNewerVersion(latest, panelVersion),
		"changelog":       rel.Body,
		"url":             githubPanelBinaryURL(),
		"source":          "github",
	})
}

// validUpdateTag accepts any vN.x.y (N >= 1): v1, v2, v3, v5+ releases are all
// valid update targets forever. Only stale pre-1.0.0 history tags (v0.x) are
// rejected.
func validUpdateTag(tag string) bool {
	m, _, _, ok := parseVer(tag)
	return ok && m >= 1
}

// parseVer parses "1.2.3" / "v1.2.3-beta.1" into numeric parts (pre-release
// suffix ignored; GitHub /releases/latest never returns a prerelease).
func parseVer(s string) (maj, min, pat int, ok bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	a, e1 := strconv.Atoi(parts[0])
	b, e2 := strconv.Atoi(parts[1])
	c, e3 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return 0, 0, 0, false
	}
	return a, b, c, true
}

// isNewerVersion reports whether latest is strictly newer than current.
func isNewerVersion(latest, current string) bool {
	lmaj, lmin, lpat, lok := parseVer(latest)
	cmaj, cmin, cpat, cok := parseVer(current)
	if !lok || !cok {
		return false
	}
	if lmaj != cmaj {
		return lmaj > cmaj
	}
	if lmin != cmin {
		return lmin > cmin
	}
	return lpat > cpat
}

// POST /api/update/apply — auth-gated. Downloads the panel binary from the
// given URL (default: GitHub release asset), verifies it is
// a valid non-empty ELF, replaces the running binary atomically
// (jooony-panel.new -> chmod +x -> mv), responds {ok:true, restarting:true},
// then restarts via systemd jooony-panel.service.
func apiUpdateApplyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		URL string `json:"url"`
		// SourceURL: optional mother-panel URL, e.g.
		// http://<mother>:<port>/download/jooony-panel-linux-<arch>. Lets a node
		// update straight from the mother server while GitHub/mirror are filtered.
		SourceURL string `json:"source_url"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	// Candidate order: explicit url -> mother source_url -> GitHub release asset.
	var cands []string
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		for _, c := range cands {
			if c == u {
				return
			}
		}
		cands = append(cands, u)
	}
	add(body.URL)
	add(body.SourceURL)
	add(githubPanelBinaryURL())
	client := &http.Client{Timeout: 60 * time.Second}
	var resp *http.Response
	lastErr := "no download url"
	for _, u := range cands {
		r2, err := client.Get(u)
		if err != nil {
			lastErr = u + ": " + err.Error()
			continue
		}
		if r2.StatusCode != http.StatusOK {
			lastErr = u + ": HTTP " + strconv.Itoa(r2.StatusCode)
			r2.Body.Close()
			continue
		}
		resp = r2
		break
	}
	if resp == nil {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "download failed: " + lastErr})
		return
	}
	defer resp.Body.Close()
	exe, err := os.Executable()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "cannot locate running binary: " + err.Error()})
		return
	}
	dir := filepath.Dir(exe)
	newPath := filepath.Join(dir, "jooony-panel.new")
	_ = os.Remove(newPath)
	f, err := os.OpenFile(newPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "cannot stage update: " + err.Error()})
		return
	}
	n, err := io.Copy(f, resp.Body)
	f.Close()
	if err != nil {
		_ = os.Remove(newPath)
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "download failed: " + err.Error()})
		return
	}
	if n == 0 {
		_ = os.Remove(newPath)
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "empty binary"})
		return
	}
	head := make([]byte, 4)
	f2, err := os.Open(newPath)
	if err != nil {
		_ = os.Remove(newPath)
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "cannot reopen staged binary"})
		return
	}
	if _, err := io.ReadFull(f2, head); err != nil {
		f2.Close()
		_ = os.Remove(newPath)
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "staged binary unreadable"})
		return
	}
	f2.Close()
	if string(head) != "\x7fELF" {
		_ = os.Remove(newPath)
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "staged file is not an ELF binary"})
		return
	}
	if err := os.Chmod(newPath, 0755); err != nil {
		_ = os.Remove(newPath)
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "chmod failed: " + err.Error()})
		return
	}
	if old, e := os.ReadFile(exe); e == nil {
		_ = os.WriteFile(exe+".bak", old, 0755)
	}
	if err := os.Rename(newPath, exe); err != nil {
		_ = os.Remove(newPath)
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "atomic replace failed: " + err.Error()})
		return
	}
	// Respond first, then restart via systemd so the new binary takes over.
	writeJSON(w, map[string]interface{}{"ok": true, "restarting": true})
	go func() {
		time.Sleep(250 * time.Millisecond)
		exec.Command("systemctl", "restart", "jooony-panel.service").CombinedOutput()
		os.Exit(0)
	}()
}

func githubPanelBinaryURL() string {
	return "https://github.com/" + githubRepo + "/releases/latest/download/jooony-panel-linux-" + runtime.GOARCH
}

// POST /api/service/action {unit, action} — start|stop|restart, allowlisted units only
func apiServiceActionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		Unit   string `json:"unit"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if body.Unit == "" || body.Action == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "unit and action required"})
		return
	}
	if !isAllowedUnit(body.Unit) {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "unit not allowed"})
		return
	}
	switch body.Action {
	case "start", "stop", "restart":
	default:
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "action must be start, stop or restart"})
		return
	}
	out, err := exec.Command("systemctl", body.Action, body.Unit).CombinedOutput()
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": strings.TrimSpace(string(out))})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "unit": body.Unit, "action": body.Action})
}

func redactLog(s string) string {
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)--token\s+\S+`),
		regexp.MustCompile(`(?i)token=[^\s&]+`),
		regexp.MustCompile(`(?i)secret=[^\s&]+`),
		regexp.MustCompile(`(?i)password=[^\s&]+`),
		regexp.MustCompile(`(?i)Authorization:\s*Bearer\s+\S+`),
		regexp.MustCompile(`ssh-(?:rsa|ed25519)\s+[A-Za-z0-9+/=]+`),
	} {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	return s
}

// GET /api/logs?unit=..&lines=.. — journalctl for allowlisted units
func apiLogsHandler(w http.ResponseWriter, r *http.Request) {
	if !requireAuth(w, r) {
		return
	}
	unit := r.URL.Query().Get("unit")
	if unit == "" {
		unit = "sb-tunnel.service"
	}
	if !isAllowedUnit(unit) {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "unit not allowed"})
		return
	}
	lines := 80
	if n := r.URL.Query().Get("lines"); n != "" {
		if v, err := strconv.Atoi(n); err == nil {
			if v < 1 {
				v = 1
			}
			if v > 500 {
				v = 500
			}
			lines = v
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager")
	out, err := cmd.Output()
	text := strings.TrimSpace(string(out))
	if len(text) > 1<<20 {
		text = text[:1<<20] + "\n... (truncated)"
	}
	if err != nil {
		if text == "" {
			text = redactLog(err.Error())
		}
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "unit": unit, "lines": lines, "error": redactLog(err.Error()), "log": redactLog(text)})
		return
	}
	if strings.TrimSpace(text) == "" {
		text = "no log output for " + unit
	}
	writeJSON(w, map[string]interface{}{"ok": true, "unit": unit, "lines": lines, "log": redactLog(text)})
}

// POST /api/benchmark {target} — safe non-destructive probes, ranked recommendations
func apiBenchmarkHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	target := strings.TrimSpace(body.Target)
	if target == "" {
		if peer := getStateConf()["PEER"]; peer != "" {
			target = peer
		}
	}
	if target == "" || net.ParseIP(target) == nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "target must be a valid IP (or set PEER in state.conf)"})
		return
	}

	// Multi-probe RTT: 4 pings, avg + jitter + loss
	rttStats := runPing4(target)

	// TCP reachability
	tcp := map[string]bool{}
	for _, port := range []int{443, 8443, 587} {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", target, port), 2*time.Second)
		if err == nil {
			tcp[fmt.Sprintf("%d", port)] = true
			_ = conn.Close()
		} else {
			tcp[fmt.Sprintf("%d", port)] = false
		}
	}

	// UDP 53 check (best-effort)
	udp53 := false
	if conn, err := net.Dial("udp", target+":53"); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		probe := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00}
		if _, werr := conn.Write(probe); werr == nil {
			buf := make([]byte, 512)
			if _, rerr := conn.Read(buf); rerr == nil {
				udp53 = true
			}
		}
		_ = conn.Close()
	}

	// IPv6 variant when target is IPv6
	isV6 := net.ParseIP(target).To4() == nil
	var ipv6Result map[string]interface{}
	if isV6 {
		ipv6Result = map[string]interface{}{
			"rtt_stats": rttStats,
			"tcp":       tcp,
			"udp53":     udp53,
		}
	}

	role := getRoleInfo()
	writeJSON(w, map[string]interface{}{
		"ok":          true,
		"target":      target,
		"ipv6":        isV6,
		"role":        role,
		"rtt_stats":   rttStats,
		"tcp":         tcp,
		"udp53":       udp53,
		"ipv6_result": ipv6Result,
		"recommend":   buildRecommendations(rttStats, tcp, udp53),
	})
}

type rttStats struct {
	Count   int     `json:"count"`
	Avail   int     `json:"avail"`
	Avg     float64 `json:"avg_ms"`
	Min     float64 `json:"min_ms"`
	Max     float64 `json:"max_ms"`
	Jitter  float64 `json:"jitter_ms"`
	LossPct float64 `json:"loss_pct"`
	OK      bool    `json:"ok"`
}

// runPing4 fires 4 ICMP probes; returns avg, min, max, jitter, loss.
func runPing4(target string) rttStats {
	out, _ := exec.Command("ping", "-c", "4", "-W", "1", "-n", target).CombinedOutput()
	return parsePingOutput(string(out), 4)
}

func buildRecommendations(rs rttStats, tcp map[string]bool, udp53 bool) []map[string]interface{} {
	t443, t8443, t587 := tcp["443"], tcp["8443"], tcp["587"]
	anyTCP443 := t443 || t8443
	recs := []struct {
		name   string
		good   bool
		reason string
	}{
		{"Reality", anyTCP443, "TLS/SNI camouflage — TCP 443" + portNote(t443)},
		{"Hysteria2", anyTCP443, "QUIC/UDP fast tunnel — runs on its own configured UDP port (often 443/8443); closed ports may simply have no listener yet, not necessarily filtered"},
		{"SNI-Spoofing-Go", anyTCP443, "Anti-DPI SNI spoof — TCP 443" + portNote(t443)},
		{"SMTP", t587, "SMTP framing — TCP 587" + portNote(t587)},
		{"DNS", udp53, "UDP 53 DNS tunnel — probe " + probeNote(udp53)},
	}
	avgRtt := rs.Avg
	out := []map[string]interface{}{}
	for _, rc := range recs {
		out = append(out, map[string]interface{}{
			"name":   rc.name,
			"good":   rc.good,
			"rtt_ms": avgRtt,
			"reason": rc.reason,
		})
	}
	for i := 1; i < len(out); i++ {
		j := i
		for j > 0 && recLess(out[j], out[j-1]) {
			out[j], out[j-1] = out[j-1], out[j]
			j--
		}
	}
	return out
}

func recLess(a, b map[string]interface{}) bool {
	ag, _ := a["good"].(bool)
	bg, _ := b["good"].(bool)
	if ag != bg {
		return ag
	}
	ar, _ := a["rtt_ms"].(float64)
	br, _ := b["rtt_ms"].(float64)
	if ar != br {
		return ar < br
	}
	an, _ := a["name"].(string)
	bn, _ := b["name"].(string)
	return an < bn
}

func portNote(open bool) string {
	if open {
		return " reachable ✓"
	}
	return " closed"
}

func probeNote(answered bool) string {
	if answered {
		return "answered ✓"
	}
	return "no response"
}

// GET /api/backup — tar.gz of state.conf + config.json (if present)
func apiBackupHandler(w http.ResponseWriter, r *http.Request) {
	if !requireAuth(w, r) {
		return
	}
	dir := sbDir()
	files := []string{}
	if _, err := os.Stat(dir + "/state.conf"); err == nil {
		files = append(files, "state.conf")
	}
	if _, err := os.Stat(dir + "/config.json"); err == nil {
		files = append(files, "config.json")
	}
	if len(files) == 0 {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "nothing to back up"})
		return
	}
	cmd2 := exec.Command("tar", append([]string{"czf", "-", "-C", dir}, files...)...)
	out, err := cmd2.Output()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", "attachment; filename=\"sb-tunnel-backup.tar.gz\"")
	_, _ = w.Write(out)
}

// --- Tunnel mode & validation ---

var validModes = map[string]bool{
	"reality":   true,
	"hysteria2": true,
	"anytls":    true,
	"sni-spoof": true,
	"backpack":  true,
}

var sniRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

func validSNI(s string) bool {
	if s == "" {
		return false
	}
	return sniRe.MatchString(s)
}

// validHostAllowlist: SNI must match hostname regex; zero shell interpolation
func isLiveServer() bool {
	// sbDir() == default /opt/sb-tunnel means live; SB_DIR override = dry-run
	return sbDir() == "/opt/sb-tunnel"
}

// sbBinaryPath returns the sing-box binary path for the current SB_DIR
func sbBinaryPath() string {
	for _, p := range []string{sbDir() + "/bin/sing-box", sbDir() + "/sing-box"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return sbDir() + "/sing-box"
}

// --- Rollback state (45s auto-rollback) ---

type rollbackState struct {
	mu           sync.Mutex
	pending      bool
	timer        *time.Timer
	stateBackup  []byte
	configBackup []byte
}

var rollback rollbackState

func snapshotFiles() {
	rollback.mu.Lock()
	defer rollback.mu.Unlock()
	rollback.stateBackup, _ = os.ReadFile(sbDir() + "/state.conf")
	rollback.configBackup, _ = os.ReadFile(sbDir() + "/config.json")
}

func rollbackRestore() {
	rollback.mu.Lock()
	defer rollback.mu.Unlock()
	dir := sbDir()
	if len(rollback.stateBackup) > 0 {
		_ = os.WriteFile(dir+"/state.conf", rollback.stateBackup, 0644)
	} else {
		_ = os.Remove(dir + "/state.conf")
	}
	if len(rollback.configBackup) > 0 {
		_ = os.WriteFile(dir+"/config.json", rollback.configBackup, 0644)
	} else {
		_ = os.Remove(dir + "/config.json")
	}
	rollback.pending = false
	// On live server: restart the units for the restored MODE (legacy unit
	// only — a failed isolated tunnel apply must not touch legacy tunnels).
	if isLiveServer() && curTun == nil {
		_ = restartForMode(getStateConf()["MODE"])
	}
}

// writeStateConfEntry: upsert a KEY=VALUE line in state.conf
func writeStateConfEntry(key, val string) error {
	path := sbDir() + "/state.conf"
	if curTun != nil {
		_ = os.MkdirAll(tunnelDir(curTun.id), 0700)
		path = tunnelDir(curTun.id) + "/state.conf"
	}
	var lines []string
	if b, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, key+"=") {
				continue
			}
			lines = append(lines, line)
		}
	}
	lines = append(lines, key+"="+val)
	out := strings.Join(lines, "\n") + "\n"
	return os.WriteFile(path, []byte(out), 0644)
}

// writeConfigJSON replaces config.json fully with the given bytes
func writeConfigJSON(data []byte) error {
	p := sbDir() + "/config.json"
	if curTun != nil {
		_ = os.MkdirAll(tunnelDir(curTun.id), 0700)
		p = tunnelDir(curTun.id) + "/config.json"
	}
	return os.WriteFile(p, data, 0644)
}

func readConfigJSON() map[string]interface{} {
	res := map[string]interface{}{}
	b, err := os.ReadFile(sbDir() + "/config.json")
	if err != nil {
		return res
	}
	_ = json.Unmarshal(b, &res)
	return res
}

// genRandomHex generates n random hex chars using crypto/rand
func genRandomHex(n int) string {
	b := make([]byte, n/2)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// genUUID generates a v4 UUID using crypto/rand
func genUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// genRealityKeypair runs sing-box to generate a real reality keypair.
// Falls back to random hex if binary not available (dry-run / test).
func genRealityKeypair() (priv, pub string) {
	bin := sbBinaryPath()
	if _, err := os.Stat(bin); err == nil {
		out, err := exec.Command(bin, "generate", "reality-keypair").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if strings.HasPrefix(fields[0], "PrivateKey") || fields[0] == "PrivateKey" {
						priv = fields[1]
					}
					if strings.HasPrefix(fields[0], "PublicKey") || fields[0] == "PublicKey" {
						pub = fields[1]
					}
				}
			}
			if priv != "" && pub != "" {
				return
			}
		}
	}
	// Fallback: random 32-byte hex (valid reality key format is x25519, but for dry-run
	// this is acceptable; live server will use the binary above)
	// ponytail: dry-run fallback — upgrade: require sing-box binary for live use
	priv = genRandomHex(64)
	pub = genRandomHex(64)
	return
}

// buildConnectCode generates the real base64-encoded connect code matching jooony.sh format.
// For SB2 (reality/hy2): SB2:base64("SB2|IP|PORT|UUID|SNI_FIRST|SNI_LIST|PUB|SID|HYPASS|OBFS")
// For SB3R (backpack):  SB3R:base64("SB3R|PEER|PORT|BP_TRANSPORT|BP_TOKEN|BP_SNI|PORTS|BP_UDP")
// For WS:               WS:base64("WS|IP|PEER|PORT|UUID|PATH|HOST|PORTS")
func buildConnectCode(mode, ip, peer, port, uuid, priv, pub, sid, sni, sniList, hypass, obfs,
	bpToken, bpTransport, bpSni, ports, bpUdp, wsPath, wsHost string) string {

	switch mode {
	case "reality", "hysteria2", "anytls", "sni-spoof", "hy2", "sgo":
		// jooony.sh line 1337:
		// code="SB2:$(b64_code "SB2|$ip|$PORT|$UUID|${SNI_LIST%%,*}|$SNI_LIST|$PUB|$SID|$HYPASS|$OBFS")"
		// Honor the explicit sni argument so SB2 SNI_FIRST matches the panel /
		// server config. Fall back to the first entry of sniList only when empty.
		sniFirst := strings.TrimSpace(sni)
		if sniFirst == "" {
			sniFirst = sniList
		}
		if i := strings.IndexByte(sniFirst, ','); i >= 0 {
			sniFirst = strings.TrimSpace(sniFirst[:i])
		}
		raw := "SB2|" + ip + "|" + port + "|" + uuid + "|" + sniFirst + "|" + sniList + "|" + pub + "|" + sid + "|" + hypass + "|" + obfs
		return "SB2:" + base64.StdEncoding.EncodeToString([]byte(raw))
	case "backpack":
		// jooony.sh line 1356:
		// rc="SB3R:$(b64_code "SB3R|$PEER|$PORT|$BP_TRANSPORT|$BP_TOKEN|${BP_SNI:-}|$PORTS|$BP_UDP")"
		transport := bpTransport
		if transport == "" {
			transport = "tcpmux"
		}
		raw := "SB3R|" + peer + "|" + port + "|" + transport + "|" + bpToken + "|" + bpSni + "|" + ports + "|" + bpUdp
		return "SB3R:" + base64.StdEncoding.EncodeToString([]byte(raw))
	case "ws", "httpupgrade":
		raw := "WS|" + ip + "|" + peer + "|" + port + "|" + uuid + "|" + wsPath + "|" + wsHost + "|" + ports
		return "WS:" + base64.StdEncoding.EncodeToString([]byte(raw))
	}
	return ""
}

// buildForeignConfig generates the real sing-box config.json for a foreign (exit) server
// in reality or hysteria2 mode, matching jooony.sh gen_foreign_config().
// Port fields are JSON integers (uint16), NOT strings.
func buildForeignConfig(mode, port, uuid, priv, pub, sid, sniList, hypass, obfs string) ([]byte, error) {
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: must be 1-65535", port)
	}
	// Only emit the inbound the selected engine actually uses: a reality vless
	// inbound and a hysteria2 inbound on the same port collide at bind time
	// (sing-box exits loop "address already in use").
	// Filter empty entries; if filtering empties the whole list, return a
	// clear error instead of silently producing a config with zero inbounds.
	filtered := []string{}
	for _, s := range strings.Split(sniList, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		filtered = append(filtered, s)
	}
	if sniList != "" && len(filtered) == 0 {
		return nil, fmt.Errorf("sniList filtered to zero inbounds")
	}
	var inbounds []map[string]interface{}
	if mode != "hysteria2" && len(filtered) > 0 {
		for i, sni := range filtered {
			sni = strings.TrimSpace(sni)
			if sni == "" {
				continue
			}
			lp := portNum
			if i > 0 {
				lp = portNum + i
			}
			inbounds = append(inbounds, map[string]interface{}{
				"type":        "vless",
				"tag":         "reality-" + strconv.Itoa(i),
				"listen":      "::",
				"listen_port": lp,
				"users":       []map[string]interface{}{{"name": "sb", "uuid": uuid}},
				"tls": map[string]interface{}{
					"enabled":     true,
					"server_name": sni,
					"reality": map[string]interface{}{
						"enabled":     true,
						"handshake":   map[string]interface{}{"server": sni, "server_port": 443},
						"private_key": priv,
						"short_id":    []string{sid},
					},
				},
				"multiplex": map[string]interface{}{"enabled": true, "padding": true},
			})
		}
	}
	// Hysteria2 inbound — listen_port is integer (hysteria2 mode only)
	if mode == "hysteria2" {
		inbounds = append(inbounds, map[string]interface{}{
			"type":        "hysteria2",
			"tag":         "hy2-in",
			"listen":      "::",
			"listen_port": portNum,
			"users":       []map[string]interface{}{{"name": "sb", "password": hypass}},
			"obfs":        map[string]interface{}{"type": "salamander", "password": obfs},
			"tls": map[string]interface{}{
				"enabled":          true,
				"alpn":             []string{"h3"},
				"certificate_path": sbDir() + "/cert.pem",
				"key_path":         sbDir() + "/key.pem",
			},
		})
	}

	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": "warn", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": []map[string]interface{}{{"type": "direct", "tag": "direct"}},
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return b, err
}

// buildIranConfig generates the real sing-box config.json for an Iran (entry) server
// in reality or hysteria2 mode, matching jooony.sh gen_iran_config().
// Port fields are JSON integers (uint16), NOT strings.
// fwdUdp adds a UDP direct inbound on port+1 for each forwarded port.
func buildIranConfig(mode, peer, port, uuid, pub, sid, sni, sniList, hypass, obfs, ports, helperPort string, fwdUdp bool) ([]byte, error) {
	// Validate main port as int
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: must be 1-65535", port)
	}
	// Reality Exit binds one inbound per SNI at port+index; dial the exact
	// port that corresponds to the selected SNI instead of always base+0.
	if mode == "reality" {
		dp := sniPort(port, sniList, sni)
		n, derr := strconv.Atoi(dp)
		if derr != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid reality SNI port %q: must be 1-65535", dp)
		}
		portNum = n
	}
	if strings.TrimSpace(ports) != "" {
		var verr error
		ports, verr = validateFwdPortsForMode(mode, ports)
		if verr != nil {
			return nil, verr
		}
	}
	// Reality / sni-spoof need a non-empty server_name or sing-box exits with
	// an error before the outbound is even built (empty server_name crash).
	if (mode == "reality" || mode == "sni-spoof") && strings.TrimSpace(sni) == "" {
		return nil, fmt.Errorf("sni/spoof: server_name must not be empty for mode %q", mode)
	}
	inbounds, err := buildForwardInbounds(ports, fwdUdp)
	if err != nil {
		return nil, err
	}

	var outbounds []map[string]interface{}
	switch mode {
	case "hysteria2":
		outbounds = []map[string]interface{}{{
			"type":        "hysteria2",
			"tag":         "tunnel",
			"server":      peer,
			"server_port": portNum,
			"password":    hypass,
			"obfs":        map[string]interface{}{"type": "salamander", "password": obfs},
			"tls": map[string]interface{}{
				"enabled": true, "server_name": sni, "alpn": []string{"h3"}, "insecure": true,
			},
		}}
	case "sni-spoof":
		hp, herr := strconv.Atoi(helperPort)
		if herr != nil || hp < 1 || hp > 65535 {
			return nil, fmt.Errorf("invalid local helper port %q", helperPort)
		}
		outbounds = []map[string]interface{}{{
			"type":          "vless",
			"tag":           "tunnel",
			"server":        "127.0.0.1",
			"server_port":   hp,
			"uuid":          uuid,
			"tcp_fast_open": true,
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": sni,
				"utls":        map[string]interface{}{"enabled": true, "fingerprint": "chrome"},
				"reality":     map[string]interface{}{"enabled": true, "public_key": pub, "short_id": sid},
			},
			"multiplex": map[string]interface{}{"enabled": true, "protocol": "smux", "max_connections": 4, "padding": true},
		}}
	default: // reality
		outbounds = []map[string]interface{}{{
			"type":          "vless",
			"tag":           "tunnel",
			"server":        peer,
			"server_port":   portNum,
			"uuid":          uuid,
			"tcp_fast_open": true,
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": sni,
				"utls":        map[string]interface{}{"enabled": true, "fingerprint": "chrome"},
				"reality":     map[string]interface{}{"enabled": true, "public_key": pub, "short_id": sid},
			},
			"multiplex": map[string]interface{}{"enabled": true, "protocol": "smux", "max_connections": 4, "padding": true},
		}}
	}

	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"level": "warn", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return b, err
}

// validateConfig runs sing-box check on the config file; returns nil if valid
func validateConfig() error {
	bin := sbBinaryPath()
	// Read config bytes so we can validate before overwriting
	data, err := os.ReadFile(sbDir() + "/config.json")
	if err != nil {
		// No config yet — nothing to validate
		return nil
	}
	return validateConfigBytes(bin, data)
}

// validateConfigBytes writes bytes to a temp file and runs sing-box check on it.
// Returns nil if valid or if sing-box binary not available.
func validateConfigBytes(bin string, data []byte) error {
	if _, err := os.Stat(bin); err != nil {
		// No sing-box binary — skip validation (dry-run mode)
		return nil
	}
	tmp, err := os.CreateTemp("", "sb-check-*.json")
	if err != nil {
		return fmt.Errorf("cannot create temp config: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("cannot write temp config: %w", err)
	}
	tmp.Close()
	out, err := exec.Command(bin, "check", "-c", tmp.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sing-box check failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// parseSB2Code safely decodes an "SB2:..." connect code into its fields.
// SB2|IP|PORT|UUID|SNI_FIRST|SNI_LIST|PUB|SID|HYPASS|OBFS — zero shell use.
func parseSB2Code(code string) (map[string]string, error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, "SB2:") {
		return nil, fmt.Errorf("connect code must start with SB2:")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(code, "SB2:"))
	if err != nil {
		return nil, fmt.Errorf("connect code is not valid base64")
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) != 10 {
		return nil, fmt.Errorf("connect code must have 10 fields, got %d", len(fields))
	}
	if fields[0] != "SB2" {
		return nil, fmt.Errorf("connect code magic must be SB2")
	}
	f := map[string]string{}
	f["IP"] = fields[1]
	f["PORT"] = fields[2]
	f["UUID"] = fields[3]
	f["SNI_FIRST"] = fields[4]
	f["SNI_LIST"] = fields[5]
	f["PUB"] = fields[6]
	f["SID"] = fields[7]
	f["HYPASS"] = fields[8]
	f["OBFS"] = fields[9]
	// validate the critical fields
	if net.ParseIP(f["IP"]) == nil {
		return nil, fmt.Errorf("connect code IP %q is not a valid IP", f["IP"])
	}
	p, err := strconv.Atoi(f["PORT"])
	if err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("connect code port %q must be 1-65535", f["PORT"])
	}
	if uuidRe, _ := regexp.Compile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`); uuidRe != nil && f["UUID"] != "" && !uuidRe.MatchString(f["UUID"]) {
		return nil, fmt.Errorf("connect code UUID %q is invalid", f["UUID"])
	}
	if f["PUB"] == "" || f["SID"] == "" {
		return nil, fmt.Errorf("connect code PUB/SID must not be empty")
	}
	for _, s := range strings.Split(f["SNI_LIST"], ",") {
		if s != "" && !validSNI(s) {
			return nil, fmt.Errorf("connect code SNI %q is invalid", s)
		}
	}
	return f, nil
}

// GET /api/tunnel — current active mode, port, sni, connect code
func apiTunnelViewHandler(w http.ResponseWriter, r *http.Request) {
	if !requireAuth(w, r) {
		return
	}
	sc := getStateConf()
	mode := panelMode(sc["MODE"])
	port := sc["PORT"]
	sni := sc["SNI"]
	if sni == "" {
		sni = sc["FAKE_SNI"]
	}
	if sni == "" {
		sni = "www.bing.com"
	}
	connectCode := buildConnectCode(
		mode,
		sc["IP"], sc["PEER"], port,
		sc["UUID"], sc["PRIV"], sc["PUB"], sc["SID"], sni, sc["SNI_LIST"],
		sc["HYPASS"], sc["OBFS"],
		sc["BP_TOKEN"], sc["BP_TRANSPORT"], sc["BP_SNI"], sc["PORTS"], sc["BP_UDP"],
		sc["WS_PATH"], sc["WS_HOST"],
	)
	// Prefer the stored code key for the active mode
	codeKey := "SB2"
	switch mode {
	case "backpack":
		codeKey = "SB3R"
	case "ws", "httpupgrade":
		codeKey = "WS"
	}
	if v := sc[codeKey]; v != "" {
		connectCode = v
	}
	// Edit prefill metadata: saved tunnel meta (state.conf) with fallbacks
	// derived from role + the other registered node so editing an existing
	// tunnel always yields non-empty Entry/Exit, ports, name, engine, SNI.
	name := sc["TUN_NAME"]
	role := sc["ROLE"]
	peer := sc["PEER"]
	if peer == "" {
		peer = otherNodeIP()
	}
	selfIP := sc["IP"]
	if selfIP == "" {
		selfIP = localIP()
	}
	entryIP := sc["ENTRY_IP"]
	exitIP := sc["EXIT_IP"]
	if entryIP == "" || exitIP == "" {
		if role == "foreign" {
			// Exit (foreign): Entry is the peer, Exit is this host.
			if entryIP == "" {
				entryIP = peer
			}
			if exitIP == "" {
				exitIP = selfIP
			}
		} else {
			if entryIP == "" {
				entryIP = selfIP
			}
			if exitIP == "" {
				exitIP = peer
			}
		}
	}
	writeJSON(w, map[string]interface{}{
		"ok":           true,
		"mode":         mode,
		"port":         port,
		"sni":          sni,
		"name":         name,
		"peer":         peer,
		"entry_ip":     entryIP,
		"exit_ip":      exitIP,
		"ports":        sc["PORTS"],
		"sni_list":     sc["SNI_LIST"],
		"fake_sni":     sc["FAKE_SNI"],
		"connect_ip":   sc["CONNECT_IP"],
		"sgo_port":     sc["SGO_PORT"],
		"sgo_list":     sc["SGO_LIST"],
		"fragment":     sc["FRAGMENT"],
		"spoof_port":   sc["SPOOF_PORT"],
		"fwd_udp":      sc["FWD_UDP"] == "true",
		"tls":          sc["TLS"],
		"padding":      sc["PADDING"] == "true",
		"obfs":         sc["OBFS"],
		"password":     sc["HYPASS"],
		"bw":           sc["BW"],
		"ws_path":      sc["WS_PATH"],
		"ws_host":      sc["WS_HOST"],
		"transport":    sc["BP_TRANSPORT"],
		"bp_sni":       sc["BP_SNI"],
		"bp_udp":       sc["BP_UDP"] == "true",
		"connect_code": connectCode,
		"config":       readConfigJSON(),
		"rollback":     rollbackPending(),
	})
}

func rollbackPending() bool {
	rollback.mu.Lock()
	defer rollback.mu.Unlock()
	return rollback.pending
}

// decodeTunnelReq: POST + auth + JSON decode into tunnelReq.
func decodeTunnelReq(w http.ResponseWriter, r *http.Request) (*tunnelReq, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	if !requireAuth(w, r) {
		return nil, false
	}
	var req tunnelReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return nil, false
	}
	return &req, true
}

// POST /api/tunnel/create — two entry points:
//  1. Manual SB2 fallback: {connect_code, ...} → apply locally (standalone server).
//  2. Real 2-server pairing: {entry_id/entry_ip, exit_id/exit_ip, mode, port, sni, ...}
//     Side 1 (entry/foreign) creates the SB2 code; Side 2 (exit/iran) applies it.
//     Honest per-side success/failure is returned (side1_ok, side2_ok).
func apiTunnelCreateHandler(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTunnelReq(w, r)
	if !ok {
		return
	}
	// Manual SB2 connect-code fallback (standalone / no node agent).
	if strings.TrimSpace(req.ConnectCode) != "" {
		res, st, err := applyTunnel(req)
		if err != nil {
			w.WriteHeader(st)
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, res)
		return
	}
	// Real pairing requires both endpoints registered.
	if req.EntryID == "" && req.EntryIP == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "entry_id or entry_ip required"})
		return
	}
	if req.ExitID == "" && req.ExitIP == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "exit_id or exit_ip required"})
		return
	}
	// Fill entry/exit from state.conf when the UI only knows the current tunnel.
	if req.EntryIP == "" || req.ExitIP == "" {
		sc := getStateConf()
		if req.EntryIP == "" {
			req.EntryIP = sc["ENTRY_IP"]
		}
		if req.ExitIP == "" {
			req.ExitIP = sc["EXIT_IP"]
		}
		if req.EntryIP == "" || req.ExitIP == "" {
			peer := sc["PEER"]
			if peer == "" {
				peer = otherNodeIP()
			}
			selfIP := sc["IP"]
			if selfIP == "" {
				selfIP = localIP()
			}
			if sc["ROLE"] == "foreign" {
				// Exit (foreign) is this host, Entry (iran) is the peer.
				if req.EntryIP == "" {
					req.EntryIP = peer
				}
				if req.ExitIP == "" {
					req.ExitIP = selfIP
				}
			} else {
				// Entry (iran) is this host, Exit (foreign) is the peer.
				if req.EntryIP == "" {
					req.EntryIP = selfIP
				}
				if req.ExitIP == "" {
					req.ExitIP = peer
				}
			}
		}
	}
	if req.EntryIP == "" && req.EntryID == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "entry_id or entry_ip required"})
		return
	}
	if req.ExitIP == "" && req.ExitID == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "exit_id or exit_ip required"})
		return
	}
	out, st, err := createPairedTunnel(req)
	if err != nil {
		w.WriteHeader(st)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, out)
}

// POST /api/tunnel/switch — same builder; role defaults to current state role.
func apiTunnelSwitchHandler(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTunnelReq(w, r)
	if !ok {
		return
	}
	if req.Role == "" {
		req.Role = getStateConf()["ROLE"]
	}
	apiTunnelApply(w, req)
}

func apiTunnelApply(w http.ResponseWriter, req *tunnelReq) {
	res, status, err := applyTunnel(req)
	if err != nil {
		w.WriteHeader(status)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, res)
}

// POST /api/tunnel/confirm — cancel rollback timer
func apiTunnelConfirmHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	rollback.mu.Lock()
	if rollback.timer != nil {
		rollback.timer.Stop()
		rollback.timer = nil
	}
	rollback.pending = false
	rollback.mu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true, "confirmed": true})
}

// POST /api/tunnel/rollback — manual rollback now
func apiTunnelRollbackHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	rollback.mu.Lock()
	if rollback.timer != nil {
		rollback.timer.Stop()
		rollback.timer = nil
	}
	rollback.pending = false
	rollback.mu.Unlock()
	rollbackRestore()
	writeJSON(w, map[string]interface{}{"ok": true, "rolled_back": true})
}

// otherNodeIP returns the first registered non-self node IP (fallback peer
// when state.conf has no PEER, e.g. legacy single-side meta).
func otherNodeIP() string {
	res := readServers()
	nodes, _ := res["nodes"].([]map[string]interface{})
	for _, n := range nodes {
		if isSelfNode(n) {
			continue
		}
		if ip := nodeStr(n, "ip"); ip != "" {
			return ip
		}
	}
	return ""
}

// systemdUnitActive reports whether a unit is active (bounded 3s, read-only).
func systemdUnitActive(unit string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
	return strings.TrimSpace(string(out))
}

// tcpDialRTT measures a real TCP connect + RTT in ms to host:port.
func tcpDialRTT(host, port string, timeout time.Duration) (bool, float64, string) {
	if host == "" || !validPortNum(port) {
		return false, 0, "invalid host or port"
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
	ms := float64(time.Since(start).Nanoseconds()) / 1e6
	if err != nil {
		return false, ms, err.Error()
	}
	_ = conn.Close()
	return true, ms, ""
}

// POST /api/tunnel/ping — honest service + peer TCP reachability + RTT.
func apiTunnelPingHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	sct := getStateConf()
	mode := panelMode(sct["MODE"])
	peer := sct["PEER"]
	if peer == "" {
		peer = otherNodeIP()
	}
	port := sct["PORT"]
	if port == "" {
		port = "8443"
	}
	unitState := systemdUnitActive("sb-tunnel.service")
	active := unitState == "active"
	out := map[string]interface{}{
		"ok":      true,
		"mode":    mode,
		"service": unitState,
		"active":  active,
		"peer":    peer,
		"port":    port,
	}
	if mode == "hysteria2" {
		// Hysteria2 is UDP/QUIC — never dial TCP against it.
		out["udp"] = true
		local := peer == "127.0.0.1" || peer == "localhost" || peer == localIP()
		if local && validPortNum(port) {
			bound := udpPortBound(port)
			out["bound"] = bound
			if !bound {
				out["tcp_error"] = "no UDP socket bound on port " + port
			}
		}
		if !active {
			out["journal"] = journalErrorLine("sb-tunnel.service")
		}
		writeJSON(w, out)
		return
	}
	tcpOK, rttMS, tcpErr := tcpDialRTT(peer, port, 4*time.Second)
	out["tcp_ok"] = tcpOK
	if tcpOK {
		out["rtt_ms"] = rttMS
	}
	out["tcp_error"] = tcpErr
	if !active {
		out["journal"] = journalErrorLine("sb-tunnel.service")
	}
	fwd := []map[string]interface{}{}
	for _, p := range strings.Fields(sct["PORTS"]) {
		p = strings.TrimPrefix(p, "=")
		if i := strings.IndexByte(p, '='); i >= 0 {
			p = p[:i]
		}
		if !validPortNum(p) {
			continue
		}
		ok, ms, e := tcpDialRTT(peer, p, 4*time.Second)
		item := map[string]interface{}{"port": p, "tcp_ok": ok, "rtt_ms": ms}
		if e != "" {
			item["error"] = e
		}
		fwd = append(fwd, item)
	}
	out["forwarded"] = fwd
	writeJSON(w, out)
}

// POST /api/tunnel/delete — stop & disable sb-tunnel.service and clear tunnel
// state/config. Never touches panel.conf, servers.json, or other panels.
func apiTunnelDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	rollback.mu.Lock()
	if rollback.timer != nil {
		rollback.timer.Stop()
		rollback.timer = nil
	}
	rollback.pending = false
	rollback.mu.Unlock()
	unitMsgs := []string{}
	legacyUnits := []string{"sb-tunnel.service", "sb-tunnel-sgo.service", "sb-tunnel-udp.service"}
	if isLiveServer() {
		for _, u := range legacyUnits {
			for _, action := range []string{"stop", "disable"} {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				out, err := exec.CommandContext(ctx, "systemctl", action, u).CombinedOutput()
				cancel()
				if err != nil && !strings.Contains(string(out), "not loaded") && !strings.Contains(string(out), "does not exist") {
					unitMsgs = append(unitMsgs, action+" "+u+": "+strings.TrimSpace(string(out))+": "+err.Error())
				} else {
					unitMsgs = append(unitMsgs, action+" "+u+": ok")
				}
			}
			_ = os.Remove(filepath.Join(unitDir(), u))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, _ = exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput()
		cancel()
	} else {
		for _, u := range legacyUnits {
			_ = os.Remove(filepath.Join(unitDir(), u))
		}
	}
	removed := []string{}
	for _, f := range []string{"/config.json", "/state.conf", "/sgo.ini", "/backpack.toml", "/backpack-udp.toml"} {
		p := sbDir() + f
		if err := os.Remove(p); err == nil {
			removed = append(removed, f)
		} else if !os.IsNotExist(err) {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "remove " + f + ": " + err.Error()})
			return
		}
	}
	writeJSON(w, map[string]interface{}{
		"ok":      true,
		"deleted": true,
		"units":   unitMsgs,
		"removed": removed,
	})
}

// -------- Reality Smart SNI scanner + auto-failover API --------

// GET /api/sni/status — active Reality SNI, RTT, auto-toggle for the UI badge
func apiSNIStatusHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	mode, active, rttMs, ok, auto, count, updated := sniStatus()
	sniMu.Lock()
	snis := sniStore.SNIList
	sniMu.Unlock()
	writeJSON(w, map[string]interface{}{
		"ok":            true,
		"mode":          mode,
		"active":        active,
		"active_rtt_ms": rttMs,
		"active_ok":     ok,
		"auto":          auto,
		"count":         count,
		"snis":          snis,
		"updated":       updated.Format(time.RFC3339),
	})
}

// POST /api/sni/scan — on-demand full curated SNI scan
func apiSNIScanHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	res := scanAll()
	out := make([]map[string]interface{}, 0, len(res))
	for _, p := range res {
		out = append(out, map[string]interface{}{
			"sni":         p.SNI,
			"tcp_ms":      p.TCPTms,
			"tls_ms":      p.TLSTms,
			"rtt_ms":      p.RTTMs,
			"ok":          p.OK,
			"alpn":        p.ALPN,
			"tls13":       p.TLS13,
			"h2":          p.H2,
			"tls_version": p.TLSVersion,
			"fail_count":  p.FailCount,
		})
	}
	writeJSON(w, map[string]interface{}{"ok": true, "count": len(res), "results": out})
}

// POST /api/sni/auto {enabled: bool}
func apiSNIAutoHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	SetAutoSNI(body.Enabled)
	writeJSON(w, map[string]interface{}{"ok": true, "auto": body.Enabled})
}

// -------- Multi-node server registry (JSON file) --------

func readServers() map[string]interface{} {
	res := map[string]interface{}{"nodes": []map[string]interface{}{}}
	b, err := os.ReadFile(sbDir() + "/panel/servers.json")
	if err != nil {
		return res
	}
	raw := map[string]interface{}{}
	if err := json.Unmarshal(b, &raw); err != nil {
		return res
	}
	if rawNodes, ok := raw["nodes"].([]interface{}); ok {
		nodes := make([]map[string]interface{}, 0, len(rawNodes))
		for _, rn := range rawNodes {
			if m, ok := rn.(map[string]interface{}); ok {
				nodes = append(nodes, m)
			}
		}
		res["nodes"] = nodes
	}
	return res
}

func saveServers(nodes []map[string]interface{}) error {
	b, err := json.MarshalIndent(map[string]interface{}{"nodes": nodes}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(sbDir()+"/panel", 0700); err != nil {
		return err
	}
	tmp := sbDir() + "/panel/servers.json.part"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, sbDir()+"/panel/servers.json")
}

// GET /api/servers — list nodes; POST /api/servers — add node
func apiServersHandler(w http.ResponseWriter, r *http.Request) {
	if !requireAuth(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		if err := ensureSelfRegistered(); err != nil {
			fmt.Printf("[nodes] self-registration failed: %v\n", err)
		}
		writeJSON(w, map[string]interface{}{"ok": true, "nodes": refreshAllNodes()})
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var node map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if node["id"] == nil {
		node["id"] = fmt.Sprintf("n%d", time.Now().UnixNano())
	}
	id, err := addServerNodeWithHealth(node)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	installCmd := buildNodeInstallCmd("http://"+publicHost(r), nodeTokenValue(), nodeStr(node, "port"), nodeStr(node, "role"))
	writeJSON(w, map[string]interface{}{
		"ok":              true,
		"id":              id,
		"node":            node,
		"online":          nodeBool(node, "online"),
		"pending":         nodeBool(node, "pending"),
		"install_command": installCmd,
	})
}

func addServerNode(node map[string]interface{}) (string, error) {
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	nodes = append(nodes, node)
	if err := saveServers(nodes); err != nil {
		return "", err
	}
	id, _ := node["id"].(string)
	return id, nil
}

// deleteServerNode removes a node record from the mother panel. It holds
// nodeMu for the whole read-modify-write (so a concurrent refreshAllNodes can
// never save the stale node list back and resurrect it) and NEVER contacts the
// remote node: an offline / powered-off / stale-token node always deletes.
// Paired tunnel metas pointing at the deleted node are unlinked (remote_*
// fields cleared) so they no longer block on remote HTTP deletes; their configs
// and services stay untouched.
func deleteServerNode(id string) ([]string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("node id required")
	}
	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	filtered := make([]map[string]interface{}, 0, len(nodes))
	ip := ""
	for _, n := range nodes {
		if nodeID(n) == id {
			ip = nodeStr(n, "ip")
			continue
		}
		filtered = append(filtered, n)
	}
	err := saveServers(filtered)
	nodeMu.Unlock()
	if err != nil {
		return nil, err
	}
	return unlinkNodeTunnels(id, ip), nil
}

// unlinkNodeTunnels clears stale paired references to a deleted node on
// sb-tun-* tunnel metas. Unrelated tunnels are left untouched.
func unlinkNodeTunnels(nid, nip string) []string {
	var unlinked []string
	for _, m := range listTunnelMetas() {
		if m.RemoteTunnelID == "" && m.RemoteNodeID == "" && m.RemoteNodeIP == "" {
			continue
		}
		match := (nid != "" && m.RemoteNodeID == nid) || (nip != "" && m.RemoteNodeIP == nip)
		if !match {
			continue
		}
		m.RemoteNodeID, m.RemoteNodeIP, m.RemoteTunnelID = "", "", ""
		if err := saveTunnelMeta(m); err == nil {
			unlinked = append(unlinked, m.ID)
		}
	}
	return unlinked
}

// DELETE /api/servers/{id} — remove node (also wired under PANEL_PATH prefix)
func apiServersDeleteHandler(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	// Node v2 ids ("v2:<id>") live in the hub registry, not servers.json.
	if strings.HasPrefix(id, "v2:") || strings.HasPrefix(id, "node:") {
		vid := strings.TrimPrefix(strings.TrimPrefix(id, "v2:"), "node:")
		if globalNodeV2 == nil || globalNodeV2.hub == nil || !globalNodeV2.hub.Remove(vid) {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "server not found"})
			return
		}
		removed := globalNodeV2.orch.DeletePairsForNode(vid)
		if removed == nil {
			removed = []string{}
		}
		unlinked := unlinkNodeTunnels("v2:"+vid, "")
		if unlinked == nil {
			unlinked = []string{}
		}
		writeJSON(w, map[string]interface{}{"ok": true, "id": id, "unlinked_tunnels": unlinked, "removed_pairs": removed})
		return
	}
	unlinked, err := deleteServerNode(id)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	if unlinked == nil {
		unlinked = []string{}
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": id, "unlinked_tunnels": unlinked})
}

// POST /api/server/update {id, role, quota_gb} — update a server's role
// (iran|foreign|unknown) and optional traffic quota in GB. Persisted to
// servers.json. Role can be auto-detected or manually overridden via the
// editable role pill in the UI.
func apiServerUpdateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !requireAuth(w, r) {
		return
	}
	var p struct {
		ID      string `json:"id"`
		Role    string `json:"role"`
		QuotaGB *int   `json:"quota_gb"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.ID == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "bad request"})
		return
	}
	role := ""
	if strings.TrimSpace(p.Role) != "" {
		role = normalizeRole(p.Role)
		if role != "iran" && role != "foreign" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "نقش نامعتبر است"})
			return
		}
	}
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	found := false
	for _, n := range nodes {
		if nodeStr(n, "id") == p.ID {
			if role != "" {
				n["role"] = role
			}
			if p.QuotaGB != nil {
				q := *p.QuotaGB
				if q < 0 {
					q = 0
				}
				n["quota_gb"] = q
			}
			found = true
			break
		}
	}
	if !found {
		// Node v2 records live in the v2 hub, not nodes.json.
		if globalNodeV2 != nil && globalNodeV2.hub.SetMeta(p.ID, role, p.QuotaGB) {
			writeJSON(w, map[string]interface{}{"ok": true, "v2": true})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": false, "error": "server not found"})
		return
	}
	if err := saveServers(nodes); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true})
}

// GET /download/jooony-panel-linux-{arch} — serve this panel's own running
// binary (read-only) so node installs never depend on GitHub/mirror uptime.
func apiDownloadBinaryHandler(w http.ResponseWriter, r *http.Request, arch string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if arch != runtime.GOARCH {
		http.Error(w, "binary for arch "+arch+" not available on this host", http.StatusNotFound)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		http.Error(w, "cannot locate running binary", http.StatusInternalServerError)
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	f, err := os.Open(exe)
	if err != nil {
		http.Error(w, "cannot open running binary", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.Error(w, "cannot stat running binary", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="jooony-panel-linux-`+arch+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, f)
}

func apiDownloadRouteHandler(w http.ResponseWriter, r *http.Request) {
	arch := strings.TrimPrefix(r.URL.Path, "/download/jooony-panel-linux-")
	if arch == "" || strings.Contains(arch, "/") {
		http.NotFound(w, r)
		return
	}
	apiDownloadBinaryHandler(w, r, arch)
}

func apiServersDeleteRouteHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/servers/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	apiServersDeleteHandler(w, r, id)
}

// -------- Backup restore --------

// POST /api/restore — multipart tar.gz containing state.conf and/or config.json
func apiRestoreHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "multipart parse failed"})
		return
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "file field required"})
		return
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "not gzip"})
		return
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	dir := sbDir()
	written := []string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "tar read failed"})
			return
		}
		if hdr.Name != "state.conf" && hdr.Name != "config.json" {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "read entry failed"})
			return
		}
		if err := os.WriteFile(filepath.Join(dir, hdr.Name), data, 0644); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "write failed"})
			return
		}
		written = append(written, hdr.Name)
	}
	writeJSON(w, map[string]interface{}{"ok": true, "files": written})
}

// filterPrivateIPv6: exclude ULA (fc00::/7) and link-local (fe80::/10)
func filterPrivateIPv6(ip net.IP) bool {
	if ip.To4() != nil {
		return false
	}
	if ip[0]&0xfe == 0xfc { // fc00::/7 = ULA (includes fd00::/8)
		return true
	}
	if ip[0]&0xff == 0xfe && ip[1]&0xc0 == 0x80 { // fe80::/10 = link-local
		return true
	}
	return false
}

func main() {
	// Node v2 agent mode: `jooony-panel agent --mother ... --token ...`.
	// Runs before any panel password/config bootstrap so a node can run the
	// same binary purely as an agent.
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		if err := runAgentV2Flags(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "agent:", err)
			os.Exit(1)
		}
		return
	}

	// SB_DIR: if set, use it instead of /opt/sb-tunnel for all data files
	if env := os.Getenv("SB_DIR"); env != "" {
		sbDirOverride = env
	}

	panelConf := panelConfPath()
	if envPass := os.Getenv("PANEL_PASS"); envPass != "" {
		config.Password = envPass
	} else if data, err := os.ReadFile(panelConf); err == nil {
		// First non-empty line without "=" is the password; skip KEY=value lines
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.Contains(line, "=") {
				config.Password = line
				break
			}
		}
		if config.Password == "" {
			// fallback: treat whole trimmed content as password (legacy format)
			config.Password = strings.TrimSpace(string(data))
		}
	} else {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		config.Password = base64.RawURLEncoding.EncodeToString(b)
		_ = os.WriteFile(panelConf, []byte(config.Password), 0600)
		fmt.Printf("Generated admin password saved to %s (mode 0600). Read it with: sudo cat %s\n", panelConf, panelConf)
	}

	// Node auth token (auto-created on first boot) + self node registration.
	if err := loadOrCreateNodeToken(); err != nil {
		fmt.Printf("[nodes] NODE_TOKEN load/create failed: %v\n", err)
	}
	if err := ensureSelfRegistered(); err != nil {
		fmt.Printf("[nodes] self-registration failed: %v\n", err)
	}

	mux := http.NewServeMux()

	// Decoy handler: clean neutral page, zero Jooony mention
	dec := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(decoyHTML))
	}

	// Panel page handler: serves index.html (login JS decides auth)
	panelPage := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(pageHTML))
	}

	// Brand assets: favicons + login logo (served from embedded static assets)
	mux.HandleFunc("/favicon-32.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public,max-age=31536000,immutable")
		_, _ = w.Write(favicon32)
	})
	mux.HandleFunc("/favicon-64.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public,max-age=31536000,immutable")
		_, _ = w.Write(favicon64)
	})
	mux.HandleFunc("/jooony-login.webp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/webp")
		w.Header().Set("Cache-Control", "public,max-age=31536000,immutable")
		_, _ = w.Write(loginLogo)
	})

	// Register tunnel API routes
	mux.HandleFunc("/api/tunnel", apiTunnelViewHandler)
	mux.HandleFunc("/api/tunnel/switch", apiTunnelSwitchHandler)
	mux.HandleFunc("/api/tunnel/create", apiTunnelCreateHandler)
	mux.HandleFunc("/api/tunnel/confirm", apiTunnelConfirmHandler)
	mux.HandleFunc("/api/tunnel/rollback", apiTunnelRollbackHandler)
	mux.HandleFunc("/api/tunnel/delete", apiTunnelDeleteHandler)
	mux.HandleFunc("/api/tunnel/ping", apiTunnelPingHandler)

	// Existing API routes
	mux.HandleFunc("/api/status", apiStatusHandler)
	mux.HandleFunc("/api/role", apiRoleHandler)
	mux.HandleFunc("/api/service/action", apiServiceActionHandler)
	mux.HandleFunc("/api/logs", apiLogsHandler)
	mux.HandleFunc("/api/benchmark", apiBenchmarkHandler)
	mux.HandleFunc("/api/backup", apiBackupHandler)
	mux.HandleFunc("/api/sni/status", apiSNIStatusHandler)
	mux.HandleFunc("/api/sni/scan", apiSNIScanHandler)
	mux.HandleFunc("/api/sni/auto", apiSNIAutoHandler)
	mux.HandleFunc("/api/server/update", apiServerUpdateHandler)
	mux.HandleFunc("/api/servers", apiServersHandler)
	mux.HandleFunc("/api/servers/", apiServersDeleteRouteHandler)
	mux.HandleFunc("/download/", apiDownloadRouteHandler)
	mux.HandleFunc("/api/probe/pair", apiProbePairHandler)
	mux.HandleFunc("/api/probe/ports", apiProbePortsHandler)
	mux.HandleFunc("/api/scan/cf-ip", apiCFScanHandler)
	mux.HandleFunc("/api/probe/random-port", apiProbeRandomPortHandler)
	mux.HandleFunc("/api/probe/listen", apiProbeListenHandler)
	mux.HandleFunc("/api/probe/exit-ports", apiProbeExitPortsHandler)
	mux.HandleFunc("/api/health", apiHealthHandler)
	mux.HandleFunc("/api/live/traffic", apiLiveTrafficHandler)
	mux.HandleFunc("/api/session", apiSessionHandler)
	mux.HandleFunc("/api/tunnel/apply-code", apiTunnelApplyCodeHandler)
	mux.HandleFunc("/api/tunnel/status", apiTunnelStatusHandler)
	mux.HandleFunc("/api/nodes/install-cmd", apiNodesInstallCmdHandler)
	mux.HandleFunc("/api/nodes/update-all", apiNodesUpdateAllHandler)
	mux.HandleFunc("/api/nodes/report", apiNodesReportHandler)
	mux.HandleFunc("/api/nodes/restart", apiNodesRestartHandler)
	mux.HandleFunc("/api/servers/provision", apiServersProvisionHandler)
	mux.HandleFunc("/api/servers/update", apiServersUpdateHandler)
	mux.HandleFunc("/api/servers/connect", apiServersConnectHandler)
	mux.HandleFunc("/api/servers/ping", apiServersPingHandler)
	mux.HandleFunc("/api/tunnels", apiTunnelsHandler)
	mux.HandleFunc("/api/tunnels/get", apiTunnelsGetHandler)
	mux.HandleFunc("/api/tunnels/action", apiTunnelsActionHandler)
	mux.HandleFunc("/api/tunnels/delete", apiTunnelsDeleteHandler)
	mux.HandleFunc("/api/tunnels/clean", apiTunnelsCleanHandler)
	mux.HandleFunc("/api/nodes/clean-tunnels", apiNodesCleanTunnelsHandler)
	mux.HandleFunc("/api/tunnels/conflict", apiTunnelsConflictHandler)
	mux.HandleFunc("/api/tunnels/ping", apiTunnelsPingHandler)
	mux.HandleFunc("/api/tunnels/autorestart", apiTunnelsAutoRestartHandler)
	mux.HandleFunc("/api/tunnels/watchdog", apiTunnelsWatchdogHandler)
	mux.HandleFunc("/api/tunnels/health", apiTunnelsHealthHandler)
	mux.HandleFunc("/api/tunnels/find", apiTunnelsFindHandler)
	mux.HandleFunc("/api/core", apiCoreHandler)
	mux.HandleFunc("/api/core/", apiCoreHandler)
	mux.HandleFunc("/api/tuning/probe-pair", apiTuningProbePairHandler)
	mux.HandleFunc("/api/tuning/", apiTuningHandler)
	mux.HandleFunc("/install-node.sh", apiInstallNodeScriptHandler)
	mux.HandleFunc("/api/restore", apiRestoreHandler)
	mux.HandleFunc("/api/settings/password", apiSettingsPasswordHandler)
	mux.HandleFunc("/api/settings/port", apiSettingsPortHandler)
	mux.HandleFunc("/api/update/check", apiUpdateCheckHandler)
	mux.HandleFunc("/api/update/apply", apiUpdateApplyHandler)
	mux.HandleFunc("/api/net/stats", apiNetStatsHandler)
	mux.HandleFunc("/api/net/stats/reset", apiNetStatsResetHandler)
	mux.HandleFunc("/api/settings", apiSettingsHandler)
	mux.HandleFunc("/api/settings/https", apiSettingsHTTPSHandler)
	mux.HandleFunc("/api/settings/net-threshold", apiSettingsNetThresholdHandler)
	mux.HandleFunc("/logout", logoutHandler)

	// Node v2 control plane (reverse WebSocket agent transport).
	nodeV2Srv := newNodeV2Server(filepath.Join(sbDir(), "nodev2"))
	globalNodeV2 = nodeV2Srv
	v2API := nodeV2APIRoutes(nodeV2Srv)
	mux.HandleFunc("/node/v2/ws", nodeV2Srv.wsHandler)
	for p, h := range v2API {
		mux.HandleFunc(p, h)
	}
	// Any unknown /api/nodes/v2/* path must answer JSON, never the HTML SPA.
	mux.HandleFunc("/api/nodes/v2/", nodeV2JSONNotFound)

	// PANEL_PATH: if set, secret prefix gates the panel; everything else → decoy
	pp := os.Getenv("PANEL_PATH")
	if pp != "" {
		// Normalize to leading slash
		if !strings.HasPrefix(pp, "/") {
			pp = "/" + pp
		}
		// Under secret prefix: serve panel
		mux.HandleFunc(pp+"/", func(w http.ResponseWriter, r *http.Request) {
			// Strip prefix so sub-paths work normally
			sub := strings.TrimPrefix(r.URL.Path, pp+"/")
			switch {
			case sub == "login" || sub == "":
				// login form or panel root
				if sub == "login" && r.Method == http.MethodPost {
					loginHandler(w, r)
				} else {
					panelPage(w, r)
				}
			default:
				// API routes under prefix
				// Net/http won't re-route, so handle inline
				if sub == "api/core" || strings.HasPrefix(sub, "api/core/") {
					apiCoreDispatch(w, r, strings.TrimPrefix(sub, "api/"))
					return
				}
				if strings.HasPrefix(sub, "api/servers/") {
					id := strings.TrimPrefix(sub, "api/servers/")
					if id != "" && !strings.Contains(id, "/") && r.Method == http.MethodDelete {
						apiServersDeleteHandler(w, r, id)
						return
					}
					panelPage(w, r)
					return
				}
				if strings.HasPrefix(sub, "api/nodes/v2/") {
					if h, ok := v2API["/"+sub]; ok {
						h(w, r)
						return
					}
					nodeV2JSONNotFound(w, r)
					return
				}
				switch sub {
				case "api/status":
					apiStatusHandler(w, r)
				case "api/role":
					apiRoleHandler(w, r)
				case "api/service/action":
					apiServiceActionHandler(w, r)
				case "api/logs":
					apiLogsHandler(w, r)
				case "api/benchmark":
					apiBenchmarkHandler(w, r)
				case "api/backup":
					apiBackupHandler(w, r)
				case "api/sni/status":
					apiSNIStatusHandler(w, r)
				case "api/sni/scan":
					apiSNIScanHandler(w, r)
				case "api/sni/auto":
					apiSNIAutoHandler(w, r)
				case "api/servers":
					apiServersHandler(w, r)
				case "api/probe/pair":
					apiProbePairHandler(w, r)
				case "api/probe/ports":
					apiProbePortsHandler(w, r)
				case "api/probe/listen":
					apiProbeListenHandler(w, r)
				case "api/probe/exit-ports":
					apiProbeExitPortsHandler(w, r)
				case "api/probe/random-port":
					apiProbeRandomPortHandler(w, r)
				case "api/scan/cf-ip":
					apiCFScanHandler(w, r)
				case "api/health":
					apiHealthHandler(w, r)
				case "api/tunnel/apply-code":
					apiTunnelApplyCodeHandler(w, r)
				case "api/tunnel/status":
					apiTunnelStatusHandler(w, r)
				case "api/nodes/install-cmd":
					apiNodesInstallCmdHandler(w, r)
				case "api/nodes/update-all":
					apiNodesUpdateAllHandler(w, r)
				case "api/nodes/report":
					apiNodesReportHandler(w, r)
				case "api/nodes/restart":
					apiNodesRestartHandler(w, r)
				case "api/servers/provision":
					apiServersProvisionHandler(w, r)
				case "api/servers/update":
					apiServersUpdateHandler(w, r)
				case "api/servers/connect":
					apiServersConnectHandler(w, r)
				case "api/servers/ping":
					apiServersPingHandler(w, r)
				case "api/tunnels":
					apiTunnelsHandler(w, r)
				case "api/tunnels/get":
					apiTunnelsGetHandler(w, r)
				case "api/tunnels/action":
					apiTunnelsActionHandler(w, r)
				case "api/tunnels/delete":
					apiTunnelsDeleteHandler(w, r)
				case "api/tunnels/clean":
					apiTunnelsCleanHandler(w, r)
				case "api/nodes/clean-tunnels":
					apiNodesCleanTunnelsHandler(w, r)
				case "api/tunnels/conflict":
					apiTunnelsConflictHandler(w, r)
				case "api/tunnels/ping":
					apiTunnelsPingHandler(w, r)
				case "api/tunnels/autorestart":
					apiTunnelsAutoRestartHandler(w, r)
				case "api/tunnels/watchdog":
					apiTunnelsWatchdogHandler(w, r)
				case "api/tunnels/health":
					apiTunnelsHealthHandler(w, r)
				case "api/tunnels/find":
					apiTunnelsFindHandler(w, r)
				case "api/tuning/probe-pair":
					apiTuningProbePairHandler(w, r)
				case "api/tuning/status", "api/tuning/apply", "api/tuning/rollback":
					apiTuningHandler(w, r)
				case "install-node.sh":
					apiInstallNodeScriptHandler(w, r)
				case "download/jooony-panel-linux-amd64", "download/jooony-panel-linux-arm64":
					apiDownloadBinaryHandler(w, r, strings.TrimPrefix(sub, "download/jooony-panel-linux-"))
				case "api/restore":
					apiRestoreHandler(w, r)
				case "api/settings/password":
					apiSettingsPasswordHandler(w, r)
				case "api/settings/port":
					apiSettingsPortHandler(w, r)
				case "api/update/check":
					apiUpdateCheckHandler(w, r)
				case "api/update/apply":
					apiUpdateApplyHandler(w, r)
				case "api/net/stats":
					apiNetStatsHandler(w, r)
				case "api/net/stats/reset":
					apiNetStatsResetHandler(w, r)
				case "api/settings":
					apiSettingsHandler(w, r)
				case "api/settings/https":
					apiSettingsHTTPSHandler(w, r)
				case "api/settings/net-threshold":
					apiSettingsNetThresholdHandler(w, r)
				case "api/tunnel":
					apiTunnelViewHandler(w, r)
				case "api/tunnel/switch":
					apiTunnelSwitchHandler(w, r)
				case "api/tunnel/create":
					apiTunnelCreateHandler(w, r)
				case "api/tunnel/confirm":
					apiTunnelConfirmHandler(w, r)
				case "api/tunnel/rollback":
					apiTunnelRollbackHandler(w, r)
				case "api/tunnel/delete":
					apiTunnelDeleteHandler(w, r)
				case "api/tunnel/ping":
					apiTunnelPingHandler(w, r)
				case "logout":
					logoutHandler(w, r)
				default:
					panelPage(w, r)
				}
			}
		})
		mux.HandleFunc(pp, func(w http.ResponseWriter, r *http.Request) {
			panelPage(w, r)
		})
		// Root and everything NOT under prefix → decoy
		mux.HandleFunc("/", dec)
		// Also intercept /login without prefix → decoy
		mux.HandleFunc("/login", dec)
	} else {
		// No PANEL_PATH: normal routing
		mux.HandleFunc("/login", loginHandler)
		mux.HandleFunc("/", panelPage)
	}

	panelHTTPMux = mux
	if panelConfGet("HTTPS_ENABLED") == "true" {
		if domain := panelConfGet("HTTPS_DOMAIN"); domain != "" {
			if err := startHTTPSListener(domain); err != nil {
				fmt.Printf("jooony-panel HTTPS disabled at boot: %v\n", err)
			}
		}
	}

	port := "7788"
	if p := os.Getenv("PANEL_PORT"); p != "" {
		port = p
	}
	loadSNIStore()
	StartSNIAutoLoop()
	StartWatchdogLoop()
	fmt.Printf("jooony-panel listening on 0.0.0.0:%s\n", port)
	_ = http.ListenAndServe("0.0.0.0:"+port, mux)
}
