package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var pageHTML string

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
)

const sessionTTL = 24 * time.Hour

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
	return unitRe.MatchString(name)
}

func getHostname() string {
	out, err := exec.Command("hostname").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// --- Role / IP detection ---

type RoleInfo struct {
	Role     string `json:"role"`      // iran | foreign | unknown
	Source   string `json:"source"`    // geoip | state.conf | manual | unknown
	IPv4     string `json:"ipv4"`
	IPv6     string `json:"ipv6"`
	Country  string `json:"country"`   // ISO-2 or ""
	City     string `json:"city"`
}

const panelConfF = "/opt/sb-tunnel/panel.conf"

func readRoleOverride() string {
	data, err := os.ReadFile(panelConfF)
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
	data, _ := os.ReadFile(panelConfF)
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
	return os.WriteFile(panelConfF, []byte(out), 0600)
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

// geoIPLookup tries a chain of fast public APIs, 2s each. Returns cc (ISO-2), city, ok.
func geoIPLookup(ip string) (string, string, bool) {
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
	out, err := exec.Command("systemctl", "list-units", "sb-tunnel*", "--all", "--no-pager", "--no-legend", "--plain").Output()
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
	fileOut, err := exec.Command("systemctl", "list-unit-files", "sb-tunnel*.service", "--no-pager", "--no-legend").Output()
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
	// Explicit check on sb-tunnel.service if not seen
	if _, ok := byName["sb-tunnel.service"]; !ok {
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
			"description": "sb-tunnel (reality)",
		}
		ordered = append(ordered, "sb-tunnel.service")
	}
	units := []map[string]interface{}{}
	for _, n := range ordered {
		units = append(units, byName[n])
	}
	return units
}

func getStateConf() map[string]string {
	res := map[string]string{}
	b, err := os.ReadFile(sbDir()+"/state.conf")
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

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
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
		Secure:   r.TLS != nil,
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
		"summary": summaryForAPI(),
	}
	writeJSON(w, combined)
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

// POST /api/service/action {unit, action} — start|stop|restart, allowlisted units only
func apiServiceActionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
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
	cmd := exec.Command("journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager")
	out, err := cmd.Output()
	text := strings.TrimSpace(string(out))
	if err != nil && text == "" {
		text = strings.TrimSpace(string(out)) + " (" + err.Error() + ")"
	}
	if strings.TrimSpace(text) == "" {
		text = "no log output for " + unit
	}
	writeJSON(w, map[string]interface{}{"ok": true, "unit": unit, "lines": lines, "log": text})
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
	var s rttStats
	s.Count = 4
	cmd := exec.Command("ping", "-c", "4", "-W", "1", "-n", target)
	out, _ := cmd.CombinedOutput()

	var latencies []float64
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "icmp_seq=") && strings.Contains(line, "time=") {
			idx := strings.Index(line, "time=")
			rest := line[idx+5:]
			rest = strings.TrimSuffix(rest, " ms")
			if v, perr := strconv.ParseFloat(rest, 64); perr == nil {
				latencies = append(latencies, v)
			}
		}
	}

	var lossPct float64
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "packet loss") {
			fields := strings.Fields(line)
			for i, fld := range fields {
				if strings.HasSuffix(fld, "%") && i+1 < len(fields) && fields[i+1] == "packet" {
					lossPct, _ = strconv.ParseFloat(strings.TrimSuffix(fld, "%"), 64)
				}
			}
		}
	}

	s.Avail = len(latencies)
	if len(latencies) > 0 {
		sum := 0.0
		for _, v := range latencies {
			sum += v
		}
		s.Avg = sum / float64(len(latencies))
		s.Min = latencies[0]
		s.Max = latencies[0]
		for _, v := range latencies {
			if v < s.Min {
				s.Min = v
			}
			if v > s.Max {
				s.Max = v
			}
		}
		if len(latencies) > 1 {
			var diffs []float64
			for i := 1; i < len(latencies); i++ {
				d := latencies[i] - latencies[i-1]
				if d < 0 {
					d = -d
				}
				diffs = append(diffs, d)
			}
			jsum := 0.0
			for _, d := range diffs {
				jsum += d
			}
			s.Jitter = jsum / float64(len(diffs))
		}
	}
	s.LossPct = lossPct
	s.OK = len(latencies) > 0
	if s.Avail == 0 && lossPct == 0 && strings.Contains(string(out), "100% packet loss") {
		s.LossPct = 100
	}
	return s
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
	ar, _ := a["rtt_ms"].(int)
	br, _ := b["rtt_ms"].(int)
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
	"reality":    true,
	"hysteria2":  true,
	"sni-spoof":  true,
	"backpack":   true,
	"smtp":       true,
	"dns":        true,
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
	return sbDir() + "/bin/sing-box"
}

// ensureSBTunnelService restarts sb-tunnel.service, auto-creating a minimal
// systemd unit on fresh servers if it is missing. argv-only, zero shell.
// Dry-run (SB_DIR override) never touches systemd.
func ensureSBTunnelService() error {
	if !isLiveServer() {
		return nil
	}
	const unitPath = "/etc/systemd/system/sb-tunnel.service"
	if _, err := os.Stat(unitPath); err != nil {
		bin := ""
		if p, lerr := exec.LookPath("sing-box"); lerr == nil {
			bin = p
		}
		if bin == "" {
			for _, cand := range []string{sbBinaryPath(), "/opt/sb-tunnel/sing-box", "/usr/local/bin/sing-box"} {
				if _, serr := os.Stat(cand); serr == nil {
					bin = cand
					break
				}
			}
		}
		if bin == "" {
			return fmt.Errorf("sing-box not installed yet — install sing-box then retry")
		}
		unit := fmt.Sprintf(`[Unit]
Description=sb-tunnel sing-box service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s run -c %s/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`, bin, sbDir())
		if werr := os.WriteFile(unitPath, []byte(unit), 0644); werr != nil {
			return fmt.Errorf("write sb-tunnel.service failed: %v", werr)
		}
		if out, derr := exec.Command("systemctl", "daemon-reload").CombinedOutput(); derr != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %s", strings.TrimSpace(string(out)))
		}
		if out, eerr := exec.Command("systemctl", "enable", "sb-tunnel.service").CombinedOutput(); eerr != nil {
			return fmt.Errorf("systemctl enable failed: %s", strings.TrimSpace(string(out)))
		}
	}
	if out, rerr := exec.Command("systemctl", "restart", "sb-tunnel.service").CombinedOutput(); rerr != nil {
		return fmt.Errorf("systemctl restart failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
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
	// On live server: restart service to bring back old config
	if isLiveServer() {
		_ = ensureSBTunnelService()
	}
}

// writeStateConfEntry: upsert a KEY=VALUE line in state.conf
func writeStateConfEntry(key, val string) error {
	path := sbDir() + "/state.conf"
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
	return os.WriteFile(sbDir()+"/config.json", data, 0644)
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
// For DNS:              DNS:base64("DNS|DNS_TYPE|IP|DNS_DOMAIN|DNS_PUBKEY|PORTS")
// For SMTP:             SMTP:base64("SMTP|IP|SMTP_PORT|PORTS")
func buildConnectCode(mode, ip, peer, port, uuid, priv, pub, sid, sni, sniList, hypass, obfs,
	bpToken, bpTransport, bpSni, ports, bpUdp, dnsType, dnsDomain, dnsPubkey, smtpPort string) string {

	switch mode {
	case "reality", "hysteria2":
		// jooony.sh line 1337:
		// code="SB2:$(b64_code "SB2|$ip|$PORT|$UUID|${SNI_LIST%%,*}|$SNI_LIST|$PUB|$SID|$HYPASS|$OBFS")"
		sniFirst := sniList
		if sniFirst == "" {
			sniFirst = sni
		}
		if i := strings.IndexByte(sniFirst, ','); i >= 0 {
			sniFirst = sniFirst[:i]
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
	case "dns":
		// jooony.sh line 2531:
		// code="DNS:$(b64_code "DNS|$DNS_TYPE|$ip|$DNS_DOMAIN|$DNS_PUBKEY|$PORTS")"
		dt := dnsType
		if dt == "" {
			dt = "dnstt"
		}
		raw := "DNS|" + dt + "|" + ip + "|" + dnsDomain + "|" + dnsPubkey + "|" + ports
		return "DNS:" + base64.StdEncoding.EncodeToString([]byte(raw))
	case "smtp":
		// jooony.sh line 2668:
		// code="SMTP:$(b64_code "SMTP|$ip|$SMTP_PORT|$PORTS")"
		raw := "SMTP|" + ip + "|" + smtpPort + "|" + ports
		return "SMTP:" + base64.StdEncoding.EncodeToString([]byte(raw))
	}
	return ""
}

// buildForeignConfig generates the real sing-box config.json for a foreign (exit) server
// in reality or hysteria2 mode, matching jooony.sh gen_foreign_config().
// Port fields are JSON integers (uint16), NOT strings.
func buildForeignConfig(port, uuid, priv, pub, sid, sniList, hypass, obfs string) ([]byte, error) {
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: must be 1-65535", port)
	}
	// Build vless inbounds for each SNI in SNI_LIST (one port per SNI: PORT+i)
	var inbounds []map[string]interface{}
	if sniList != "" {
		for i, sni := range strings.Split(sniList, ",") {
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
				"listen_port":  lp,
				"users":       []map[string]interface{}{{"name": "sb", "uuid": uuid}},
				"tls": map[string]interface{}{
					"enabled":     true,
					"server_name": sni,
					"reality": map[string]interface{}{
						"enabled":     true,
						"handshake": map[string]interface{}{"server": sni, "server_port": 443},
						"private_key": priv,
						"short_id":    []string{sid},
					},
				},
				"multiplex": map[string]interface{}{"enabled": true, "padding": true},
			})
		}
	}
	// Hysteria2 inbound — listen_port is integer
	inbounds = append(inbounds, map[string]interface{}{
		"type":          "hysteria2",
		"tag":           "hy2-in",
		"listen":        "::",
		"listen_port":   portNum,
		"users":         []map[string]interface{}{{"name": "sb", "password": hypass}},
		"obfs":          map[string]interface{}{"type": "salamander", "password": obfs},
		"tls":           map[string]interface{}{
			"enabled":          true,
			"alpn":             []string{"h3"},
			"certificate_path": sbDir() + "/cert.pem",
			"key_path":         sbDir() + "/key.pem",
		},
	})

	cfg := map[string]interface{}{
		"log":      map[string]interface{}{"level": "warn", "timestamp": true},
		"inbounds": inbounds,
		"outbounds": []map[string]interface{}{{"type": "direct", "tag": "direct"}},
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return b, err
}

// buildIranConfig generates the real sing-box config.json for an Iran (entry) server
// in reality or hysteria2 mode, matching jooony.sh gen_iran_config().
// Port fields are JSON integers (uint16), NOT strings.
func buildIranConfig(mode, peer, port, uuid, pub, sid, sni, hypass, obfs, ports string) ([]byte, error) {
	// Validate main port as int
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: must be 1-65535", port)
	}
	// Inbounds: direct forward for each port in PORTS
	var inbounds []map[string]interface{}
	if ports != "" {
		for _, p := range strings.Fields(ports) {
			// Support "listen=target" mapping format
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
					ln, _ := strconv.Atoi(p)
					if ln < 1 || ln > 65535 {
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
	}

	var outbounds []map[string]interface{}
	switch mode {
	case "hysteria2":
		outbounds = []map[string]interface{}{{
			"type":        "hysteria2",
			"tag":         "tunnel",
			"server":      peer,
			"server_port":  portNum,
			"password":    hypass,
			"obfs":        map[string]interface{}{"type": "salamander", "password": obfs},
			"tls": map[string]interface{}{
				"enabled": true, "server_name": sni, "alpn": []string{"h3"}, "insecure": true,
			},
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
		"log":      map[string]interface{}{"level": "warn", "timestamp": true},
		"inbounds": inbounds,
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

// POST /api/tunnel/create — 3-step form submit: build config for the selected
// role+mode and apply it (dry-run safe via SB_DIR, sing-box check before write).
func apiTunnelCreateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Mode         string `json:"mode"`
		Role         string `json:"role"`   // iran | foreign (step 2 selection)
		Port         string `json:"port"`
		SNI          string `json:"sni"`
		SNIList      string `json:"sni_list"`
		Peer         string `json:"peer"`   // remote IP (Iran side: foreign IP)
		ConnectCode  string `json:"connect_code"` // Iran side: pasted SB2:...
		Ports        string `json:"ports"` // Iran side: forwarded ports
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if !validModes[body.Mode] {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid mode: " + body.Mode})
		return
	}
	if body.Role != "iran" && body.Role != "foreign" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "role must be 'iran' or 'foreign'"})
		return
	}

	// Not yet wired in the panel backend: honest CLI fallback message.
	// ponytail: sni-spoof/backpack/smtp/dns builders not wired yet — show CLI message instead of faking success
	switch body.Mode {
	case "sni-spoof", "backpack", "smtp", "dns":
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{
			"ok":    false,
			"cli":   true,
			"error": "برای این موتور فعلاً از CLI استیبل استفاده کن — مرحله بعدی به پنل وصل می‌شه",
		})
		return
	}

	// --- reality / hysteria2: real creation ---
	snapshotFiles()
	sc := getStateConf()

	// Step 1 validation
	if body.Port != "" {
		n, err := strconv.Atoi(body.Port)
		if err != nil || n < 1 || n > 65535 {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid port: " + body.Port})
			return
		}
	}
	port := body.Port
	if port == "" {
		port = sc["PORT"]
	}
	if port == "" {
		port = "8443"
	}
	sni := body.SNI
	if sni == "" {
		sni = sc["SNI"]
	}
	if sni == "" {
		sni = "www.bing.com"
	}
	sniList := body.SNIList
	if sniList == "" {
		sniList = sc["SNI_LIST"]
	}
	if sniList == "" {
		sniList = "www.bing.com,www.cloudflare.com,cdn.jsdelivr.net"
	}
	for _, s := range strings.Split(sniList, ",") {
		if s = strings.TrimSpace(s); s != "" && !validSNI(s) {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid SNI in list: " + s})
			return
		}
	}
	peer := strings.TrimSpace(body.Peer)
	if peer != "" && net.ParseIP(peer) == nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "peer must be a valid IP"})
		return
	}
	if peer == "" {
		peer = sc["PEER"]
	}
	ip := sc["IP"]
	if ip == "" {
		ip = getRoleInfo().IPv4
	}

	var cfgBytes []byte
	var connectCode string
	var err error

	if body.Role == "foreign" {
		// Foreign = exit side: create code. Generate or reuse credentials.
		uuid := sc["UUID"]
		priv := sc["PRIV"]
		pub := sc["PUB"]
		sid := sc["SID"]
		hypass := sc["HYPASS"]
		obfs := sc["OBFS"]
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
		cfgBytes, err = buildForeignConfig(port, uuid, priv, pub, sid, sniList, hypass, obfs)
		if err != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "failed to build config: " + err.Error()})
			return
		}
		if err := validateConfigBytes(sbBinaryPath(), cfgBytes); err != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		connectCode = buildConnectCode(body.Mode, ip, peer, port, uuid, priv, pub, sid, sni, sniList, hypass, obfs, "", "", "", sc["PORTS"], "", "", "", "", "")

		// Persist new credentials + mode into state.conf
		entries := map[string]string{
			"MODE": body.Mode, "PORT": port, "SNI": sni, "SNI_LIST": sniList,
			"UUID": uuid, "PRIV": priv, "PUB": pub, "SID": sid,
			"HYPASS": hypass, "OBFS": obfs, "ROLE": "foreign",
		}
		if ip != "" {
			entries["IP"] = ip
		}
		if peer != "" {
			entries["PEER"] = peer
		}
		if err := writeStateConfEntry("MODE", body.Mode); err != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "failed to write state.conf"})
			return
		}
		for k, v := range entries {
			if v != "" {
				_ = writeStateConfEntry(k, v)
			}
		}
	} else {
		// Iran = entry side: decode pasted SB2 code (zero shell injection).
		cf, err := parseSB2Code(body.ConnectCode)
		if err != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		peer = cf["IP"]
		port = cf["PORT"]
		hypass := cf["HYPASS"]
		obfs := cf["OBFS"]
		ports := strings.TrimSpace(body.Ports)
		if ports == "" {
			ports = sc["PORTS"]
		}
		cfgBytes, err = buildIranConfig(body.Mode, peer, port, cf["UUID"], cf["PUB"], cf["SID"], cf["SNI_FIRST"], hypass, obfs, ports)
		if err != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := validateConfigBytes(sbBinaryPath(), cfgBytes); err != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		// Persist decoded credentials + mode
		entries := map[string]string{
			"MODE": body.Mode, "PORT": port, "PEER": peer, "IP": peer,
			"UUID": cf["UUID"], "PUB": cf["PUB"], "SID": cf["SID"],
			"HYPASS": hypass, "OBFS": obfs, "SNI": cf["SNI_FIRST"],
			"SNI_LIST": cf["SNI_LIST"], "ROLE": "iran", "PORTS": ports,
		}
		if err := writeStateConfEntry("MODE", body.Mode); err != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "failed to write state.conf"})
			return
		}
		for k, v := range entries {
			if v != "" {
				_ = writeStateConfEntry(k, v)
			}
		}
		// Iran side: connect code is the one pasted
		connectCode = body.ConnectCode
	}

	// Write validated config (already sing-box checked above)
	if err := writeConfigJSON(cfgBytes); err != nil {
		rollbackRestore()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "failed to write config.json"})
		return
	}
	_ = writeStateConfEntry("SB2", connectCode)

	// Live server: restart service
	if isLiveServer() {
		if serr := ensureSBTunnelService(); serr != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": serr.Error()})
			return
		}
	}

	// 45s auto-rollback timer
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

	writeJSON(w, map[string]interface{}{
		"ok":           true,
		"mode":         body.Mode,
		"role":         body.Role,
		"port":         port,
		"sni":          sni,
		"connect_code": connectCode,
		"rollback":     true,
		"rollback_s":   45,
	})
}

// GET /api/tunnel — current active mode, port, sni, connect code
func apiTunnelViewHandler(w http.ResponseWriter, r *http.Request) {
	if !requireAuth(w, r) {
		return
	}
	sc := getStateConf()
	mode := sc["MODE"]
	port := sc["PORT"]
	sni := sc["SNI"]
	if sni == "" {
		sni = "www.bing.com"
	}
	// Build real connect code from state.conf values
	connectCode := buildConnectCode(
		mode,
		sc["IP"],       // ip
		sc["PEER"],     // peer
		port,           // port
		sc["UUID"],     // uuid
		sc["PRIV"],     // priv
		sc["PUB"],      // pub
		sc["SID"],      // sid
		sni,            // sni
		sc["SNI_LIST"], // sniList
		sc["HYPASS"],   // hypass
		sc["OBFS"],     // obfs
		sc["BP_TOKEN"], // bpToken
		sc["BP_TRANSPORT"], // bpTransport
		sc["BP_SNI"],   // bpSni
		sc["PORTS"],    // ports
		sc["BP_UDP"],   // bpUdp
		sc["DNS_TYPE"], // dnsType
		sc["DNS_DOMAIN"], // dnsDomain
		sc["DNS_PUBKEY"], // dnsPubkey
		sc["SMTP_PORT"], // smtpPort
	)
	// Prefer SB2: key if already stored in state.conf
	if sb2 := sc["SB2"]; sb2 != "" {
		connectCode = sb2
	}
	writeJSON(w, map[string]interface{}{
		"ok":           true,
		"mode":         mode,
		"port":         port,
		"sni":          sni,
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

// POST /api/tunnel/switch {mode, port, sni}
func apiTunnelSwitchHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Mode string `json:"mode"`
		Port string `json:"port"`
		SNI  string `json:"sni"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	// Strict allowlist validation — zero shell injection
	if !validModes[body.Mode] {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid mode: " + body.Mode})
		return
	}
	if body.Port != "" {
		n, err := strconv.Atoi(body.Port)
		if err != nil || n < 1 || n > 65535 {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid port: " + body.Port})
			return
		}
	}
	if body.SNI != "" && !validSNI(body.SNI) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid SNI"})
		return
	}

	// Modes requiring extra fields not yet in the form
	switch body.Mode {
	case "sni-spoof", "backpack", "smtp", "dns":
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{
			"ok":    false,
			"cli":   true,
			"error": "برای این موتور فعلاً از CLI استیبل استفاده کن — مرحله بعدی به پنل وصل می‌شه",
		})
		return
	}

	// Snapshot for rollback
	snapshotFiles()

	// Read current state
	sc := getStateConf()
	role := sc["ROLE"]

	// Generate or reuse credentials
	uuid := sc["UUID"]
	priv := sc["PRIV"]
	pub := sc["PUB"]
	sid := sc["SID"]
	hypass := sc["HYPASS"]
	obfs := sc["OBFS"]
	sniList := sc["SNI_LIST"]

	// For foreign role: generate new credentials if missing
	if role == "foreign" || role == "" {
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
		if sniList == "" {
			sniList = "www.bing.com,www.cloudflare.com,cdn.jsdelivr.net"
		}
	} else {
		// Iran role: reuse existing or generate minimal
		if uuid == "" {
			uuid = genUUID()
		}
		if pub == "" {
			pub = genRandomHex(64)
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
	}

	// Determine values for config
	port := body.Port
	if port == "" {
		port = sc["PORT"]
	}
	if port == "" {
		port = "8443"
	}
	sni := body.SNI
	if sni == "" {
		sni = sc["SNI"]
	}
	if sni == "" {
		sni = "www.bing.com"
	}
	peer := sc["PEER"]
	ip := sc["IP"]

	// Write new state entries
	if err := writeStateConfEntry("MODE", body.Mode); err != nil {
		rollbackRestore()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "failed to write state.conf"})
		return
	}
	entries := map[string]string{
		"PORT": port, "SNI": sni, "UUID": uuid, "PRIV": priv,
		"PUB": pub, "SID": sid, "HYPASS": hypass, "OBFS": obfs,
	}
	if sniList != "" {
		entries["SNI_LIST"] = sniList
	}
	for k, v := range entries {
		if v != "" {
			_ = writeStateConfEntry(k, v)
		}
	}

	// Build real config.json
	var cfgBytes []byte
	var err error
	switch role {
	case "iran":
		ports := sc["PORTS"]
		cfgBytes, err = buildIranConfig(body.Mode, peer, port, uuid, pub, sid, sni, hypass, obfs, ports)
	default: // foreign or empty
		cfgBytes, err = buildForeignConfig(port, uuid, priv, pub, sid, sniList, hypass, obfs)
	}
	if err != nil {
		rollbackRestore()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "failed to build config: " + err.Error()})
		return
	}

	// Validate with sing-box check on a temp file BEFORE overwriting config.json
	if err := validateConfigBytes(sbBinaryPath(), cfgBytes); err != nil {
		rollbackRestore()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	if err := writeConfigJSON(cfgBytes); err != nil {
		rollbackRestore()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "failed to write config.json"})
		return
	}

	// On live server: restart service
	if isLiveServer() {
		// Restart sb-tunnel.service
		if out, serr := exec.Command("systemctl", "restart", "sb-tunnel.service").CombinedOutput(); serr != nil {
			rollbackRestore()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "systemctl restart failed: " + strings.TrimSpace(string(out))})
			return
		}
	}

	// Start 45s auto-rollback timer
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

	// Build real connect code
	connectCode := buildConnectCode(
		body.Mode, ip, peer, port, uuid, priv, pub, sid,
		sni, sniList, hypass, obfs,
		"", "", "", sc["PORTS"], "", "", "", "", "",
	)

	writeJSON(w, map[string]interface{}{
		"ok":           true,
		"mode":         body.Mode,
		"port":         port,
		"sni":          sni,
		"connect_code": connectCode,
		"rollback":     true,
		"rollback_s":   45,
	})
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
	// SB_DIR: if set, use it instead of /opt/sb-tunnel for all data files
	if env := os.Getenv("SB_DIR"); env != "" {
		sbDirOverride = env
	}

	panelConf := "/opt/sb-tunnel/panel.conf"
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
		fmt.Printf("Generated password: %s (saved to %s)\n", config.Password, panelConf)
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

	// Register tunnel API routes
	mux.HandleFunc("/api/tunnel", apiTunnelViewHandler)
	mux.HandleFunc("/api/tunnel/switch", apiTunnelSwitchHandler)
	mux.HandleFunc("/api/tunnel/create", apiTunnelCreateHandler)
	mux.HandleFunc("/api/tunnel/confirm", apiTunnelConfirmHandler)
	mux.HandleFunc("/api/tunnel/rollback", apiTunnelRollbackHandler)

	// Existing API routes
	mux.HandleFunc("/api/status", apiStatusHandler)
	mux.HandleFunc("/api/role", apiRoleHandler)
	mux.HandleFunc("/api/service/action", apiServiceActionHandler)
	mux.HandleFunc("/api/logs", apiLogsHandler)
	mux.HandleFunc("/api/benchmark", apiBenchmarkHandler)
	mux.HandleFunc("/api/backup", apiBackupHandler)
	mux.HandleFunc("/logout", logoutHandler)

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

	port := "7788"
	if p := os.Getenv("PANEL_PORT"); p != "" {
		port = p
	}
	fmt.Printf("jooony-panel listening on 0.0.0.0:%s\n", port)
	_ = http.ListenAndServe("0.0.0.0:"+port, mux)
}
