package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

type PanelConfig struct {
	Password string
}

var (
	config   PanelConfig
	sessMu   sync.Mutex
	sessions = map[string]time.Time{}
)

const sessionTTL = 24 * time.Hour

// allowed sb-tunnel systemd units: strict whitelist, zero shell interpolation
var unitRe = regexp.MustCompile(`^sb-tunnel(-[a-z0-9]+)?\.service$`)

func allowedUnits() []string {
	out, err := exec.Command("systemctl", "list-unit-files", "sb-tunnel*.service", "--no-pager", "--no-legend").Output()
	if err != nil {
		return []string{}
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		n := f[0]
		if unitRe.MatchString(n) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		names = []string{"sb-tunnel.service"}
	}
	return names
}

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
	out, err := exec.Command("systemctl", "list-units", "sb-tunnel*", "--all", "--no-pager", "--no-legend", "--plain").Output()
	if err != nil {
		return []map[string]interface{}{}
	}
	units := []map[string]interface{}{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		desc := ""
		if len(f) > 4 {
			desc = strings.Join(f[4:], " ")
		}
		units = append(units, map[string]interface{}{
			"name":        f[0],
			"load":        f[1],
			"active":      f[2],
			"sub":         f[3],
			"description": desc,
		})
	}
	return units
}

func getStateConf() map[string]string {
	res := map[string]string{}
	b, err := os.ReadFile("/opt/sb-tunnel/state.conf")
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
		"tunnel":  map[string]interface{}{"units": getUnits()},
		"summary": summaryForAPI(),
	}
	writeJSON(w, combined)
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

	// ICMP latency
	rtt, pingErr := runPing(target)
	pingOK := pingErr == nil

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

	// UDP 53 check (best-effort: send DNS probe, treat timeout as likely blocked)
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

	writeJSON(w, map[string]interface{}{
		"ok":        true,
		"target":    target,
		"rtt_ms":    rtt,
		"ping":      map[string]interface{}{"ok": pingOK},
		"tcp":       tcp,
		"udp53":     udp53,
		"recommend": buildRecommendations(rtt, pingOK, tcp, udp53),
	})
}

func runPing(target string) (int, error) {
	// ping -c 2 -W 1 -n; parse rtt mean; 0 = unreachable
	cmd := exec.Command("ping", "-c", "2", "-W", "1", "-n", target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "rtt") && strings.Contains(line, "avg") {
			// "rtt min/avg/max/mdev = 10.123/12.456/14.789/0.234 ms"
			parts := strings.Split(line, "=")
			if len(parts) > 1 {
				nums := strings.Fields(strings.ReplaceAll(strings.TrimSuffix(parts[1], " ms"), "/", " "))
				if len(nums) >= 2 {
					if f, perr := strconv.ParseFloat(nums[1], 64); perr == nil {
						return int(f + 0.5), nil
					}
				}
			}
		}
	}
	if strings.Contains(string(out), "100% packet loss") {
		return 0, fmt.Errorf("packet loss")
	}
	return 0, nil
}

func buildRecommendations(rtt int, pingOK bool, tcp map[string]bool, udp53 bool) []map[string]interface{} {
	t443, t8443, t587 := tcp["443"], tcp["8443"], tcp["587"]
	recs := []struct {
		name   string
		good   bool
		reason string
	}{
		{"Reality", t443 || t8443, "TLS camouflage via SNI — port 443" + portNote(t443)},
		{"Hysteria2", udp53, "QUIC/UDP fast tunnel — needs open UDP 53"},
		{"SNI-Spoofing-Go", t443 || t8443, "Anti-DPI SNI spoof — port 443" + portNote(t443)},
		{"SMTP", t587, "SMTP framing — port 587" + portNote(t587)},
		{"DNS", udp53, "UDP 53 DNS tunnel — probe " + probeNote(udp53)},
	}
	out := []map[string]interface{}{}
	for _, rc := range recs {
		out = append(out, map[string]interface{}{
			"name":     rc.name,
			"good":     rc.good,
			"rtt_ms":   rtt,
			"reason":   rc.reason,
		})
	}
	// rank: good first, then lower RTT, then name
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
	files := []string{}
	if _, err := os.Stat("/opt/sb-tunnel/state.conf"); err == nil {
		files = append(files, "state.conf")
	}
	if _, err := os.Stat("/opt/sb-tunnel/config.json"); err == nil {
		files = append(files, "config.json")
	}
	if len(files) == 0 {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "nothing to back up"})
		return
	}
	cmd2 := exec.Command("tar", append([]string{"czf", "-", "-C", "/opt/sb-tunnel"}, files...)...)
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

func main() {
	panelConf := "/opt/sb-tunnel/panel.conf"
	if envPass := os.Getenv("PANEL_PASS"); envPass != "" {
		config.Password = envPass
	} else if data, err := os.ReadFile(panelConf); err == nil && strings.TrimSpace(string(data)) != "" {
		config.Password = strings.TrimSpace(string(data))
	} else {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		config.Password = base64.RawURLEncoding.EncodeToString(b)
		_ = os.WriteFile(panelConf, []byte(config.Password), 0600)
		fmt.Printf("Generated password: %s (saved to %s)\n", config.Password, panelConf)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/logout", logoutHandler)
	mux.HandleFunc("/api/status", apiStatusHandler)
	mux.HandleFunc("/api/service/action", apiServiceActionHandler)
	mux.HandleFunc("/api/logs", apiLogsHandler)
	mux.HandleFunc("/api/benchmark", apiBenchmarkHandler)
	mux.HandleFunc("/api/backup", apiBackupHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(pageHTML))
	})

	port := "7788"
	if p := os.Getenv("PANEL_PORT"); p != "" {
		port = p
	}
	fmt.Printf("jooony-panel listening on 0.0.0.0:%s\n", port)
	_ = http.ListenAndServe("0.0.0.0:"+port, mux)
}
