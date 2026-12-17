package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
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

func newSession() string {
	b := make([]byte, 32)
	io.ReadFull(rand.Reader, b)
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

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(pageHTML))
		return
	}
	var pw string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct{ Password string `json:"password"` }
		json.NewDecoder(r.Body).Decode(&body)
		pw = body.Password
	} else {
		pw = r.FormValue("password")
	}
	if subtle.ConstantTimeCompare([]byte(pw), []byte(config.Password)) != 1 || pw == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid password"}`))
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
	w.Write([]byte(`{"ok":true}`))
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
	w.Write([]byte(`{"ok":true}`))
}

func apiStatusHandler(w http.ResponseWriter, r *http.Request) {
	if !validSession(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unauthorized"}`))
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
		"summary": getStateConf(),
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(combined)
}

func main() {
	panelConf := "/opt/sb-tunnel/panel.conf"

	if envPass := os.Getenv("PANEL_PASS"); envPass != "" {
		config.Password = envPass
	} else if data, err := os.ReadFile(panelConf); err == nil && strings.TrimSpace(string(data)) != "" {
		config.Password = strings.TrimSpace(string(data))
	} else {
		b := make([]byte, 16)
		io.ReadFull(rand.Reader, b)
		config.Password = base64.RawURLEncoding.EncodeToString(b)
		os.WriteFile(panelConf, []byte(config.Password), 0600)
		fmt.Printf("Generated password: %s (saved to %s)\n", config.Password, panelConf)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/logout", logoutHandler)
	mux.HandleFunc("/api/status", apiStatusHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(pageHTML))
	})

	port := "7788"
	if p := os.Getenv("PANEL_PORT"); p != "" {
		port = p
	}

	fmt.Printf("jooony-panel listening on 0.0.0.0:%s\n", port)
	http.ListenAndServe("0.0.0.0:"+port, mux)
}
