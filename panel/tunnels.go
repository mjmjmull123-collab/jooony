// tunnels.go — multi-tunnel isolation: one state dir, config and systemd unit
// (sb-tun-<id>.service) per tunnel under $SB_DIR/tunnels/<id>/. Legacy
// sb-tunnel.service (root files) keeps working and is never stopped when a new
// tunnel is created.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// applyMu serializes tunnel applies (curTun is package-global during apply).
var applyMu sync.Mutex

// curTun is non-nil while applyTunnel writes a multi-tunnel record.
var curTun *tunCtx

type tunCtx struct {
	id   string
	mode string
}

var (
	tunIDRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	tunUnitRe    = regexp.MustCompile(`^sb-tun-[a-z0-9][a-z0-9_-]{0,31}(-(sgo|udp|restart))?\.(service|timer)$`)
	legacyUnitRe = regexp.MustCompile(`^sb-tunnel(-[a-z0-9]+)?\.service$`)
)

func tunnelsRoot() string        { return sbDir() + "/tunnels" }
func tunnelDir(id string) string { return tunnelsRoot() + "/" + id }
func tunUnit(id string) string   { return "sb-tun-" + id + ".service" }
func tunHelperUnit(id, suf string) string {
	return "sb-tun-" + id + "-" + suf + ".service"
}
func tunRestartTimerUnit(id string) string { return "sb-tun-" + id + "-restart.timer" }
func tunRestartSvcUnit(id string) string   { return "sb-tun-" + id + "-restart.service" }

func autoRestartAllowed(every string) bool {
	switch every {
	case "", "off", "1h", "2h", "6h", "12h":
		return true
	}
	return false
}

// applyAutoRestartTimer writes/removes the per-tunnel systemd timer that
// restarts only sb-tun-<id>.service. In dry-run it only manages unit files.
func applyAutoRestartTimer(id, every string) error {
	if !tunIDRe.MatchString(id) {
		return fmt.Errorf("invalid tunnel id")
	}
	if !autoRestartAllowed(every) {
		return fmt.Errorf("auto-restart must be one of off,1h,2h,6h,12h")
	}
	timer := tunRestartTimerUnit(id)
	svc := tunRestartSvcUnit(id)
	if every == "" || every == "off" {
		if isLiveServer() {
			systemctlWithTimeout(20*time.Second, "disable", "--now", timer)
			systemctlWithTimeout(20*time.Second, "stop", timer)
		}
		_ = os.Remove(filepath.Join(unitDir(), timer))
		_ = os.Remove(filepath.Join(unitDir(), svc))
		if isLiveServer() {
			systemctlWithTimeout(20*time.Second, "daemon-reload")
		}
		return nil
	}
	if err := os.MkdirAll(unitDir(), 0700); err != nil {
		return err
	}
	scBin, err := exec.LookPath("systemctl")
	if err != nil || scBin == "" {
		scBin = "/usr/bin/systemctl"
	}
	svcBody := fmt.Sprintf(`[Unit]
Description=sb-tun %s scheduled restart

[Service]
Type=oneshot
ExecStart=%s restart %s
`, id, scBin, tunUnit(id))
	timerBody := fmt.Sprintf(`[Unit]
Description=sb-tun %s auto-restart timer (%s)

[Timer]
OnActiveSec=%s
OnUnitActiveSec=%s
AccuracySec=1min
Unit=%s

[Install]
WantedBy=timers.target
`, id, every, every, every, svc)
	if err := os.WriteFile(filepath.Join(unitDir(), svc), []byte(svcBody), 0644); err != nil {
		return fmt.Errorf("write %s: %w", svc, err)
	}
	if err := os.WriteFile(filepath.Join(unitDir(), timer), []byte(timerBody), 0644); err != nil {
		return fmt.Errorf("write %s: %w", timer, err)
	}
	if isLiveServer() {
		if out, err := systemctlWithTimeout(20*time.Second, "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %s", strings.TrimSpace(string(out)))
		}
		if out, err := systemctlWithTimeout(20*time.Second, "enable", "--now", timer); err != nil {
			return fmt.Errorf("systemctl enable --now %s failed: %s", timer, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func sanitizeTunID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_'
		if ok {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 24 {
		out = strings.Trim(out[:24], "-")
	}
	if out == "" || !tunIDRe.MatchString(out) {
		out = "tun"
	}
	return out
}

func allocTunID(name string) string {
	base := sanitizeTunID(name)
	if name == "" {
		base = "tun"
	}
	for i := 0; i < 64; i++ {
		id := base
		if i > 0 {
			id = base + "-" + strconv.Itoa(i+1)
		}
		if !tunIDRe.MatchString(id) {
			id = "tun"
			if i > 0 {
				id = "tun-" + strconv.Itoa(i+1)
			}
		}
		if _, err := os.Stat(tunnelDir(id)); os.IsNotExist(err) {
			return id
		}
	}
	return "tun-" + genRandomHex(8)
}

type tunnelMeta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Mode        string `json:"mode"`
	Role        string `json:"role"`
	Port        string `json:"port"`
	SNI         string `json:"sni"`
	SNIList     string `json:"sni_list"`
	Ports       string `json:"ports"`
	Peer        string `json:"peer"`
	EntryIP     string `json:"entry_ip"`
	ExitIP      string `json:"exit_ip"`
	FakeSNI     string `json:"fake_sni"`
	ConnectIP   string `json:"connect_ip"`
	SGOPort     string `json:"sgo_port"`
	Fragment    string `json:"fragment"`
	ConnectCode string `json:"connect_code"`
	Unit        string `json:"unit"`
	AutoRestart string `json:"auto_restart,omitempty"`
	Watchdog    bool   `json:"watchdog,omitempty"`
	// WatchdogMode: off | alert | auto. Legacy v1.3.0 state only has the
	// boolean Watchdog (true → auto, false/unset → off).
	WatchdogMode string `json:"watchdog_mode,omitempty"`
	Created      string `json:"created"`
	Updated      string `json:"updated"`

	// Paired (mother ↔ remote node) bookkeeping so delete can clean both sides.
	RemoteNodeID   string `json:"remote_node_id,omitempty"`
	RemoteNodeIP   string `json:"remote_node_ip,omitempty"`
	RemoteTunnelID string `json:"remote_tunnel_id,omitempty"`
}

func tunMetaPath(id string) string { return tunnelDir(id) + "/meta.json" }

func readTunnelMeta(id string) (tunnelMeta, error) {
	var m tunnelMeta
	b, err := os.ReadFile(tunMetaPath(id))
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

func saveTunnelMeta(m tunnelMeta) error {
	if err := os.MkdirAll(tunnelDir(m.ID), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := tunMetaPath(m.ID) + ".part"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, tunMetaPath(m.ID))
}

func listTunnelMetas() []tunnelMeta {
	ents, err := os.ReadDir(tunnelsRoot())
	if err != nil {
		return nil
	}
	var out []tunnelMeta
	for _, e := range ents {
		if !e.IsDir() || !tunIDRe.MatchString(e.Name()) {
			continue
		}
		if m, err := readTunnelMeta(e.Name()); err == nil {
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

func legacyUnitPresent() bool {
	if isLiveServer() {
		_, err := os.Stat("/etc/systemd/system/sb-tunnel.service")
		return err == nil
	}
	_, err := os.Stat(filepath.Join(unitDir(), "sb-tunnel.service"))
	return err == nil
}

// legacyTunnelPresent reports whether a real legacy single-tunnel install is
// present: sb-tunnel.service exists/is active, or a standalone root state.conf
// exists with no multi-tunnel records (the root state.conf is otherwise only a
// mirror of the most recent sb-tun-<id> tunnel and must not show a fake card).
func legacyTunnelPresent() bool {
	if legacyUnitPresent() {
		return true
	}
	if isLiveServer() && systemdUnitActive("sb-tunnel.service") == "active" {
		return true
	}
	if len(listTunnelMetas()) > 0 {
		return false
	}
	sc := readStateConf(filepath.Join(sbDir(), "state.conf"))
	return sc["MODE"] != "" && sc["PORT"] != ""
}

// mirrorTunnelToRoot keeps the legacy root state/config in sync with the most
// recent tunnel (old single-tunnel API view) unless a real legacy unit exists.
func mirrorTunnelToRoot(id string) {
	if legacyUnitPresent() {
		return
	}
	dir := tunnelDir(id)
	for _, name := range []string{"state.conf", "config.json", "sgo.ini", "backpack.toml", "backpack-udp.toml"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		_ = os.WriteFile(filepath.Join(sbDir(), name), b, 0644)
	}
}

// backupTunnelDir/restore help an edit that fails midway keep the old tunnel.
func backupTunnelDir(id string) map[string][]byte {
	out := map[string][]byte{}
	ents, err := os.ReadDir(tunnelDir(id))
	if err != nil {
		return out
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(tunnelDir(id), e.Name())); err == nil {
			out[e.Name()] = b
		}
	}
	return out
}

func restoreTunnelDir(id string, backup map[string][]byte) {
	if len(backup) == 0 {
		return
	}
	for name, b := range backup {
		_ = os.WriteFile(filepath.Join(tunnelDir(id), name), b, 0600)
	}
}

func tunnelActive(m tunnelMeta) string {
	if m.Unit == "" {
		m.ID = sanitizeTunID(m.ID)
	}
	unit := tunUnit(m.ID)
	if isLiveServer() {
		st := systemdUnitActive(unit)
		if st == "" {
			st = "inactive"
		}
		return st
	}
	if _, err := os.Stat(filepath.Join(unitDir(), unit)); err == nil {
		return "active"
	}
	return "inactive"
}

// parsePortSet parses port specs ("234", "234/udp", "2340,2341", "2340-2342",
// "2096=127.0.0.1:2096", "443:8443") into exact integer ports. Ports are always
// compared as parsed integers — never as strings/substrings (234 != 2340).
func parsePortSet(raw string) map[int]bool {
	out := map[int]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '	' || r == '\n' || r == '\r'
	}) {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if i := strings.IndexByte(t, '/'); i >= 0 {
			t = t[:i]
		}
		if i := strings.IndexByte(t, '='); i >= 0 {
			t = t[:i]
		}
		if i := strings.IndexByte(t, ':'); i >= 0 {
			t = t[:i]
		}
		if i := strings.IndexByte(t, '-'); i > 0 {
			a, ea := strconv.Atoi(strings.TrimSpace(t[:i]))
			b, eb := strconv.Atoi(strings.TrimSpace(t[i+1:]))
			if ea == nil && eb == nil && a >= 1 && b <= 65535 && b >= a && b-a <= 1000 {
				for n := a; n <= b; n++ {
					out[n] = true
				}
			}
			continue
		}
		if n, err := strconv.Atoi(t); err == nil && n >= 1 && n <= 65535 {
			out[n] = true
		}
	}
	return out
}

// tunnelListenPorts returns the locally-bound ports (as exact ints) for a
// tunnel record. Comma lists, ranges, mappings and /udp suffixes all parse.
func tunnelListenPorts(port, ports string) map[int]bool {
	out := parsePortSet(port)
	for p := range parsePortSet(ports) {
		out[p] = true
	}
	return out
}

// tunnelListenPortsRole returns the ports actually bound locally by a tunnel:
// Exit (foreign) binds tunnel_port only; Entry (iran) binds fwd_ports only.
// Unknown roles keep the conservative union of both.
func tunnelListenPortsRole(role, port, ports string) map[int]bool {
	switch role {
	case "foreign":
		return tunnelListenPorts(port, "")
	case "iran":
		return tunnelListenPorts("", ports)
	}
	return tunnelListenPorts(port, ports)
}

// expandSNIPorts adds the per-SNI listen ports (port, port+1, ...) used by
// reality/sni-spoof foreign inbounds.
func expandSNIPorts(out map[int]bool, port, sniList string, role, mode string) {
	if role != "foreign" {
		return
	}
	if mode != "reality" && mode != "sni-spoof" && mode != "snimode" && mode != "sgo" {
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || n < 1 || n > 65535 {
		return
	}
	count := 0
	for _, s := range strings.Split(sniList, ",") {
		if strings.TrimSpace(s) != "" {
			count++
		}
	}
	if count == 0 {
		count = len(strings.Split(defaultSNIList, ","))
	}
	if count == 0 {
		count = 1
	}
	for i := 0; i < count && n+i <= 65535; i++ {
		out[n+i] = true
	}
}

// checkTunnelPortConflicts compares candidate ports against active tunnels on
// this server (same role) using parsed integer ports.
func checkTunnelPortConflicts(excludeID, mode, port, ports, sniList, role string) []string {
	if excludeID == "" && port == "" && ports == "" {
		return nil
	}
	want := tunnelListenPortsRole(role, port, ports)
	expandSNIPorts(want, port, sniList, role, mode)
	if len(want) == 0 {
		return nil
	}
	var conflicts []string
	for _, m := range listTunnelMetas() {
		if m.ID == excludeID {
			continue
		}
		if role != "" && m.Role != "" && m.Role != role {
			continue
		}
		if tunnelActive(m) != "active" {
			continue
		}
		have := tunnelListenPortsRole(m.Role, m.Port, m.Ports)
		expandSNIPorts(have, m.Port, m.SNIList, m.Role, m.Mode)
		var hit []int
		for p := range want {
			if have[p] {
				hit = append(hit, p)
			}
		}
		if len(hit) > 0 {
			sort.Ints(hit)
			hs := make([]string, len(hit))
			for i, p := range hit {
				hs[i] = strconv.Itoa(p)
			}
			name := m.Name
			if name == "" {
				name = m.ID
			}
			conflicts = append(conflicts, fmt.Sprintf("port %s already used by tunnel %q", strings.Join(hs, ", "), name))
		}
	}
	return conflicts
}

func tunnelUnitContent(id, mode, execStart string) string {
	return fmt.Sprintf(`[Unit]
Description=sb-tunnel %s (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=%s
ExecStart=%s
Restart=on-failure
RestartSec=3
TimeoutStartSec=15
LimitNOFILE=1048576
TasksMax=infinity
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
`, id, mode, tunnelDir(id), execStart)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// finalizeTunnel writes isolated sb-tun-<id>.service (+ optional -sgo/-udp
// helper units) and starts them on live servers. Existing tunnels untouched.
func finalizeTunnel(id, mode string) ([]string, error) {
	dir := tunnelDir(id)
	type unitDef struct{ name, exec string }
	var defs []unitDef
	if fileExists(filepath.Join(dir, "config.json")) {
		defs = append(defs, unitDef{tunUnit(id), binPath("sing-box") + " run -c " + filepath.Join(dir, "config.json")})
	}
	if fileExists(filepath.Join(dir, "sgo.ini")) {
		defs = append(defs, unitDef{tunHelperUnit(id, "sgo"), binPath("sni-spoofing") + " -config " + filepath.Join(dir, "sgo.ini")})
	}
	if fileExists(filepath.Join(dir, "backpack.toml")) {
		defs = append(defs, unitDef{tunUnit(id), binPath("backpack") + " -c " + filepath.Join(dir, "backpack.toml")})
	}
	if fileExists(filepath.Join(dir, "backpack-udp.toml")) {
		defs = append(defs, unitDef{tunHelperUnit(id, "udp"), binPath("backpack") + " -c " + filepath.Join(dir, "backpack-udp.toml")})
	}
	if len(defs) == 0 {
		return nil, fmt.Errorf("no tunnel artifacts produced for %s", id)
	}
	names := make([]string, 0, len(defs))
	for _, d := range defs {
		if err := os.MkdirAll(unitDir(), 0700); err != nil {
			return nil, err
		}
		content := tunnelUnitContent(id, mode, d.exec)
		if err := os.WriteFile(filepath.Join(unitDir(), d.name), []byte(content), 0644); err != nil {
			return nil, fmt.Errorf("write %s: %w", d.name, err)
		}
		names = append(names, d.name)
	}
	if isLiveServer() {
		if out, err := systemctlWithTimeout(20*time.Second, "daemon-reload"); err != nil {
			return names, fmt.Errorf("systemctl daemon-reload failed: %s", strings.TrimSpace(string(out)))
		}
		for _, u := range names {
			systemctlWithTimeout(20*time.Second, "enable", u)
			if out, err := systemctlWithTimeout(20*time.Second, "restart", u); err != nil {
				return names, fmt.Errorf("systemctl restart %s failed: %s%s", u, strings.TrimSpace(string(out)), journalTail(u))
			}
		}
		// Type=simple: restart succeeds even when the process dies right after.
		// Check, and surface the exact journal line so the card/API shows why.
		time.Sleep(600 * time.Millisecond)
		for _, u := range names {
			if st := systemdUnitActive(u); st != "active" {
				line := journalErrorLine(u)
				if line == "" {
					line = "unit is " + st
				}
				return names, fmt.Errorf("%s failed to start: %s", u, line)
			}
		}
	}
	return names, nil
}

func stopRemoveTunnelUnits(id string) {
	candidates := []string{tunUnit(id), tunHelperUnit(id, "sgo"), tunHelperUnit(id, "udp"),
		tunRestartTimerUnit(id), tunRestartSvcUnit(id)}
	if isLiveServer() {
		for _, u := range candidates {
			systemctlWithTimeout(20*time.Second, "stop", u)
			systemctlWithTimeout(20*time.Second, "disable", u)
		}
	}
	for _, u := range candidates {
		_ = os.Remove(filepath.Join(unitDir(), u))
	}
	if isLiveServer() {
		systemctlWithTimeout(20*time.Second, "daemon-reload")
	}
}

func removeTunnel(id string) error {
	watchdogForget(id)
	if id == "legacy" {
		if isLiveServer() {
			for _, u := range []string{"sb-tunnel.service", "sb-tunnel-sgo.service", "sb-tunnel-udp.service"} {
				systemctlWithTimeout(20*time.Second, "stop", u)
				systemctlWithTimeout(20*time.Second, "disable", u)
			}
		}
		for _, u := range []string{"sb-tunnel.service", "sb-tunnel-sgo.service", "sb-tunnel-udp.service"} {
			_ = os.Remove(filepath.Join(unitDir(), u))
		}
		if isLiveServer() {
			systemctlWithTimeout(20*time.Second, "daemon-reload")
		}
		for _, f := range []string{"config.json", "state.conf", "sgo.ini", "backpack.toml", "backpack-udp.toml"} {
			_ = os.Remove(filepath.Join(sbDir(), f))
		}
		return nil
	}
	if !tunIDRe.MatchString(id) {
		return fmt.Errorf("invalid tunnel id")
	}
	stopRemoveTunnelUnits(id)
	if err := os.RemoveAll(tunnelDir(id)); err != nil {
		return err
	}
	if !legacyUnitPresent() {
		for _, f := range []string{"config.json", "state.conf", "sgo.ini", "backpack.toml", "backpack-udp.toml"} {
			_ = os.Remove(filepath.Join(sbDir(), f))
		}
	}
	return nil
}

// -------- API --------

func authForAPI(w http.ResponseWriter, r *http.Request) bool {
	if !requireAuth(w, r) {
		return false
	}
	return true
}

func apiTunnelsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	out := []map[string]interface{}{}
	if legacyTunnelPresent() {
		sc := getStateConf()
		mode := panelMode(sc["MODE"])
		unit := "sb-tunnel.service"
		act := "inactive"
		if isLiveServer() {
			act = systemdUnitActive(unit)
			if act == "" {
				act = "inactive"
			}
		} else {
			act = "inactive"
		}
		out = append(out, map[string]interface{}{
			"id": "legacy", "name": "legacy", "mode": mode, "role": sc["ROLE"],
			"port": sc["PORT"], "sni": sc["SNI"], "ports": sc["PORTS"], "peer": sc["PEER"],
			"entry_ip": sc["ENTRY_IP"], "exit_ip": sc["EXIT_IP"],
			"fake_sni": sc["FAKE_SNI"], "connect_ip": sc["CONNECT_IP"], "sgo_port": sc["SGO_PORT"],
			"unit": unit, "active": act == "active", "state": act, "legacy": true,
			"connect_code": sc["SB2"], "updated": sc["TUN_UPDATED"],
		})
	}
	for _, m := range listTunnelMetas() {
		act := tunnelActive(m)
		helpers := []string{}
		if fileExists(filepath.Join(unitDir(), tunHelperUnit(m.ID, "sgo"))) {
			helpers = append(helpers, tunHelperUnit(m.ID, "sgo"))
		}
		if fileExists(filepath.Join(unitDir(), tunHelperUnit(m.ID, "udp"))) {
			helpers = append(helpers, tunHelperUnit(m.ID, "udp"))
		}
		out = append(out, map[string]interface{}{
			"id": m.ID, "name": m.Name, "mode": m.Mode, "role": m.Role, "port": m.Port,
			"sni": m.SNI, "sni_list": m.SNIList, "ports": m.Ports, "peer": m.Peer,
			"entry_ip": m.EntryIP, "exit_ip": m.ExitIP, "fake_sni": m.FakeSNI,
			"connect_ip": m.ConnectIP, "sgo_port": m.SGOPort, "fragment": m.Fragment,
			"unit": tunUnit(m.ID), "helpers": helpers, "active": act == "active",
			"state": act, "legacy": false, "connect_code": m.ConnectCode,
			"auto_restart":   m.AutoRestart,
			"watchdog":       m.Watchdog,
			"watchdog_mode":  m.watchdogMode(),
			"watchdog_state": watchdogStateSnapshot(m.ID),
			"created":        m.Created, "updated": m.Updated,
			"remote_node_id": m.RemoteNodeID, "remote_node_ip": m.RemoteNodeIP,
			"remote_tunnel_id": m.RemoteTunnelID,
		})
	}
	writeJSON(w, map[string]interface{}{"ok": true, "tunnels": out})
}

func apiTunnelsGetHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "legacy" {
		if !legacyTunnelPresent() {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "legacy tunnel not found"})
			return
		}
		sc := getStateConf()
		writeJSON(w, map[string]interface{}{"ok": true, "tunnel": map[string]interface{}{
			"id": "legacy", "name": sc["TUN_NAME"], "mode": panelMode(sc["MODE"]), "role": sc["ROLE"],
			"port": sc["PORT"], "sni": sc["SNI"], "sni_list": sc["SNI_LIST"], "ports": sc["PORTS"],
			"peer": sc["PEER"], "entry_ip": sc["ENTRY_IP"], "exit_ip": sc["EXIT_IP"],
			"fake_sni": sc["FAKE_SNI"], "connect_ip": sc["CONNECT_IP"], "sgo_port": sc["SGO_PORT"],
			"fragment": sc["FRAGMENT"], "legacy": true, "state": sc,
		}})
		return
	}
	if !tunIDRe.MatchString(id) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid tunnel id"})
		return
	}
	m, err := readTunnelMeta(id)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "tunnel not found"})
		return
	}
	st := readStateConf(filepath.Join(tunnelDir(id), "state.conf"))
	writeJSON(w, map[string]interface{}{"ok": true, "tunnel": m, "state": st})
}

func apiTunnelsActionHandler(w http.ResponseWriter, r *http.Request) {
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
	act := strings.ToLower(strings.TrimSpace(body.Action))
	if act != "start" && act != "stop" && act != "restart" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "action must be start, stop or restart"})
		return
	}
	id := strings.TrimSpace(body.ID)
	var units []string
	if id == "legacy" {
		if !legacyTunnelPresent() {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "legacy tunnel not found"})
			return
		}
		units = []string{"sb-tunnel.service"}
		for _, u := range []string{"sb-tunnel-sgo.service", "sb-tunnel-udp.service"} {
			if fileExists(filepath.Join(unitDir(), u)) {
				units = append(units, u)
			}
		}
	} else {
		if !tunIDRe.MatchString(id) {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid tunnel id"})
			return
		}
		if _, err := readTunnelMeta(id); err != nil {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "tunnel not found"})
			return
		}
		units = []string{tunUnit(id)}
		for _, suf := range []string{"sgo", "udp"} {
			if fileExists(filepath.Join(unitDir(), tunHelperUnit(id, suf))) {
				units = append(units, tunHelperUnit(id, suf))
			}
		}
	}
	if !isLiveServer() {
		writeJSON(w, map[string]interface{}{"ok": true, "id": id, "action": act, "units": units, "dry_run": true})
		return
	}
	for _, u := range units {
		if out, err := systemctlWithTimeout(20*time.Second, act, u); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]interface{}{"ok": false, "error": fmt.Sprintf("systemctl %s %s failed: %s", act, u, strings.TrimSpace(string(out)))})
			return
		}
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": id, "action": act, "units": units})
}

func apiTunnelsDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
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
	id := strings.TrimSpace(body.ID)
	var meta tunnelMeta
	hasMeta := false
	if id != "" && id != "legacy" && tunIDRe.MatchString(id) {
		if m, err := readTunnelMeta(id); err == nil {
			meta = m
			hasMeta = true
		}
	}
	if err := removeTunnel(id); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	out := map[string]interface{}{"ok": true, "id": id}
	if hasMeta && meta.RemoteTunnelID != "" {
		node := findRegisteredNode(meta.RemoteNodeID, meta.RemoteNodeIP)
		if node == nil {
			out["remote_ok"] = false
			out["remote_error"] = "paired node not found in servers list (id " + meta.RemoteNodeID + " / " + meta.RemoteNodeIP + ")"
		} else if rok, rerr := deleteSide(node, meta.RemoteTunnelID); rok {
			out["remote_ok"] = true
			out["remote_tunnel_id"] = meta.RemoteTunnelID
			out["remote_node"] = nodeStr(node, "name")
		} else {
			out["remote_ok"] = false
			out["remote_tunnel_id"] = meta.RemoteTunnelID
			out["remote_node"] = nodeStr(node, "name")
			out["remote_error"] = rerr
		}
	}
	writeJSON(w, out)
}

// GET/POST /api/tunnels/clean — remove tunnel records on this node that are
// not listed in "keep". Used by the mother panel to clean stale/orphan tunnels
// after a mother reinstall or out-of-sync pairing. Node-token or session auth.
func apiTunnelsCleanHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		Keep []string `json:"keep"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	keep := map[string]bool{}
	for _, k := range body.Keep {
		k = strings.TrimSpace(k)
		if k != "" {
			keep[k] = true
		}
	}
	removed := []string{}
	kept := []string{}
	failed := []map[string]string{}
	for _, m := range listTunnelMetas() {
		if keep[m.ID] {
			kept = append(kept, m.ID)
			continue
		}
		if err := removeTunnel(m.ID); err != nil {
			failed = append(failed, map[string]string{"id": m.ID, "error": err.Error()})
			continue
		}
		removed = append(removed, m.ID)
	}
	writeJSON(w, map[string]interface{}{"ok": len(failed) == 0, "removed": removed, "kept": kept, "failed": failed})
}

func apiTunnelsConflictHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	var body struct {
		ID      string `json:"id"`
		Port    string `json:"port"`
		Ports   string `json:"ports"`
		SNIList string `json:"sni_list"`
		Mode    string `json:"mode"`
		Role    string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	role := strings.TrimSpace(body.Role)
	if role == "" {
		role = getRoleInfo().Role
	}
	conflicts := checkTunnelPortConflicts(strings.TrimSpace(body.ID), strings.TrimSpace(body.Mode), body.Port, normPortsLoose(body.Ports), body.SNIList, role)
	writeJSON(w, map[string]interface{}{"ok": len(conflicts) == 0, "conflicts": conflicts})
}

// normPortsLoose expands port tokens for conflict detection without failing on
// blank/invalid input (validation happens later in applyTunnel).
func normPortsLoose(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if n, err := normPorts(s); err == nil {
		return n
	}
	return s
}

// POST /api/tunnels/autorestart {id, every: "off"|"1h"|"2h"|"6h"|"12h"}
func apiTunnelsAutoRestartHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	var body struct {
		ID    string `json:"id"`
		Every string `json:"every"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	id := strings.TrimSpace(body.ID)
	every := strings.ToLower(strings.TrimSpace(body.Every))
	if every == "0" || every == "none" {
		every = "off"
	}
	if !tunIDRe.MatchString(id) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid tunnel id"})
		return
	}
	m, err := readTunnelMeta(id)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "tunnel not found"})
		return
	}
	if !autoRestartAllowed(every) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "auto-restart must be off, 1h, 2h, 6h or 12h"})
		return
	}
	if err := applyAutoRestartTimer(id, every); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	m.AutoRestart = ""
	if every != "off" {
		m.AutoRestart = every
	}
	m.Updated = time.Now().UTC().Format(time.RFC3339)
	if err := saveTunnelMeta(m); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": id, "auto_restart": every, "timer": tunRestartTimerUnit(id)})
}

// POST /api/tunnels/find {name, role} — node-token lookup used by paired edit
// to find an existing remote tunnel id and avoid creating a duplicate.
func apiTunnelsFindHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	name := strings.TrimSpace(body.Name)
	role := strings.TrimSpace(body.Role)
	if name == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "name required"})
		return
	}
	for _, m := range listTunnelMetas() {
		if !strings.EqualFold(strings.TrimSpace(m.Name), name) {
			continue
		}
		if role != "" && m.Role != "" && m.Role != role {
			continue
		}
		writeJSON(w, map[string]interface{}{"ok": true, "id": m.ID, "name": m.Name, "role": m.Role})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": false, "error": "tunnel not found"})
}

func apiTunnelsPingHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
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
	id := strings.TrimSpace(body.ID)
	var m tunnelMeta
	if id == "legacy" {
		sc := getStateConf()
		m = tunnelMeta{ID: "legacy", Mode: sc["MODE"], Role: sc["ROLE"], Port: sc["PORT"], Peer: sc["PEER"], EntryIP: sc["ENTRY_IP"], ExitIP: sc["EXIT_IP"]}
	} else {
		var err error
		m, err = readTunnelMeta(id)
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "tunnel not found"})
			return
		}
	}
	mode := panelMode(m.Mode)
	peer := m.Peer
	port := m.Port
	if m.Role == "foreign" {
		// Exit (foreign) listens locally on tunnel_port.
		peer = "127.0.0.1"
	} else if peer == "" {
		// Entry (iran) dials the exit's tunnel_port endpoint.
		peer = m.ExitIP
	}
	if peer == "" && m.Role != "foreign" {
		peer = m.EntryIP
	}
	host := peer
	if h, p, err := net.SplitHostPort(peer); err == nil && p != "" {
		host, port = h, p
	}
	if port == "" {
		port = "443"
	}
	// Probe the real endpoint: Exit -> local tunnel listener; Entry -> exit
	// endpoint (peer/localIP collapses to 127.0.0.1 for loopback setups).
	probeHost := host
	local := host == "" || host == localIP() || host == "127.0.0.1" || host == "localhost" || host == "::1"
	if local {
		probeHost = "127.0.0.1"
		peer = "127.0.0.1"
	}
	unit := tunUnit(m.ID)
	state := tunnelActive(m)
	resp := map[string]interface{}{
		"ok": true, "id": m.ID, "mode": mode, "active": state == "active", "state": state,
		"peer": peer, "port": port, "local": local, "udp": mode == "hysteria2",
		"target": net.JoinHostPort(probeHost, port),
	}
	if mode == "hysteria2" {
		// UDP/QUIC service: a TCP dial proves nothing. Report systemd state and
		// (for the local side) whether a UDP socket is actually bound.
		if local {
			bound := validPortNum(port) && udpPortBound(port)
			resp["bound"] = bound
			if !bound {
				resp["udp_error"] = "no UDP socket bound on port " + port
			}
		}
	} else {
		rtt := 0
		tcpOK := false
		tcpErr := ""
		if validPortNum(port) {
			start := time.Now()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(probeHost, port), 3*time.Second)
			rtt = int(time.Since(start).Milliseconds())
			if err == nil {
				tcpOK = true
				_ = conn.Close()
			} else {
				tcpErr = err.Error()
			}
		} else {
			tcpErr = "invalid port: " + port
		}
		resp["tcp"] = tcpOK
		// Local dial only checks the bind state; a 0 ms RTT there is not a ping.
		if tcpOK && !local {
			resp["rtt_ms"] = rtt
		}
		if tcpErr != "" {
			resp["tcp_error"] = tcpErr
		}
	}
	if state != "active" {
		resp["journal"] = journalErrorLine(unit)
	}
	writeJSON(w, resp)
}

// udpPortBound reports whether any local UDP socket (v4/v6) is bound to port.
func udpPortBound(port string) bool {
	want, err := strconv.Atoi(port)
	if err != nil || want < 1 || want > 65535 {
		return false
	}
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		b, rerr := os.ReadFile(f)
		if rerr != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(line)
			if len(fs) < 2 {
				continue
			}
			i := strings.IndexByte(fs[1], ':')
			if i < 0 {
				continue
			}
			v, perr := strconv.ParseInt(fs[1][i+1:], 16, 32)
			if perr == nil && int(v) == want {
				return true
			}
		}
	}
	return false
}

// journalErrorLine returns the last non-empty journal line for a unit.
func journalErrorLine(unit string) string {
	txt := strings.TrimSpace(journalTail(unit))
	if txt == "" {
		return ""
	}
	lines := strings.Split(txt, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l != "" {
			if len(l) > 400 {
				l = l[len(l)-400:]
			}
			return l
		}
	}
	return ""
}

// serviceUnitAllowed reports whether a systemd unit belongs to sb-tunnel.
func serviceUnitAllowed(name string) bool {
	return legacyUnitRe.MatchString(name) || tunUnitRe.MatchString(name) || jcUnitRe.MatchString(name) || name == "jooony-panel.service" || name == "jooony-agent.service"
}

// systemdTimeouts constants used by tunnels.go (Restart=on-failure is in units).
var _ = exec.Command
