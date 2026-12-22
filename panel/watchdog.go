// watchdog.go — smart per-tunnel health watchdog with consecutive-failure
// threshold, cooldown/backoff, hourly restart cap, and safe Exit-before-Entry
// restart ordering for paired tunnels. Default OFF for all existing tunnels.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	watchdogInterval       = 60 * time.Second
	watchdogFailThreshold  = 3
	watchdogCooldown       = 4 * time.Minute
	watchdogMaxPerHour     = 3
	watchdogVerifyAttempts = 5
	watchdogVerifyDelay    = 250 * time.Millisecond
	wdTCPBound             = tcpListenerBound
	wdUDPBound             = udpPortBound
	wdTCPQueueFull         = tcpListenerQueueFull
)

type watchdogState struct {
	Enabled          bool     `json:"enabled"`
	Mode             string   `json:"mode,omitempty"` // off | alert | auto
	Health           string   `json:"health,omitempty"`
	LastCheck        string   `json:"last_check,omitempty"`
	ConsecutiveFails int      `json:"consecutive_fails"`
	LastRestart      string   `json:"last_restart,omitempty"`
	NextAllowed      string   `json:"next_allowed,omitempty"`
	LastAction       string   `json:"last_action,omitempty"`
	Detail           string   `json:"detail,omitempty"`
	Restarts         []string `json:"restarts,omitempty"`
	Recent           []string `json:"recent,omitempty"`
}

// normalizeWatchdogMode maps explicit mode or legacy v1.3.0 boolean to a valid
// 3-mode value: off | alert | auto.
func normalizeWatchdogMode(mode string, legacyEnabled bool) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off":
		return "off"
	case "alert":
		return "alert"
	case "auto":
		return "auto"
	}
	if legacyEnabled {
		return "auto"
	}
	return "off"
}

func validWatchdogMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "alert", "auto":
		return true
	}
	return false
}

func (m tunnelMeta) watchdogMode() string {
	return normalizeWatchdogMode(m.WatchdogMode, m.Watchdog)
}

func (st *watchdogState) mode() string {
	if st == nil {
		return "off"
	}
	if validWatchdogMode(st.Mode) {
		return normalizeWatchdogMode(st.Mode, false)
	}
	if st.Enabled {
		return "auto"
	}
	return "off"
}

type watchdogOps struct {
	Now         func() time.Time
	CheckLocal  func(tunnelMeta) (bool, string)
	CheckRemote func(tunnelMeta) (bool, string)
	RestartSide func(tunnelMeta, string) error
	VerifySide  func(tunnelMeta, string) bool
	Persist     func(tunnelMeta, *watchdogState) error
	Sleep       func(time.Duration)
}

func watchdogStatePath(id string) string {
	return filepath.Join(tunnelDir(id), "watchdog-state.json")
}

func saveWatchdogState(id string, st *watchdogState) error {
	if !tunIDRe.MatchString(id) {
		return fmt.Errorf("invalid tunnel id")
	}
	if err := os.MkdirAll(tunnelDir(id), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(watchdogStatePath(id), b, 0600)
}

func loadWatchdogState(id string) *watchdogState {
	var st watchdogState
	if b, err := os.ReadFile(watchdogStatePath(id)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return &st
}

var (
	wdMu     sync.Mutex
	wdStates = map[string]*watchdogState{}
)

func watchdogForget(id string) {
	wdMu.Lock()
	delete(wdStates, id)
	wdMu.Unlock()
}

func watchdogEnsureState(id string) *watchdogState {
	if st, ok := wdStates[id]; ok {
		return st
	}
	st := loadWatchdogState(id)
	wdStates[id] = st
	return st
}

func appendWatchdogRecent(st *watchdogState, now time.Time, line string) {
	tag := now.UTC().Format("15:04")
	entry := tag + " — " + line
	st.Recent = append(st.Recent, entry)
	if len(st.Recent) > 10 {
		st.Recent = st.Recent[len(st.Recent)-10:]
	}
}

func timeWithinHour(ts string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return now.Sub(t) < time.Hour
}

// watchdogEvaluate runs one health check for one tunnel. Returns action code:
// "" (healthy/no action), "waiting", "cooldown", "cap_reached",
// "restarted_local", "restarted_exit_entry", "exit_failed_abort".
func watchdogEvaluate(m tunnelMeta, st *watchdogState, ops watchdogOps) string {
	if ops.Now == nil {
		ops.Now = time.Now
	}
	if ops.Sleep == nil {
		ops.Sleep = time.Sleep
	}
	now := ops.Now()
	st.LastCheck = now.UTC().Format(time.RFC3339)
	prevHealth := st.Health
	mode := m.watchdogMode()
	if mode == "off" {
		st.Enabled = false
		st.Mode = "off"
		st.Health = "disabled"
		st.ConsecutiveFails = 0
		if ops.Persist != nil {
			_ = ops.Persist(m, st)
		}
		return ""
	}
	st.Enabled = true
	st.Mode = mode
	localOK, localDetail := true, "ok"
	if ops.CheckLocal != nil {
		localOK, localDetail = ops.CheckLocal(m)
	}
	paired := strings.TrimSpace(m.RemoteTunnelID) != "" && (strings.TrimSpace(m.RemoteNodeID) != "" || strings.TrimSpace(m.RemoteNodeIP) != "")
	remoteOK, remoteDetail := true, ""
	if paired && ops.CheckRemote != nil {
		remoteOK, remoteDetail = ops.CheckRemote(m)
	}
	detail := "local=" + localDetail
	if paired {
		detail += "; remote=" + remoteDetail
	}
	st.Detail = detail
	if localOK && remoteOK {
		if prevHealth != "" && prevHealth != "healthy" && prevHealth != "disabled" {
			appendWatchdogRecent(st, now, "تانل سالم شد")
		}
		st.Health = "healthy"
		st.ConsecutiveFails = 0
		if ops.Persist != nil {
			_ = ops.Persist(m, st)
		}
		return ""
	}
	st.ConsecutiveFails++
	st.Health = "unhealthy"
	if st.ConsecutiveFails == 1 {
		appendWatchdogRecent(st, now, "خرابی تشخیص داده شد: "+detail)
	}
	if st.ConsecutiveFails < watchdogFailThreshold {
		st.LastAction = "waiting"
		if ops.Persist != nil {
			_ = ops.Persist(m, st)
		}
		return "waiting"
	}
	// Alert-only mode: report the failure threshold, never restart.
	if mode == "alert" {
		if st.ConsecutiveFails == watchdogFailThreshold {
			appendWatchdogRecent(st, now, "هشدار: تانل ناسالم است (حالت فقط هشدار؛ بدون ری‌استارت خودکار): "+detail)
		}
		st.LastAction = "alert"
		if ops.Persist != nil {
			_ = ops.Persist(m, st)
		}
		return "alert"
	}
	// Cooldown / hourly cap checks.
	if st.NextAllowed != "" {
		if t, err := time.Parse(time.RFC3339, st.NextAllowed); err == nil && now.Before(t) {
			st.Health = "cooldown"
			st.LastAction = "cooldown"
			if ops.Persist != nil {
				_ = ops.Persist(m, st)
			}
			return "cooldown"
		}
	}
	var recentRestarts []string
	for _, ts := range st.Restarts {
		if timeWithinHour(ts, now) {
			recentRestarts = append(recentRestarts, ts)
		}
	}
	st.Restarts = recentRestarts
	if len(recentRestarts) >= watchdogMaxPerHour {
		st.Health = "cooldown"
		st.LastAction = "cap_reached"
		appendWatchdogRecent(st, now, "سقف ری‌استارت ساعتی پر شد؛ در انتظار")
		if ops.Persist != nil {
			_ = ops.Persist(m, st)
		}
		return "cap_reached"
	}

	localIsExit := m.Role == "foreign"
	verify := func(side string) bool {
		if ops.VerifySide == nil {
			return true
		}
		deadlineAttempts := watchdogVerifyAttempts
		for i := 0; i < deadlineAttempts; i++ {
			if ops.VerifySide(m, side) {
				return true
			}
			if i < deadlineAttempts-1 {
				ops.Sleep(watchdogVerifyDelay)
			}
		}
		return false
	}
	restartSide := func(side string) error {
		if ops.RestartSide == nil {
			return fmt.Errorf("restart unavailable")
		}
		return ops.RestartSide(m, side)
	}

	if paired {
		exitOK, entryOK := localOK, remoteOK
		if localIsExit {
			exitOK, entryOK = localOK, remoteOK
		} else {
			exitOK, entryOK = remoteOK, localOK
		}
		_ = entryOK
		actions := []string{}
		if !exitOK {
			if err := restartSide("exit"); err != nil {
				st.LastRestart = now.UTC().Format(time.RFC3339)
				st.Restarts = append(st.Restarts, st.LastRestart)
				st.NextAllowed = now.Add(watchdogCooldown).UTC().Format(time.RFC3339)
				st.LastAction = "exit_failed_abort"
				st.Health = "unhealthy"
				appendWatchdogRecent(st, now, "ری‌استارت Exit ناموفق بود؛ Entry دست‌نخورده ماند: "+err.Error())
				if ops.Persist != nil {
					_ = ops.Persist(m, st)
				}
				return "exit_failed_abort"
			}
			actions = append(actions, "exit")
			if !verify("exit") {
				st.LastRestart = now.UTC().Format(time.RFC3339)
				st.Restarts = append(st.Restarts, st.LastRestart)
				st.NextAllowed = now.Add(watchdogCooldown).UTC().Format(time.RFC3339)
				st.LastAction = "exit_failed_abort"
				st.Health = "unhealthy"
				appendWatchdogRecent(st, now, "Exit پس از ری‌استارت بالا نیامد؛ Entry ری‌استارت نشد")
				if ops.Persist != nil {
					_ = ops.Persist(m, st)
				}
				return "exit_failed_abort"
			}
		}
		if err := restartSide("entry"); err != nil {
			st.LastRestart = now.UTC().Format(time.RFC3339)
			st.Restarts = append(st.Restarts, st.LastRestart)
			st.NextAllowed = now.Add(watchdogCooldown).UTC().Format(time.RFC3339)
			st.ConsecutiveFails = 0
			st.Health = "unhealthy"
			st.LastAction = "restarted_exit_entry_failed"
			appendWatchdogRecent(st, now, "Exit سالم شد اما ری‌استارت Entry ناموفق بود: "+err.Error())
			if ops.Persist != nil {
				_ = ops.Persist(m, st)
			}
			return "restarted_exit_entry_failed"
		}
		actions = append(actions, "entry")
		_ = verify("entry")
		st.LastRestart = now.UTC().Format(time.RFC3339)
		st.Restarts = append(st.Restarts, st.LastRestart)
		st.NextAllowed = now.Add(watchdogCooldown).UTC().Format(time.RFC3339)
		st.ConsecutiveFails = 0
		st.Health = "recovering"
		st.LastAction = "restarted_exit_entry"
		appendWatchdogRecent(st, now, "ری‌استارت ایمن انجام شد: "+strings.Join(actions, " → "))
		if ops.Persist != nil {
			_ = ops.Persist(m, st)
		}
		return "restarted_exit_entry"
	}

	side := "entry"
	if localIsExit {
		side = "exit"
	}
	if err := restartSide(side); err != nil {
		st.LastRestart = now.UTC().Format(time.RFC3339)
		st.Restarts = append(st.Restarts, st.LastRestart)
		st.NextAllowed = now.Add(watchdogCooldown).UTC().Format(time.RFC3339)
		st.Health = "unhealthy"
		st.LastAction = "restart_failed"
		appendWatchdogRecent(st, now, "ری‌استارت ناموفق بود: "+err.Error())
		if ops.Persist != nil {
			_ = ops.Persist(m, st)
		}
		return "restart_failed"
	}
	st.LastRestart = now.UTC().Format(time.RFC3339)
	st.Restarts = append(st.Restarts, st.LastRestart)
	st.NextAllowed = now.Add(watchdogCooldown).UTC().Format(time.RFC3339)
	st.ConsecutiveFails = 0
	st.Health = "recovering"
	st.LastAction = "restarted_local"
	appendWatchdogRecent(st, now, "ری‌استارت تانل انجام شد")
	if ops.Persist != nil {
		_ = ops.Persist(m, st)
	}
	return "restarted_local"
}

// -------- production health probes --------

func parseProcNetPort(hexPort string) (int, bool) {
	v, err := strconv.ParseInt(hexPort, 16, 32)
	if err != nil || v <= 0 || v > 65535 {
		return 0, false
	}
	return int(v), true
}

func tcpListenerBound(port string) bool {
	p, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil {
		return false
	}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		fp, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fp)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fs := strings.Fields(sc.Text())
			if len(fs) < 4 || fs[3] != "0A" {
				continue
			}
			parts := strings.Split(fs[1], ":")
			if len(parts) < 2 {
				continue
			}
			if lp, ok := parseProcNetPort(parts[len(parts)-1]); ok && lp == p {
				fp.Close()
				return true
			}
		}
		fp.Close()
	}
	return false
}

// tcpListenerQueueFull detects a stuck listener whose accept queue is full
// (Recv-Q >= Send-Q). Healthy idle listeners have Recv-Q=0, so this avoids
// false positives.
func tcpListenerQueueFull(port string) bool {
	p, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil {
		return false
	}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		fp, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fp)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fs := strings.Fields(sc.Text())
			if len(fs) < 5 || fs[3] != "0A" {
				continue
			}
			parts := strings.Split(fs[1], ":")
			if len(parts) < 2 {
				continue
			}
			lp, ok := parseProcNetPort(parts[len(parts)-1])
			if !ok || lp != p {
				continue
			}
			// tx_queue:rx_queue — for a listener rx is current accept queue,
			// tx is configured max backlog.
			q := strings.Split(fs[4], ":")
			if len(q) == 2 {
				maxQ, _ := strconv.Atoi(q[0])
				curQ, _ := strconv.Atoi(q[1])
				if maxQ > 0 && curQ >= maxQ && maxQ >= 8 {
					fp.Close()
					return true
				}
			}
		}
		fp.Close()
	}
	return false
}

func localWatchdogHealth(m tunnelMeta) (bool, string) {
	act := tunnelActive(m)
	if act != "active" {
		if !isLiveServer() {
			// dry-run has no systemd state; trust artifacts for local unit tests
			if !fileExists(filepath.Join(unitDir(), tunUnit(m.ID))) {
				return false, "unit missing (" + act + ")"
			}
		} else {
			return false, "service inactive (" + act + ")"
		}
	}
	if m.Role == "foreign" {
		port := strings.TrimSpace(m.Port)
		if port == "" {
			return false, "tunnel port missing"
		}
		if m.Mode == "hysteria2" {
			if !wdUDPBound(port) {
				return false, "UDP listener not bound on " + port
			}
			return true, "udp-bound:" + port
		}
		if !wdTCPBound(port) {
			return false, "TCP listener not bound on " + port
		}
		if wdTCPQueueFull(port) {
			return false, "listener accept queue full on " + port
		}
		return true, "tcp-bound:" + port
	}
	if m.Role == "iran" {
		pm := parsePortSet(m.Ports)
		if len(pm) == 0 {
			return false, "forward ports missing"
		}
		ps := make([]int, 0, len(pm))
		for p := range pm {
			ps = append(ps, p)
		}
		sort.Ints(ps)
		for _, p := range ps {
			sp := strconv.Itoa(p)
			if !wdTCPBound(sp) {
				return false, "forward TCP listener not bound on " + sp
			}
			if wdTCPQueueFull(sp) {
				return false, "listener accept queue full on " + sp
			}
		}
		return true, "forward-bound"
	}
	return true, "active"
}

func watchdogNodeFor(m tunnelMeta) map[string]interface{} {
	return findRegisteredNode(strings.TrimSpace(m.RemoteNodeID), strings.TrimSpace(m.RemoteNodeIP))
}

func watchdogRemoteHealth(m tunnelMeta) (bool, string) {
	if strings.TrimSpace(m.RemoteTunnelID) == "" {
		return true, "not-paired"
	}
	node := watchdogNodeFor(m)
	if node == nil {
		return false, "paired node not found"
	}
	j, errStr := nodePostJSON(node, "/api/tunnels/health", map[string]interface{}{"id": m.RemoteTunnelID})
	if errStr != "" {
		return false, "remote unreachable: " + errStr
	}
	if j == nil || j["ok"] != true {
		msg, _ := j["error"].(string)
		if msg == "" {
			msg = "remote health error"
		}
		return false, msg
	}
	healthy, _ := j["healthy"].(bool)
	detail, _ := j["detail"].(string)
	if detail == "" {
		detail = "remote"
	}
	return healthy, detail
}

func restartTunnelUnitsNow(id string) error {
	if !tunIDRe.MatchString(id) {
		return fmt.Errorf("invalid tunnel id")
	}
	if !isLiveServer() {
		return fmt.Errorf("restart unavailable in dry-run")
	}
	units := []string{tunUnit(id)}
	for _, suf := range []string{"sgo", "udp"} {
		if fileExists(filepath.Join(unitDir(), tunHelperUnit(id, suf))) {
			units = append(units, tunHelperUnit(id, suf))
		}
	}
	for _, u := range units {
		if out, err := systemctlWithTimeout(20*time.Second, "restart", u); err != nil {
			return fmt.Errorf("systemctl restart %s failed: %s", u, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func watchdogRestartSide(m tunnelMeta, side string) error {
	localIsExit := m.Role == "foreign"
	wantLocal := (side == "exit" && localIsExit) || (side == "entry" && !localIsExit)
	if wantLocal || strings.TrimSpace(m.RemoteTunnelID) == "" {
		return restartTunnelUnitsNow(m.ID)
	}
	node := watchdogNodeFor(m)
	if node == nil {
		return fmt.Errorf("paired node not found")
	}
	j, errStr := nodePostJSON(node, "/api/tunnels/action", map[string]interface{}{"id": m.RemoteTunnelID, "action": "restart"})
	if errStr != "" {
		return fmt.Errorf("%s", errStr)
	}
	if j == nil || j["ok"] != true {
		msg, _ := j["error"].(string)
		if msg == "" {
			msg = "remote restart failed"
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func watchdogVerifySide(m tunnelMeta, side string) bool {
	localIsExit := m.Role == "foreign"
	wantLocal := (side == "exit" && localIsExit) || (side == "entry" && !localIsExit)
	if wantLocal || strings.TrimSpace(m.RemoteTunnelID) == "" {
		ok, _ := localWatchdogHealth(m)
		return ok
	}
	ok, _ := watchdogRemoteHealth(m)
	return ok
}

func defaultWatchdogOps() watchdogOps {
	return watchdogOps{
		Now:         time.Now,
		CheckLocal:  localWatchdogHealth,
		CheckRemote: watchdogRemoteHealth,
		RestartSide: watchdogRestartSide,
		VerifySide:  watchdogVerifySide,
		Persist: func(m tunnelMeta, st *watchdogState) error {
			return saveWatchdogState(m.ID, st)
		},
		Sleep: time.Sleep,
	}
}

func watchdogTick(ops watchdogOps) {
	metas := listTunnelMetas()
	for i := range metas {
		m := metas[i]
		wdMu.Lock()
		if m.watchdogMode() == "off" && wdStates[m.ID] == nil {
			wdMu.Unlock()
			continue
		}
		src := watchdogEnsureState(m.ID)
		cp := *src
		cp.Restarts = append([]string(nil), src.Restarts...)
		cp.Recent = append([]string(nil), src.Recent...)
		wdMu.Unlock()

		watchdogEvaluate(m, &cp, ops)

		wdMu.Lock()
		cur := watchdogEnsureState(m.ID)
		*cur = cp
		wdMu.Unlock()
		if ops.Persist == nil {
			_ = saveWatchdogState(m.ID, &cp)
		}
	}
}

func watchdogTickCatch() {
	ops := defaultWatchdogOps()
	ops.Persist = nil // tick persists all updates after releasing the lock
	watchdogTick(ops)
}

// StartWatchdogLoop runs the periodic watchdog check in the panel process.
func StartWatchdogLoop() {
	go func() {
		for {
			time.Sleep(watchdogInterval)
			func() {
				defer func() { _ = recover() }()
				watchdogTickCatch()
			}()
		}
	}()
}

// -------- API --------

func apiTunnelsWatchdogHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	var body struct {
		ID      string  `json:"id"`
		Enabled *bool   `json:"enabled"`
		Mode    *string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	id := strings.TrimSpace(body.ID)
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
	mode := m.watchdogMode()
	switch {
	case body.Mode != nil:
		if !validWatchdogMode(*body.Mode) {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]interface{}{"ok": false, "error": "mode must be off, alert or auto"})
			return
		}
		mode = normalizeWatchdogMode(*body.Mode, false)
	case body.Enabled != nil:
		if *body.Enabled {
			mode = "auto"
		} else {
			mode = "off"
		}
	}
	m.WatchdogMode = mode
	m.Watchdog = mode == "auto"
	m.Updated = time.Now().UTC().Format(time.RFC3339)
	if err := saveTunnelMeta(m); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	wdMu.Lock()
	st := watchdogEnsureState(id)
	st.Mode = mode
	st.Enabled = mode != "off"
	st.Health = "disabled"
	st.ConsecutiveFails = 0
	if mode != "off" {
		st.Health = "unknown"
		st.LastAction = ""
	} else {
		st.LastAction = "disabled"
		st.Recent = nil
	}
	wdStates[id] = st
	_ = saveWatchdogState(id, st)
	wdMu.Unlock()
	writeJSON(w, map[string]interface{}{
		"ok": true, "id": id, "watchdog": mode == "auto",
		"mode": mode, "enabled": mode != "off",
		"state": watchdogPublicState(st),
	})
}

func watchdogPublicState(st *watchdogState) map[string]interface{} {
	if st == nil {
		return map[string]interface{}{"health": "disabled", "mode": "off"}
	}
	return map[string]interface{}{
		"enabled": st.Enabled, "mode": st.mode(), "health": st.Health,
		"last_check": st.LastCheck, "consecutive_fails": st.ConsecutiveFails,
		"last_restart": st.LastRestart, "next_allowed": st.NextAllowed,
		"last_action": st.LastAction, "detail": st.Detail,
		"recent": st.Recent,
	}
}

func watchdogStateSnapshot(id string) map[string]interface{} {
	wdMu.Lock()
	st := watchdogEnsureState(id)
	cp := *st
	wdMu.Unlock()
	return watchdogPublicState(&cp)
}

// POST /api/tunnels/health {id} — node-token readable health summary used by
// paired watchdog checks and remote exits.
func apiTunnelsHealthHandler(w http.ResponseWriter, r *http.Request) {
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
	healthy, detail := localWatchdogHealth(m)
	writeJSON(w, map[string]interface{}{
		"ok": true, "id": id, "healthy": healthy, "detail": detail,
		"role": m.Role, "mode": m.Mode, "watchdog": m.Watchdog,
	})
}
