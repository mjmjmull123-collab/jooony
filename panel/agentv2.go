package main

// Node v2 agent — runs the same binary in `agent` mode on a remote node.
//
// It opens ONE outbound WebSocket to Mother, completes the one-time join (or
// re-authenticates with its saved per-node secret), sends heartbeats and
// executes local commands only for itself. It never knows about other nodes
// or Mother's registry.

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// NodeExec is the pluggable local executor. Tests inject a deterministic
// executor; production uses agentDefaultExec.
type NodeExec func(cmd string, payload map[string]interface{}) (map[string]interface{}, error)

type agentSecret struct {
	NodeID string `json:"node_id"`
	Secret string `json:"secret"`
	Mother string `json:"mother,omitempty"`
}

type agentOptions struct {
	Mother    string
	Bootstrap string
	Name      string
	StateDir  string
	Exec      NodeExec
	Ctx       context.Context
	OnError   func(error)
}

func agentSecretPath(dir string) string { return filepath.Join(dir, "agent_secret.json") }

func loadAgentSecret(dir string) agentSecret {
	var s agentSecret
	if b, err := os.ReadFile(agentSecretPath(dir)); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveAgentSecret(dir string, s agentSecret) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(agentSecretPath(dir), mustJSON(s), 0600); err != nil {
		return err
	}
	return os.Chmod(agentSecretPath(dir), 0600)
}

// runAgentV2Flags parses `jooony-panel agent --mother ... --token ...` and runs
// the agent loop until interrupted.
func runAgentV2Flags(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	mother := fs.String("mother", "", "Mother URL (http(s)://host:port or ws(s)://...)")
	token := fs.String("token", "", "one-time bootstrap token (first join)")
	name := fs.String("name", "", "node name")
	state := fs.String("state", "", "state dir (default: SB_DIR)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *mother == "" {
		return fmt.Errorf("agent: --mother is required")
	}
	return runAgent(agentOptions{
		Mother: *mother, Bootstrap: *token, Name: *name, StateDir: *state,
		Ctx: context.Background(),
	})
}

// runAgent keeps the node connected forever (until ctx is cancelled).
func runAgent(opts agentOptions) error {
	if opts.Ctx == nil {
		opts.Ctx = context.Background()
	}
	if opts.Exec == nil {
		opts.Exec = agentDefaultExec
	}
	if opts.StateDir == "" {
		opts.StateDir = sbDir()
	}
	if opts.Name == "" {
		if hn, err := os.Hostname(); err == nil {
			opts.Name = hn
		}
	}
	state := loadAgentSecret(opts.StateDir)
	backoff := 300 * time.Millisecond
	for {
		if opts.Ctx.Err() != nil {
			return nil
		}
		start := time.Now()
		err := agentSession(opts, &state)
		if err != nil && opts.OnError != nil {
			opts.OnError(err)
		}
		if time.Since(start) > 2*time.Second {
			backoff = 300 * time.Millisecond
		}
		select {
		case <-opts.Ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 3*time.Second {
			backoff *= 2
		}
	}
}

func agentSession(opts agentOptions, state *agentSecret) error {
	wsURL := agentWSURL(opts.Mother)
	if wsURL == "" {
		return fmt.Errorf("bad mother url %q", opts.Mother)
	}
	c, _, err := websocket.DefaultDialer.DialContext(opts.Ctx, wsURL, nil)
	if err != nil {
		return err
	}
	ws := &wsConn{c: c}
	defer c.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-opts.Ctx.Done():
			_ = c.Close()
		case <-stop:
		}
	}()

	// 1) hello (bootstrap token on first join, saved secret on reconnect)
	tok := state.Secret
	if tok == "" {
		tok = opts.Bootstrap
	}
	v4, v6 := detectLocalIPs()
	hello := nodeV2HelloMsg{Token: tok, Name: opts.Name, Arch: runtime.GOARCH, Version: panelVersion, CoreVer: agentCoreVersion(), IPv4: v4, IPv6: v6}
	if err := ws.writeJSON(hello); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ack nodeV2HelloAck
	if err := c.ReadJSON(&ack); err != nil {
		return err
	}
	if !ack.OK {
		return fmt.Errorf("join rejected: %s", ack.Error)
	}
	if ack.Secret != "" {
		state.NodeID = ack.NodeID
		state.Secret = ack.Secret
		state.Mother = opts.Mother
		if err := saveAgentSecret(opts.StateDir, *state); err != nil {
			return err
		}
	} else if state.NodeID == "" {
		state.NodeID = ack.NodeID
	}

	// 2) heartbeat: send WS ping so both sides keep the connection alive
	pingDone := make(chan struct{})
	defer close(pingDone)
	go func() {
		t := time.NewTicker(nodeV2Heartbeat)
		defer t.Stop()
		for {
			select {
			case <-pingDone:
				return
			case <-opts.Ctx.Done():
				return
			case <-t.C:
				_ = ws.writePing()
			}
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(nodeV2ReadWait))
	c.SetPongHandler(func(string) error {
		return c.SetReadDeadline(time.Now().Add(nodeV2ReadWait))
	})

	// 3) serve signed request envelopes, reply with the same id
	seen := &seenSet{}
	for {
		_, msg, err := c.ReadMessage()
		if err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Now().Add(nodeV2ReadWait))
		var env rpcEnvelope
		if json.Unmarshal(msg, &env) != nil {
			continue
		}
		if env.Cmd == "" || env.Cmd == "reply" {
			continue
		}
		if !nodeV2Verify(state.Secret, &env) {
			continue
		}
		if !seen.check(env.ID, env.TS) {
			continue
		}
		var pl map[string]interface{}
		if len(env.Payload) > 0 {
			_ = json.Unmarshal(env.Payload, &pl)
		}
		// One goroutine per request: a slow command (apply, clean, delete on a
		// systemd-less/loaded box) must never head-of-line block pings, telemetry
		// or another delete into RPC timeouts. writeJSON is mutex-serialised.
		go func(e rpcEnvelope, p map[string]interface{}) {
			// Long operations (apply/install/scan) can run well beyond the 45s read
			// deadline; extend it for the duration of the exec so the WS is not
			// killed mid-operation and the agent does not reconnect-flap.
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Minute))
			data, execErr := opts.Exec(e.Cmd, p)
			rep := rpcReply{OK: execErr == nil, Error: errString(execErr)}
			if data != nil {
				rep.Data = mustJSON(data)
			}
			renv := makeEnv(state.Secret, e.ID, "reply", mustJSON(rep))
			_ = ws.writeJSON(renv)
			_ = c.SetReadDeadline(time.Now().Add(nodeV2ReadWait))
		}(env, pl)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func mapToStruct(v interface{}, out interface{}) error {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// ---------- default local executor (live) ----------

func agentDefaultExec(cmd string, payload map[string]interface{}) (map[string]interface{}, error) {
	engine := asStr(payload["engine"])
	id := asStr(payload["id"])
	switch cmd {
	case "node_ping":
		return map[string]interface{}{"ok": true, "ts": time.Now().Unix()}, nil
	case "telemetry":
		return agentTelemetry(), nil
	case "update":
		return agentUpdate(payload)
	case "core_install":
		tag := coreTagNorm(asStr(payload["tag"]))
		if tag == "" {
			tag = coreTagDefault
		}
		res, err := installCoreLocal(tag)
		if err != nil {
			return nil, err
		}
		return res, nil
	case "restart_agent":
		return agentRestartAgent()
	case "clean_tunnels":
		return agentCleanTunnels()
	case "tuning_status":
		return tuningStatus(defaultTunerPaths(), defaultTunerOps(), 0), nil
	case "tuning_apply":
		if !isLiveServer() {
			return nil, fmt.Errorf("tuning apply is only allowed on a live node")
		}
		rtt := 0.0
		if v, ok := payload["rtt_ms"].(float64); ok {
			rtt = v
		}
		st, err := tuningApplyWithRTT(defaultTunerPaths(), defaultTunerOps(), 0, rtt)
		if err != nil {
			return nil, err
		}
		if st == nil {
			st = map[string]interface{}{}
		}
		st["ok"] = true
		return st, nil
	case "tuning_rollback":
		if !isLiveServer() {
			return nil, fmt.Errorf("tuning rollback is only allowed on a live node")
		}
		st, err := tuningRollback(defaultTunerPaths(), defaultTunerOps())
		if err != nil {
			return nil, err
		}
		if st == nil {
			st = map[string]interface{}{}
		}
		st["ok"] = true
		return st, nil
	case "probe_pair":
		ip := strings.TrimSpace(asStr(payload["target_ip"]))
		if net.ParseIP(ip) == nil {
			return nil, fmt.Errorf("invalid target_ip")
		}
		port := 443
		switch v := payload["target_port"].(type) {
		case float64:
			port = int(v)
		case int:
			port = v
		case int64:
			port = int(v)
		}
		if port < 1 || port > 65535 {
			port = 443
		}
		return measurePathToTarget(ip, port, defaultPathProbeDeps()), nil
	case "apply":
		return agentApply(engine, id, payload)
	case "delete":
		return agentDelete(engine, id)
	case "health", "status":
		return agentHealth(engine, id)
	case "ping":
		d, err := agentHealth(engine, id)
		if err != nil {
			return nil, err
		}
		d["ready"] = asBool(d["active"])
		return d, nil
	case "start", "stop", "restart":
		return agentAction(engine, id, cmd)
	case "probe_listen":
		ports, _ := payload["ports"].([]interface{})
		var list []string
		for _, p := range ports {
			list = append(list, asStr(p))
		}
		var excl []string
		if raw, ok := payload["exclude"].([]interface{}); ok {
			for _, e := range raw {
				excl = append(excl, asStr(e))
			}
		}
		return map[string]interface{}{"ok": true, "results": probeListenResults(list, probeExcludeSet(excl, ""))}, nil
	case "cdn_scan":
		cdnIP := strings.TrimSpace(asStr(payload["cdn_ip"]))
		sni := strings.TrimSpace(asStr(payload["sni"]))
		port := 443
		switch v := payload["tunnel_port"].(type) {
		case float64:
			port = int(v)
		case int:
			port = v
		case int64:
			port = int(v)
		}
		wsPath := strings.TrimSpace(asStr(payload["ws_path"]))
		targets, verr := cdnProbeTargets(cdnIP, sni, port)
		if verr != "" {
			return nil, fmt.Errorf("cdn probe targets: %s", verr)
		}
		results := runCDNScan(targets, sni, port, wsPath)
		return map[string]interface{}{"ok": true, "scanned": len(results), "results": results}, nil
	}
	return nil, fmt.Errorf("unknown command %q", cmd)
}

// agentCoreVersion reports the installed jooony-core version, or "" if the
// binary is absent (never blank in UI — the UI renders "—" for empty).
func agentCoreVersion() string {
	if !fileExists(jcBin()) {
		return ""
	}
	out, err := jcBinCmd("version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func jcBinCmd(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, jcBin(), args...).CombinedOutput()
	return string(out), err
}

func agentApply(engine, id string, payload map[string]interface{}) (map[string]interface{}, error) {
	cfg := payload["config"]
	switch engine {
	case "core":
		var m jcMeta
		if err := mapToStruct(cfg, &m); err != nil {
			return nil, err
		}
		if m.ID == "" {
			m.ID = id
		}
		hp, err := applyJCLocal(m.ID, m)
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{"ok": true, "id": m.ID, "health_port": hp}, nil
	case "singbox":
		var req tunnelReq
		if err := mapToStruct(cfg, &req); err != nil {
			return nil, err
		}
		if req.ID == "" {
			req.ID = id
		}
		res, code, err := applyTunnel(&req)
		if err != nil {
			return nil, fmt.Errorf("sing-box apply (%d): %w", code, err)
		}
		return res, nil
	}
	return nil, fmt.Errorf("unknown engine %q", engine)
}

func agentDelete(engine, id string) (map[string]interface{}, error) {
	if !tunIDRe.MatchString(id) {
		return nil, fmt.Errorf("invalid tunnel id %q", id)
	}
	switch engine {
	case "core":
		return map[string]interface{}{"ok": true}, removeJCLocal(id)
	case "singbox":
		return map[string]interface{}{"ok": true}, removeTunnel(id)
	}
	return nil, fmt.Errorf("unknown engine %q", engine)
}

func agentHealth(engine, id string) (map[string]interface{}, error) {
	if !tunIDRe.MatchString(id) {
		return nil, fmt.Errorf("invalid tunnel id %q", id)
	}
	switch engine {
	case "core":
		m, err := readJCMeta(id)
		if err != nil {
			return nil, err
		}
		active, state := jcSystemState(id)
		out := map[string]interface{}{
			"active":    active,
			"state":     state,
			"profile":   m.Profile,
			"transport": m.Transport,
		}
		if m.HealthPort > 0 {
			if hj, herr := jcFetchHealth(m.HealthPort); herr == "" && hj != nil {
				out["sessions"] = asInt(hj["sessions"])
				if p := asStr(hj["active_profile"]); p != "" {
					out["profile"] = p
				}
				if t := asStr(hj["active_transport"]); t != "" {
					out["transport"] = t
				}
				out["health"] = hj
				if asBool(hj["ok"]) || asStr(hj["state"]) == "active" {
					out["active"] = true
					out["state"] = "active"
				}
			}
		}
		return out, nil
	case "singbox":
		m, err := readTunnelMeta(id)
		if err != nil {
			return nil, err
		}
		st := tunnelActive(m)
		return map[string]interface{}{
			"active":    st == "active",
			"state":     st,
			"transport": m.Mode,
			"profile":   "",
		}, nil
	}
	return nil, fmt.Errorf("unknown engine %q", engine)
}

func agentAction(engine, id, action string) (map[string]interface{}, error) {
	if !tunIDRe.MatchString(id) {
		return nil, fmt.Errorf("invalid tunnel id %q", id)
	}
	unit := ""
	switch engine {
	case "core":
		unit = jcUnitName(id)
	case "singbox":
		unit = tunUnit(id)
	default:
		return nil, fmt.Errorf("unknown engine %q", engine)
	}
	if isLiveServer() {
		if out, err := systemctlWithTimeout(20*time.Second, action, unit); err != nil {
			return nil, fmt.Errorf("systemctl %s %s failed: %s", action, unit, strings.TrimSpace(string(out)))
		}
	}
	return agentHealth(engine, id)
}

func agentTelemetry() map[string]interface{} {
	usedKB, totalKB := getRAM()
	du, dt := getDisk()
	out := map[string]interface{}{
		"cpu_load":     parseFloatSafe(getLoadAvg()),
		"ram_used_mb":  usedKB / 1024,
		"ram_total_mb": totalKB / 1024,
		"uptime":       getUptime(),
	}
	// Per-agent traffic totals (delta-accumulated in panel.conf) so Mother can
	// aggregate ONLY Iran-tagged servers on the dashboard slim bar (v2.1.3).
	_ = os.MkdirAll(sbDir(), 0755)
	ns := netStats()
	out["iface"] = ns["iface"]
	out["tx_bytes"] = ns["tx_total"]
	out["rx_bytes"] = ns["rx_total"]
	out["tx_total"] = ns["tx_total"]
	out["rx_total"] = ns["rx_total"]
	if totalKB > 0 {
		out["ram_used_pct"] = math.Round(float64(usedKB)*100/float64(totalKB)*10) / 10
	}
	if dt > 0 {
		out["disk_used_pct"] = math.Round(float64(du)*100/float64(dt)*10) / 10
	}
	return out
}

// atomicSwapBinary replaces target with data without ever opening the
// running binary for writing (so "Text file busy"/ETXTBSY cannot happen):
// write a temp file in the same directory, chmod 0755, save the current
// target as target.bak, then rename(2) the temp file over target. The old
// inode stays alive for the running process until it exits/restarts.
func atomicSwapBinary(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".jooony-panel-new-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0755); err != nil {
		return err
	}
	if old, err := os.ReadFile(target); err == nil {
		if err := os.WriteFile(target+".bak", old, 0755); err != nil {
			return fmt.Errorf("backup failed: %w", err)
		}
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("atomic replace failed: %w", err)
	}
	cleanup = false
	return nil
}

// agentUpdate replaces the running panel/agent binary in place atomically
// (temp file in same dir + .bak + rename), then restarts jooony-agent.service
// asynchronously so the RPC reply reaches Mother first. Config and tunnels are
// never touched.
func agentUpdate(payload map[string]interface{}) (map[string]interface{}, error) {
	if !isLiveServer() {
		return map[string]interface{}{"updated": false, "dry_run": true}, nil
	}
	ver := strings.TrimSpace(asStr(payload["version"]))
	if ver == "" {
		ver = panelVersion
	}
	url := strings.TrimSpace(asStr(payload["url"]))
	if url == "" {
		s := loadAgentSecret(sbDir())
		m := strings.TrimSpace(s.Mother)
		if !strings.Contains(m, "://") {
			m = "http://" + m
		}
		m = strings.TrimRight(m, "/")
		url = m + "/download/jooony-panel-linux-" + runtime.GOARCH
	}
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if len(b) < 4 || !bytes.Equal(b[:4], []byte("\x7fELF")) {
		return nil, fmt.Errorf("downloaded artifact is not an ELF binary")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if err := atomicSwapBinary(exe, b); err != nil {
		return nil, err
	}
	// Restart after a short delay so this RPC reply is flushed to Mother first.
	go func() {
		time.Sleep(700 * time.Millisecond)
		_ = exec.Command("systemctl", "restart", "jooony-agent.service").Run()
	}()
	return map[string]interface{}{"updated": true, "version": ver, "arch": runtime.GOARCH, "restarting": true}, nil
}

// agentRestartAgent restarts the local jooony-agent.service unit cleanly.
func agentRestartAgent() (map[string]interface{}, error) {
	if !isLiveServer() {
		return nil, fmt.Errorf("not a live server")
	}
	// Restart asynchronously so the RPC reply reaches Mother before systemd
	// kills this process (otherwise the UI shows a bogus disconnect error).
	go func() {
		time.Sleep(700 * time.Millisecond)
		_, _ = systemctlWithTimeout(20*time.Second, "restart", "jooony-agent.service")
	}()
	return map[string]interface{}{"restarted": true, "restarting": true}, nil
}

// agentCleanTunnels removes orphan jooony-owned tunnel units/files only: a
// jc-tun-* or sb-tun-* systemd unit whose panel meta file no longer exists.
// Active tunnels (with meta) are never touched.
func agentCleanTunnels() (map[string]interface{}, error) {
	if !isLiveServer() {
		return nil, fmt.Errorf("not a live server")
	}
	ents, err := os.ReadDir(unitDir())
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".service") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".service")
		switch {
		case strings.HasPrefix(name, "jc-tun-"):
			id := strings.TrimPrefix(name, "jc-tun-")
			if _, err := readJCMeta(id); err == nil {
				continue
			}
			if err := removeJCLocal(id); err == nil {
				removed = append(removed, name)
			}
		case strings.HasPrefix(name, "sb-tun-"):
			id := strings.TrimPrefix(name, "sb-tun-")
			if _, err := readTunnelMeta(id); err == nil {
				continue
			}
			if isLiveServer() {
				systemctlWithTimeout(20*time.Second, "disable", "--now", name)
				systemctlWithTimeout(20*time.Second, "stop", name)
			}
			_ = os.Remove(filepath.Join(unitDir(), name+".service"))
			_ = os.Remove(tunMetaPath(id))
			if isLiveServer() {
				systemctlWithTimeout(20*time.Second, "daemon-reload")
			}
			removed = append(removed, name)
		}
	}
	return map[string]interface{}{"cleaned": removed}, nil
}
