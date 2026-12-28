// probe.go — real, bounded pair/port probes for the 5-step tunnel creation form.
// No fabricated speeds or scores: every number comes from ICMP/TCP measurements
// or a local bind check. Hysteria2 runs over UDP; full UDP/throughput
// validation needs a live peer listener — the probe reports that honestly.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// probeTimeout bounds the whole pair probe; every sub-probe (ICMP + TCP dials)
// runs in parallel and is bounded by this context (~3s total).
const probeTimeout = 3 * time.Second
const tcpProbeTimeout = 2 * time.Second

// TCP probe ports per engine on the peer. Hysteria2 has no TCP probe: it runs
// over UDP and reachability can only be confirmed by a live listener.
var enginePorts = map[string]int{
	"reality":   443,
	"anytls":    443,
	"sni-spoof": 443,
	"hysteria2": 0,
}

type pairProbeItem struct {
	Engine    string  `json:"engine"`
	Reachable bool    `json:"reachable"`
	RttMs     float64 `json:"rtt_ms"`
	JitterMs  float64 `json:"jitter_ms"`
	LossPct   float64 `json:"loss_pct"`
	Score     int     `json:"score"`
	Note      string  `json:"note"`
	Port      int     `json:"port"`
	Proto     string  `json:"proto"`
}

type pairProbeResponse struct {
	Ok        bool            `json:"ok"`
	Target    string          `json:"target"`
	Engines   []pairProbeItem `json:"engines"`
	BestMatch string          `json:"best_match"`
}

type probePortReq struct {
	Ports []string `json:"ports"`
	// Exclude ports (in edit mode) are treated as free/not-listening so a
	// tunnel never conflicts with its own currently-bound sockets.
	Exclude []string `json:"exclude,omitempty"`
	// ExcludeID excludes every port of the named tunnel meta.
	ExcludeID string `json:"exclude_id,omitempty"`
}

func probeExcludeSet(list []string, id string) map[int]bool {
	out := map[int]bool{}
	for p := range parsePortSet(strings.Join(list, " ")) {
		out[p] = true
	}
	if id != "" && id != "legacy" && tunIDRe.MatchString(id) {
		if m, err := readTunnelMeta(id); err == nil {
			for p := range tunnelListenPorts(m.Port, m.Ports) {
				out[p] = true
			}
		}
	}
	return out
}

type probePortItem struct {
	Port   string `json:"port"`
	Proto  string `json:"proto"`
	Free   bool   `json:"free"`
	Busy   bool   `json:"busy"`
	Detail string `json:"detail,omitempty"`
}

type probePortResponse struct {
	Ok      bool            `json:"ok"`
	Results []probePortItem `json:"results"`
}

// tcpProbe returns whether the port accepted a TCP connect and the connect time in ms.
func tcpProbe(host, port string) (bool, float64) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), tcpProbeTimeout)
	ms := float64(time.Since(start).Nanoseconds()) / 1e6
	if err != nil {
		return false, ms
	}
	_ = conn.Close()
	return true, ms
}

// probeScore converts measured reachability/RTT/loss into a transparent 0-100 score.
// It is a heuristic from real measurements, not a throughput measurement.
func probeScore(reachable bool, rttMs, lossPct float64) int {
	if !reachable {
		return 0
	}
	score := 50.0
	switch {
	case rttMs <= 30:
		score += 30
	case rttMs <= 100:
		score += 20
	case rttMs <= 250:
		score += 10
	}
	score -= lossPct * 0.5
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return int(score + 0.5)
}

func yesNo(ok bool) string {
	if ok {
		return "reachable"
	}
	return "not reachable"
}

// POST /api/probe/pair {entry_ip, exit_ip} — real measured metrics for the 4 engines.
func apiProbePairHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		EntryIP string `json:"entry_ip"`
		ExitIP  string `json:"exit_ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	entry := strings.TrimSpace(body.EntryIP)
	exit := strings.TrimSpace(body.ExitIP)
	if net.ParseIP(entry) == nil || net.ParseIP(exit) == nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "entry_ip and exit_ip must be valid IPs"})
		return
	}

	target := exit
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	// ICMP ping runs in parallel with the TCP dials; both are bounded by the
	// ~3s context so /api/probe/pair returns in ~1-3s, not ~15s.
	type pingResult struct{ rs rttStats }
	pingCh := make(chan pingResult, 1)
	go func() { pingCh <- pingResult{runPing4(target)} }()

	// TCP probes per engine, concurrently, bounded.
	type tcpResult struct {
		engine string
		ok     bool
		ms     float64
	}
	tcpCh := make(chan tcpResult, 3)
	var wg sync.WaitGroup
	for _, eng := range []string{"reality", "anytls", "sni-spoof"} {
		port := enginePorts[eng]
		wg.Add(1)
		go func(e string, p int) {
			defer wg.Done()
			ok, ms := tcpProbe(target, strconv.Itoa(p))
			select {
			case tcpCh <- tcpResult{e, ok, ms}:
			case <-ctx.Done():
			}
		}(eng, port)
	}
	go func() {
		wg.Wait()
		close(tcpCh)
	}()

	var rs rttStats
	select {
	case pr := <-pingCh:
		rs = pr.rs
	case <-ctx.Done():
	}

	tcpOK := map[string]bool{}
	tcpMs := map[string]float64{}
	for res := range tcpCh {
		tcpOK[res.engine] = res.ok
		tcpMs[res.engine] = res.ms
	}

	engines := []pairProbeItem{}
	order := []string{"reality", "hysteria2", "anytls", "sni-spoof"}
	notes := map[string]string{
		"reality":   fmt.Sprintf("Reality over TCP %d — %s", enginePorts["reality"], yesNo(tcpOK["reality"])),
		"hysteria2": "Hysteria2 runs over UDP; full UDP/throughput validation needs a live Hysteria2 listener on the peer — this probe shows ICMP/TCP reachability only.",
		"anytls":    fmt.Sprintf("AnyTLS over TCP %d — %s", enginePorts["anytls"], yesNo(tcpOK["anytls"])),
		"sni-spoof": fmt.Sprintf("SNI-Spoof over TCP %d — %s", enginePorts["sni-spoof"], yesNo(tcpOK["sni-spoof"])),
	}
	rttMs := rs.Avg
	if !rs.OK {
		rttMs = 0
	}
	for _, eng := range order {
		port := enginePorts[eng]
		reachable := rs.OK || tcpOK[eng]
		rtt := rttMs
		if !rs.OK && tcpOK[eng] {
			rtt = tcpMs[eng]
		}
		item := pairProbeItem{
			Engine:    eng,
			Reachable: reachable,
			RttMs:     rtt,
			JitterMs:  rs.Jitter,
			LossPct:   rs.LossPct,
			Score:     probeScore(reachable, rtt, rs.LossPct),
			Note:      notes[eng],
			Port:      port,
			Proto:     "tcp",
		}
		if eng == "hysteria2" {
			item.Port = 0
			item.Proto = "udp"
		}
		engines = append(engines, item)
	}

	// Best match: highest score; ties broken by fixed preference order.
	pref := map[string]int{"reality": 0, "anytls": 1, "sni-spoof": 2, "hysteria2": 3}
	best := ""
	bestScore := -1
	for _, e := range engines {
		if e.Score > bestScore || (e.Score == bestScore && best != "" && pref[e.Engine] < pref[best]) {
			best = e.Engine
			bestScore = e.Score
		}
	}
	if bestScore <= 0 {
		best = ""
	}

	writeJSON(w, pairProbeResponse{Ok: true, Target: target, Engines: engines, BestMatch: best})
}

// cfEdgeIPs: official Cloudflare anycast ranges (104.16.0.0/13, 104.24.0.0/14,
// 172.64.0.0/13, 162.158.0.0/15). Probed on :443 for the clean-IP picker.
var cfEdgeIPs = []string{
	"104.16.132.229", "104.16.123.96", "104.17.33.1", "104.18.32.7",
	"104.18.227.20", "104.21.16.1", "104.21.32.1", "104.24.0.1",
	"104.24.100.1", "104.26.0.1", "172.64.0.1", "172.67.0.1",
	"172.67.180.4", "162.159.0.1", "162.158.0.1",
}

// POST /api/scan/cf-ip — concurrent TCP :443 probes of curated Cloudflare edge
// IPs, sorted fastest-first. Never fails on unreachable networks: returns an
// empty list plus a message instead of an error.
func apiCFScanHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	type cfItem struct {
		IP    string  `json:"ip"`
		RttMs float64 `json:"rtt_ms"`
	}
	var mu sync.Mutex
	var out []cfItem
	var wg sync.WaitGroup
	for _, ip := range cfEdgeIPs {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			if ok, ms := tcpProbe(ip, "443"); ok {
				mu.Lock()
				out = append(out, cfItem{IP: ip, RttMs: ms})
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].RttMs < out[j].RttMs })
	if out == nil {
		out = []cfItem{}
	}
	resp := map[string]interface{}{"ok": true, "results": out, "count": len(out)}
	if len(out) == 0 {
		resp["message"] = "هیچ آی‌پی کلودفلری پاسخ نداد (شبکه مسدود است یا اینترنت سرور قطع است)"
	} else {
		resp["best"] = out[0].IP
	}
	writeJSON(w, resp)
}

// POST /api/probe/listen {ports: [...]} — node-side (NODE_TOKEN) local check:
// is anything actually listening on 127.0.0.1:port (TCP connect) or bound on
// UDP? Used to warn about mismatched 3x-ui ports on the Exit server.
func apiProbeListenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireNodeToken(w, r) {
		return
	}
	var body probePortReq
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	res := probeListenResults(body.Ports, probeExcludeSet(body.Exclude, body.ExcludeID))
	writeJSON(w, map[string]interface{}{"ok": true, "results": res})
}

// probeListenResults reports whether each port is already bound locally.
// Shared by the local endpoint and the Node v2 `probe_listen` agent cmd.
func probeListenResults(ports []string, excl map[int]bool) []map[string]interface{} {
	res := []map[string]interface{}{}
	for _, raw := range ports {
		p := strings.TrimSpace(strings.SplitN(raw, "/", 2)[0])
		if !validPortNum(p) {
			continue
		}
		listening := false
		if excl[atoiSafe(p)] {
			res = append(res, map[string]interface{}{"port": p, "listening": false, "excluded": true})
			continue
		}
		if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+p, 800*time.Millisecond); err == nil {
			listening = true
			_ = conn.Close()
		}
		if !listening {
			listening = udpPortBound(p)
		}
		res = append(res, map[string]interface{}{"port": p, "listening": listening})
	}
	return res
}

// probeExclFromAny converts a JSON-decoded []interface{} (RPC payloads) into
// the exclude string list expected by probeExcludeSet.
func probeExclFromAny(v interface{}) []string {
	raw, _ := v.([]interface{})
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		out = append(out, asStr(x))
	}
	return out
}

// POST /api/probe/exit-ports {exit_ip, ports:[...]} — ask the Exit node whether
// a local service listens on each forward port (non-blocking UI warning).
func apiProbeExitPortsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		ExitIP  string   `json:"exit_ip"`
		NodeID  string   `json:"node_id"`
		Ports   []string `json:"ports"`
		Exclude []string `json:"exclude,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	if len(body.Ports) == 0 {
		writeJSON(w, map[string]interface{}{"ok": true, "results": []interface{}{}})
		return
	}
	var ports []string
	for _, raw := range body.Ports {
		p := strings.TrimSpace(strings.SplitN(raw, "/", 2)[0])
		if validPortNum(p) {
			ports = append(ports, p)
		}
	}
	bodyBytes, _ := json.Marshal(map[string]interface{}{"ports": ports, "exclude": body.Exclude})
	nodeMu.Lock()
	sv := readServers()
	nodes := sv["nodes"].([]map[string]interface{})
	nodeMu.Unlock()
	var target map[string]interface{}
	if strings.TrimSpace(body.NodeID) != "" {
		if n, ok := findNode(nodes, strings.TrimSpace(body.NodeID), ""); ok {
			target = n
		}
	}
	if target == nil {
		if n, ok := findNode(nodes, "", strings.TrimSpace(body.ExitIP)); ok {
			target = n
		}
	}
	nid := strings.TrimSpace(body.NodeID)
	nid = strings.TrimPrefix(nid, "v2:")
	ipTrim := strings.TrimSpace(body.ExitIP)
	// Mother itself: id "self" or its own IP → local bind check (no HTTP hop).
	if nid == selfNodeID || (ipTrim != "" && (ipTrim == localOrchIP() || ipTrim == "127.0.0.1")) {
		writeJSON(w, map[string]interface{}{"ok": true, "via": "self",
			"results": probeListenResults(ports, probeExcludeSet(body.Exclude, ""))})
		return
	}
	// Node v2 agent: resolve by id or by registered IP and run probe_listen RPC.
	if target == nil && globalNodeV2 != nil {
		hub := globalNodeV2.hub
		rec := hub.record(nid)
		if rec == nil {
			rec = hub.byIP(ipTrim)
		}
		if rec != nil {
			j, err := hub.Send(rec.ID, "probe_listen", map[string]interface{}{"ports": ports, "exclude": body.Exclude})
			if err != nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			j["via"] = "v2"
			writeJSON(w, j)
			return
		}
	}
	if target == nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "node not registered (id/ip not found)"})
		return
	}
	if isSelfNode(target) {
		req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+getPanelPort()+"/api/probe/listen", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Node-Token", nodeTokenValue())
		resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "local listen check failed: " + err.Error()})
			return
		}
		defer resp.Body.Close()
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var j map[string]interface{}
		if resp.StatusCode == http.StatusOK && json.Unmarshal(rb, &j) == nil && j["ok"] == true {
			j["via"] = "self"
			writeJSON(w, j)
			return
		}
		writeJSON(w, map[string]interface{}{"ok": false, "error": "local listen check failed (status " + strconv.Itoa(resp.StatusCode) + ")"})
		return
	}
	j, errStr := nodePostJSON(target, "/api/probe/listen", map[string]interface{}{"ports": ports, "exclude": body.Exclude})
	if errStr != "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": errStr})
		return
	}
	j["via"] = "node"
	writeJSON(w, j)
}

// POST /api/probe/ports {ports: ["8443", "53/udp", ...]} — real local bind check.
func apiProbePortsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body probePortReq
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	seen := map[string]bool{}
	excl := probeExcludeSet(body.Exclude, body.ExcludeID)
	var items []probePortItem
	for _, raw := range body.Ports {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		proto := "tcp"
		tok := raw
		if i := strings.IndexByte(raw, '/'); i >= 0 {
			proto = strings.ToLower(strings.TrimSpace(raw[i+1:]))
			tok = strings.TrimSpace(raw[:i])
		}
		if tok == "" || !validPortNum(tok) {
			continue
		}
		if proto != "tcp" && proto != "udp" {
			proto = "tcp"
		}
		key := tok + "/" + proto
		if seen[key] {
			continue
		}
		seen[key] = true
		item := probePortItem{Port: tok, Proto: proto}
		if excl[atoiSafe(tok)] {
			item.Free, item.Busy, item.Detail = true, false, "current tunnel (excluded)"
		} else {
			item.Free, item.Busy, item.Detail = portIsFree(tok, proto)
		}
		items = append(items, item)
	}
	writeJSON(w, probePortResponse{Ok: true, Results: items})
}

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// randomBlockedPorts collects ports a random picker must avoid: reserved panel
// ports, active tunnel ports (+SNI expansion), their +1 UDP companions, and
// caller-supplied exclusions.
func randomBlockedPorts(extra []string) map[int]bool {
	out := map[int]bool{}
	for _, p := range []string{"22", "80", "443", getPanelPort()} {
		if n := atoiSafe(p); n > 0 {
			out[n] = true
			out[n+1] = true
		}
	}
	for _, m := range listTunnelMetas() {
		if tunnelActive(m) != "active" {
			continue
		}
		set := tunnelListenPortsRole(m.Role, m.Port, m.Ports)
		expandSNIPorts(set, m.Port, m.SNIList, m.Role, m.Mode)
		for p := range set {
			out[p] = true
			out[p+1] = true
		}
	}
	// jooony-core tunnels (jc-tun-*) reserve tunnel port, forward ports and
	// their loopback health port.
	for _, m := range listJCMetas() {
		for p := range jcTunnelPorts(m) {
			out[p] = true
			out[p+1] = true
		}
	}
	for raw := range parsePortSet(strings.Join(extra, " ")) {
		out[raw] = true
		out[raw+1] = true
	}
	return out
}

// pickRandomPort selects an unused high TCP/UDP port. kind "fwd" also reserves
// candidate+1 for the optional UDP forward inbound. The check callback does
// the real socket probe (injectable for tests).
func pickRandomPort(kind string, blocked map[int]bool, check func(port int) bool) (string, error) {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	for i := 0; i < 500; i++ {
		p := 20000 + rng.Intn(40000)
		if blocked[p] || blocked[p+1] {
			continue
		}
		if !check(p) {
			continue
		}
		if kind == "fwd" && !check(p+1) {
			continue
		}
		return strconv.Itoa(p), nil
	}
	return "", fmt.Errorf("no free random port found")
}

// POST /api/probe/random-port {kind:"tunnel"|"fwd", exclude:[...], mode}
func apiProbeRandomPortHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Kind    string   `json:"kind"`
		Mode    string   `json:"mode"`
		Exclude []string `json:"exclude"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	kind := strings.ToLower(strings.TrimSpace(body.Kind))
	if kind != "fwd" {
		kind = "tunnel"
	}
	blocked := randomBlockedPorts(body.Exclude)
	check := func(p int) bool {
		sp := strconv.Itoa(p)
		if kind == "fwd" {
			free, _, _ := portIsFree(sp, "tcp")
			return free
		}
		ft, _, _ := portIsFree(sp, "tcp")
		if !ft {
			return false
		}
		// tunnel port may be UDP (hysteria2) — require UDP free too.
		fu, _, _ := portIsFree(sp, "udp")
		return fu
	}
	port, err := pickRandomPort(kind, blocked, check)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "port": port, "kind": kind})
}

func portIsFree(port, proto string) (free, busy bool, detail string) {
	network := "tcp"
	if proto == "udp" {
		network = "udp"
	}
	var ln net.Listener
	var pc net.PacketConn
	var err error
	if network == "udp" {
		pc, err = net.ListenPacket("udp", "0.0.0.0:"+port)
		if err == nil {
			_ = pc.Close()
			return true, false, ""
		}
	} else {
		ln, err = net.Listen("tcp", "0.0.0.0:"+port)
		if err == nil {
			_ = ln.Close()
			return true, false, ""
		}
	}
	busy = true
	detail = err.Error()
	// Best-effort: show what ss reports listening on this port (TCP only; ss -lun lines are unstable).
	if proto == "tcp" {
		if out, err := exec.Command("ss", "-ltn").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				fields := strings.Fields(line)
				// ss columns: State Recv-Q Send-Q Local:Port Peer:Port Process
				if len(fields) < 4 {
					continue
				}
				local := fields[3]
				if i := strings.LastIndexByte(local, ':'); i >= 0 && local[i+1:] == port {
					detail = strings.TrimSpace(line)
					break
				}
			}
		}
	}
	return false, true, detail
}
