// live.go — Kariz-style live traffic strip: real link metrics for sb-tun-*
// and jc-tun-* tunnels. Every number here comes from the kernel / health
// endpoint (ss -tInp byte counters, /proc/net/tcp established sockets,
// jooony-core loopback health_listen). Missing data is reported as unknown,
// never fabricated.
package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type liveLink struct {
	Kind       string  `json:"kind"` // sb | jc
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Unit       string  `json:"unit"`
	Mode       string  `json:"mode"`
	Role       string  `json:"role"`
	Entry      string  `json:"entry"`
	Exit       string  `json:"exit"`
	Active     bool    `json:"active"`
	State      string  `json:"state"` // online | degraded | offline
	Conns      int     `json:"conns"`
	RateBps    float64 `json:"rate_bps"` // -1 = unknown
	RateKnown  bool    `json:"rate_known"`
	RxBps      float64 `json:"rx_bps"` // -1 = unknown
	TxBps      float64 `json:"tx_bps"` // -1 = unknown
	TunnelPort string  `json:"tunnel_port"`
	// jc-only fields (real values from the tunnel meta + loopback health)
	Transport       string  `json:"transport,omitempty"`        // configured: tcp|tls|httpupgrade|ws|auto
	ActiveTransport string  `json:"active_transport,omitempty"` // actual transport from health_listen
	Profile         string  `json:"profile,omitempty"`
	Sni             string  `json:"sni,omitempty"`
	CdnIP           string  `json:"cdn_ip,omitempty"`
	RttMs           float64 `json:"rtt_ms"` // measured TCP connect RTT to the peer, -1 = unknown
	RttKnown        bool    `json:"rtt_known"`
}

var (
	livePIDRe   = regexp.MustCompile(`pid=(\d+)`)
	liveSentRe  = regexp.MustCompile(`bytes_sent:(\d+)`)
	liveAckRe   = regexp.MustCompile(`bytes_acked:(\d+)`)
	liveRecvRe  = regexp.MustCompile(`bytes_received:(\d+)`)
	liveMu      sync.Mutex
	livePrev    = map[string]liveSample{}
	liveNowFunc = time.Now
)

type liveSample struct {
	rx uint64
	tx uint64
	at time.Time
}

// parseSSBytes aggregates per-pid rx/tx byte counters from `ss -tInp` output.
// Each socket record starts on a non-indented line; byte counters arrive on
// the indented info lines below it.
func parseSSBytes(out string) map[int][2]uint64 {
	res := map[int][2]uint64{}
	var rec string
	flush := func() {
		if rec == "" {
			return
		}
		pm := livePIDRe.FindStringSubmatch(rec)
		if pm == nil {
			rec = ""
			return
		}
		pid, err := strconv.Atoi(pm[1])
		if err != nil {
			rec = ""
			return
		}
		var rx, tx uint64
		if m := liveSentRe.FindStringSubmatch(rec); m != nil {
			tx, _ = strconv.ParseUint(m[1], 10, 64)
		} else if m := liveAckRe.FindStringSubmatch(rec); m != nil {
			// older iproute2/kernels omit bytes_sent; bytes_acked is the
			// closest real send-side counter (never invented)
			tx, _ = strconv.ParseUint(m[1], 10, 64)
		}
		if m := liveRecvRe.FindStringSubmatch(rec); m != nil {
			rx, _ = strconv.ParseUint(m[1], 10, 64)
		}
		if cur, ok := res[pid]; ok {
			res[pid] = [2]uint64{cur[0] + rx, cur[1] + tx}
		} else {
			res[pid] = [2]uint64{rx, tx}
		}
		rec = ""
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			rec = line
		} else {
			rec += " " + line
		}
	}
	flush()
	return res
}

// sampleSSBytes runs `ss -tinp` once (bounded) and returns pid → (rx, tx).
// NOTE: `-I` is NOT a valid ss flag (iproute2 exits "invalid option -- 'I'"),
// which is why v1.5.3 always reported rate `—`. Valid forms: -t -i -n -p.
func sampleSSBytes() map[int][2]uint64 {
	for _, args := range [][]string{{"-tinp"}, {"-tnpi"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		out, err := exec.CommandContext(ctx, "ss", args...).Output()
		cancel()
		if err == nil && len(out) > 0 {
			if m := parseSSBytes(string(out)); len(m) > 0 {
				return m
			}
		}
	}
	return nil
}

// mainPIDForUnit returns the unit's MainPID (0 when unknown/dry-run).
func mainPIDForUnit(unit string) int {
	if !isLiveServer() {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "-p", "MainPID", "--value", unit).Output()
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return pid
}

// countEstablishedText counts ESTABLISHED sockets whose local OR remote port
// belongs to `ports` from /proc/net/tcp[-6] text.
func countEstablishedText(text string, ports map[int]bool) int {
	n := 0
	first := true
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "sl") {
				continue
			}
		}
		fs := strings.Fields(line)
		if len(fs) < 4 || fs[3] != "01" {
			continue
		}
		portsSeen := [2]int{}
		for i, col := range []int{1, 2} {
			parts := strings.Split(fs[col], ":")
			if len(parts) < 2 {
				portsSeen[i] = 0
				continue
			}
			if p, ok := parseProcNetPort(parts[len(parts)-1]); ok {
				portsSeen[i] = p
			}
		}
		if ports[portsSeen[0]] || ports[portsSeen[1]] {
			n++
		}
	}
	return n
}

func countEstablished(ports map[int]bool) int {
	if len(ports) == 0 {
		return 0
	}
	total := 0
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		total += countEstablishedText(string(b), ports)
	}
	return total
}

// liveRates computes separate rx/tx bits/sec from consecutive byte-counter
// samples: Δrx/Δt and Δtx/Δt. Unknown until two samples exist.
func liveRates(key string, rx, tx uint64, now time.Time) (float64, float64, bool) {
	liveMu.Lock()
	defer liveMu.Unlock()
	for k, v := range livePrev {
		if now.Sub(v.at) > 5*time.Minute {
			delete(livePrev, k)
		}
	}
	prev, ok := livePrev[key]
	livePrev[key] = liveSample{rx: rx, tx: tx, at: now}
	if !ok || !now.After(prev.at) {
		return 0, 0, false
	}
	var drx, dtx uint64
	if rx >= prev.rx {
		drx = rx - prev.rx
	}
	if tx >= prev.tx {
		dtx = tx - prev.tx
	}
	dt := now.Sub(prev.at).Seconds()
	if dt <= 0 {
		return 0, 0, false
	}
	return float64(drx) * 8 / dt, float64(dtx) * 8 / dt, true
}

// liveRate keeps the combined bits/sec (rx+tx) for callers that only need one number.
func liveRate(key string, rx, tx uint64, now time.Time) (float64, bool) {
	rxb, txb, ok := liveRates(key, rx, tx, now)
	return rxb + txb, ok
}

func liveTunnelPorts(port, ports string) map[int]bool {
	out := map[int]bool{}
	for p := range parsePortSet(port) {
		out[p] = true
	}
	if len(out) == 0 {
		// established sockets may only appear on forward ports
		for p := range parsePortSet(ports) {
			out[p] = true
		}
	}
	return out
}

var (
	liveRttMu    sync.Mutex
	liveRttCache = map[string]liveRttSample{}
)

type liveRttSample struct {
	ms float64
	ok bool
	at time.Time
}

// liveRTT is a real TCP-connect RTT to the peer, cached 12s so the 3s
// dashboard poll never re-dials more than once per peer. Unknown when the
// peer is unreachable or this isn't a live server (never invented).
func liveRTT(ip, port string, now time.Time) (float64, bool) {
	if ip == "" || port == "" || !isLiveServer() {
		return 0, false
	}
	addr := net.JoinHostPort(ip, port)
	liveRttMu.Lock()
	if s, ok := liveRttCache[addr]; ok && now.Sub(s.at) < 12*time.Second {
		liveRttMu.Unlock()
		return s.ms, s.ok
	}
	liveRttMu.Unlock()
	ok, ms := tcpProbe(ip, port)
	liveRttMu.Lock()
	liveRttCache[addr] = liveRttSample{ms: ms, ok: ok, at: now}
	liveRttMu.Unlock()
	return ms, ok
}

// livePeerRTT picks a real dialable port on the peer: the tunnel port when
// this side dials it, otherwise the peer's registered panel port.
func livePeerRTT(peerIP, tunnelPort, cdnIP string, dialer bool, now time.Time) (float64, bool) {
	if !dialer {
		if n := findRegisteredNode("", peerIP); n != nil {
			return liveRTT(peerIP, nodeStr(n, "port"), now)
		}
		return 0, false
	}
	host := peerIP
	if strings.TrimSpace(cdnIP) != "" {
		host = cdnIP
	}
	return liveRTT(host, tunnelPort, now)
}

// liveSbRTT measures real TCP-connect RTT to the far end of an sb tunnel:
// the exit's tunnel port from the entry side, or the entry's panel port from
// the exit side.
func liveSbRTT(entryIP, exitIP, port, role string, now time.Time) (float64, bool) {
	if role == "entry" {
		return liveRTT(exitIP, port, now)
	}
	if n := findRegisteredNode("", entryIP); n != nil {
		return liveRTT(entryIP, nodeStr(n, "port"), now)
	}
	return 0, false
}

func liveState(active bool, conns int, healthOK bool) string {
	if !active {
		return "offline"
	}
	if healthOK && conns > 0 {
		return "online"
	}
	if healthOK {
		return "degraded"
	}
	return "degraded"
}

// liveLinks builds the live strip payload for every local tunnel.
func liveLinks() []liveLink {
	now := liveNowFunc()
	links := []liveLink{}

	sbMetas := listTunnelMetas()
	jcMetas := listJCMetas()

	// one ss sample for every unit
	units := []string{}
	for _, m := range sbMetas {
		units = append(units, tunUnit(m.ID))
	}
	if legacyTunnelPresent() {
		units = append(units, "sb-tunnel.service")
	}
	for _, m := range jcMetas {
		units = append(units, jcUnitName(m.ID))
	}
	byPid := sampleSSBytes()
	pidOfUnit := map[string]int{}
	for _, u := range units {
		pidOfUnit[u] = mainPIDForUnit(u)
	}
	bytesFor := func(unit string) (uint64, uint64, bool) {
		pid := pidOfUnit[unit]
		if pid <= 0 || byPid == nil {
			return 0, 0, false
		}
		v, ok := byPid[pid]
		if !ok {
			return 0, 0, false
		}
		return v[0], v[1], true
	}

	if legacyTunnelPresent() {
		sc := getStateConf()
		unit := "sb-tunnel.service"
		active := isLiveServer() && systemdUnitActive(unit) == "active"
		ports := liveTunnelPorts(sc["PORT"], sc["PORTS"])
		conns := countEstablished(ports)
		rx, tx, ok := bytesFor(unit)
		l := liveLink{
			Kind: "sb", ID: "legacy", Name: "legacy", Unit: unit,
			Mode: panelMode(sc["MODE"]), Role: sc["ROLE"],
			Entry: sc["ENTRY_IP"], Exit: sc["EXIT_IP"], Active: active,
			State: liveState(active, conns, active), Conns: conns,
			RateBps: -1, RxBps: -1, TxBps: -1, TunnelPort: sc["PORT"], RttMs: -1,
		}
		if ok {
			if rxb, txb, known := liveRates("sb:legacy", rx, tx, now); known {
				l.RxBps, l.TxBps, l.RateBps, l.RateKnown = rxb, txb, rxb+txb, true
			}
		}
		if active {
			if rtt, rk := liveSbRTT(sc["ENTRY_IP"], sc["EXIT_IP"], sc["PORT"], sc["ROLE"], now); rk {
				l.RttMs, l.RttKnown = rtt, true
			}
		}
		links = append(links, l)
	}

	for _, m := range sbMetas {
		unit := tunUnit(m.ID)
		active := tunnelActive(m) == "active"
		ports := liveTunnelPorts(m.Port, m.Ports)
		conns := countEstablished(ports)
		rx, tx, ok := bytesFor(unit)
		l := liveLink{
			Kind: "sb", ID: m.ID, Name: m.Name, Unit: unit, Mode: m.Mode, Role: m.Role,
			Entry: m.EntryIP, Exit: m.ExitIP, Active: active,
			State: liveState(active, conns, active), Conns: conns,
			RateBps: -1, RxBps: -1, TxBps: -1, TunnelPort: m.Port, RttMs: -1,
		}
		if ok {
			if rxb, txb, known := liveRates("sb:"+m.ID, rx, tx, now); known {
				l.RxBps, l.TxBps, l.RateBps, l.RateKnown = rxb, txb, rxb+txb, true
			}
		}
		if active {
			if rtt, rk := liveSbRTT(m.EntryIP, m.ExitIP, m.Port, m.Role, now); rk {
				l.RttMs, l.RttKnown = rtt, true
			}
		}
		links = append(links, l)
	}

	for _, m := range jcMetas {
		unit := jcUnitName(m.ID)
		active, _ := jcSystemState(m.ID)
		conns := 0
		healthOK := false
		activeTransport := ""
		if active && m.HealthPort > 0 {
			if hj, herr := jcFetchHealth(m.HealthPort); herr == "" {
				healthOK = true
				if sv, ok := hj["sessions"].(float64); ok {
					conns = int(sv)
				}
				if at, ok := hj["active_transport"].(string); ok {
					activeTransport = at
				}
			}
		}
		entry, exit := m.PeerIP, localIP()
		if m.Role == "exit" {
			entry, exit = localIP(), m.PeerIP
		}
		if m.RemotePair {
			if en := findRegisteredNode(m.EntryNode, ""); en != nil {
				if nm := nodeStr(en, "name"); nm != "" {
					entry = nm
				} else if ip := nodeStr(en, "ip"); ip != "" {
					entry = ip
				}
			}
			if ex := findRegisteredNode(m.ExitNode, ""); ex != nil {
				if nm := nodeStr(ex, "name"); nm != "" {
					exit = nm
				} else if ip := nodeStr(ex, "ip"); ip != "" {
					exit = ip
				}
			}
		}
		rx, tx, ok := bytesFor(unit)
		l := liveLink{
			Kind: "jc", ID: m.ID, Name: m.Name, Unit: unit, Mode: m.Mode, Role: m.Role,
			Entry: entry, Exit: exit, Active: active,
			State: liveState(active, conns, healthOK), Conns: conns,
			RateBps: -1, RxBps: -1, TxBps: -1, TunnelPort: m.TunnelPort,
			Transport: m.Transport, ActiveTransport: activeTransport,
			Profile: m.Profile, Sni: m.Sni, CdnIP: m.CdnIP,
			RttMs: -1,
		}
		if ok {
			if rxb, txb, known := liveRates("jc:"+m.ID, rx, tx, now); known {
				l.RxBps, l.TxBps, l.RateBps, l.RateKnown = rxb, txb, rxb+txb, true
			}
		}
		if active {
			if rtt, rk := livePeerRTT(m.PeerIP, m.TunnelPort, m.CdnIP, jcDialer(m.Role, m.Mode), now); rk {
				l.RttMs, l.RttKnown = rtt, true
			}
		}
		links = append(links, l)
	}
	return links
}

// GET /api/live/traffic — real-time link metrics for the dashboard strip.
// liveSummary aggregates the topology card: real totals across links plus
// this node's and the peer node's live CPU/RAM so the dashboard never has to
// guess. Unknown values stay absent / -1.
func liveSummary(links []liveLink) map[string]interface{} {
	var totalRate float64
	rateKnown := false
	conns := 0
	onlineN, degradedN := 0, 0
	minRtt := -1.0
	for _, l := range links {
		conns += l.Conns
		if l.RateKnown {
			totalRate += l.RateBps
			rateKnown = true
		}
		switch l.State {
		case "online":
			onlineN++
		case "degraded":
			degradedN++
		}
		if l.RttKnown && (minRtt < 0 || l.RttMs < minRtt) {
			minRtt = l.RttMs
		}
	}
	state := "offline"
	if onlineN > 0 || degradedN > 0 {
		state = "online"
		if degradedN > 0 {
			state = "degraded"
		}
	}
	nodes, _ := readServers()["nodes"].([]map[string]interface{})
	localIPStr := localIP()
	local := map[string]interface{}{
		"host": getHostname(), "ip": localIPStr,
		"cpu_load": parseFloatSafe(getLoadAvg()), "cores": runtime.NumCPU(),
	}
	// registered name for this box (falls back to hostname in the UI)
	for _, n := range nodes {
		if nodeStr(n, "ip") == localIPStr || isSelfNode(n) {
			if nm := nodeStr(n, "name"); nm != "" {
				local["name"] = nm
			}
			break
		}
	}
	// this node is online when any local tunnel link is up (real state)
	local["online"] = onlineN+degradedN > 0
	if usedKB, totalKB := getRAM(); totalKB > 0 {
		local["ram_used_mb"] = int(usedKB / 1024)
		local["ram_total_mb"] = int(totalKB / 1024)
		local["ram_used_pct"] = int(usedKB * 100 / totalKB)
	}

	// The far end of the live links is the most reliable source for which
	// server is the peer (works on both Iran and Foreign panels, independent of
	// stale state.conf keys). Fall back to PEER/EXIT_IP, then first remote node.
	peerIP := ""
	for _, l := range links {
		far := l.Exit
		if l.Role == "exit" {
			far = l.Entry
		}
		if far != "" && far != localIPStr && far != "::" {
			peerIP = far
			break
		}
	}
	if peerIP == "" {
		sc := getStateConf()
		peerIP = strings.TrimSpace(sc["EXIT_IP"])
		if peerIP == "" {
			peerIP = strings.TrimSpace(sc["PEER"])
		}
	}
	if peerIP == "" {
		for _, m := range listJCMetas() {
			if m.PeerIP != "" {
				peerIP = m.PeerIP
				break
			}
		}
	}
	var peerNode map[string]interface{}
	for _, n := range nodes {
		ip := nodeStr(n, "ip")
		if ip == "" || ip == localIPStr {
			continue
		}
		if peerIP != "" && ip == peerIP {
			peerNode = n
			break
		}
	}
	if peerNode == nil {
		for _, n := range nodes {
			ip := nodeStr(n, "ip")
			if ip == "" || ip == localIPStr {
				continue
			}
			peerNode = n
			if peerIP == "" {
				peerIP = ip
			}
			break
		}
	}
	peer := map[string]interface{}{"online": false, "ip": peerIP}
	if peerNode != nil {
		peer["name"] = nodeStr(peerNode, "name")
		if ip := nodeStr(peerNode, "ip"); ip != "" {
			peer["ip"] = ip
		}
		for _, k := range []string{"cpu_load", "ram_used_pct", "ram_used_mb", "ram_total_mb", "rtt_ms"} {
			if v, ok := peerNode[k]; ok && v != nil {
				peer[k] = nodeMetric(peerNode, k)
			}
		}
	}
	// online = node registry says so, OR a live link to it is carrying sessions
	peerOnline := peerNode != nil && nodeBool(peerNode, "online")
	if onlineN+degradedN > 0 {
		peerOnline = true
	}
	peer["online"] = peerOnline
	return map[string]interface{}{
		"state": state, "total_rate_bps": totalRate, "rate_known": rateKnown,
		"conns": conns, "rtt_ms": minRtt, "rtt_known": minRtt >= 0,
		"local": local, "peer": peer,
	}
}

func apiLiveTrafficHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authForAPI(w, r) {
		return
	}
	links := liveLinks()
	writeJSON(w, map[string]interface{}{
		"ok": true, "ts": liveNowFunc().Unix(), "links": links,
		"summary": liveSummary(links),
	})
}
