// live.go — Kariz-style live traffic strip: real link metrics for sb-tun-*
// and jc-tun-* tunnels. Every number here comes from the kernel / health
// endpoint (ss -tInp byte counters, /proc/net/tcp established sockets,
// jooony-core loopback health_listen). Missing data is reported as unknown,
// never fabricated.
package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"regexp"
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
	TunnelPort string  `json:"tunnel_port"`
}

var (
	livePIDRe   = regexp.MustCompile(`pid=(\d+)`)
	liveSentRe  = regexp.MustCompile(`bytes_sent:(\d+)`)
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

// sampleSSBytes runs `ss -tInp` once (bounded) and returns pid → (rx, tx).
func sampleSSBytes() map[int][2]uint64 {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ss", "-tInp").Output()
	if err != nil {
		return nil
	}
	return parseSSBytes(string(out))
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

// liveRate computes bits/sec from consecutive byte-counter samples (rx+tx).
func liveRate(key string, rx, tx uint64, now time.Time) (float64, bool) {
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
		return 0, false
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
		return 0, false
	}
	return float64(drx+dtx) * 8 / dt, true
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
			RateBps: -1, TunnelPort: sc["PORT"],
		}
		if ok {
			if bps, known := liveRate("sb:legacy", rx, tx, now); known {
				l.RateBps, l.RateKnown = bps, true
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
			RateBps: -1, TunnelPort: m.Port,
		}
		if ok {
			if bps, known := liveRate("sb:"+m.ID, rx, tx, now); known {
				l.RateBps, l.RateKnown = bps, true
			}
		}
		links = append(links, l)
	}

	for _, m := range jcMetas {
		unit := jcUnitName(m.ID)
		active, _ := jcSystemState(m.ID)
		conns := 0
		healthOK := false
		if active && m.HealthPort > 0 {
			if hj, herr := jcFetchHealth(m.HealthPort); herr == "" {
				healthOK = true
				if sv, ok := hj["sessions"].(float64); ok {
					conns = int(sv)
				}
			}
		}
		entry, exit := m.PeerIP, localIP()
		if m.Role == "exit" {
			entry, exit = localIP(), m.PeerIP
		}
		rx, tx, ok := bytesFor(unit)
		l := liveLink{
			Kind: "jc", ID: m.ID, Name: m.Name, Unit: unit, Mode: m.Mode, Role: m.Role,
			Entry: entry, Exit: exit, Active: active,
			State: liveState(active, conns, healthOK), Conns: conns,
			RateBps: -1, TunnelPort: m.TunnelPort,
		}
		if ok {
			if bps, known := liveRate("jc:"+m.ID, rx, tx, now); known {
				l.RateBps, l.RateKnown = bps, true
			}
		}
		links = append(links, l)
	}
	return links
}

// GET /api/live/traffic — real-time link metrics for the dashboard strip.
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
	})
}
