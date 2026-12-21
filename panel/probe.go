// probe.go — real, bounded pair/port probes for the 5-step tunnel creation form.
// No fabricated speeds or scores: every number comes from ICMP/TCP measurements
// or a local bind check. Hysteria2 runs over UDP; full UDP/throughput
// validation needs a live peer listener — the probe reports that honestly.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/exec"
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
		item.Free, item.Busy, item.Detail = portIsFree(tok, proto)
		items = append(items, item)
	}
	writeJSON(w, probePortResponse{Ok: true, Results: items})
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
			want := ":" + port + " "
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, want) {
					detail = strings.TrimSpace(line)
					break
				}
			}
		}
	}
	return false, true, detail
}
