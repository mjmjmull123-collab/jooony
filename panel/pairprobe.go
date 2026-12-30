// pairprobe.go — bounded, read-only path measurement between two nodes:
// ICMP RTT/jitter/loss (TCP connect fallback when ICMP is blocked), bounded
// Path MTU discovery, kernel/host capability snapshot, and an adaptive
// BDP-aware profile strictly capped by the node's RAM tier. Nothing here
// mutates the host: apply/rollback stay in tuning.go behind explicit consent.
package main

import (
	"context"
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
	"time"
)

// cmdRunner runs a command with a hard timeout and returns combined output.
type cmdRunner func(timeout time.Duration, name string, args ...string) (string, error)

func defaultCmdRunner(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

var (
	pingTimeRe = regexp.MustCompile(`time[=<]([0-9]+(?:\.[0-9]+)?)\s*ms`)
	pingLossRe = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s+packet loss`)
)

// parsePingOutput parses iputils/busybox ping output into RTT stats:
// min/avg/max, mean absolute consecutive jitter, and packet loss %.
func parsePingOutput(out string, count int) rttStats {
	s := rttStats{Count: count}
	var lat []float64
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "seq=") || !strings.Contains(line, "time") {
			continue
		}
		if m := pingTimeRe.FindStringSubmatch(line); m != nil {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				lat = append(lat, v)
			}
		}
	}
	if m := pingLossRe.FindStringSubmatch(out); m != nil {
		s.LossPct, _ = strconv.ParseFloat(m[1], 64)
	} else if strings.Contains(out, "100% packet loss") {
		s.LossPct = 100
	}
	s.Avail = len(lat)
	if len(lat) > 0 {
		sum := 0.0
		s.Min, s.Max = lat[0], lat[0]
		for _, v := range lat {
			sum += v
			if v < s.Min {
				s.Min = v
			}
			if v > s.Max {
				s.Max = v
			}
		}
		s.Avg = sum / float64(len(lat))
		if len(lat) > 1 {
			jsum := 0.0
			for i := 1; i < len(lat); i++ {
				d := lat[i] - lat[i-1]
				if d < 0 {
					d = -d
				}
				jsum += d
			}
			s.Jitter = jsum / float64(len(lat)-1)
		}
	}
	s.OK = len(lat) > 0
	return s
}

func icmpBlockedOutput(out string, err error) bool {
	s := strings.ToLower(out)
	if err != nil {
		s += " " + strings.ToLower(err.Error())
	}
	for _, needle := range []string{
		"operation not permitted", "permission denied", "operation not supported",
		"not supported", "invalid option", "socket:", "executable file not found",
		"no such file", "raw socket",
	} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func icmpPingArgs(target string, isV6 bool) []string {
	args := []string{}
	if isV6 {
		args = append(args, "-6")
	}
	args = append(args, "-c", "4", "-W", "1", "-w", "7", "-n", target)
	return args
}

// runICMPRTT probes ICMP 4 times. Returns stats, a status label
// (ok / icmp_blocked / icmp_no_reply), and whether ICMP is unavailable.
func runICMPRTT(target string, run cmdRunner) (rttStats, string, bool) {
	isV6 := false
	if ip := net.ParseIP(target); ip != nil && ip.To4() == nil {
		isV6 = true
	}
	out, err := run(8*time.Second, "ping", icmpPingArgs(target, isV6)...)
	st := parsePingOutput(out, 4)
	if st.OK {
		return st, "ok", false
	}
	if icmpBlockedOutput(out, err) {
		return st, "icmp_blocked", true
	}
	return st, "icmp_no_reply", false
}

// dialFunc measures one TCP connect attempt.
type dialFunc func(host string, port int, timeout time.Duration) (time.Duration, error)

func defaultTCPDial(host string, port int, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	d := time.Since(start)
	if err == nil {
		_ = conn.Close()
	}
	return d, err
}

func isConnRefused(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "refused")
}

// tcpFallbackRTT measures connect RTT over `samples` sequential TCP dials.
// Connection-refused still proves the host answered, so it counts as an RTT
// sample; timeouts/other errors count as loss.
func tcpFallbackRTT(host string, port, samples int, timeout time.Duration, dial dialFunc) rttStats {
	s := rttStats{Count: samples}
	if samples < 1 {
		samples = 1
		s.Count = 1
	}
	var lat []float64
	for i := 0; i < samples; i++ {
		d, err := dial(host, port, timeout)
		if err != nil && !isConnRefused(err) {
			continue
		}
		ms := float64(d.Nanoseconds()) / 1e6
		if d <= 0 {
			ms = 0.01
		}
		lat = append(lat, ms)
	}
	s.Avail = len(lat)
	s.LossPct = float64(samples-len(lat)) / float64(samples) * 100
	if len(lat) > 0 {
		sum := 0.0
		s.Min, s.Max = lat[0], lat[0]
		for _, v := range lat {
			sum += v
			if v < s.Min {
				s.Min = v
			}
			if v > s.Max {
				s.Max = v
			}
		}
		s.Avg = sum / float64(len(lat))
		if len(lat) > 1 {
			jsum := 0.0
			for i := 1; i < len(lat); i++ {
				d := lat[i] - lat[i-1]
				if d < 0 {
					d = -d
				}
				jsum += d
			}
			s.Jitter = jsum / float64(len(lat)-1)
		}
		s.OK = true
	} else {
		s.LossPct = 100
	}
	return s
}

// -------- Path MTU discovery (bounded binary search, ICMP DF) --------

type pmtuResult struct {
	Known   bool   `json:"known"`
	MTU     int    `json:"mtu"`
	Payload int    `json:"payload,omitempty"`
	Status  string `json:"status"` // measured | icmp_blocked | icmp_unavailable | unknown
	Detail  string `json:"detail,omitempty"`
}

func pmtuPingArgs(target string, isV6 bool, payload int) []string {
	args := []string{}
	if isV6 {
		args = append(args, "-6")
	}
	args = append(args, "-M", "do", "-s", strconv.Itoa(payload), "-c", "1", "-W", "1", "-n", target)
	return args
}

func pingProbeSucceeded(out string, err error) bool {
	if err != nil {
		return false
	}
	s := strings.ToLower(out)
	if strings.Contains(s, "bytes from") {
		return true
	}
	if strings.Contains(s, " received") && !strings.Contains(s, " 0 received") {
		return true
	}
	return false
}

// pmtuBinarySearch returns the largest payload in [low, high] for which probe
// succeeds, bounded to maxSteps probes. Caller guarantees probe(low) is true.
func pmtuBinarySearch(low, high, maxSteps int, probe func(int) bool) int {
	steps := 0
	for low < high && steps < maxSteps {
		mid := (low + high + 1) / 2
		steps++
		if probe(mid) {
			low = mid
		} else {
			high = mid - 1
		}
	}
	return low
}

// discoverPMTU measures real Path MTU when ICMP works. Never fabricates an MTU:
// blocked or silent ICMP yields Known=false with an explicit status.
func discoverPMTU(target string, isV6 bool, run cmdRunner) pmtuResult {
	overhead, minMTU := 28, 576
	if isV6 {
		overhead, minMTU = 48, 1280
	}
	maxPayload := 1500 - overhead
	minPayload := minMTU - overhead
	maxOut, maxErr := run(2*time.Second, "ping", pmtuPingArgs(target, isV6, maxPayload)...)
	if pingProbeSucceeded(maxOut, maxErr) {
		return pmtuResult{Known: true, MTU: 1500, Payload: maxPayload, Status: "measured", Detail: "no fragmentation at 1500"}
	}
	minOut, minErr := run(2*time.Second, "ping", pmtuPingArgs(target, isV6, minPayload)...)
	if !pingProbeSucceeded(minOut, minErr) {
		combErr := minErr
		if combErr == nil {
			combErr = maxErr
		}
		if icmpBlockedOutput(maxOut+"\n"+minOut, combErr) {
			return pmtuResult{Status: "icmp_blocked", Detail: "ICMP/DF ping unavailable or blocked"}
		}
		return pmtuResult{Status: "unknown", Detail: "no ICMP reply at minimum MTU probe"}
	}
	best := pmtuBinarySearch(minPayload, maxPayload-1, 12, func(payload int) bool {
		out, err := run(2*time.Second, "ping", pmtuPingArgs(target, isV6, payload)...)
		return pingProbeSucceeded(out, err)
	})
	return pmtuResult{Known: true, MTU: best + overhead, Payload: best, Status: "measured", Detail: "binary search"}
}

// -------- Host & kernel capability snapshot --------

type hostCaps struct {
	Kernel            string   `json:"kernel"`
	BBRSupported      bool     `json:"bbr_supported"`
	AvailableCC       string   `json:"available_congestion_control"`
	Conntrack         bool     `json:"conntrack_supported"`
	DefaultQdisc      string   `json:"default_qdisc"`
	CongestionControl string   `json:"tcp_congestion_control"`
	Somaxconn         string   `json:"somaxconn"`
	FileMax           string   `json:"file_max"`
	RAMMB             int      `json:"ram_mb"`
	Tier              string   `json:"tier"`
	TierLabel         string   `json:"tier_label"`
	SbTunUnits        []string `json:"sb_tun_units"`
	SbTunLimitNofile  string   `json:"sb_tun_limit_nofile"`
}

var sbTunUnitRe = regexp.MustCompile(`^sb-tun-[a-z0-9][a-z0-9_-]{0,31}(-(sgo|udp))?\.service$`)

func sbTunUnits(systemdRoot string) []string {
	ents, err := os.ReadDir(systemdRoot)
	if err != nil {
		return []string{}
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() || !sbTunUnitRe.MatchString(e.Name()) {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func unitLimitNofile(ops tunerOps, path string) string {
	b, err := ops.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "LimitNOFILE=") {
			return strings.TrimSpace(strings.TrimPrefix(t, "LimitNOFILE="))
		}
	}
	return ""
}

// sbTunLimitNofile reports the effective LimitNOFILE of the first sb-tun-*
// unit (drop-in overrides unit), or "default" when none is configured.
func sbTunLimitNofile(ops tunerOps, systemdRoot string, units []string) string {
	for _, u := range units {
		if v := unitLimitNofile(ops, systemdDropinPath(systemdRoot, u)); v != "" {
			return v
		}
		if v := unitLimitNofile(ops, filepath.Join(systemdRoot, u)); v != "" {
			return v
		}
	}
	return "default"
}

func collectHostCapabilities(ops tunerOps, paths tuningPaths, run cmdRunner) hostCaps {
	c := hostCaps{SbTunUnits: []string{}, SbTunLimitNofile: "default"}
	if out, err := run(1*time.Second, "uname", "-r"); err == nil {
		if k := strings.TrimSpace(out); k != "" {
			c.Kernel = k
		}
	}
	if c.Kernel == "" {
		c.Kernel = "unknown"
	}
	avail, _ := tunerReadKey(ops, paths.ProcRoot, "net.ipv4.tcp_available_congestion_control")
	c.AvailableCC = avail
	c.BBRSupported = strings.Contains(" "+avail+" ", " bbr ")
	c.Conntrack = tunerFileExists(ops, procSysPath(paths.ProcRoot, "net.netfilter.nf_conntrack_max"))
	c.DefaultQdisc = readKeyOr(ops, paths.ProcRoot, "net.core.default_qdisc", "unsupported")
	c.CongestionControl = readKeyOr(ops, paths.ProcRoot, "net.ipv4.tcp_congestion_control", "unsupported")
	c.Somaxconn = readKeyOr(ops, paths.ProcRoot, "net.core.somaxconn", "unsupported")
	c.FileMax = readKeyOr(ops, paths.ProcRoot, "fs.file-max", "unsupported")
	c.RAMMB = tuningRAMMB(ops, paths.ProcRoot)
	prof := tuningProfileForMB(c.RAMMB)
	c.Tier, c.TierLabel = prof.Tier, prof.TierLabel
	c.SbTunUnits = sbTunUnits(paths.SystemdRoot)
	c.SbTunLimitNofile = sbTunLimitNofile(ops, paths.SystemdRoot, c.SbTunUnits)
	return c
}

func readKeyOr(ops tunerOps, procRoot, key, fallback string) string {
	if v, ok := tunerReadKey(ops, procRoot, key); ok && v != "" {
		return v
	}
	return fallback
}

// -------- Adaptive BDP-aware profile (strictly RAM-tier capped) --------

const adaptiveBufferFloor = int64(4 << 20)

// adaptiveAssumedMbpsFor is the conservative design throughput per RAM tier.
// It is an explicit assumption (throughput is not measured) used only to size
// buffers from the measured RTT, always bounded by the tier's RAM cap.
func adaptiveAssumedMbpsFor(ramMB int) float64 {
	switch tuningProfileForMB(ramMB).Tier {
	case "compact":
		return 100
	case "standard":
		return 200
	default:
		return 400
	}
}

func adaptiveBDPBytes(ramMB int, rttMs float64) int64 {
	if rttMs <= 0 {
		return 0
	}
	rate := adaptiveAssumedMbpsFor(ramMB) * 1e6 / 8
	return int64(rate * rttMs / 1000)
}

func roundUpPow2(n int64) int64 {
	if n <= 1 {
		return 1
	}
	p := int64(1)
	for p < n {
		p <<= 1
	}
	return p
}

// adaptiveProfileForRTT returns the RAM-tier profile with socket buffers sized
// from measured RTT (2x BDP, pow2, floor 4MB, hard-capped at the tier cap).
// rttMs <= 0 returns the plain deterministic tier profile.
func adaptiveProfileForRTT(ramMB int, rttMs float64) tuningProfile {
	base := tuningProfileForMB(ramMB)
	if rttMs <= 0 {
		return base
	}
	if rttMs < 1 {
		rttMs = 1
	}
	if rttMs > 600 {
		rttMs = 600
	}
	capBytes, _ := strconv.ParseInt(base.RmemMax, 10, 64)
	if capBytes <= 0 {
		capBytes = 16 << 20
	}
	v := roundUpPow2(adaptiveBDPBytes(ramMB, rttMs) * 2)
	if v < adaptiveBufferFloor {
		v = adaptiveBufferFloor
	}
	if v > capBytes {
		v = capBytes
	}
	def := v / 16
	if def < 1<<20 {
		def = 1 << 20
	}
	if def > v {
		def = v
	}
	p := base
	p.RmemMax = strconv.FormatInt(v, 10)
	p.WmemMax = strconv.FormatInt(v, 10)
	p.TCPRmem = "4096 87380 " + p.RmemMax
	p.TCPWmem = "4096 65536 " + p.WmemMax
	p.RmemDefault = strconv.FormatInt(def, 10)
	p.WmemDefault = strconv.FormatInt(def, 10)
	return p
}

func mtuAdviceKey(p pmtuResult) string {
	if !p.Known {
		return "unknown"
	}
	if p.MTU > 0 && p.MTU < 1500 {
		return "lower"
	}
	return "none"
}

func mtuSuggestion(p pmtuResult) int {
	if p.Known && p.MTU >= 576 && p.MTU < 1500 {
		return p.MTU
	}
	return 0
}

// adaptiveSummary is the JSON payload shown in the UI. Never writes NIC MTU.
func adaptiveSummary(p tuningProfile, ramMB int, rttMs float64, pmtu pmtuResult) map[string]interface{} {
	return map[string]interface{}{
		"rtt_ms": rttMs, "assumed_mbps": adaptiveAssumedMbpsFor(ramMB),
		"bdp_bytes": adaptiveBDPBytes(ramMB, rttMs),
		"tier":      p.Tier, "tier_label": p.TierLabel, "ram_mb": ramMB,
		"rmem_max": p.RmemMax, "wmem_max": p.WmemMax,
		"tcp_rmem": p.TCPRmem, "tcp_wmem": p.TCPWmem,
		"rmem_default": p.RmemDefault, "wmem_default": p.WmemDefault,
		"path_mtu": pmtu.MTU, "mtu_known": pmtu.Known,
		"mtu_advice": mtuAdviceKey(pmtu), "mtu_suggest": mtuSuggestion(pmtu),
		"note": "buffers are capped by the node RAM tier; measured bandwidth is not assumed beyond the tier design rate",
	}
}

// -------- Local path measurement --------

type pathProbeDeps struct {
	Run   cmdRunner
	Dial  dialFunc
	Tuner tunerOps
	Paths tuningPaths
}

func defaultPathProbeDeps() pathProbeDeps {
	return pathProbeDeps{
		Run:   defaultCmdRunner,
		Dial:  defaultTCPDial,
		Tuner: defaultTunerOps(),
		Paths: defaultTunerPaths(),
	}
}

func measurePathToTarget(target string, port int, deps pathProbeDeps) map[string]interface{} {
	if port <= 0 || port > 65535 {
		port = 443
	}
	if deps.Run == nil {
		deps.Run = defaultCmdRunner
	}
	if deps.Dial == nil {
		deps.Dial = defaultTCPDial
	}
	isV6 := false
	if ip := net.ParseIP(target); ip != nil && ip.To4() == nil {
		isV6 = true
	}
	icmp, icmpStatus, icmpBlocked := runICMPRTT(target, deps.Run)
	stats := icmp
	method := "icmp"
	note := "ICMP echo RTT"
	if !icmp.OK {
		stats = tcpFallbackRTT(target, port, 4, 1500*time.Millisecond, deps.Dial)
		method = fmt.Sprintf("tcp:%d", port)
		if icmpBlocked {
			note = "ICMP blocked/unavailable — TCP connect RTT fallback"
		} else {
			note = "ICMP no reply — TCP connect RTT fallback"
		}
	}
	var pmtu pmtuResult
	if icmp.OK {
		pmtu = discoverPMTU(target, isV6, deps.Run)
	} else if icmpBlocked {
		pmtu = pmtuResult{Status: "icmp_blocked", Detail: "ICMP unavailable; PMTU not measured"}
	} else {
		pmtu = pmtuResult{Status: "icmp_unavailable", Detail: "ICMP probe got no reply; PMTU not measured"}
	}
	caps := collectHostCapabilities(deps.Tuner, deps.Paths, deps.Run)
	rttForAdaptive := 0.0
	if stats.OK {
		rttForAdaptive = stats.Avg
	}
	prof := adaptiveProfileForRTT(caps.RAMMB, rttForAdaptive)
	adaptive := adaptiveSummary(prof, caps.RAMMB, rttForAdaptive, pmtu)
	return map[string]interface{}{
		"ok": true, "target": target, "target_port": port,
		"method": method, "method_note": note, "icmp_status": icmpStatus,
		"reachable": stats.OK,
		"rtt":       stats, "rtt_min_ms": stats.Min, "rtt_avg_ms": stats.Avg, "rtt_max_ms": stats.Max,
		"jitter_ms": stats.Jitter, "loss_pct": stats.LossPct,
		"pmtu": pmtu, "host": caps, "adaptive": adaptive,
		"measured_at": time.Now().UTC().Format(time.RFC3339),
	}
}

// -------- API: POST /api/tuning/probe-pair --------

func apiTuningProbePairHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	var body struct {
		SourceID   string `json:"source_id"`
		TargetID   string `json:"target_id"`
		TargetIP   string `json:"target_ip"`
		TargetPort int    `json:"target_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "invalid JSON"})
		return
	}
	targetIP := strings.TrimSpace(body.TargetIP)
	targetID := strings.TrimSpace(body.TargetID)
	if targetID != "" || targetIP != "" {
		if n := findRegisteredNode(targetID, targetIP); n != nil {
			if ip := nodeStr(n, "ip"); ip != "" {
				targetIP = ip
			}
		}
		// Node v2 agents are not in nodes.json; resolve them from the hub.
		if rec := resolveV2Node(targetID, targetIP); rec != nil {
			if ip := strings.TrimSpace(rec.IP); ip != "" {
				targetIP = ip
			}
		}
	}
	if net.ParseIP(targetIP) == nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "target node/IP not found or invalid"})
		return
	}
	port := body.TargetPort
	if port < 1 || port > 65535 {
		port = 443
	}
	src, terr := resolveTuningTarget(strings.TrimSpace(body.SourceID))
	if terr != "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": terr})
		return
	}
	if !src.Local {
		payload := map[string]interface{}{"target_ip": targetIP, "target_port": port}
		if src.V2ID != "" {
			if globalNodeV2 == nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": "node v2 hub not ready"})
				return
			}
			j, err := globalNodeV2.hub.SendWithTimeout(src.V2ID, "probe_pair", payload, 30*time.Second)
			if err != nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			if j == nil {
				j = map[string]interface{}{}
			}
			j["via"] = "node"
			j["source_id"] = strings.TrimSpace(body.SourceID)
			if targetID != "" {
				j["target_id"] = targetID
			}
			writeJSON(w, j)
			return
		}
		j, errStr := nodePostJSONTimeout(src.Node, "/api/tuning/probe-pair", payload, 25*time.Second)
		if errStr != "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": errStr})
			return
		}
		j["via"] = "node"
		j["source_id"] = strings.TrimSpace(body.SourceID)
		if targetID != "" {
			j["target_id"] = targetID
		}
		writeJSON(w, j)
		return
	}
	res := measurePathToTarget(targetIP, port, defaultPathProbeDeps())
	res["via"] = "self"
	res["source_id"] = ""
	if targetID != "" {
		res["target_id"] = targetID
	}
	writeJSON(w, res)
}
