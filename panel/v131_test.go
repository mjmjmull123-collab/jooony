package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestV131ParsePingOutput(t *testing.T) {
	out := `64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=10.0 ms
64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=14.0 ms
64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=12.0 ms

3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 10.000/12.000/14.000/1.633 ms`
	st := parsePingOutput(out, 3)
	if !st.OK || st.Avail != 3 || st.LossPct != 0 {
		t.Fatalf("parse basic: %+v", st)
	}
	if st.Min != 10 || st.Avg != 12 || st.Max != 14 {
		t.Fatalf("rtt min/avg/max: %+v", st)
	}
	// mean abs consecutive diff: (|14-10| + |12-14|) / 2 = 3
	if st.Jitter != 3 {
		t.Fatalf("jitter=%v want 3", st.Jitter)
	}
	dead := `4 packets transmitted, 0 received, 100% packet loss, time 3004ms`
	ds := parsePingOutput(dead, 4)
	if ds.OK || ds.LossPct != 100 || ds.Avail != 0 {
		t.Fatalf("parse 100%% loss: %+v", ds)
	}
	// busybox style with time<1ms
	bb := parsePingOutput("64 bytes from 1.1.1.1: seq=0 ttl=64 time<1 ms\n1 packets transmitted, 1 packets received, 0% packet loss\n", 1)
	if !bb.OK || bb.Avg != 1 {
		t.Fatalf("busybox parse: %+v", bb)
	}
	// loss with partial replies still parses loss and stats
	part := parsePingOutput("64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=20.0 ms\n4 packets transmitted, 1 received, 75% packet loss\n", 4)
	if !part.OK || part.LossPct != 75 || part.Avail != 1 {
		t.Fatalf("partial parse: %+v", part)
	}
}

func TestV131TCPFallbackRTT(t *testing.T) {
	lat := []time.Duration{10 * time.Millisecond, 5 * time.Millisecond, 0, 20 * time.Millisecond}
	errs := []error{nil, fmt.Errorf("dial tcp: connection refused"), fmt.Errorf("i/o timeout"), nil}
	i := 0
	dial := func(host string, port int, timeout time.Duration) (time.Duration, error) {
		defer func() { i++ }()
		if i >= len(lat) {
			return 0, fmt.Errorf("i/o timeout")
		}
		return lat[i], errs[i]
	}
	st := tcpFallbackRTT("10.0.0.2", 443, 4, time.Second, dial)
	if !st.OK || st.Avail != 3 || st.LossPct != 25 {
		t.Fatalf("tcp fallback stats: %+v", st)
	}
	if st.Min != 5 || st.Max != 20 || st.Count != 4 {
		t.Fatalf("tcp fallback min/max: %+v", st)
	}
	// all timeout -> unreachable, 100% loss
	st2 := tcpFallbackRTT("10.0.0.3", 443, 2, time.Second, func(string, int, time.Duration) (time.Duration, error) {
		return 0, fmt.Errorf("i/o timeout")
	})
	if st2.OK || st2.LossPct != 100 {
		t.Fatalf("all-timeout fallback: %+v", st2)
	}
}

func TestV131PMTUBinarySearchAndDiscovery(t *testing.T) {
	if got := pmtuBinarySearch(548, 1472-1, 12, func(p int) bool { return p <= 1400 }); got != 1400 {
		t.Fatalf("binary search got %d want 1400", got)
	}
	if got := pmtuBinarySearch(100, 200, 12, func(p int) bool { return false }); got != 100 {
		t.Fatalf("binary search low=%d want 100", got)
	}
	// 12-step bound on the IPv4 range still converges exactly.
	steps := 0
	got := pmtuBinarySearch(548, 1471, 12, func(p int) bool { steps++; return p <= 1372 })
	if got != 1372 || steps > 12 {
		t.Fatalf("bounded search got=%d steps=%d", got, steps)
	}

	// Fake ping: replies only when payload <= threshold.
	fakeRun := func(threshold int, block bool) cmdRunner {
		return func(timeout time.Duration, name string, args ...string) (string, error) {
			if name == "uname" {
				return "6.8.0-test\n", nil
			}
			if block {
				return "", fmt.Errorf("exit status 2: Operation not permitted")
			}
			payload := 0
			for i, a := range args {
				if a == "-s" && i+1 < len(args) {
					payload, _ = strconv.Atoi(args[i+1])
				}
			}
			if payload <= threshold {
				return fmt.Sprintf("64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=12.3 ms\n1 packets transmitted, 1 received, 0%% packet loss\n"), nil
			}
			return "1 packets transmitted, 0 received, 100% packet loss\n", fmt.Errorf("exit status 1")
		}
	}
	pm := discoverPMTU("10.0.0.2", false, fakeRun(1400, false))
	if !pm.Known || pm.MTU != 1428 || pm.Payload != 1400 || pm.Status != "measured" {
		t.Fatalf("pmtu measured: %+v", pm)
	}
	pm1500 := discoverPMTU("10.0.0.2", false, fakeRun(1472, false))
	if !pm1500.Known || pm1500.MTU != 1500 {
		t.Fatalf("pmtu 1500: %+v", pm1500)
	}
	blocked := discoverPMTU("10.0.0.2", false, fakeRun(1472, true))
	if blocked.Known || blocked.MTU != 0 || blocked.Status != "icmp_blocked" {
		t.Fatalf("pmtu blocked: %+v", blocked)
	}
	// IPv6 overhead 48 and minimum 1280.
	v6 := discoverPMTU("2001:db8::1", true, func(timeout time.Duration, name string, args ...string) (string, error) {
		payload := 0
		for i, a := range args {
			if a == "-s" && i+1 < len(args) {
				payload, _ = strconv.Atoi(args[i+1])
			}
		}
		if payload <= 1250 {
			return "64 bytes from 2001:db8::1: icmp_seq=1 ttl=64 time=12.3 ms\n1 packets transmitted, 1 received, 0% packet loss\n", nil
		}
		return "1 packets transmitted, 0 received, 100% packet loss\n", fmt.Errorf("exit status 1")
	})
	if !v6.Known || v6.MTU != 1298 {
		t.Fatalf("pmtu v6: %+v", v6)
	}
}

func TestV131AdaptiveProfileRAMCap(t *testing.T) {
	base := tuningProfileForMB(1024)
	if got := adaptiveProfileForRTT(1024, 0); got != base {
		t.Fatalf("rtt=0 must return base tier profile: %+v", got)
	}
	// 100 Mbps assumed, 200ms RTT -> BDP 2.5MB, 2x = 5MB -> pow2 8MB on compact.
	if bdp := adaptiveBDPBytes(1024, 200); bdp != 2500000 {
		t.Fatalf("bdp=%d want 2500000", bdp)
	}
	p := adaptiveProfileForRTT(1024, 200)
	if p.RmemMax != "8388608" || p.WmemMax != "8388608" {
		t.Fatalf("compact adaptive 200ms: %+v", p)
	}
	if p.TCPRmem != "4096 87380 8388608" || p.RmemDefault != "1048576" {
		t.Fatalf("tcp_rmem/default: %+v", p)
	}
	// Extreme RTT must stay hard-capped at the compact tier 16MB.
	capMax := adaptiveProfileForRTT(1024, 600)
	if capMax.RmemMax != "16777216" || capMax.WmemMax != "16777216" {
		t.Fatalf("compact cap exceeded: %+v", capMax)
	}
	for _, rtt := range []float64{0.5, 5, 50, 200, 600, 3000} {
		pp := adaptiveProfileForRTT(1024, rtt)
		v, _ := strconv.ParseInt(pp.RmemMax, 10, 64)
		if v < adaptiveBufferFloor || v > 16777216 {
			t.Fatalf("ram cap violated rtt=%v value=%d", rtt, v)
		}
		if def, _ := strconv.ParseInt(pp.RmemDefault, 10, 64); def > v || def < 1<<20 {
			t.Fatalf("default not bounded rtt=%v def=%d max=%d", rtt, def, v)
		}
	}
	// Higher RAM tier may use larger buffers but still below its own cap.
	low := adaptiveProfileForRTT(1024, 300)
	high := adaptiveProfileForRTT(8192, 300)
	lowV, _ := strconv.ParseInt(low.RmemMax, 10, 64)
	highV, _ := strconv.ParseInt(high.RmemMax, 10, 64)
	if highV < lowV {
		t.Fatalf("high tier smaller than compact: low=%d high=%d", lowV, highV)
	}
	highCap, _ := strconv.ParseInt(tuningProfileForMB(8192).RmemMax, 10, 64)
	if highV > highCap {
		t.Fatalf("high tier cap exceeded: %d > %d", highV, highCap)
	}
	// MTU advice never lowers when unknown or 1500, and never invents a number.
	if mtuAdviceKey(pmtuResult{}) != "unknown" || mtuSuggestion(pmtuResult{}) != 0 {
		t.Fatalf("unknown pmtu must not suggest")
	}
	if mtuAdviceKey(pmtuResult{Known: true, MTU: 1500}) != "none" {
		t.Fatalf("1500 should be none")
	}
	if k := mtuAdviceKey(pmtuResult{Known: true, MTU: 1428}); k != "lower" {
		t.Fatalf("1428 should advise lower, got %s", k)
	}
	if s := mtuSuggestion(pmtuResult{Known: true, MTU: 1428}); s != 1428 {
		t.Fatalf("suggest=%d want 1428", s)
	}
	// Summary reports the per-tier design rate and measured RTT.
	if s := adaptiveSummary(p, 1024, 200, pmtuResult{Status: "icmp_blocked"}); s["assumed_mbps"] != 100.0 || s["mtu_advice"] != "unknown" {
		t.Fatalf("summary: %+v", s)
	}
}

func seedV131Host(t *testing.T, paths tuningPaths, ramMB int) {
	t.Helper()
	seedProcKeys(t, paths, true, true)
	writeProcKey(t, paths, "net.core.rmem_max", "212992")
	writeProcKey(t, paths, "net.core.wmem_max", "212992")
	writeProcKey(t, paths, "net.core.rmem_default", "212992")
	writeProcKey(t, paths, "net.core.wmem_default", "212992")
	writeProcKey(t, paths, "net.core.somaxconn", "4096")
	writeProcKey(t, paths, "fs.file-max", "9223372036854775807")
	if err := os.WriteFile(filepath.Join(paths.ProcRoot, "meminfo"), []byte(fmt.Sprintf("MemTotal:       %d kB\n", ramMB*1024)), 0644); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(paths.SystemdRoot, "sb-tun-demo.service")
	if err := os.WriteFile(unit, []byte("[Unit]\nDescription=demo\n[Service]\nExecStart=/bin/true\n"), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestV131PairMeasurementICMPAndFallback(t *testing.T) {
	paths, ops, _ := tunerTestSetup(t)
	seedV131Host(t, paths, 1024)

	// ICMP works: RTT from ping, PMTU discovered (threshold 1400 -> MTU 1428).
	runOK := func(timeout time.Duration, name string, args ...string) (string, error) {
		if name == "uname" {
			return "6.8.0-test\n", nil
		}
		payload := 0
		samples := false
		for i, a := range args {
			if a == "-s" && i+1 < len(args) {
				payload, _ = strconv.Atoi(args[i+1])
			}
			if a == "-c" && i+1 < len(args) && args[i+1] == "4" {
				samples = true
			}
		}
		if samples {
			return "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=25.0 ms\n64 bytes from 10.0.0.2: icmp_seq=2 ttl=64 time=35.0 ms\n64 bytes from 10.0.0.2: icmp_seq=3 ttl=64 time=30.0 ms\n64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=30.0 ms\n4 packets transmitted, 4 received, 0% packet loss\n", nil
		}
		if payload <= 1400 {
			return "64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=20.0 ms\n1 packets transmitted, 1 received, 0% packet loss\n", nil
		}
		return "1 packets transmitted, 0 received, 100% packet loss\n", fmt.Errorf("exit status 1")
	}
	res := measurePathToTarget("10.0.0.2", 443, pathProbeDeps{Run: runOK, Tuner: ops, Paths: paths})
	if res["ok"] != true || res["method"] != "icmp" {
		t.Fatalf("icmp method: %+v", res)
	}
	if res["rtt_avg_ms"].(float64) != 30 || res["rtt_min_ms"].(float64) != 25 || res["rtt_max_ms"].(float64) != 35 {
		t.Fatalf("rtt values: %+v", res)
	}
	pm := res["pmtu"].(pmtuResult)
	if !pm.Known || pm.MTU != 1428 {
		t.Fatalf("measured pmtu: %+v", pm)
	}
	host := res["host"].(hostCaps)
	if host.Kernel != "6.8.0-test" || !host.BBRSupported || !host.Conntrack || host.RAMMB != 1024 || host.Tier != "compact" {
		t.Fatalf("host caps: %+v", host)
	}
	if host.SbTunLimitNofile != "default" || len(host.SbTunUnits) != 1 || host.SbTunUnits[0] != "sb-tun-demo.service" {
		t.Fatalf("sb-tun caps: %+v", host)
	}
	ad := res["adaptive"].(map[string]interface{})
	if ad["mtu_advice"] != "lower" || ad["mtu_suggest"] != 1428 {
		t.Fatalf("adaptive mt: %+v", ad)
	}

	// ICMP blocked: TCP connect fallback, clearly labelled, PMTU unknown.
	runBlocked := func(timeout time.Duration, name string, args ...string) (string, error) {
		if name == "uname" {
			return "6.8.0-test\n", nil
		}
		return "", fmt.Errorf("exit status 2: Operation not permitted")
	}
	var dials int
	dial := func(host string, port int, timeout time.Duration) (time.Duration, error) {
		dials++
		if dials > 4 {
			return time.Second, nil
		}
		return time.Duration(dials*5) * time.Millisecond, nil
	}
	res2 := measurePathToTarget("10.0.0.2", 8443, pathProbeDeps{Run: runBlocked, Dial: dial, Tuner: ops, Paths: paths})
	if res2["method"] != "tcp:8443" || res2["icmp_status"] != "icmp_blocked" {
		t.Fatalf("fallback method: %+v", res2)
	}
	if !strings.Contains(res2["method_note"].(string), "TCP connect RTT fallback") {
		t.Fatalf("fallback note: %v", res2["method_note"])
	}
	if res2["rtt_avg_ms"].(float64) != 12.5 {
		t.Fatalf("fallback rtt=%v want 12.5", res2["rtt_avg_ms"])
	}
	pm2 := res2["pmtu"].(pmtuResult)
	if pm2.Known || pm2.Status != "icmp_blocked" || pm2.MTU != 0 {
		t.Fatalf("blocked pmtu must be unknown: %+v", pm2)
	}
	ad2 := res2["adaptive"].(map[string]interface{})
	if ad2["mtu_advice"] != "unknown" || ad2["mtu_suggest"] != 0 {
		t.Fatalf("blocked adaptive mtu: %+v", ad2)
	}
	if dials < 4 {
		t.Fatalf("expected 4 tcp dial samples, got %d", dials)
	}
}

func TestV131TuningChecklistAndRollbackWithRTT(t *testing.T) {
	paths, ops, _ := tunerTestSetup(t)
	seedV131Host(t, paths, 1024)

	before := tuningStatusWith(paths, ops, 1024)
	th := before["checklist"].([]tuningChecklistGroup)
	ids := []string{}
	for _, g := range th {
		ids = append(ids, g.ID)
		if len(g.Items) == 0 {
			t.Fatalf("empty checklist group %s", g.ID)
		}
	}
	if strings.Join(ids, ",") != "speed,concurrency,buffers,stability" {
		t.Fatalf("group order=%v", ids)
	}
	foundLimit := false
	foundRmem := false
	for _, g := range th {
		for _, it := range g.Items {
			if it.Key == "LimitNOFILE (sb-tun-*.service)" {
				foundLimit = true
				if it.Scope != "tunnel_service" || it.Before != "default" || it.After != "1048576" || it.Status != "change" {
					t.Fatalf("limit item: %+v", it)
				}
			}
			if it.Key == "net.core.rmem_max" {
				foundRmem = true
				if it.Scope != "kernel" || it.Status != "change" {
					t.Fatalf("rmem item: %+v", it)
				}
			}
			if it.Scope == "kernel" && strings.Contains(it.Key, "sysctl") {
				t.Fatalf("unexpected key: %+v", it)
			}
		}
	}
	if !foundLimit || !foundRmem {
		t.Fatalf("missing checklist items limit=%v rmem=%v", foundLimit, foundRmem)
	}
	if before["applied"] != false {
		t.Fatalf("should not be applied yet")
	}

	// Apply with measured RTT=200ms: buffers adapt, checklist shows applied values.
	st, err := tuningApplyWithRTT(paths, ops, 1024, 200)
	if err != nil || st["ok"] != true {
		t.Fatalf("apply: %v err=%v", st, err)
	}
	prof := adaptiveProfileForRTT(1024, 200)
	if prof.RmemMax != "8388608" {
		t.Fatalf("unexpected adaptive profile: %+v", prof)
	}
	after := tuningStatusWith(paths, ops, 1024)
	if after["applied"] != true || after["rtt_ms"].(float64) != 200 {
		t.Fatalf("status after apply: %+v", after)
	}
	bk, ok := readTuningBackup(ops, paths.BackupFile)
	if !ok || bk.RTTMs != 200 || bk.LimitBefore != "default" {
		t.Fatalf("backup metadata: %+v ok=%v", bk, ok)
	}
	ah := after["checklist"].([]tuningChecklistGroup)
	rmemApplied := false
	limitApplied := false
	for _, g := range ah {
		for _, it := range g.Items {
			if it.Key == "net.core.rmem_max" {
				rmemApplied = true
				if it.Before != "212992" || it.After != "8388608" || it.Status != "applied" {
					t.Fatalf("applied rmem item: %+v", it)
				}
			}
			if it.Key == "LimitNOFILE (sb-tun-*.service)" {
				limitApplied = true
				if it.Before != "default" || it.After != "1048576" || it.Status != "applied" {
					t.Fatalf("applied limit item: %+v", it)
				}
			}
		}
	}
	if !rmemApplied || !limitApplied {
		t.Fatalf("missing applied checklist items")
	}
	// Backup JSON must be loadable and record before values.
	raw, err := os.ReadFile(paths.BackupFile)
	if err != nil {
		t.Fatal(err)
	}
	var bj map[string]interface{}
	if err := json.Unmarshal(raw, &bj); err != nil {
		t.Fatalf("backup json: %v", err)
	}
	if bj["rtt_ms"].(float64) != 200 {
		t.Fatalf("backup json rtt: %v", bj["rtt_ms"])
	}
	// Scope isolation: only the managed drop-ins and sb-tun-* drop-in exist,
	// nothing under /etc/sysctl.conf or unrelated services was touched.
	if _, err := os.Stat(paths.SysctlDropin); err != nil {
		t.Fatalf("sysctl dropin missing: %v", err)
	}
	dropins, _ := filepath.Glob(filepath.Join(paths.SystemdRoot, "*.service.d", "*"))
	if len(dropins) != 1 || !strings.Contains(dropins[0], "sb-tun-demo.service") {
		t.Fatalf("unexpected systemd dropins: %v", dropins)
	}
	if _, err := os.Stat(filepath.Join(paths.SystemdRoot, "sb-tunnel.service.d")); err == nil {
		t.Fatalf("must not touch unrelated sb-tunnel unit")
	}

	// Rollback restores live values and removes the managed artifacts.
	if _, err := tuningRollback(paths, ops); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if _, ok := readTuningBackup(ops, paths.BackupFile); ok {
		t.Fatalf("backup should be removed after rollback")
	}
	for _, f := range []string{paths.SysctlDropin, paths.LimitsDropin} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("dropin still present after rollback: %s", f)
		}
	}
	live, _ := tunerReadKey(ops, paths.ProcRoot, "net.core.rmem_max")
	if live != "212992" {
		t.Fatalf("rmem_max not restored: %q", live)
	}
	restored := tuningStatusWith(paths, ops, 1024)
	if restored["applied"] != false {
		t.Fatalf("still applied after rollback")
	}
}

func TestV131WatchdogThreeModesAndMigration(t *testing.T) {
	cases := []struct {
		mode   string
		legacy bool
		want   string
	}{
		{"", false, "off"}, {"", true, "auto"},
		{"off", true, "off"}, {"alert", true, "alert"}, {"auto", false, "auto"},
		{"unknown", true, "auto"}, {" ALERT ", false, "alert"},
	}
	for _, c := range cases {
		if got := normalizeWatchdogMode(c.mode, c.legacy); got != c.want {
			t.Fatalf("mode=%q legacy=%v -> %q want %q", c.mode, c.legacy, got, c.want)
		}
	}
	if validWatchdogMode("bogus") || !validWatchdogMode("alert") {
		t.Fatalf("validWatchdogMode wrong")
	}
	// Legacy v1.3.0 metadata migrates transparently.
	if (tunnelMeta{Watchdog: true}).watchdogMode() != "auto" {
		t.Fatalf("legacy enabled must be auto")
	}
	if (tunnelMeta{}).watchdogMode() != "off" {
		t.Fatalf("unset must be off")
	}
	if (tunnelMeta{Watchdog: true, WatchdogMode: "alert"}).watchdogMode() != "alert" {
		t.Fatalf("explicit mode must win over legacy bool")
	}

	withTmpSB(t)
	resetWatchdogForTest(t)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	restarts := 0
	var checkCalls int
	ops := watchdogOps{
		Now: func() time.Time { return now },
		CheckLocal: func(tunnelMeta) (bool, string) {
			checkCalls++
			return false, "down"
		},
		RestartSide: func(tunnelMeta, string) error { restarts++; return nil },
		VerifySide:  func(tunnelMeta, string) bool { return true },
		Sleep:       func(time.Duration) {},
	}

	// off: disabled, no health probe, no restart.
	off := &watchdogState{}
	mOff := tunnelMeta{ID: "m0", Mode: "reality", Role: "iran", Ports: "2340=127.0.0.1:80", WatchdogMode: "off"}
	if a := watchdogEvaluate(mOff, off, ops); a != "" || off.Health != "disabled" || off.Enabled || checkCalls != 0 {
		t.Fatalf("off mode: action=%s st=%+v calls=%d", a, off, checkCalls)
	}

	// alert: probes and flags degraded, but never restarts even past threshold/cooldown.
	alert := &watchdogState{}
	mAlert := tunnelMeta{ID: "m1", Mode: "reality", Role: "iran", Ports: "2340=127.0.0.1:80", Watchdog: true, WatchdogMode: "alert"}
	for i := 0; i < watchdogFailThreshold+2; i++ {
		now = now.Add(time.Minute)
		a := watchdogEvaluate(mAlert, alert, ops)
		if i < watchdogFailThreshold-1 && a != "waiting" {
			t.Fatalf("alert pre-threshold action=%s", a)
		}
		if i >= watchdogFailThreshold-1 && a != "alert" {
			t.Fatalf("alert action=%s st=%+v", a, alert)
		}
	}
	if restarts != 0 || alert.Mode != "alert" || !alert.Enabled || alert.Health != "unhealthy" {
		t.Fatalf("alert must never restart: restarts=%d st=%+v", restarts, alert)
	}
	// Alert healthy transition still works.
	ops.CheckLocal = func(tunnelMeta) (bool, string) { return true, "ok" }
	now = now.Add(time.Minute)
	if a := watchdogEvaluate(mAlert, alert, ops); a != "" || alert.Health != "healthy" {
		t.Fatalf("alert healthy: %s %+v", a, alert)
	}

	// auto (legacy v1.3.0 bool only): restarts after 3 consecutive failures.
	ops.CheckLocal = func(tunnelMeta) (bool, string) { return false, "down" }
	autoSt := &watchdogState{Enabled: true}
	mAuto := tunnelMeta{ID: "m2", Mode: "reality", Role: "iran", Ports: "2340=127.0.0.1:80", Watchdog: true}
	var a string
	for i := 0; i < watchdogFailThreshold; i++ {
		now = now.Add(time.Minute)
		a = watchdogEvaluate(mAuto, autoSt, ops)
	}
	if a != "restarted_local" || restarts != 1 || autoSt.Mode != "auto" {
		t.Fatalf("legacy auto restart: a=%s restarts=%d st=%+v", a, restarts, autoSt)
	}
}

func TestV131UIVersionAndNewStrings(t *testing.T) {
	if panelVersion != "1.8.10" {
		t.Fatalf("panelVersion=%q", panelVersion)
	}
	html := pageHTML
	for _, want := range []string{
		`var panelVersion = "1.8.10"`, `id="tuningProbeSrc"`, `id="tuningProbeDst"`, `id="tuningProbeBtn"`,
		`/api/tuning/probe-pair`, `function tuningProbe()`, `function renderTuningProbe(j)`,
		`tuningChecklistTitle`, `tuningGrpSpeed`, `tuningGrpConcurrency`, `tuningGrpBuffers`, `tuningGrpStability`,
		`tuningScopeKernel`, `tuningScopeTunnel`, `tuningScopeTunnelChip`,
		`wdModeOff`, `wdModeAlert`, `wdModeAuto`, `wdDesc`, `watchdog_mode`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
	// Both locales must define the new i18n keys (parity).
	for _, k := range []string{"tuningProbeTitle", "tuningProbeBtn", "tuningGrpBuffers", "wdModeAlert", "wdModeAuto", "wdDesc"} {
		if c := strings.Count(html, k+":"); c < 2 {
			t.Fatalf("i18n key %s present %d times (want fa+en)", k, c)
		}
	}
}
