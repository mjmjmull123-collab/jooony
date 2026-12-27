package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tunerTestSetup(t *testing.T) (tuningPaths, tunerOps, map[string][]string) {
	t.Helper()
	tmp := t.TempDir()
	paths := tuningPaths{
		SysctlDropin: filepath.Join(tmp, "etc/sysctl.d", tuningSysctlName),
		SysctlDir:    filepath.Join(tmp, "etc/sysctl.d"),
		LimitsDropin: filepath.Join(tmp, "etc/security/limits.d", tuningLimitsName),
		LimitsDir:    filepath.Join(tmp, "etc/security/limits.d"),
		SystemdRoot:  filepath.Join(tmp, "systemd"),
		ProcRoot:     filepath.Join(tmp, "proc"),
		BackupFile:   filepath.Join(tmp, "tuning-backup.json"),
	}
	if err := os.MkdirAll(paths.ProcRoot, 0755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{paths.SystemdRoot, paths.SysctlDir, paths.LimitsDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	calls := map[string][]string{}
	ops := tunerOps{
		ReadFile:  os.ReadFile,
		WriteFile: os.WriteFile,
		MkdirAll:  os.MkdirAll,
		Remove:    os.Remove,
		SysctlSet: func(key, val string) error {
			calls["sysctl"] = append(calls["sysctl"], key+"="+val)
			if err := os.MkdirAll(filepath.Dir(procSysPath(paths.ProcRoot, key)), 0755); err != nil {
				return err
			}
			return os.WriteFile(procSysPath(paths.ProcRoot, key), []byte(val+"\n"), 0644)
		},
		Modprobe: func(mod string) error {
			calls["modprobe"] = append(calls["modprobe"], mod)
			return nil
		},
		Systemctl: func(args ...string) error {
			calls["systemctl"] = append(calls["systemctl"], strings.Join(args, " "))
			return nil
		},
	}
	return paths, ops, calls
}

func writeProcKey(t *testing.T, paths tuningPaths, key, val string) {
	t.Helper()
	p := procSysPath(paths.ProcRoot, key)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(val+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
}

func seedProcKeys(t *testing.T, paths tuningPaths, includeConntrack, includeMTU bool) {
	t.Helper()
	prof := tuningProfileForMB(1024)
	for _, kv := range prof.sysctls() {
		if kv.Kind == "conntrack" && !includeConntrack {
			continue
		}
		if kv.Key == "net.ipv4.tcp_mtu_probing" && !includeMTU {
			continue
		}
		val := "4096"
		switch kv.Key {
		case "net.ipv4.tcp_congestion_control":
			val = "cubic"
		case "net.core.default_qdisc":
			val = "fq_codel"
		case "net.ipv4.ip_local_port_range":
			val = "32768 60999"
		case "net.ipv4.tcp_rmem":
			val = "4096 131072 6291456"
		case "net.ipv4.tcp_wmem":
			val = "4096 16384 4194304"
		}
		writeProcKey(t, paths, kv.Key, val)
	}
	writeProcKey(t, paths, "net.ipv4.tcp_available_congestion_control", "reno cubic bbr")
}

func TestV130RAMTierSelection(t *testing.T) {
	cases := []struct {
		mb   int
		tier string
	}{
		{512, "compact"}, {1024, "compact"}, {1536, "compact"},
		{1600, "standard"}, {2048, "standard"}, {4096, "standard"},
		{4097, "high"}, {8192, "high"},
	}
	for _, c := range cases {
		p := tuningProfileForMB(c.mb)
		if p.Tier != c.tier {
			t.Fatalf("MB=%d tier=%q want %q", c.mb, p.Tier, c.tier)
		}
	}
	comp := tuningProfileForMB(1024)
	high := tuningProfileForMB(8192)
	if comp.RmemMax == high.RmemMax || comp.ConntrackMax == high.ConntrackMax || comp.FileMax == high.FileMax {
		t.Fatalf("tier values must scale: compact=%+v high=%+v", comp, high)
	}
	// Sensible low-RAM cap: compact socket buffers must stay <= 16MB.
	if comp.RmemMax != "16777216" || comp.WmemMax != "16777216" {
		t.Fatalf("compact buffers too large: %s/%s", comp.RmemMax, comp.WmemMax)
	}
}

func TestV130TuningApplyStatusRollback(t *testing.T) {
	paths, ops, calls := tunerTestSetup(t)
	seedProcKeys(t, paths, true, false) // tcp_mtu_probing missing -> graceful skip
	// Existing systemd unit + pre-existing custom drop-in/limits to verify exact restore.
	unitFile := filepath.Join(paths.SystemdRoot, "sb-tun-demo.service")
	if err := os.WriteFile(unitFile, []byte("[Unit]\nDescription=demo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.SysctlDropin, []byte("# old custom\nnet.core.default_qdisc = fq_codel\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Non-tuned service tmp unit should not get limits (no default overlap).

	st, err := tuningApply(paths, ops, 1024)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if st["applied"] != true || st["tier"] != "compact" {
		t.Fatalf("status after apply: %v", st)
	}
	dropin, err := os.ReadFile(paths.SysctlDropin)
	if err != nil {
		t.Fatal(err)
	}
	ds := string(dropin)
	for _, want := range []string{
		"net.core.default_qdisc = fq",
		"net.ipv4.tcp_congestion_control = bbr",
		"net.core.somaxconn = 32768",
		"fs.file-max = 1048576",
		"net.ipv4.ip_local_port_range = 10240 65535",
		"net.ipv4.tcp_fastopen = 3",
		"net.netfilter.nf_conntrack_max = 131072",
	} {
		if !strings.Contains(ds, want) {
			t.Fatalf("sysctl dropin missing %q:\n%s", want, ds)
		}
	}
	if strings.Contains(ds, "tcp_mtu_probing") {
		t.Fatalf("unsupported key should be omitted:\n%s", ds)
	}
	lim, err := os.ReadFile(paths.LimitsDropin)
	if err != nil || !strings.Contains(string(lim), "* soft nofile 1048576") {
		t.Fatalf("limits dropin wrong: %v %s", err, lim)
	}
	dp := systemdDropinPath(paths.SystemdRoot, "sb-tun-demo.service")
	dpb, err := os.ReadFile(dp)
	if err != nil {
		t.Fatalf("systemd dropin missing: %v", err)
	}
	for _, want := range []string{"LimitNOFILE=1048576", "TasksMax=infinity", "LimitNPROC=1048576"} {
		if !strings.Contains(string(dpb), want) {
			t.Fatalf("systemd dropin missing %q:\n%s", want, dpb)
		}
	}
	// Backup snapshot must contain pre-apply values and old file content.
	bkb, err := os.ReadFile(paths.BackupFile)
	if err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	var bk tuningBackup
	if err := json.Unmarshal(bkb, &bk); err != nil {
		t.Fatal(err)
	}
	if bk.Sysctl["net.core.somaxconn"] != "4096" || bk.Sysctl["net.ipv4.tcp_congestion_control"] != "cubic" {
		t.Fatalf("backup before values wrong: %+v", bk.Sysctl)
	}
	if !bk.Files[paths.SysctlDropin].Existed || !strings.Contains(bk.Files[paths.SysctlDropin].Content, "old custom") {
		t.Fatalf("backup file snapshot wrong: %+v", bk.Files[paths.SysctlDropin])
	}
	if bk.Files[dp].Existed {
		t.Fatalf("new dropin should be snapshotted as non-existing")
	}
	if len(bk.Skipped) == 0 || !strings.Contains(fmt.Sprint(bk.Skipped), "tcp_mtu_probing") {
		t.Fatalf("skipped key not recorded: %+v", bk.Skipped)
	}
	// Verify mocked runner was used and unsupported key not passed.
	joined := strings.Join(calls["sysctl"], ",")
	if !strings.Contains(joined, "net.core.somaxconn=32768") {
		t.Fatalf("sysctl runner missing somaxconn call: %s", joined)
	}
	if strings.Contains(joined, "tcp_mtu_probing") {
		t.Fatalf("unsupported key was passed to runner: %s", joined)
	}
	if len(calls["systemctl"]) == 0 || calls["systemctl"][0] != "daemon-reload" {
		t.Fatalf("daemon-reload not called: %v", calls["systemctl"])
	}
	// Status before/after diff reflects live proc values (fake runner updates proc).
	afterStatus := tuningStatus(paths, ops, 1024)
	diff, _ := afterStatus["diff"].([]map[string]interface{})
	found := false
	for _, d := range diff {
		if d["key"] == "net.core.somaxconn" {
			found = true
			if d["before"] != "4096" || d["after"] != "32768" || d["status"] != "applied" || d["changed"] != true {
				t.Fatalf("wrong diff row: %+v", d)
			}
		}
	}
	if !found {
		t.Fatalf("somaxconn diff missing: %+v", diff)
	}

	// Rollback must restore exact runtime values and prior file contents/removals.
	rb, err := tuningRollback(paths, ops)
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if rb["applied"] != false {
		t.Fatalf("still applied after rollback: %v", rb)
	}
	v, err := os.ReadFile(procSysPath(paths.ProcRoot, "net.core.somaxconn"))
	if err != nil || strings.TrimSpace(string(v)) != "4096" {
		t.Fatalf("somaxconn not restored: %v %q", err, v)
	}
	v, _ = os.ReadFile(procSysPath(paths.ProcRoot, "net.ipv4.tcp_congestion_control"))
	if strings.TrimSpace(string(v)) != "cubic" {
		t.Fatalf("congestion control not restored: %q", v)
	}
	if b, err := os.ReadFile(paths.SysctlDropin); err != nil || !strings.Contains(string(b), "old custom") {
		t.Fatalf("preexisting sysctl dropin not restored: %v %s", err, b)
	}
	if _, err := os.Stat(paths.LimitsDropin); !os.IsNotExist(err) {
		t.Fatalf("limits dropin not removed: %v", err)
	}
	if _, err := os.Stat(dp); !os.IsNotExist(err) {
		t.Fatalf("systemd dropin not removed: %v", err)
	}
	if _, err := os.Stat(paths.SystemdRoot + ".d"); err == nil {
		t.Fatal("unexpected dropin dir")
	}
	if _, err := os.Stat(paths.BackupFile); !os.IsNotExist(err) {
		t.Fatalf("backup removed after clean rollback: %v", err)
	}
}

func TestV130TuningGracefulBBRAndConntrack(t *testing.T) {
	paths, ops, calls := tunerTestSetup(t)
	seedProcKeys(t, paths, false, true)
	writeProcKey(t, paths, "net.ipv4.tcp_available_congestion_control", "reno cubic")
	// modprobe returns nil but does not actually load bbr -> must skip, not fail.
	st, err := tuningApply(paths, ops, 2048)
	if err != nil {
		t.Fatalf("apply must not fail: %v", err)
	}
	if st["applied"] != true {
		t.Fatalf("should still apply rest: %v", st)
	}
	sk, _ := json.Marshal(st["skipped"])
	if !strings.Contains(string(sk), "net.ipv4.tcp_congestion_control") || !strings.Contains(string(sk), "nf_conntrack") {
		t.Fatalf("expected bbr+conntrack skips, got %s", sk)
	}
	joined := strings.Join(calls["sysctl"], ",")
	if strings.Contains(joined, "tcp_congestion_control") || strings.Contains(joined, "conntrack") {
		t.Fatalf("skipped keys should not be applied: %s", joined)
	}
	if !strings.Contains(joined, "net.core.default_qdisc=fq") {
		t.Fatalf("rest of tuning should apply: %s", joined)
	}
	if len(calls["modprobe"]) == 0 {
		t.Fatal("expected modprobe attempt for tcp_bbr")
	}
}

func TestV130TunnelUnitLimitTemplate(t *testing.T) {
	content := tunnelUnitContent("demo", "reality", "/usr/bin/sing-box run -c /x/config.json")
	for _, want := range []string{"LimitNOFILE=1048576", "TasksMax=infinity", "LimitNPROC=1048576"} {
		if !strings.Contains(content, want) {
			t.Fatalf("tunnel unit template missing %q:\n%s", want, content)
		}
	}
}

func resetWatchdogForTest(t *testing.T) {
	t.Helper()
	wdMu.Lock()
	wdStates = map[string]*watchdogState{}
	wdMu.Unlock()
	t.Cleanup(func() {
		wdMu.Lock()
		wdStates = map[string]*watchdogState{}
		wdMu.Unlock()
	})
}

func TestV130WatchdogThresholdCooldownAndCap(t *testing.T) {
	withTmpSB(t)
	resetWatchdogForTest(t)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var restarts []string
	ops := watchdogOps{
		Now:        func() time.Time { return now },
		CheckLocal: func(tunnelMeta) (bool, string) { return false, "down" },
		RestartSide: func(m tunnelMeta, side string) error {
			restarts = append(restarts, side)
			return nil
		},
		VerifySide: func(tunnelMeta, string) bool { return true },
		Sleep:      func(time.Duration) {},
	}
	m := tunnelMeta{ID: "wd1", Mode: "reality", Role: "iran", Ports: "2340=127.0.0.1:80", Watchdog: true}
	st := &watchdogState{Enabled: true}
	if a := watchdogEvaluate(m, st, ops); a != "waiting" || st.ConsecutiveFails != 1 {
		t.Fatalf("fail1: action=%s st=%+v", a, st)
	}
	now = now.Add(time.Minute)
	if a := watchdogEvaluate(m, st, ops); a != "waiting" || st.ConsecutiveFails != 2 {
		t.Fatalf("fail2: action=%s st=%+v", a, st)
	}
	if len(restarts) != 0 {
		t.Fatalf("restarted below threshold: %v", restarts)
	}
	now = now.Add(time.Minute)
	if a := watchdogEvaluate(m, st, ops); a != "restarted_local" {
		t.Fatalf("fail3 should restart: %s st=%+v", a, st)
	}
	if len(restarts) != 1 || restarts[0] != "entry" {
		t.Fatalf("unexpected restart side: %v", restarts)
	}
	if st.ConsecutiveFails != 0 || st.NextAllowed == "" {
		t.Fatalf("state after restart: %+v", st)
	}
	// Three more fails within cooldown -> cooldown, no restart.
	for i := 0; i < 3; i++ {
		now = now.Add(20 * time.Second)
		a := watchdogEvaluate(m, st, ops)
		if i == 2 && a != "cooldown" {
			t.Fatalf("expected cooldown, got %s", a)
		}
	}
	if len(restarts) != 1 {
		t.Fatalf("restart during cooldown: %v", restarts)
	}
	// Advance past cooldown; existing consecutive failures trigger an immediate
	// restart, then two more cooldown-respecting cycles reach the hourly cap of 3.
	now = now.Add(5 * time.Minute)
	if a := watchdogEvaluate(m, st, ops); a != "restarted_local" {
		t.Fatalf("expected immediate restart after cooldown, got %s st=%+v", a, st)
	}
	for cycle := 0; cycle < 1; cycle++ {
		now = now.Add(5 * time.Minute)
		for i := 0; i < 3; i++ {
			now = now.Add(20 * time.Second)
			a := watchdogEvaluate(m, st, ops)
			if i == 2 && a != "restarted_local" {
				t.Fatalf("cycle %d expected restart, got %s st=%+v", cycle, a, st)
			}
		}
	}
	if len(restarts) != 3 {
		t.Fatalf("expected 3 restarts, got %v", restarts)
	}
	now = now.Add(5 * time.Minute)
	var last string
	for i := 0; i < 3; i++ {
		now = now.Add(20 * time.Second)
		last = watchdogEvaluate(m, st, ops)
	}
	if last != "cap_reached" {
		t.Fatalf("expected hourly cap, got %s st=%+v", last, st)
	}
	if len(restarts) != 3 {
		t.Fatalf("restart beyond cap: %v", restarts)
	}
	if len(st.Recent) == 0 || len(st.Recent) > 10 {
		t.Fatalf("recent log malformed: %+v", st.Recent)
	}
	// Healthy transition resets fails and logs recovery.
	now = now.Add(time.Hour + time.Minute)
	ops.CheckLocal = func(tunnelMeta) (bool, string) { return true, "ok" }
	if a := watchdogEvaluate(m, st, ops); a != "" || st.Health != "healthy" || st.ConsecutiveFails != 0 {
		t.Fatalf("healthy transition: %s %+v", a, st)
	}
	if st.LastCheck == "" || st.LastAction == "" {
		t.Fatalf("visibility fields missing: %+v", st)
	}
}

func TestV130WatchdogPairedExitBeforeEntry(t *testing.T) {
	withTmpSB(t)
	resetWatchdogForTest(t)
	now := time.Now().UTC()
	var events []string
	exitUp, entryUp := false, false
	ops := watchdogOps{
		Now:         func() time.Time { return now },
		CheckLocal:  func(tunnelMeta) (bool, string) { return false, "entry down" },
		CheckRemote: func(tunnelMeta) (bool, string) { return exitUp, "exit" },
		RestartSide: func(m tunnelMeta, side string) error {
			events = append(events, "restart:"+side)
			if side == "exit" {
				exitUp = true
			} else {
				entryUp = true
			}
			return nil
		},
		VerifySide: func(m tunnelMeta, side string) bool {
			events = append(events, "verify:"+side)
			if side == "exit" {
				return exitUp
			}
			return entryUp
		},
		Sleep: func(time.Duration) {},
	}
	m := tunnelMeta{ID: "pair1", Mode: "reality", Role: "iran", Ports: "2340=127.0.0.1:80",
		RemoteTunnelID: "rem1", RemoteNodeID: "n2", RemoteNodeIP: "10.0.0.2", Watchdog: true}
	st := &watchdogState{Enabled: true}
	var action string
	for i := 0; i < watchdogFailThreshold; i++ {
		now = now.Add(time.Minute)
		action = watchdogEvaluate(m, st, ops)
	}
	if action != "restarted_exit_entry" {
		t.Fatalf("action=%s st=%+v", action, st)
	}
	want := []string{"restart:exit", "verify:exit", "restart:entry", "verify:entry"}
	if len(events) != len(want) {
		t.Fatalf("events=%v want=%v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events=%v want=%v", events, want)
		}
	}
}

func TestV130WatchdogExitDownAbortsWithoutEntryRestart(t *testing.T) {
	withTmpSB(t)
	resetWatchdogForTest(t)
	now := time.Now().UTC()
	var events []string
	ops := watchdogOps{
		Now:         func() time.Time { return now },
		CheckLocal:  func(tunnelMeta) (bool, string) { return false, "entry down" },
		CheckRemote: func(tunnelMeta) (bool, string) { return false, "exit down" },
		RestartSide: func(m tunnelMeta, side string) error {
			events = append(events, "restart:"+side)
			return nil
		},
		VerifySide: func(m tunnelMeta, side string) bool {
			events = append(events, "verify:"+side)
			return side != "exit"
		},
		Sleep: func(time.Duration) {},
	}
	m := tunnelMeta{ID: "pair2", Mode: "reality", Role: "iran", Ports: "2340=127.0.0.1:80",
		RemoteTunnelID: "rem2", RemoteNodeID: "n2", RemoteNodeIP: "10.0.0.2", Watchdog: true}
	st := &watchdogState{Enabled: true}
	var action string
	for i := 0; i < watchdogFailThreshold; i++ {
		now = now.Add(time.Minute)
		action = watchdogEvaluate(m, st, ops)
	}
	if action != "exit_failed_abort" {
		t.Fatalf("action=%s st=%+v", action, st)
	}
	entryRestarts := 0
	for _, e := range events {
		if e == "restart:entry" {
			entryRestarts++
		}
	}
	if entryRestarts != 0 {
		t.Fatalf("Entry restarted despite Exit down: %v", events)
	}
	if len(events) < 2 || events[0] != "restart:exit" || events[1] != "verify:exit" {
		t.Fatalf("unexpected event order: %v", events)
	}
	if st.LastAction != "exit_failed_abort" || st.NextAllowed == "" {
		t.Fatalf("state after abort: %+v", st)
	}
}

func TestV130WatchdogDeleteCleanup(t *testing.T) {
	tmp := withTmpSB(t)
	resetWatchdogForTest(t)
	m := tunnelMeta{ID: "wddel", Name: "wddel", Mode: "reality", Role: "iran", Ports: "2440=127.0.0.1:80", Watchdog: true}
	if err := os.MkdirAll(tunnelDir("wddel"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveTunnelMeta(m); err != nil {
		t.Fatal(err)
	}
	if err := saveWatchdogState("wddel", &watchdogState{Enabled: true, Health: "healthy"}); err != nil {
		t.Fatal(err)
	}
	wdMu.Lock()
	wdStates["wddel"] = &watchdogState{Enabled: true, Health: "healthy"}
	wdMu.Unlock()
	if _, err := os.Stat(watchdogStatePath("wddel")); err != nil {
		t.Fatalf("state file missing before delete: %v", err)
	}
	if err := removeTunnel("wddel"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := os.Stat(watchdogStatePath("wddel")); !os.IsNotExist(err) {
		t.Fatalf("watchdog state survived delete: %v", err)
	}
	wdMu.Lock()
	_, still := wdStates["wddel"]
	wdMu.Unlock()
	if still {
		t.Fatal("watchdog memory entry survived delete")
	}
	if _, err := os.Stat(filepath.Join(tmp, "tunnels", "wddel")); !os.IsNotExist(err) {
		t.Fatalf("tunnel dir survived delete: %v", err)
	}
}

func TestV130WatchdogDefaultOff(t *testing.T) {
	var m tunnelMeta
	if m.Watchdog {
		t.Fatal("watchdog must default OFF")
	}
	withTmpSB(t)
	resetWatchdogForTest(t)
	st := &watchdogState{}
	ops := watchdogOps{Now: time.Now, CheckLocal: func(tunnelMeta) (bool, string) { return false, "down" }}
	mm := tunnelMeta{ID: "off1", Watchdog: false}
	if a := watchdogEvaluate(mm, st, ops); a != "" {
		t.Fatalf("disabled watchdog acted: %s st=%+v", a, st)
	}
	_ = st
}

func TestV130UIIntegrationAndVersion(t *testing.T) {
	if panelVersion != "1.8.10" {
		t.Fatalf("panelVersion = %q", panelVersion)
	}
	for _, want := range []string{
		`id="tuningCard"`, `بهینه‌سازی سرور (ظرفیت بالا)`, `id="tuningTarget"`,
		`function loadTuningTargets`, `function tuningAction`, `function setWatchdog`,
		`setWatchdog(`, `tuningChipTuned`, `wdTitle`,
	} {
		if !strings.Contains(pageHTML, want) {
			t.Fatalf("UI missing %q", want)
		}
	}
}
