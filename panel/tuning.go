// tuning.go — reversible high-concurrency OS tuning: isolated sysctl drop-in,
// limits.d, and systemd per-unit FD drop-ins. Every mutation is snapshotted to
// sbDir()/tuning-backup.json so one-click rollback restores exact prior values
// and removes only the files this feature created.
package main

import (
	"encoding/json"
	"fmt"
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

const (
	tuningSysctlName = "99-jooony-tuning.conf"
	tuningLimitsName = "99-jooony-limits.conf"
	tuningDropinName = "99-jooony-limits.conf"
)

type tuningKV struct {
	Key   string
	Value string
	Kind  string // "", "bbr", "conntrack"
}

type tuningProfile struct {
	Tier           string
	TierLabel      string
	RAMMB          int
	FileMax        string
	Somaxconn      string
	NetdevBacklog  string
	SynBacklog     string
	RmemMax        string
	WmemMax        string
	TCPRmem        string
	TCPWmem        string
	RmemDefault    string
	WmemDefault    string
	ConntrackMax   string
	ConntrackEst   string
	ConntrackTW    string
	ConntrackTable bool
}

// tuningProfileForMB selects RAM-aware tiers:
// compact <= 1.5 GB, standard 2–4 GB, high > 4 GB.
func tuningProfileForMB(mb int) tuningProfile {
	p := tuningProfile{
		RAMMB:          mb,
		ConntrackTable: true,
		ConntrackEst:   "3600",
		ConntrackTW:    "60",
	}
	switch {
	case mb <= 1536:
		p.Tier, p.TierLabel = "compact", "فشرده (≤ ۱.۵ گیگ)"
		p.FileMax = "1048576"
		p.Somaxconn = "32768"
		p.NetdevBacklog = "32768"
		p.SynBacklog = "32768"
		p.RmemMax = "16777216"
		p.WmemMax = "16777216"
		p.TCPRmem = "4096 87380 16777216"
		p.TCPWmem = "4096 65536 16777216"
		p.RmemDefault = "1048576"
		p.WmemDefault = "1048576"
		p.ConntrackMax = "131072"
	case mb <= 4096:
		p.Tier, p.TierLabel = "standard", "استاندارد (۲ تا ۴ گیگ)"
		p.FileMax = "2097152"
		p.Somaxconn = "65535"
		p.NetdevBacklog = "65535"
		p.SynBacklog = "65535"
		p.RmemMax = "33554432"
		p.WmemMax = "33554432"
		p.TCPRmem = "4096 87380 33554432"
		p.TCPWmem = "4096 65536 33554432"
		p.RmemDefault = "2097152"
		p.WmemDefault = "2097152"
		p.ConntrackMax = "262144"
	default:
		p.Tier, p.TierLabel = "high", "ظرفیت بالا (> ۴ گیگ)"
		p.FileMax = "4194304"
		p.Somaxconn = "65535"
		p.NetdevBacklog = "65535"
		p.SynBacklog = "65535"
		p.RmemMax = "67108864"
		p.WmemMax = "67108864"
		p.TCPRmem = "4096 131072 67108864"
		p.TCPWmem = "4096 65536 67108864"
		p.RmemDefault = "4194304"
		p.WmemDefault = "4194304"
		p.ConntrackMax = "524288"
	}
	return p
}

func (p tuningProfile) sysctls() []tuningKV {
	return []tuningKV{
		{Key: "net.core.default_qdisc", Value: "fq"},
		{Key: "net.ipv4.tcp_congestion_control", Value: "bbr", Kind: "bbr"},
		{Key: "fs.file-max", Value: p.FileMax},
		{Key: "net.core.somaxconn", Value: p.Somaxconn},
		{Key: "net.core.netdev_max_backlog", Value: p.NetdevBacklog},
		{Key: "net.ipv4.tcp_max_syn_backlog", Value: p.SynBacklog},
		{Key: "net.ipv4.ip_local_port_range", Value: "10240 65535"},
		{Key: "net.core.rmem_max", Value: p.RmemMax},
		{Key: "net.core.wmem_max", Value: p.WmemMax},
		{Key: "net.ipv4.tcp_rmem", Value: p.TCPRmem},
		{Key: "net.ipv4.tcp_wmem", Value: p.TCPWmem},
		{Key: "net.core.rmem_default", Value: p.RmemDefault},
		{Key: "net.core.wmem_default", Value: p.WmemDefault},
		{Key: "net.ipv4.tcp_tw_reuse", Value: "1"},
		{Key: "net.ipv4.tcp_fin_timeout", Value: "15"},
		{Key: "net.ipv4.tcp_keepalive_time", Value: "600"},
		{Key: "net.ipv4.tcp_keepalive_intvl", Value: "30"},
		{Key: "net.ipv4.tcp_keepalive_probes", Value: "5"},
		{Key: "net.ipv4.tcp_fastopen", Value: "3"},
		{Key: "net.ipv4.tcp_slow_start_after_idle", Value: "0"},
		{Key: "net.ipv4.tcp_mtu_probing", Value: "1"},
		{Key: "net.netfilter.nf_conntrack_max", Value: p.ConntrackMax, Kind: "conntrack"},
		{Key: "net.netfilter.nf_conntrack_tcp_timeout_established", Value: p.ConntrackEst, Kind: "conntrack"},
		{Key: "net.netfilter.nf_conntrack_tcp_timeout_time_wait", Value: p.ConntrackTW, Kind: "conntrack"},
	}
}

func tuningLimitsFileContent() string {
	return "# jooony high-concurrency limits (managed by jooony-panel; rollback removes this file)\n" +
		"* soft nofile 1048576\n" +
		"* hard nofile 1048576\n" +
		"* soft nproc 1048576\n" +
		"* hard nproc 1048576\n"
}

func tuningSystemdDropinContent() string {
	return "# jooony high-concurrency limits (managed by jooony-panel; rollback removes this file)\n" +
		"[Service]\n" +
		"LimitNOFILE=1048576\n" +
		"TasksMax=infinity\n" +
		"LimitNPROC=1048576\n"
}

type tuningPaths struct {
	SysctlDropin string
	SysctlDir    string
	LimitsDropin string
	LimitsDir    string
	SystemdRoot  string
	ProcRoot     string
	BackupFile   string
}

func defaultTunerPaths() tuningPaths {
	return tuningPaths{
		SysctlDropin: "/etc/sysctl.d/" + tuningSysctlName,
		SysctlDir:    "/etc/sysctl.d",
		LimitsDropin: "/etc/security/limits.d/" + tuningLimitsName,
		LimitsDir:    "/etc/security/limits.d",
		SystemdRoot:  unitDir(),
		ProcRoot:     "/proc",
		BackupFile:   filepath.Join(sbDir(), "tuning-backup.json"),
	}
}

type tunerOps struct {
	ReadFile  func(string) ([]byte, error)
	WriteFile func(string, []byte, os.FileMode) error
	MkdirAll  func(string, os.FileMode) error
	Remove    func(string) error
	SysctlSet func(key, val string) error
	Modprobe  func(mod string) error
	Systemctl func(args ...string) error
}

func defaultTunerOps() tunerOps {
	return tunerOps{
		ReadFile:  os.ReadFile,
		WriteFile: os.WriteFile,
		MkdirAll:  os.MkdirAll,
		Remove:    os.Remove,
		SysctlSet: func(key, val string) error {
			if !validSysctlKey(key) {
				return fmt.Errorf("invalid sysctl key")
			}
			out, err := exec.Command("sysctl", "-w", key+"="+val).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Modprobe: func(mod string) error {
			if mod != "tcp_bbr" {
				return fmt.Errorf("unexpected module")
			}
			_, err := exec.Command("modprobe", mod).CombinedOutput()
			return err
		},
		Systemctl: func(args ...string) error {
			out, err := systemctlWithTimeout(20*time.Second, args...)
			if err != nil {
				return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		},
	}
}

var sysctlKeyRe = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)+$`)

func validSysctlKey(k string) bool { return sysctlKeyRe.MatchString(k) }

func procSysPath(procRoot, key string) string {
	return filepath.Join(procRoot, "sys", filepath.FromSlash(strings.ReplaceAll(key, ".", "/")))
}

func normalProcVal(b []byte) string {
	return strings.Join(strings.Fields(string(b)), " ")
}

func tunerReadKey(ops tunerOps, procRoot, key string) (string, bool) {
	b, err := ops.ReadFile(procSysPath(procRoot, key))
	if err != nil {
		return "", false
	}
	return normalProcVal(b), true
}

func isJooonyTuningDropin(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "managed by jooony-panel") && strings.Contains(s, "net.core.default_qdisc")
}

func tunerFileExists(ops tunerOps, path string) bool {
	_, err := ops.ReadFile(path)
	return err == nil
}

// tuningRAMMB reads MemTotal from the configured proc root (fallback 1024).
func tuningRAMMB(ops tunerOps, procRoot string) int {
	b, err := ops.ReadFile(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return 1024
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				if kb, err := strconv.Atoi(fs[1]); err == nil && kb > 0 {
					return kb / 1024
				}
			}
		}
	}
	return 1024
}

type tuningSkip struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

type tuningFileSnap struct {
	Existed bool   `json:"existed"`
	Content string `json:"content,omitempty"`
}

type tuningBackup struct {
	Version     int                       `json:"version"`
	AppliedAt   string                    `json:"applied_at"`
	RAMMB       int                       `json:"ram_mb"`
	Tier        string                    `json:"tier"`
	RTTMs       float64                   `json:"rtt_ms,omitempty"`
	LimitBefore string                    `json:"limit_nofile_before,omitempty"`
	Sysctl      map[string]string         `json:"sysctl_before"`
	AppliedKeys []string                  `json:"applied_keys"`
	Skipped     []tuningSkip              `json:"skipped"`
	Failed      map[string]string         `json:"failed,omitempty"`
	Files       map[string]tuningFileSnap `json:"files_before"`
	LastReport  string                    `json:"last_report,omitempty"`
}

func readTuningBackup(ops tunerOps, path string) (*tuningBackup, bool) {
	b, err := ops.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var bk tuningBackup
	if json.Unmarshal(b, &bk) != nil || bk.Version == 0 {
		return nil, false
	}
	if bk.Sysctl == nil {
		bk.Sysctl = map[string]string{}
	}
	if bk.Files == nil {
		bk.Files = map[string]tuningFileSnap{}
	}
	if bk.Failed == nil {
		bk.Failed = map[string]string{}
	}
	return &bk, true
}

func saveTuningBackup(ops tunerOps, path string, bk *tuningBackup) error {
	b, err := json.MarshalIndent(bk, "", "  ")
	if err != nil {
		return err
	}
	if err := ops.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return ops.WriteFile(path, b, 0600)
}

func snapshotFile(ops tunerOps, path string) tuningFileSnap {
	b, err := ops.ReadFile(path)
	if err != nil {
		return tuningFileSnap{Existed: false}
	}
	return tuningFileSnap{Existed: true, Content: string(b)}
}

var systemdLimitUnitRe = regexp.MustCompile(`^(sb-tun-[a-z0-9][a-z0-9_-]{0,31}(-(sgo|udp))?|sb-tunnel)\.service$`)

func existingLimitUnits(ops tunerOps, systemdRoot string) []string {
	ents, err := os.ReadDir(systemdRoot)
	if err != nil {
		// ops.ReadFile has no ReadDir; tests using temp dirs rely on real FS here.
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		if systemdLimitUnitRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func systemdDropinPath(systemdRoot, unit string) string {
	return filepath.Join(systemdRoot, unit+".d", tuningDropinName)
}

func buildSysctlDropin(keys []tuningKV) string {
	var b strings.Builder
	b.WriteString("# jooony high-concurrency tuning (managed by jooony-panel; rollback removes this file)\n")
	b.WriteString("# Do not edit manually — use the panel Apply/Rollback buttons.\n")
	for _, kv := range keys {
		b.WriteString(kv.Key + " = " + kv.Value + "\n")
	}
	return b.String()
}

// tuningApply evaluates the RAM tier, snapshots every previous value/file,
// writes isolated drop-ins, applies supported sysctl keys one by one, and never
// restarts tunnels. Unsupported/failing keys are reported, never fatal.
func tuningApply(paths tuningPaths, ops tunerOps, ramMB int) (map[string]interface{}, error) {
	return tuningApplyWithRTT(paths, ops, ramMB, 0)
}

// tuningApplyWithRTT is tuningApply with an optional measured path RTT (ms);
// rttMs > 0 enables the adaptive BDP-aware buffer profile (still RAM-capped).
func tuningApplyWithRTT(paths tuningPaths, ops tunerOps, ramMB int, rttMs float64) (map[string]interface{}, error) {
	if ramMB <= 0 {
		ramMB = tuningRAMMB(ops, paths.ProcRoot)
	}
	prof := adaptiveProfileForRTT(ramMB, rttMs)
	oldBk, hadOld := readTuningBackup(ops, paths.BackupFile)
	limitBefore := tuningCurrentLimitNofile(ops, paths.SystemdRoot)
	bk := &tuningBackup{
		Version:     1,
		AppliedAt:   time.Now().UTC().Format(time.RFC3339),
		RAMMB:       ramMB,
		Tier:        prof.Tier,
		RTTMs:       rttMs,
		LimitBefore: limitBefore,
		Sysctl:      map[string]string{},
		Failed:      map[string]string{},
		Files:       map[string]tuningFileSnap{},
	}
	if hadOld {
		for k, v := range oldBk.Sysctl {
			bk.Sysctl[k] = v
		}
		for k, v := range oldBk.Files {
			bk.Files[k] = v
		}
		for k, v := range oldBk.Failed {
			bk.Failed[k] = v
		}
	}

	// Resolve which keys this kernel supports and remember current values.
	var desired []tuningKV
	var skipped []tuningSkip
	conntrackOK := tunerFileExists(ops, procSysPath(paths.ProcRoot, "net.netfilter.nf_conntrack_max"))
	bbrOK := false
	if _, ok := tunerReadKey(ops, paths.ProcRoot, "net.ipv4.tcp_congestion_control"); ok {
		avail, _ := tunerReadKey(ops, paths.ProcRoot, "net.ipv4.tcp_available_congestion_control")
		if strings.Contains(" "+avail+" ", " bbr ") {
			bbrOK = true
		} else if ops.Modprobe != nil && ops.Modprobe("tcp_bbr") == nil {
			if a2, ok2 := tunerReadKey(ops, paths.ProcRoot, "net.ipv4.tcp_available_congestion_control"); ok2 && strings.Contains(" "+a2+" ", " bbr ") {
				bbrOK = true
			}
		}
		if !bbrOK {
			skipped = append(skipped, tuningSkip{Key: "net.ipv4.tcp_congestion_control", Reason: "bbr در این هسته در دسترس نیست (tcp_bbr پشتیبانی/بارگذاری نشد)"})
		}
	} else {
		skipped = append(skipped, tuningSkip{Key: "net.ipv4.tcp_congestion_control", Reason: "کلید در این هسته موجود نیست"})
	}
	for _, kv := range prof.sysctls() {
		if kv.Kind == "bbr" {
			if bbrOK && !strings.Contains(strings.Join(skippedKeys(skipped), ","), kv.Key) {
				if oldVal, ok := tunerReadKey(ops, paths.ProcRoot, kv.Key); ok {
					if _, recorded := bk.Sysctl[kv.Key]; !recorded {
						bk.Sysctl[kv.Key] = oldVal
					}
					desired = append(desired, kv)
				} else {
					skipped = append(skipped, tuningSkip{Key: kv.Key, Reason: "کلید در این هسته/کانتینر پشتیبانی نمی‌شود"})
				}
			}
			continue
		}
		if kv.Kind == "conntrack" && !conntrackOK {
			skipped = append(skipped, tuningSkip{Key: kv.Key, Reason: "nf_conntrack در این هسته/کانتینر بارگذاری نشده است"})
			continue
		}
		oldVal, ok := tunerReadKey(ops, paths.ProcRoot, kv.Key)
		if !ok {
			skipped = append(skipped, tuningSkip{Key: kv.Key, Reason: "کلید در این هسته/کانتینر پشتیبانی نمی‌شود"})
			continue
		}
		if _, recorded := bk.Sysctl[kv.Key]; !recorded {
			bk.Sysctl[kv.Key] = oldVal
		}
		desired = append(desired, kv)
	}

	// Snapshot files before touching them (preserve first-apply baseline on re-apply).
	units := existingLimitUnits(ops, paths.SystemdRoot)
	targets := []string{paths.SysctlDropin, paths.LimitsDropin}
	var dropinPaths []string
	for _, u := range units {
		dp := systemdDropinPath(paths.SystemdRoot, u)
		dropinPaths = append(dropinPaths, dp)
		targets = append(targets, dp)
	}
	for _, p := range targets {
		if _, ok := bk.Files[p]; !ok {
			bk.Files[p] = snapshotFile(ops, p)
		}
	}

	// Persist backup BEFORE any mutation.
	if err := saveTuningBackup(ops, paths.BackupFile, bk); err != nil {
		return nil, fmt.Errorf("backup failed: %w", err)
	}

	// Write isolated drop-ins.
	if err := ops.MkdirAll(paths.SysctlDir, 0755); err != nil {
		return nil, err
	}
	if err := ops.WriteFile(paths.SysctlDropin, []byte(buildSysctlDropin(desired)), 0644); err != nil {
		return nil, fmt.Errorf("write sysctl drop-in: %w", err)
	}
	if err := ops.MkdirAll(paths.LimitsDir, 0755); err != nil {
		return nil, err
	}
	if err := ops.WriteFile(paths.LimitsDropin, []byte(tuningLimitsFileContent()), 0644); err != nil {
		return nil, fmt.Errorf("write limits drop-in: %w", err)
	}
	for _, dp := range dropinPaths {
		if err := ops.MkdirAll(filepath.Dir(dp), 0755); err != nil {
			return nil, err
		}
		if err := ops.WriteFile(dp, []byte(tuningSystemdDropinContent()), 0644); err != nil {
			return nil, fmt.Errorf("write systemd drop-in %s: %w", dp, err)
		}
	}

	// Apply sysctl keys individually so one read-only/missing knob never breaks the rest.
	appliedKeys := append([]string{}, oldAppliedIfAny(oldBk, hadOld)...)
	seenApplied := map[string]bool{}
	for _, k := range appliedKeys {
		seenApplied[k] = true
	}
	failed := map[string]string{}
	for _, kv := range desired {
		if err := ops.SysctlSet(kv.Key, kv.Value); err != nil {
			failed[kv.Key] = err.Error()
			continue
		}
		delete(failed, kv.Key)
		if !seenApplied[kv.Key] {
			seenApplied[kv.Key] = true
			appliedKeys = append(appliedKeys, kv.Key)
		}
	}
	daemonReloaded := false
	if ops.Systemctl != nil {
		if err := ops.Systemctl("daemon-reload"); err == nil {
			daemonReloaded = true
		}
	}
	bk.AppliedKeys = appliedKeys
	bk.Skipped = skipped
	bk.Failed = failed
	reportText := tuningReportPersian(prof, appliedKeys, skipped, failed, len(dropinPaths), daemonReloaded)
	if rttMs > 0 {
		reportText = strings.TrimSuffix(reportText, ".") +
			fmt.Sprintf(". بافرها بر اساس RTT واقعی %.1f میلی‌ثانیه و سقف رم تنظیم شد", rttMs) + "."
	}
	bk.LastReport = reportText
	_ = saveTuningBackup(ops, paths.BackupFile, bk)

	st := tuningStatusWith(paths, ops, ramMB)
	st["last_report"] = reportText
	st["applied_now"] = appliedKeys
	return st, nil
}

func skippedKeys(s []tuningSkip) []string {
	out := make([]string, 0, len(s))
	for _, x := range s {
		out = append(out, x.Key)
	}
	return out
}

func oldAppliedIfAny(bk *tuningBackup, ok bool) []string {
	if !ok || bk == nil {
		return nil
	}
	return bk.AppliedKeys
}

func tuningReportPersian(p tuningProfile, applied []string, skipped []tuningSkip, failed map[string]string, dropins int, daemonReloaded bool) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("پروفایل RAM: %s (%d مگابایت)", p.TierLabel, p.RAMMB))
	parts = append(parts, fmt.Sprintf("%d کلید sysctl اعمال شد", len(applied)))
	parts = append(parts, "فایل limits.d و "+strconv.Itoa(dropins)+" drop-in systemd نوشته شد")
	if daemonReloaded {
		parts = append(parts, "systemd daemon-reload انجام شد (هیچ تانلی ری‌استارت نشد)")
	}
	if len(skipped) > 0 {
		var sk []string
		for _, s := range skipped {
			sk = append(sk, s.Key+" ("+s.Reason+")")
		}
		parts = append(parts, "رد شد: "+strings.Join(sk, "؛ "))
	}
	if len(failed) > 0 {
		keys := make([]string, 0, len(failed))
		for k := range failed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var f []string
		for _, k := range keys {
			f = append(f, k+": "+failed[k])
		}
		parts = append(parts, "خطا در اعمال runtime: "+strings.Join(f, "؛ "))
	}
	return strings.Join(parts, ". ") + "."
}

// tuningStatus reports live values, backup before-values, and a before→after diff.
func tuningStatus(paths tuningPaths, ops tunerOps, ramMB int) map[string]interface{} {
	if ramMB <= 0 {
		ramMB = tuningRAMMB(ops, paths.ProcRoot)
	}
	return tuningStatusWith(paths, ops, ramMB)
}

func tuningStatusWith(paths tuningPaths, ops tunerOps, ramMB int) map[string]interface{} {
	bk, hasBk := readTuningBackup(ops, paths.BackupFile)
	rttMs := 0.0
	if hasBk {
		rttMs = bk.RTTMs
	}
	prof := adaptiveProfileForRTT(ramMB, rttMs)
	dropinFileExists := tunerFileExists(ops, paths.SysctlDropin)
	dropinExists := false
	if dropinFileExists {
		if b, err := ops.ReadFile(paths.SysctlDropin); err == nil {
			dropinExists = isJooonyTuningDropin(b)
		}
	}
	limitsExists := tunerFileExists(ops, paths.LimitsDropin)
	units := existingLimitUnits(ops, paths.SystemdRoot)
	dropinCount := 0
	for _, u := range units {
		if tunerFileExists(ops, systemdDropinPath(paths.SystemdRoot, u)) {
			dropinCount++
		}
	}
	limitNofile := "default"
	if dropinCount > 0 {
		limitNofile = "1048576"
	} else {
		for _, u := range units {
			if b, err := ops.ReadFile(filepath.Join(paths.SystemdRoot, u)); err == nil {
				for _, line := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "LimitNOFILE=") {
						limitNofile = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "LimitNOFILE="))
						break
					}
				}
			}
			if limitNofile != "default" {
				break
			}
		}
	}
	current := map[string]interface{}{}
	keyMap := map[string]string{
		"net.ipv4.tcp_congestion_control": "bbr",
		"net.core.default_qdisc":          "qdisc",
		"net.core.somaxconn":              "somaxconn",
		"fs.file-max":                     "file_max",
		"net.core.netdev_max_backlog":     "netdev_backlog",
		"net.ipv4.tcp_max_syn_backlog":    "tcp_max_syn_backlog",
		"net.ipv4.ip_local_port_range":    "ip_local_port_range",
		"net.core.rmem_max":               "rmem_max",
		"net.core.wmem_max":               "wmem_max",
		"net.ipv4.tcp_rmem":               "tcp_rmem",
		"net.ipv4.tcp_wmem":               "tcp_wmem",
		"net.netfilter.nf_conntrack_max":  "conntrack_max",
	}
	for k, name := range keyMap {
		if v, ok := tunerReadKey(ops, paths.ProcRoot, k); ok {
			current[name] = v
		} else {
			current[name] = "unsupported"
		}
	}
	current["limit_nofile"] = limitNofile

	var diff []map[string]interface{}
	var beforeOut map[string]string
	skipped := []tuningSkip{}
	if hasBk {
		beforeOut = map[string]string{}
		appliedSet := map[string]bool{}
		for _, k := range bk.AppliedKeys {
			appliedSet[k] = true
		}
		keys := make([]string, 0, len(bk.Sysctl))
		for k := range bk.Sysctl {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			beforeOut[k] = bk.Sysctl[k]
			after, ok := tunerReadKey(ops, paths.ProcRoot, k)
			if !ok {
				after = "unsupported"
			}
			status := "skipped"
			if errMsg, bad := bk.Failed[k]; bad {
				status = "failed: " + errMsg
			} else if appliedSet[k] {
				status = "applied"
			}
			diff = append(diff, map[string]interface{}{
				"key": k, "before": bk.Sysctl[k], "after": after,
				"changed": after != "unsupported" && bk.Sysctl[k] != after,
				"status":  status,
			})
		}
		if bk.Skipped != nil {
			skipped = bk.Skipped
		}
	}
	applied := dropinExists
	label := "پیش‌فرض"
	if applied {
		label = "بهینه"
	}
	out := map[string]interface{}{
		"ok": true, "ram_mb": ramMB, "tier": prof.Tier, "tier_label": prof.TierLabel,
		"rtt_ms":    rttMs,
		"checklist": tuningChecklist(ops, paths, prof, ramMB, rttMs, bk, hasBk, applied, limitNofile),
		"applied":   applied, "tuned": applied, "label": label,
		"dropin_exists": dropinFileExists, "limits_exists": limitsExists,
		"systemd_dropins": dropinCount, "limit_nofile": limitNofile,
		"current": current, "before": beforeOut, "diff": diff,
		"skipped": skipped, "applied_keys": keysOfBackup(bk, hasBk),
		"backup_exists": hasBk, "bbr_supported": strings.Contains(func() string {
			v, _ := tunerReadKey(ops, paths.ProcRoot, "net.ipv4.tcp_available_congestion_control")
			return " " + v + " "
		}(), " bbr "),
	}
	if hasBk {
		out["applied_at"] = bk.AppliedAt
		out["failed"] = bk.Failed
		out["last_report"] = bk.LastReport
		out["backup_tier"] = bk.Tier
	}
	return out
}

func keysOfBackup(bk *tuningBackup, ok bool) []string {
	if !ok || bk == nil {
		return []string{}
	}
	if bk.AppliedKeys == nil {
		return []string{}
	}
	return bk.AppliedKeys
}

// tuningRollback restores exact previous sysctl runtime values and file
// contents, removes only jooony drop-ins, daemon-reloads systemd, and never
// restarts tunnels.
func tuningRollback(paths tuningPaths, ops tunerOps) (map[string]interface{}, error) {
	bk, ok := readTuningBackup(ops, paths.BackupFile)
	if !ok {
		return nil, fmt.Errorf("no tuning backup found — nothing to roll back")
	}
	var restoreErrors []string
	// Restore runtime sysctl values for keys we recorded/applied.
	keys := make([]string, 0, len(bk.Sysctl))
	for k := range bk.Sysctl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	restored := 0
	for _, k := range keys {
		val := bk.Sysctl[k]
		if strings.TrimSpace(val) == "" {
			continue
		}
		if err := ops.SysctlSet(k, val); err != nil {
			restoreErrors = append(restoreErrors, k+": "+err.Error())
			continue
		}
		restored++
	}
	// Restore/remove every snapshotted file.
	filePaths := make([]string, 0, len(bk.Files))
	for p := range bk.Files {
		filePaths = append(filePaths, p)
	}
	sort.Strings(filePaths)
	for _, p := range filePaths {
		snap := bk.Files[p]
		if snap.Existed {
			if err := ops.MkdirAll(filepath.Dir(p), 0755); err == nil {
				if err := ops.WriteFile(p, []byte(snap.Content), 0644); err != nil {
					restoreErrors = append(restoreErrors, p+": "+err.Error())
				}
			}
		} else {
			_ = ops.Remove(p)
			// Best-effort removal of an empty drop-in directory we created.
			_ = ops.Remove(filepath.Dir(p))
		}
	}
	reloaded := false
	if ops.Systemctl != nil {
		if err := ops.Systemctl("daemon-reload"); err == nil {
			reloaded = true
		}
	}
	_ = reloaded
	if len(restoreErrors) == 0 {
		_ = ops.Remove(paths.BackupFile)
	}
	// Best-effort remove drop-in dirs if left empty.
	for _, u := range existingLimitUnits(ops, paths.SystemdRoot) {
		_ = ops.Remove(filepath.Join(paths.SystemdRoot, u+".d"))
	}
	rep := fmt.Sprintf("برگشت به حالت قبل انجام شد: %d مقدار sysctl بازگردانی شد و drop-inهای jooony حذف شدند", restored)
	if reloaded {
		rep += "؛ systemd daemon-reload انجام شد (تانل‌ها ری‌استارت نشدند)"
	}
	if len(restoreErrors) > 0 {
		rep += ". خطا: " + strings.Join(restoreErrors, "؛ ")
	}
	st := tuningStatusWith(paths, ops, tuningRAMMB(ops, paths.ProcRoot))
	st["last_report"] = rep
	st["restored"] = restored
	if len(restoreErrors) > 0 {
		st["restore_errors"] = restoreErrors
	}
	return st, nil
}

// tuningQuickStatus is a cheap read-only summary for /api/health node cards.
func tuningQuickStatus() map[string]interface{} {
	paths := defaultTunerPaths()
	ops := defaultTunerOps()
	bk, hasBk := readTuningBackup(ops, paths.BackupFile)
	ram := tuningRAMMB(ops, paths.ProcRoot)
	prof := tuningProfileForMB(ram)
	tier := prof.Tier
	if hasBk && bk.Tier != "" {
		tier = bk.Tier
	}
	dropin := false
	if b, err := os.ReadFile(paths.SysctlDropin); err == nil && isJooonyTuningDropin(b) {
		dropin = true
	}
	label := "پیش‌فرض"
	if dropin {
		label = "بهینه"
	}
	return map[string]interface{}{"tuned": dropin, "tier": tier, "label": label, "ram_mb": ram}
}

// tuningCurrentLimitNofile reports the effective LimitNOFILE before tuning:
// "1048576" if a managed drop-in already exists, else parsed from unit files,
// else "default".
func tuningCurrentLimitNofile(ops tunerOps, systemdRoot string) string {
	units := existingLimitUnits(ops, systemdRoot)
	for _, u := range units {
		if tunerFileExists(ops, systemdDropinPath(systemdRoot, u)) {
			return "1048576"
		}
	}
	for _, u := range units {
		if v := unitLimitNofile(ops, filepath.Join(systemdRoot, u)); v != "" {
			return v
		}
	}
	return "default"
}

type tuningChecklistItem struct {
	Key    string `json:"key"`
	Scope  string `json:"scope"` // kernel | tunnel_service
	Before string `json:"before"`
	After  string `json:"after"`
	Status string `json:"status"` // change | same | applied | skipped | failed
}

type tuningChecklistGroup struct {
	ID    string                `json:"id"` // speed | concurrency | buffers | stability
	Items []tuningChecklistItem `json:"items"`
}

func tuningChecklistGroupFor(key string) string {
	switch key {
	case "net.core.default_qdisc", "net.ipv4.tcp_congestion_control":
		return "speed"
	case "fs.file-max", "net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog",
		"net.ipv4.ip_local_port_range", "net.core.netdev_max_backlog":
		return "concurrency"
	case "net.core.rmem_max", "net.core.wmem_max", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
		"net.core.rmem_default", "net.core.wmem_default":
		return "buffers"
	}
	if strings.Contains(key, "nf_conntrack") {
		return "buffers"
	}
	return "stability"
}

// tuningChecklist builds the transparent, grouped Before → After view. Before
// is the original backup value when applied (else current live value); After is
// the recommended value, or the live value after a completed apply. Service
// scoping is explicit: kernel keys vs sb-tun-* systemd drop-in only.
func tuningChecklist(ops tunerOps, paths tuningPaths, prof tuningProfile, ramMB int, rttMs float64, bk *tuningBackup, hasBk, applied bool, limitNofile string) []tuningChecklistGroup {
	appliedSet := map[string]bool{}
	skipSet := map[string]bool{}
	failedSet := map[string]bool{}
	if hasBk && bk != nil {
		for _, k := range bk.AppliedKeys {
			appliedSet[k] = true
		}
		for _, s := range bk.Skipped {
			skipSet[s.Key] = true
		}
		for k := range bk.Failed {
			failedSet[k] = true
		}
	}
	availCC, _ := tunerReadKey(ops, paths.ProcRoot, "net.ipv4.tcp_available_congestion_control")
	bbrAvail := strings.Contains(" "+availCC+" ", " bbr ")
	order := []string{"speed", "concurrency", "buffers", "stability"}
	groups := map[string]*tuningChecklistGroup{}
	for _, id := range order {
		groups[id] = &tuningChecklistGroup{ID: id, Items: []tuningChecklistItem{}}
	}
	for _, kv := range prof.sysctls() {
		live, liveOK := tunerReadKey(ops, paths.ProcRoot, kv.Key)
		before := live
		if !liveOK || before == "" {
			before = "—"
		}
		if hasBk && bk != nil {
			if v, ok := bk.Sysctl[kv.Key]; ok && v != "" {
				before = v
			}
		}
		item := tuningChecklistItem{Key: kv.Key, Scope: "kernel", Before: before, After: kv.Value}
		unsupported := !liveOK
		if kv.Kind == "bbr" && !bbrAvail {
			unsupported = true
		}
		switch {
		case failedSet[kv.Key]:
			item.Status = "failed"
			if liveOK && live != "" {
				item.After = live
			} else {
				item.After = "—"
			}
		case skipSet[kv.Key] || unsupported:
			item.Status = "skipped"
			item.After = "—"
		case applied && appliedSet[kv.Key]:
			item.Status = "applied"
			if liveOK && live != "" {
				item.After = live
			} else {
				item.After = "—"
			}
		case before == kv.Value:
			item.Status = "same"
		default:
			item.Status = "change"
		}
		gid := tuningChecklistGroupFor(kv.Key)
		groups[gid].Items = append(groups[gid].Items, item)
	}
	beforeLim := limitNofile
	if hasBk && bk != nil && bk.LimitBefore != "" {
		beforeLim = bk.LimitBefore
	}
	if beforeLim == "" {
		beforeLim = "default"
	}
	limItem := tuningChecklistItem{
		Key: "LimitNOFILE (sb-tun-*.service)", Scope: "tunnel_service",
		Before: beforeLim, After: "1048576", Status: "change",
	}
	if beforeLim == "1048576" {
		limItem.Status = "same"
		if applied {
			limItem.Status = "applied"
		}
	} else if applied {
		limItem.Status = "applied"
	}
	groups["concurrency"].Items = append(groups["concurrency"].Items, limItem)
	out := make([]tuningChecklistGroup, 0, len(order))
	for _, id := range order {
		out = append(out, *groups[id])
	}
	return out
}

// -------- API: /api/tuning/{status,apply,rollback} --------

type tuningTarget struct {
	Local bool
	Node  map[string]interface{}
	V2ID  string
	Label string
}

func resolveTuningTarget(nodeID string) (tuningTarget, string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == selfNodeID || nodeID == "local" {
		return tuningTarget{Local: true, Label: "local"}, ""
	}
	// Node v2 ids arrive as "v2:<id>" (UI) or a bare hub id.
	if strings.HasPrefix(nodeID, "v2:") || strings.HasPrefix(nodeID, "node:") {
		if rec := resolveV2Node(nodeID, ""); rec != nil {
			return tuningTarget{V2ID: rec.ID, Label: nodeID}, ""
		}
		return tuningTarget{}, "node not found: " + nodeID
	}
	node := findRegisteredNode(nodeID, "")
	if node == nil {
		if rec := resolveV2Node(nodeID, ""); rec != nil {
			return tuningTarget{V2ID: rec.ID, Label: "v2:" + rec.ID}, ""
		}
		return tuningTarget{}, "node not found: " + nodeID
	}
	if isSelfNode(node) {
		return tuningTarget{Local: true, Label: nodeID}, ""
	}
	return tuningTarget{Local: false, Node: node, Label: nodeID}, ""
}

func apiTuningHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAuthOrNodeToken(w, r) {
		return
	}
	action := filepath.Base(r.URL.Path)
	var body struct {
		NodeID string  `json:"node_id"`
		RTTMs  float64 `json:"rtt_ms"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	target, terr := resolveTuningTarget(body.NodeID)
	if terr != "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]interface{}{"ok": false, "error": terr})
		return
	}
	if !target.Local {
		payload := map[string]interface{}{}
		if action == "apply" && body.RTTMs > 0 {
			payload["rtt_ms"] = body.RTTMs
		}
		if target.V2ID != "" {
			if globalNodeV2 == nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": "node v2 hub not ready"})
				return
			}
			j, err := globalNodeV2.hub.Send(target.V2ID, "tuning_"+action, payload)
			if err != nil {
				writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			if j == nil {
				j = map[string]interface{}{}
			}
			j["via"] = "node"
			writeJSON(w, j)
			return
		}
		j, errStr := nodePostJSON(target.Node, "/api/tuning/"+action, payload)
		if errStr != "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": errStr, "node": nodeSummary(target.Node)})
			return
		}
		j["via"] = "node"
		writeJSON(w, j)
		return
	}
	paths := defaultTunerPaths()
	ops := defaultTunerOps()
	switch action {
	case "status":
		writeJSON(w, tuningStatus(paths, ops, 0))
	case "apply":
		if !isLiveServer() {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "tuning apply is only allowed on a live node"})
			return
		}
		st, err := tuningApplyWithRTT(paths, ops, 0, body.RTTMs)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		st["ok"] = true
		st["via"] = "self"
		writeJSON(w, st)
	case "rollback":
		if !isLiveServer() {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "tuning rollback is only allowed on a live node"})
			return
		}
		st, err := tuningRollback(paths, ops)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		st["ok"] = true
		st["via"] = "self"
		writeJSON(w, st)
	default:
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]interface{}{"ok": false, "error": "unknown tuning action"})
	}
}
