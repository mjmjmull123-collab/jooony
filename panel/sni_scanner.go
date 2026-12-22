// sni_scanner.go — Reality Smart SNI Scanner + 10-min auto-failover.
// Pure Go: curated TLS 1.3 + ALPN h2 domains, TCP + TLS 1.3 handshake RTT
// probes with bounded workers, ranked persistence to $SB_DIR/panel/reality_snis.json,
// and a background goroutine that re-checks the active Reality SNI every 10 minutes.
// On 3 consecutive failures it switches to the next healthy SNI: validate with
// sing-box check BEFORE applying, reload safely, rollback on failure, log the event.
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Curated real TLS 1.3 + ALPN h2 domains.
var defaultSNIs = []string{
	"www.microsoft.com", "www.apple.com", "dl.google.com",
	"www.cloudflare.com", "www.bing.com", "www.samsung.com",
	"aws.amazon.com", "www.yahoo.com", "www.mozilla.org", "cdn.jsdelivr.net",
}

const (
	sniScanTimeout   = 8 * time.Second
	sniWorkerCount   = 8
	sniFailThreshold = 3
	sniAutoInterval  = 10 * time.Minute
	sniStoreName     = "reality_snis.json"
	sniEventLogName  = "sni_events.log"
	sniRoleReality   = "reality"
)

type sniProbe struct {
	SNI        string    `json:"sni"`
	TCPTms     float64   `json:"tcp_ms"`
	TLSTms     float64   `json:"tls_ms"`
	RTTMs      float64   `json:"rtt_ms"`
	OK         bool      `json:"ok"`
	ALPN       string    `json:"alpn"`
	TLS13      bool      `json:"tls13"`
	H2         bool      `json:"h2"`
	TLSVersion string    `json:"tls_version"`
	FailCount  int       `json:"fail_count"`
	LastCheck  time.Time `json:"last_check"`
}

type sniStoreT struct {
	SNIList []sniProbe `json:"snis"`
	Active  string     `json:"active"`
	Auto    bool       `json:"auto"`
	Updated time.Time  `json:"updated"`
}

var (
	sniStore sniStoreT
	sniMu    sync.Mutex
)

func sniDir() string       { return sbDir() + "/panel" }
func sniStorePath() string { return filepath.Join(sniDir(), sniStoreName) }
func sniEventPath() string { return filepath.Join(sniDir(), sniEventLogName) }

func loadSNIStore() {
	sniMu.Lock()
	defer sniMu.Unlock()
	sniStore = sniStoreT{Auto: false}
	b, err := os.ReadFile(sniStorePath())
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &sniStore)
	if sniStore.SNIList == nil {
		sniStore.SNIList = []sniProbe{}
	}
}

func saveSNIStoreLocked() error {
	sniStore.Updated = time.Now()
	b, err := json.MarshalIndent(sniStore, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(sniDir(), 0700); err != nil {
		return err
	}
	tmp := sniStorePath() + ".part"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, sniStorePath())
}

// probeSNI performs a real TCP + TLS 1.3 handshake to sni:443 and measures RTT.
func probeSNI(sni string) sniProbe {
	p := sniProbe{SNI: sni, LastCheck: time.Now()}
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(sni, "443"), sniScanTimeout)
	if err != nil {
		p.OK = false
		return p
	}
	defer conn.Close()
	p.TCPTms = float64(time.Since(t0).Nanoseconds()) / 1e6

	conn.SetDeadline(time.Now().Add(sniScanTimeout))
	t1 := time.Now()
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true,
	})
	if err := tlsConn.Handshake(); err != nil {
		p.OK = false
		return p
	}
	state := tlsConn.ConnectionState()
	p.TLSTms = float64(time.Since(t1).Nanoseconds()) / 1e6
	p.RTTMs = float64(time.Since(t0).Nanoseconds()) / 1e6
	p.ALPN = state.NegotiatedProtocol
	p.TLS13 = state.Version >= tls.VersionTLS13
	p.H2 = state.NegotiatedProtocol == "h2"
	switch state.Version {
	case tls.VersionTLS13:
		p.TLSVersion = "TLS1.3"
	case tls.VersionTLS12:
		p.TLSVersion = "TLS1.2"
	default:
		p.TLSVersion = "TLS?"
	}
	p.OK = p.TLS13 && p.H2
	return p
}

// scanAll probes every curated SNI with bounded concurrency, ranks results
// (healthy first, then RTT), merges fail counters, and persists the store.
func scanAll() []sniProbe {
	targets := defaultSNIs
	results := make([]sniProbe, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, sniWorkerCount)
	for i, sni := range targets {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = probeSNI(s)
		}(i, sni)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].OK != results[j].OK {
			return results[i].OK
		}
		return results[i].RTTMs < results[j].RTTMs
	})

	sniMu.Lock()
	old := map[string]sniProbe{}
	for _, p := range sniStore.SNIList {
		old[p.SNI] = p
	}
	for i := range results {
		if o, ok := old[results[i].SNI]; ok && !results[i].OK {
			results[i].FailCount = o.FailCount + 1
		}
	}
	sniStore.SNIList = results
	sniStore.Updated = time.Now()
	_ = saveSNIStoreLocked()
	sniMu.Unlock()
	return results
}

// ScanAll is the exported entry point used by POST /api/sni/scan.
func ScanAll() []sniProbe { return scanAll() }

// sniStatus returns the current Reality SNI status for the API badge.
func sniStatus() (mode, active string, rttMs float64, ok, auto bool, count int, updated time.Time) {
	sniMu.Lock()
	defer sniMu.Unlock()
	sc := getStateConf()
	mode = panelMode(sc["MODE"])
	active = sc["SNI"]
	if active == "" {
		active = sc["FAKE_SNI"]
	}
	for _, p := range sniStore.SNIList {
		if p.SNI == active {
			rttMs = p.RTTMs
			ok = p.OK
			break
		}
	}
	auto = sniStore.Auto
	count = len(sniStore.SNIList)
	updated = sniStore.Updated
	return
}

// SetAutoSNI persists the auto-failover toggle (POST /api/sni/auto).
func SetAutoSNI(enabled bool) {
	sniMu.Lock()
	defer sniMu.Unlock()
	sniStore.Auto = enabled
	_ = saveSNIStoreLocked()
}

// sniAutoEnabled returns whether auto-failover is enabled (lock not held).
func sniAutoEnabled() bool {
	sniMu.Lock()
	defer sniMu.Unlock()
	return sniStore.Auto
}

// failCountFor returns the stored fail count for an SNI (lock not held).
func failCountFor(sni string) int {
	sniMu.Lock()
	defer sniMu.Unlock()
	for _, p := range sniStore.SNIList {
		if p.SNI == sni {
			return p.FailCount
		}
	}
	return 0
}

// rttFor returns the stored RTT for an SNI (lock not held).
func rttFor(sni string) float64 {
	sniMu.Lock()
	defer sniMu.Unlock()
	for _, p := range sniStore.SNIList {
		if p.SNI == sni {
			return p.RTTMs
		}
	}
	return 0
}

// bestHealthySNIExcluding returns the lowest-RTT healthy SNI other than exclude.
// When allowed is non-empty, only SNIs from the user-selected SNI_LIST are eligible.
func bestHealthySNIExcluding(exclude string, allowed map[string]bool) string {
	sniMu.Lock()
	defer sniMu.Unlock()
	var best string
	var bestRtt float64
	for _, p := range sniStore.SNIList {
		if p.SNI == exclude || !p.OK {
			continue
		}
		if len(allowed) > 0 && !allowed[p.SNI] {
			continue
		}
		if best == "" || p.RTTMs < bestRtt {
			best = p.SNI
			bestRtt = p.RTTMs
		}
	}
	return best
}

// switchRealitySNI rebuilds the sing-box config for the current role with the
// new SNI, validates with sing-box check BEFORE applying, then writes state +
// config, restarts the unit, and rolls back on any failure.
func switchRealitySNI(newSNI string) error {
	if !validSNI(newSNI) {
		return fmt.Errorf("invalid sni %q", newSNI)
	}
	sc := getStateConf()
	mode := sc["MODE"]
	var cfg []byte
	var err error
	if sc["ROLE"] == "foreign" {
		port := sc["PORT"]
		if port == "" {
			port = "8443"
		}
		_, priv, pub, sid, hypass, obfs := credsFrom(sc)
		if err := ensureCert(newSNI); err != nil {
			return fmt.Errorf("cert: %w", err)
		}
		cfg, err = buildForeignConfig(panelMode(mode), port, "", priv, pub, sid, newSNI, hypass, obfs)
		if err != nil {
			return err
		}
	} else {
		cfg, err = buildIranConfig(mode, sc["PEER"], sc["PORT"], sc["UUID"], sc["PUB"],
			sc["SID"], newSNI, sc["SNI_LIST"], sc["HYPASS"], sc["OBFS"], sc["PORTS"], "", false)
		if err != nil {
			return err
		}
	}
	if err := validateConfigBytes(sbBinaryPath(), cfg); err != nil {
		return fmt.Errorf("sing-box check: %w", err)
	}
	snapshotFiles()
	if err := writeConfigJSON(cfg); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := setState(map[string]string{"SNI": newSNI}); err != nil {
		rollbackRestore()
		return fmt.Errorf("write state: %w", err)
	}
	if err := restartUnits("sb-tunnel.service"); err != nil {
		rollbackRestore()
		return fmt.Errorf("restart: %w", err)
	}
	sniMu.Lock()
	sniStore.Active = newSNI
	_ = saveSNIStoreLocked()
	sniMu.Unlock()
	logSNIEvent("failover", newSNI, "active Reality SNI switched")
	return nil
}

// sniAutoTick is one iteration of the 10-minute auto-failover check.
func sniAutoTick() {
	sc := getStateConf()
	if panelMode(sc["MODE"]) != sniRoleReality {
		return
	}
	if !sniAutoEnabled() {
		return
	}
	active := sc["SNI"]
	if active == "" {
		active = sc["FAKE_SNI"]
	}
	p := probeSNI(active)

	sniMu.Lock()
	replaced := false
	for i := range sniStore.SNIList {
		if sniStore.SNIList[i].SNI == active {
			sniStore.SNIList[i].OK = p.OK
			sniStore.SNIList[i].RTTMs = p.RTTMs
			sniStore.SNIList[i].TCPTms = p.TCPTms
			sniStore.SNIList[i].TLSTms = p.TLSTms
			sniStore.SNIList[i].ALPN = p.ALPN
			sniStore.SNIList[i].LastCheck = time.Now()
			if p.OK {
				sniStore.SNIList[i].FailCount = 0
			} else {
				sniStore.SNIList[i].FailCount++
			}
			replaced = true
			break
		}
	}
	if !replaced {
		p.FailCount = 1
		sniStore.SNIList = append(sniStore.SNIList, p)
	}
	sniStore.Updated = time.Now()
	_ = saveSNIStoreLocked()
	sniMu.Unlock()

	if p.OK {
		logSNIEvent("probe", active, "reachable")
		return
	}
	fc := failCountFor(active)
	logSNIEvent("probe", active, fmt.Sprintf("unreachable (fail %d/%d)", fc, sniFailThreshold))
	if fc < sniFailThreshold {
		return
	}
	allowed := map[string]bool{}
	for _, s := range strings.Split(sc["SNI_LIST"], ",") {
		if s = strings.TrimSpace(s); s != "" {
			allowed[s] = true
		}
	}
	next := bestHealthySNIExcluding(active, allowed)
	if next == "" {
		logSNIEvent("failover", active, "no healthy SNI available")
		return
	}
	if err := switchRealitySNI(next); err != nil {
		logSNIEvent("failover", active, "switch to "+next+" failed: "+err.Error())
		return
	}
}

// StartSNIAutoLoop launches the 10-minute Reality SNI re-check goroutine.
func StartSNIAutoLoop() {
	go func() {
		for {
			time.Sleep(sniAutoInterval)
			func() {
				defer func() { _ = recover() }()
				sniAutoTick()
			}()
		}
	}()
}

func logSNIEvent(kind, sni, msg string) {
	if err := os.MkdirAll(sniDir(), 0700); err != nil {
		return
	}
	f, err := os.OpenFile(sniEventPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(fmt.Sprintf("%s [sni] kind=%s sni=%s msg=%s\n",
		time.Now().Format(time.RFC3339), kind, sni, msg))
}
