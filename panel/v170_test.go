package main

// v1.7.0 self-check: Living jooony-core phase 2 — stripe_lanes + ratio_balance
// validation/defaults, backward-compatible meta/config, health extras parsing,
// CDN probe error details, and version/UI wiring.

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestV170StripeLanesAndRatioValidationDefaults(t *testing.T) {
	// Old meta without new fields: zero values normalize to safe defaults.
	m := jcMeta{}
	if err := jcNormOptions(&m); err != nil {
		t.Fatalf("legacy meta rejected: %v", err)
	}
	if m.StripeLanes != 0 {
		t.Fatalf("default stripe_lanes = %d, want 0 (auto)", m.StripeLanes)
	}
	if m.RatioBalance || m.TargetRxRatio != 0 || m.RatioCapMBPerHour != 0 {
		t.Fatalf("ratio_balance must default off/empty: %+v", m)
	}

	// Enabled ratio gets safe defaults.
	m = jcMeta{RatioBalance: true}
	if err := jcNormOptions(&m); err != nil {
		t.Fatalf("ratio enabled defaults rejected: %v", err)
	}
	if m.TargetRxRatio != 1.0 || m.RatioCapMBPerHour != 25 {
		t.Fatalf("ratio defaults = %v/%v, want 1.0/25", m.TargetRxRatio, m.RatioCapMBPerHour)
	}

	// 1..=8 accepted, 1 still valid.
	for n := 1; n <= 8; n++ {
		x := jcMeta{StripeLanes: n}
		if err := jcNormOptions(&x); err != nil || x.StripeLanes != n {
			t.Fatalf("stripe_lanes %d rejected/changed: %v %d", n, err, x.StripeLanes)
		}
	}
	for _, bad := range []int{-1, 9, 99} {
		x := jcMeta{StripeLanes: bad}
		if err := jcNormOptions(&x); err == nil {
			t.Fatalf("stripe_lanes %d accepted", bad)
		}
	}
	for _, tc := range []struct {
		target float64
		cap    int
		ok     bool
	}{
		{1.0, 25, true}, {0.1, 1, true}, {5.0, 100, true},
		{0.05, 25, false}, {5.1, 25, false}, {1.0, 101, false}, {1.0, -5, false},
	} {
		x := jcMeta{RatioBalance: true, TargetRxRatio: tc.target, RatioCapMBPerHour: tc.cap}
		err := jcNormOptions(&x)
		if (err == nil) != tc.ok {
			t.Fatalf("ratio target=%v cap=%d ok=%v err=%v", tc.target, tc.cap, tc.ok, err)
		}
	}
	// Disabled ratio clears stale sub-values.
	m = jcMeta{RatioBalance: false, TargetRxRatio: 2, RatioCapMBPerHour: 50}
	if err := jcNormOptions(&m); err != nil || m.TargetRxRatio != 0 || m.RatioCapMBPerHour != 0 {
		t.Fatalf("disabled ratio not cleared: %+v err=%v", m, err)
	}
}

func TestV170ConfigBuildAndBackwardCompatibility(t *testing.T) {
	withTmpSB(t)
	base := jcMeta{ID: "p2", Name: "p2", Role: "entry", Mode: "direct", Transport: "tcp",
		Profile: "balanced", TunnelPort: "8443", Ports: "2340"}

	// Old meta (StripeLanes 0): config leaves stripe_lanes at 0 = auto, ratio off.
	cfg := buildJCConfig(base, 9200)
	if cfg.StripeLanes != 0 {
		t.Fatalf("default config stripe_lanes = %d, want 0 (auto)", cfg.StripeLanes)
	}
	if cfg.RatioBalance || cfg.TargetRxRatio != 0 || cfg.RatioCapMBPerHour != 0 {
		t.Fatalf("ratio must be omitted/off by default: %+v", cfg)
	}
	raw, _ := json.Marshal(cfg)
	if strings.Contains(string(raw), `"ratio_balance":true`) {
		t.Fatalf("default config enabled ratio: %s", raw)
	}

	// Explicit lanes + enabled ratio flow into the core config JSON.
	m := base
	m.StripeLanes = 2
	m.RatioBalance = true
	m.TargetRxRatio = 1.5
	m.RatioCapMBPerHour = 40
	cfg = buildJCConfig(m, 9200)
	if cfg.StripeLanes != 2 || !cfg.RatioBalance || cfg.TargetRxRatio != 1.5 || cfg.RatioCapMBPerHour != 40 {
		t.Fatalf("config options not mapped: %+v", cfg)
	}
	raw, _ = json.Marshal(cfg)
	for _, want := range []string{`"stripe_lanes":2`, `"ratio_balance":true`, `"target_rx_ratio":1.5`, `"ratio_cap_mb_per_hour":40`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("config JSON missing %s: %s", want, raw)
		}
	}
	// Enabled ratio with zero target/cap falls back to 1.0/25.
	m = base
	m.RatioBalance = true
	cfg = buildJCConfig(m, 9200)
	if cfg.TargetRxRatio != 1.0 || cfg.RatioCapMBPerHour != 25 {
		t.Fatalf("ratio enabled fallback = %v/%v", cfg.TargetRxRatio, cfg.RatioCapMBPerHour)
	}

	// Meta JSON backward compatibility: old meta decodes; new meta round-trips.
	var oldMeta jcMeta
	if err := json.Unmarshal([]byte(`{"id":"old","name":"old","role":"exit","mode":"reverse","transport":"tcp","profile":"gaming"}`), &oldMeta); err != nil {
		t.Fatalf("old meta decode failed: %v", err)
	}
	if oldMeta.StripeLanes != 0 || oldMeta.RatioBalance {
		t.Fatalf("old meta unexpected option values: %+v", oldMeta)
	}
	if jcMetaLanes(oldMeta) != 0 {
		t.Fatal("jcMetaLanes old meta should be 0 (auto)")
	}
	m = base
	m.StripeLanes = 2
	m.RatioBalance = true
	m.TargetRxRatio = 1.5
	m.RatioCapMBPerHour = 40
	b, _ := json.Marshal(m)
	var rt jcMeta
	if err := json.Unmarshal(b, &rt); err != nil || rt.StripeLanes != 2 || !rt.RatioBalance || rt.TargetRxRatio != 1.5 || rt.RatioCapMBPerHour != 40 {
		t.Fatalf("meta roundtrip lost options: %+v err=%v", rt, err)
	}
}

func TestV170HealthExtrasParsing(t *testing.T) {
	hj := map[string]interface{}{
		"lanes":           float64(4),
		"rekeys":          float64(2),
		"replays_dropped": float64(3),
		"traffic":         map[string]interface{}{"tx_bytes": float64(100), "rx_bytes": float64(250)},
		"ratio":           map[string]interface{}{"enabled": true, "cap_mb_per_hour": float64(25)},
	}
	x := jcExtractLiveExtras(hj)
	for _, k := range []string{"lanes", "rekeys", "replays_dropped", "traffic", "ratio"} {
		if _, ok := x[k]; !ok {
			t.Fatalf("missing extracted key %s: %+v", k, x)
		}
	}
	if len(jcExtractLiveExtras(map[string]interface{}{})) != 0 {
		t.Fatal("empty health should yield no extras")
	}
	// Old core payload (no new fields) still extracts governor/adaptive safely.
	if g, a := jcExtractGovAdaptive(map[string]interface{}{}); g != nil || a != nil {
		t.Fatal("unexpected gov/adaptive for empty health")
	}
}

func TestV170VersionsAndUISurface(t *testing.T) {
	if panelVersion != "2.1.1" {
		t.Fatalf("panelVersion = %q, want 2.1.1", panelVersion)
	}
	if coreTagDefault != "core-v0.6.1" {
		t.Fatalf("coreTagDefault = %q, want core-v0.6.1", coreTagDefault)
	}
	html, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	h := string(html)
	for _, want := range []string{
		`id="hdrVer">v2.1.1<`,
		`var panelVersion = "2.1.1"`,
		`id="jcTag" value="core-v0.6.1"`,
		`id="jcStripeLanes"`,
		`jcStripeLanes:"TCPMux Stripe (1..8 or Auto)"`,
		`function jcFmtBytes(n)`,
		`jcFmtBytes(trf.tx_bytes)`,
		`hh.replays_dropped`,
		`var st = r.ok ? ("101 ✓") : (r.error ? String(r.error)`,
		`var hostPort = String(r.ip || "") + (r.port ? (":" + r.port) : "")`,
	} {
		if !strings.Contains(h, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
	// Fallback profile JSON must stay in sync with core 0.6.1.
	if !strings.Contains(coreProfilesFallback, `"core": "0.6.1"`) {
		t.Fatal("coreProfilesFallback core version not 0.6.1")
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestV170CDNErrorDetails(t *testing.T) {
	if got := cdnErrText("tls", timeoutErr{}); got != "timeout" {
		t.Fatalf("timeout text = %q", got)
	}
	if got := cdnErrText("tls", errors.New("tls: handshake failure")); got != "TLS handshake failed" {
		t.Fatalf("tls error text = %q", got)
	}
	if got := cdnErrText("dial", errors.New("dial tcp 1.2.3.4:443: connect: connection refused")); got != "connection refused" {
		t.Fatalf("dial refused text = %q", got)
	}
	if got := cdnErrText("read", io.EOF); got != "connection closed before response" {
		t.Fatalf("read eof text = %q", got)
	}
	// cdnFinalizeError guarantees concise HTTP status or fallback reason.
	r := cdnScanResult{Code: 521, HTTPStatus: "HTTP/1.1 521 Origin Down"}
	cdnFinalizeError(&r)
	if r.Error != "HTTP 521" {
		t.Fatalf("code 521 error = %q, want HTTP 521", r.Error)
	}
	r = cdnScanResult{Code: 404, Error: "expected 101, got: HTTP/1.1 404 Not Found"}
	cdnFinalizeError(&r)
	if r.Error != "HTTP 404" {
		t.Fatalf("code 404 error = %q, want HTTP 404", r.Error)
	}
	r = cdnScanResult{}
	cdnFinalizeError(&r)
	if r.Error == "" || strings.HasSuffix(r.Error, ":") {
		t.Fatalf("empty result error = %q", r.Error)
	}
	r = cdnScanResult{Ok: true, Error: "stale"}
	cdnFinalizeError(&r)
	if r.Error != "" {
		t.Fatalf("ok result kept error %q", r.Error)
	}

	// Live probe to a TLS endpoint returning HTTP 521 must report HTTP 521.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(521)
	}))
	srv.StartTLS()
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	res := probeCDNEndToEnd("127.0.0.1", "cdn.example.com", port, "/jooony")
	if res.Ok {
		t.Fatal("probe unexpectedly OK against 521 server")
	}
	if res.Code != 521 || res.Error != "HTTP 521" {
		t.Fatalf("521 probe code=%d error=%q", res.Code, res.Error)
	}

	// Closed local port: concise non-empty error (never empty / trailing colon).
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	res = probeCDNEndToEnd("127.0.0.1", "cdn.example.com", closedPort, "/jooony")
	if res.Ok || strings.TrimSpace(res.Error) == "" || res.Error == "error" || strings.HasSuffix(res.Error, ":") {
		t.Fatalf("closed-port probe error = %q", res.Error)
	}
	_ = time.Now()
}

// v1.7.3 self-check: CDN probe sends browser-like headers so Cloudflare Bot
// Fight Mode / WAF does not reject the probe with HTTP 403.
func TestV173CDNProbeHeaders(t *testing.T) {
	var gotUA, gotConn, gotUpgrade string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotConn = r.Header.Get("Connection")
		gotUpgrade = r.Header.Get("Upgrade")
		w.WriteHeader(101)
		_, _ = w.Write([]byte("HTTP/1.1 101 Switching Protocols"))
	}))
	srv.StartTLS()
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	res := probeCDNEndToEnd("127.0.0.1", "cdn.example.com", port, "/jooony")
	if !res.Ok || res.Code != 101 {
		t.Fatalf("expected 101 ok, got code=%d ok=%v err=%q", res.Code, res.Ok, res.Error)
	}
	if !strings.Contains(gotUA, "Mozilla/5.0") {
		t.Fatalf("missing browser-like User-Agent: %q", gotUA)
	}
	if !strings.Contains(gotConn, "Upgrade") {
		t.Fatalf("missing Connection: Upgrade: %q", gotConn)
	}
	if gotUpgrade != "websocket" {
		t.Fatalf("missing Upgrade: websocket: %q", gotUpgrade)
	}
}

// v1.7.3 self-check: auto-pick returns Ok (101) results first, then by RTT,
// capped at 5.
func TestV173CDNAutoPickRanking(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(101)
		_, _ = w.Write([]byte("HTTP/1.1 101 Switching Protocols"))
	}))
	srv.StartTLS()
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	// 10.255.255.255 is unroutable on this box; the local 101 endpoint must win.
	results := runCDNScan([]string{"127.0.0.1", "10.255.255.255"}, "cdn.example.com", port, "/jooony")
	if len(results) == 0 {
		t.Fatal("runCDNScan returned no results")
	}
	if !results[0].Ok || results[0].IP != "127.0.0.1" {
		t.Fatalf("Ok (101) result not ranked first: %+v", results[0])
	}
	if len(results) > 5 {
		t.Fatalf("results not capped at 5: %d", len(results))
	}
}

// v1.7.3 self-check: UI carries actionable hints for the CDN HTTP error codes.
func TestV173CDNHintMapping(t *testing.T) {
	b, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	hints := map[int]string{
		403: "Bot Fight Mode/WAF کلودفلر را چک کنید",
		301: "ریدایرکت/Always Use HTTPS کلودفلر",
		521: "سرویس مبدأ down است (521)",
		525: "SSL کلودفلر را بررسی کنید (525)",
		526: "SSL کلودفلر را روی Full بگذارید",
	}
	for code, msg := range hints {
		if !strings.Contains(h, msg) {
			t.Fatalf("index.html missing hint for HTTP %d: %q", code, msg)
		}
	}
	if !strings.Contains(h, "function cdnHint(code)") {
		t.Fatal("index.html missing cdnHint function")
	}
}
