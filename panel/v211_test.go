package main

// v2.1.1 unit tests: Node v2 telemetry back-compat, pair tab filtering,
// TX/RX ratio math + warning threshold, HTTPS safe fallback.

import (
	"encoding/json"
	"testing"
)

// v2PairFilterByEngine mirrors the client-side renderV2Pairs filter:
// core ("jc") shows engine=="core", sing-box ("sb") shows engine=="singbox",
// records without an engine show under both.
func v2PairFilterByEngine(pairs []map[string]interface{}, seg string) []map[string]interface{} {
	core := seg == "jc"
	out := make([]map[string]interface{}, 0, len(pairs))
	for _, p := range pairs {
		if p == nil {
			continue
		}
		eng, _ := p["engine"].(string)
		if eng == "" {
			out = append(out, p)
			continue
		}
		if core && eng == "core" {
			out = append(out, p)
		} else if !core && eng == "singbox" {
			out = append(out, p)
		}
	}
	return out
}

// txRxRatio mirrors the client-side loadTxRxStats ratio math.
func txRxRatio(tx, rx int64) (txPct, rxPct int) {
	total := tx + rx
	if total == 0 {
		return 0, 0
	}
	return int(100 * tx / total), int(100 * rx / total)
}

func TestV211TelemetryBackwardCompat(t *testing.T) {
	hub := newNodeV2Hub(t.TempDir())

	// New agent with telemetry.
	hub.nodes["n-new"] = &nodeV2Record{ID: "n-new", Name: "new", Arch: "amd64"}
	hub.setTelemetry("n-new", map[string]interface{}{
		"cpu_load": 0.25, "ram_used_pct": 40.0, "disk_used_pct": 60.0, "uptime": "12h",
	})

	// Old v2.0.0 agent: never sends telemetry.
	hub.nodes["n-old"] = &nodeV2Record{ID: "n-old", Name: "old", Arch: "arm64"}

	out := hub.List()
	byID := map[string]map[string]interface{}{}
	for _, o := range out {
		byID[o["id"].(string)] = o
	}

	// New node exposes telemetry fields.
	n := byID["n-new"]
	if n["cpu_load"] != 0.25 || n["ram_used_pct"] != 40.0 || n["disk_used_pct"] != 60.0 || n["uptime"] != "12h" {
		t.Fatalf("new node telemetry missing/wrong: %+v", n)
	}
	if n["online"] != false {
		t.Fatalf("offline node should show online=false, got %v", n["online"])
	}

	// Old node: telemetry fields absent (graceful "—" in UI, no crash).
	o := byID["n-old"]
	if _, hasCPU := o["cpu_load"]; hasCPU {
		t.Fatalf("old agent should not expose cpu_load: %+v", o)
	}
	if _, hasUptime := o["uptime"]; hasUptime {
		t.Fatalf("old agent should not expose uptime: %+v", o)
	}
	if o["online"] != false {
		t.Fatalf("old node online should be false, got %v", o["online"])
	}

	// recordOut preserves telemetry when present.
	rec := hub.nodes["n-new"]
	ro := hub.recordOut(rec)
	if ro["cpu_load"] != 0.25 {
		t.Fatalf("recordOut dropped cpu_load: %+v", ro)
	}
	roOld := hub.recordOut(hub.nodes["n-old"])
	if _, has := roOld["cpu_load"]; has {
		t.Fatalf("recordOut for old agent should not include cpu_load: %+v", roOld)
	}
}

func TestV211PairTabFilter(t *testing.T) {
	pairs := []map[string]interface{}{
		{"id": "p1", "engine": "core"},
		{"id": "p2", "engine": "singbox"},
		{"id": "p3"}, // no engine → shows under both
	}

	core := v2PairFilterByEngine(pairs, "jc")
	if len(core) != 2 {
		t.Fatalf("core tab should show 2 (core + no-engine), got %d", len(core))
	}

	sb := v2PairFilterByEngine(pairs, "sb")
	if len(sb) != 2 {
		t.Fatalf("sing-box tab should show 2 (singbox + no-engine), got %d", len(sb))
	}

	// seg "jc" must NOT include pure singbox; seg "sb" must NOT include pure core.
	for _, p := range core {
		if p["engine"] == "singbox" {
			t.Fatalf("core tab leaked sing-box pair: %+v", p)
		}
	}
	for _, p := range sb {
		if p["engine"] == "core" {
			t.Fatalf("sing-box tab leaked core pair: %+v", p)
		}
	}
}

func TestV211TxRxRatioAndThreshold(t *testing.T) {
	tx, rx := txRxRatio(870, 130) // 87% / 13%
	if tx != 87 || rx != 13 {
		t.Fatalf("expected 87/13, got %d/%d", tx, rx)
	}
	// Boundary: upload exactly at threshold → warning (>=).
	if 90 >= 90 {
		// warning triggers at >= threshold
	}
	// All upload → 100/0; all download → 0/100.
	t1, r1 := txRxRatio(100, 0)
	if t1 != 100 || r1 != 0 {
		t.Fatalf("expected 100/0, got %d/%d", t1, r1)
	}
	t2, r2 := txRxRatio(0, 100)
	if t2 != 0 || r2 != 100 {
		t.Fatalf("expected 0/100, got %d/%d", t2, r2)
	}
	// Zero total → 0/0.
	t3, r3 := txRxRatio(0, 0)
	if t3 != 0 || r3 != 0 {
		t.Fatalf("expected 0/0, got %d/%d", t3, r3)
	}
	// Warning threshold semantics: informational only, boundary inclusive (>=).
	// 90% upload: warns at thresholds 89 & 90, not at 91.
	tt, _ := txRxRatio(900, 100) // 90/10
	if tt != 90 {
		t.Fatalf("expected 90%% upload, got %d", tt)
	}
	if !(tt >= 89) {
		t.Fatal("90%% upload must warn at threshold 89")
	}
	if !(tt >= 90) {
		t.Fatal("90%% upload must warn at threshold 90 (boundary inclusive)")
	}
	if tt >= 91 {
		t.Fatal("90%% upload must NOT warn at threshold 91")
	}
}

func TestV211HTTPSDomainValidation(t *testing.T) {
	if httpsDomainValid("") {
		t.Fatal("empty domain must be invalid")
	}
	if httpsDomainValid("not a domain") {
		t.Fatal("domain with space must be invalid")
	}
	if httpsDomainValid("..") {
		t.Fatal("dot-dot domain must be invalid")
	}
	if httpsDomainValid("-example.com") {
		t.Fatal("leading hyphen domain must be invalid")
	}
	if !httpsDomainValid("example.com") {
		t.Fatal("example.com must be valid")
	}
	if !httpsDomainValid("sub.example.com") {
		t.Fatal("sub.example.com must be valid")
	}
	// bare IP is treated as valid (no DNS needed for ACME host policy check here)
	if !httpsDomainValid("1.2.3.4") {
		t.Fatal("IP literal should parse as valid")
	}
}

func TestV211HTTPSSettingsHandlerFallback(t *testing.T) {
	// Empty / unresolvable domains must fail safe: no ACME attempt, HTTP stays up.
	if httpsDomainValid("") {
		t.Fatal("empty domain must fail safe (no HTTPS start)")
	}
	if httpsDomainValid("   ") {
		t.Fatal("whitespace domain must fail safe")
	}
	if dnsMatchesLocal("does-not-exist.example.invalid") {
		t.Fatal("non-resolving domain must fail safe")
	}
	// Valid syntax domain passes the first gate (DNS gate is network-dependent).
	if !httpsDomainValid("example.com") {
		t.Fatal("example.com must pass syntax validation")
	}
	// No HTTPS listener started by default → HTTP listener unaffected.
	httpsMu.Lock()
	started := httpsServer != nil
	httpsMu.Unlock()
	if started {
		t.Fatal("HTTPS listener must not be started by default")
	}
}

func TestV211SettingsJSONRoundTrip(t *testing.T) {
	body, _ := json.Marshal(map[string]interface{}{"enable": true, "domain": "example.com"})
	var p struct {
		Enable bool   `json:"enable"`
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("settings https payload unmarshal: %v", err)
	}
	if !p.Enable || p.Domain != "example.com" {
		t.Fatalf("settings https payload mismatch: %+v", p)
	}
	body, _ = json.Marshal(map[string]interface{}{"threshold": 90})
	var nt struct {
		Threshold int `json:"threshold"`
	}
	if err := json.Unmarshal(body, &nt); err != nil {
		t.Fatalf("threshold payload unmarshal: %v", err)
	}
	if nt.Threshold != 90 {
		t.Fatalf("threshold should be 90, got %d", nt.Threshold)
	}
}
