package main

// v1.7.0 self-check: Living jooony-core phase 1 — adaptive profile validation
// and default selection, backward compatibility for the four manual profiles
// and legacy aliases, Resource Governor / adaptive health parsing and UI.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestV160AdaptiveProfileValidationAndDefault(t *testing.T) {
	for _, p := range []string{"adaptive", "balanced", "ultra_speed", "gaming", "throughput", "low_latency", "fast", "extreme", "stealth"} {
		if !validCoreProfile(p) {
			t.Fatalf("validCoreProfile(%q) = false", p)
		}
	}
	if validCoreProfile("nope") {
		t.Fatal("invalid profile accepted")
	}
	if normalizeCoreProfile("") != "adaptive" {
		t.Fatalf("empty profile must normalize to adaptive, got %q", normalizeCoreProfile(""))
	}
	if coreProfileDefault != "adaptive" {
		t.Fatalf("coreProfileDefault = %q", coreProfileDefault)
	}
	if coreTagDefault != "core-v0.6.1" {
		t.Fatalf("coreTagDefault = %q", coreTagDefault)
	}
	withTmpSB(t)
	// A brand new tunnel without an explicit profile defaults to adaptive.
	m := jcMeta{ID: "n1", Name: "n1", Role: "entry", Mode: "direct", Transport: "tcp", TunnelPort: "8443", Ports: "2340"}
	cfg := buildJCConfig(m, 9100)
	if cfg.Profile != "adaptive" {
		t.Fatalf("new tunnel default profile = %q, want adaptive", cfg.Profile)
	}
	if cfg.StateDir != jcDir("n1") {
		t.Fatalf("state_dir = %q, want %q", cfg.StateDir, jcDir("n1"))
	}
	// Existing tunnels keep their manual profile (backward compatibility).
	m.Profile = "gaming"
	if c := buildJCConfig(m, 9100); c.Profile != "gaming" {
		t.Fatalf("existing profile changed to %q", c.Profile)
	}
	// Legacy aliases are normalized onto the 4 core-v0.6.1 profiles.
	m.Profile = "fast"
	if c := buildJCConfig(m, 9100); c.Profile != "gaming" {
		t.Fatalf("legacy alias not normalized to gaming: %q", c.Profile)
	}
	m.Profile = "throughput"
	if c := buildJCConfig(m, 9100); c.Profile != "ultra_speed" {
		t.Fatalf("legacy alias not normalized to ultra_speed: %q", c.Profile)
	}
	// Transports remain backward compatible as well.
	for _, tr := range []string{"tcp", "tls", "httpupgrade", "ws", "auto"} {
		m.Profile = "balanced"
		m.Transport = tr
		if c := buildJCConfig(m, 9100); c.Transport != tr {
			t.Fatalf("transport %q changed to %q", tr, c.Transport)
		}
	}
}

func TestV160FallbackProfilesIncludeAdaptive(t *testing.T) {
	var j struct {
		Core     string `json:"core"`
		Profiles []struct {
			Name    string `json:"name"`
			LabelFA string `json:"label_fa"`
			LabelEN string `json:"label_en"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(coreProfilesFallback), &j); err != nil {
		t.Fatal(err)
	}
	if j.Core != "0.6.1" {
		t.Fatalf("fallback core = %q, want 0.6.1", j.Core)
	}
	if len(j.Profiles) != 4 {
		t.Fatalf("fallback profiles = %d, want 4", len(j.Profiles))
	}
	names := []string{}
	for _, p := range j.Profiles {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "adaptive,balanced,ultra_speed,gaming" {
		t.Fatalf("profiles = %v", names)
	}
	first := j.Profiles[0]
	if first.Name != "adaptive" || first.LabelFA != "هوشمند (تطبیقی)" || first.LabelEN == "" {
		t.Fatalf("adaptive profile metadata wrong: %+v", first)
	}
	got := coreProfiles()
	if got["source"] != "fallback" {
		t.Fatalf("source = %v", got["source"])
	}
	if arr, _ := got["profiles"].([]interface{}); len(arr) != 4 {
		t.Fatalf("coreProfiles len = %d", len(arr))
	}
}

func TestV160HealthParsingGovAdaptive(t *testing.T) {
	hj := map[string]interface{}{
		"active_transport": "tcp",
		"sessions":         float64(2),
		"governor": map[string]interface{}{
			"cpu_cores": float64(1), "ram_free_mb": float64(350), "disk_free_mb": float64(8000),
			"mem_cap_bytes": float64(15 * 1024 * 1024), "mem_used_bytes": float64(2048), "tier": "mid",
		},
		"adaptive": map[string]interface{}{
			"chosen": "tcp:gaming", "cooldowns": float64(1), "entries": float64(4),
			"cap_bytes": float64(15 * 1024 * 1024), "used_bytes": float64(2048),
		},
	}
	gov, ad := jcExtractGovAdaptive(hj)
	if gov == nil || ad == nil {
		t.Fatal("governor/adaptive not extracted from health JSON")
	}
	if gov["tier"] != "mid" || gov["mem_cap_bytes"].(float64) > 15*1024*1024 {
		t.Fatalf("governor parsed wrong: %+v", gov)
	}
	if ad["chosen"] != "tcp:gaming" || ad["cooldowns"].(float64) != 1 {
		t.Fatalf("adaptive parsed wrong: %+v", ad)
	}
	// Older core health payloads (no governor/adaptive) must parse cleanly.
	g2, a2 := jcExtractGovAdaptive(map[string]interface{}{"ok": true, "sessions": float64(1)})
	if g2 != nil || a2 != nil {
		t.Fatal("legacy health payload must yield nil governor/adaptive")
	}
}

func TestV160UIAndCoreSurface(t *testing.T) {
	htmlB, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlB)
	for _, want := range []string{
		`id="jcAdaptNote"`, `jcDescAdaptive`, "هوشمند (تطبیقی)",
		`jcRenderProfiles("adaptive")`, `jcRenderProfiles(jcVal("jcProfile") || "adaptive")`,
		"jcGovTier", "jcGovMem", "adaptive: ", "mem_cap_bytes", "mem_used_bytes",
		`id="jcTag" value="core-v0.6.1"`, `var panelVersion = "2.1.2"`, `id="hdrVer">v2.1.2<`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
	src, err := os.ReadFile("core.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`coreTagDefault  = "core-v0.6.1"`,
		`coreProfileDefault = "adaptive"`,
		`case "adaptive", "balanced", "ultra_speed", "gaming":`,
		`"name":"adaptive","label_en":"Adaptive","label_fa":"هوشمند (تطبیقی)"`,
		`func jcExtractGovAdaptive(`,
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("core.go missing %q", want)
		}
	}
	govSrc, err := os.ReadFile("../core/src/governor.rs")
	if err != nil {
		t.Skip("core sources not available")
	}
	for _, want := range []string{"statvfs", "MemAvailable", "available_parallelism", "15 * 1024 * 1024", "mem_cap_bytes", "ram_free_mb", "disk_free_mb", "tier", "SAFE_DISK_MARGIN_MB", "adaptive-state.json"} {
		if !strings.Contains(string(govSrc), want) {
			t.Fatalf("governor.rs missing %q", want)
		}
	}
	adSrc, err := os.ReadFile("../core/src/adaptive.rs")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cooldown_until", "DeadDrop", "HandshakeFail", "fn persist", "fn choose"} {
		if !strings.Contains(string(adSrc), want) {
			t.Fatalf("adaptive.rs missing %q", want)
		}
	}
	secSrc, _ := os.ReadFile("../core/src/secure.rs")
	for _, want := range []string{"pw.shutdown().await", "KIND_REKEY_INIT", "ReplayWindow", "replays_dropped", "peer_death_propagates_eof_to_wrapped_stream"} {
		if !strings.Contains(string(secSrc), want) {
			t.Fatalf("secure.rs missing %q", want)
		}
	}
	pxSrc, _ := os.ReadFile("../core/src/proxy.rs")
	for _, want := range []string{"classify_dial_err", "pick_route", "build_routes", "governor::MEM_CAP_MAX_BYTES", "dial_session_closes_promptly_when_exit_dies"} {
		if !strings.Contains(string(pxSrc), want) {
			t.Fatalf("proxy.rs missing %q", want)
		}
	}
}
