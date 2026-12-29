package main

// v1.5.1 self-check: run with `go test -count=1 ./...` in panel/.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Legacy transports/profiles (ws, fast) stay valid on the backend and still
// build a valid core config, even though the UI no longer offers them.
func TestV151FastWSBackwardCompat(t *testing.T) {
	withTmpSB(t)
	cases := []struct {
		transport, profile string
		wantProfile        string
		chainLen           int
	}{
		{"ws", "fast", "gaming", 0},
		{"tcp", "fast", "gaming", 0},
		{"tls", "stealth", "balanced", 0},
		{"httpupgrade", "balanced", "balanced", 0},
		{"auto", "extreme", "ultra_speed", 4},
	}
	for _, tc := range cases {
		m := jcMeta{ID: "jct1", Name: "t", Role: "entry", Mode: "direct", Transport: tc.transport,
			Profile: tc.profile, TunnelPort: "8443", Ports: "443", Sni: "www.microsoft.com",
			WsPath: "/jooony", PeerIP: "203.0.113.7", Key: "k", PeerKey: "p", Psk: "s"}
		for _, mode := range []string{"direct", "reverse"} {
			m.Mode = mode
			cfg := buildJCConfig(m, 9123)
			if cfg.Transport != tc.transport || cfg.Profile != tc.wantProfile {
				t.Fatalf("%s/%s: transport/profile not preserved: %+v", tc.transport, tc.profile, cfg)
			}
			if len(cfg.Chain) != tc.chainLen {
				t.Fatalf("%s/%s: chain len=%d want %d", tc.transport, tc.profile, len(cfg.Chain), tc.chainLen)
			}
			if tc.transport == "ws" && cfg.WsPath != "/jooony" {
				t.Fatalf("ws path lost: %+v", cfg)
			}
		}
	}
	src, err := os.ReadFile("core.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"tls", "ws", "httpupgrade_tls", "quic":`,
		`case "adaptive", "balanced", "ultra_speed", "gaming":`,
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("backend backward-compat whitelist missing: %s", want)
		}
	}
}

// Editing a tunnel must exclude its own ports from conflict checks and from
// random-port exclusions, while still conflicting with other tunnels.
func TestV151EditExcludesOwnPorts(t *testing.T) {
	withTmpSB(t)
	A := jcMeta{ID: "jca", Name: "a", Role: "entry", Mode: "direct", Transport: "tcp",
		Profile: "balanced", TunnelPort: "21001", Ports: "2000-2002", HealthPort: 25001}
	B := jcMeta{ID: "jcb", Name: "b", Role: "entry", Mode: "direct", Transport: "tcp",
		Profile: "balanced", TunnelPort: "21002", Ports: "3000", HealthPort: 25002}
	if err := saveJCMeta(A); err != nil {
		t.Fatal(err)
	}
	if err := saveJCMeta(B); err != nil {
		t.Fatal(err)
	}
	if err := jcCheckConflicts("jca", 21001, "2000-2002"); err != nil {
		t.Fatalf("edit of own ports must be allowed: %v", err)
	}
	if err := jcCheckConflicts("jca", 21002, "3000"); err == nil {
		t.Fatal("collision with another jc tunnel must fail")
	}
	if err := jcCheckConflicts("", 21001, "2000-2002"); err == nil {
		t.Fatal("create colliding with existing jc tunnel must fail")
	}
	blocked := randomBlockedPorts(nil)
	for _, p := range []int{21001, 21002, 2000, 2002, 3000, 25001} {
		if !blocked[p] {
			t.Fatalf("port %d not blocked for random picker", p)
		}
	}
}

// «هسته جونی» tab UI contracts for v1.5.1 (kept green through v1.5.4).
func TestV151CoreTabUIPolish(t *testing.T) {
	b, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	if panelVersion != "2.1.2" {
		t.Fatalf("panelVersion = %q, want 2.1.2", panelVersion)
	}
	if !strings.Contains(html, `var panelVersion = "2.1.2"`) || !strings.Contains(html, `id="hdrVer">v2.1.2<`) {
		t.Fatal("UI version not bumped to 1.9.0")
	}
	if !strings.Contains(html, `id="jcTag" value="core-v0.6.1"`) {
		t.Fatal("default core tag not core-v0.6.1")
	}
	// Transport dropdown: no ws option offered; httpupgrade labelled for CDN.
	trBlock := regexp.MustCompile(`(?s)<select id="jcTransport".*?</select>`).FindString(html)
	if trBlock == "" {
		t.Fatal("jcTransport select missing")
	}
	for _, v := range []string{`value="auto"`, `value="tcp"`, `value="httpupgrade"`, `value="kcp"`} {
		if !strings.Contains(trBlock, v) {
			t.Fatalf("transport option %s missing", v)
		}
	}
	if strings.Contains(trBlock, `value="quic"`) {
		t.Fatalf("quic transport must not be offered in UI: %s", trBlock)
	}
	if strings.Contains(trBlock, `value="tls"`) || strings.Contains(trBlock, `<option>tls</option>`) {
		t.Fatalf("tls transport must not be offered in UI: %s", trBlock)
	}
	if strings.Contains(trBlock, `value="ws"`) || strings.Contains(trBlock, `<option>ws</option>`) {
		t.Fatalf("ws transport must not be offered in UI: %s", trBlock)
	}
	if !strings.Contains(trBlock, "Cloudflare/CDN") {
		t.Fatal("httpupgrade label must mention Cloudflare/CDN")
	}
	// Profile dropdown offers the 4 manual profiles + adaptive; legacy fast/extreme
	// stay selectable on edit (no longer filtered out of the list).
	if strings.Contains(html, `p.name !== "fast"`) {
		t.Fatal("UI must not hide legacy profiles unconditionally")
	}
	for _, want := range []string{"gaming", "throughput", "ضد-DPI سنگین", "پهنای باند بالا / دانلود", "قدیمی"} {
		if !strings.Contains(html, want) {
			t.Fatalf("profile UI missing %q", want)
		}
	}
	// Profile note: padding/jitter/fragmentation/chaff/CPU/RAM + built-in mux.
	for _, want := range []string{"jcProfileNote", "Padding", "Chaff", "Fragmentation", "CPU/RAM", "tcpmux/wsmux"} {
		if !strings.Contains(html, want) {
			t.Fatalf("profile note missing %q", want)
		}
	}
	// New controls and endpoints.
	for _, want := range []string{
		"jcRandomPort(", "jcEdit(", "jcPing(", "jcCancelEdit(", "jcOnTransportChange(",
		`/api/core/tunnels/update`, `/api/core/tunnels/ping`, `jcSniField`, `jcWsField`,
		`jcRegenKeys`, `id="jcEditBar"`, `jcRandom`, "🎲",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("UI missing %q", want)
		}
	}
	// Per-transport default fill/hide logic.
	if !strings.Contains(html, `tr === "httpupgrade" || tr === "ws" || tr === "auto"`) {
		t.Fatal("transport field visibility logic missing")
	}
}
