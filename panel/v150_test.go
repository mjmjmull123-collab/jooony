package main

// v1.5.1 self-check: run with `go test -count=1 ./...` in panel/.
// Covers: deleting offline/unreachable nodes + stale paired-tunnel unlinking,
// jooony-core config JSON matching core/src/config.rs, jc-tun-* service
// isolation and the «هسته جونی» tab UI contracts.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func writeTestServers(t *testing.T, tmp string, nodes []map[string]interface{}) {
	t.Helper()
	b, _ := json.MarshalIndent(map[string]interface{}{"nodes": nodes}, "", "  ")
	if err := os.MkdirAll(tmp+"/panel", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp+"/panel/servers.json", b, 0600); err != nil {
		t.Fatal(err)
	}
}

func readTestServers(tmp string) []map[string]interface{} {
	res := readServers()
	return res["nodes"].([]map[string]interface{})
}

// Deleting an offline/pending node must always succeed quickly, never contact
// the node, and unlink only the stale paired-tunnel references pointing at it.
func TestV150DeleteOfflineNodeSucceedsAndUnlinksStaleTunnels(t *testing.T) {
	tmp := withTmpSB(t)
	writeTestServers(t, tmp, []map[string]interface{}{
		{"id": "self", "name": "mother", "ip": "37.202.234.186", "port": "7788", "role": "iran", "is_self": true},
		// Clod: powered off / unreachable / stale token, stuck in pending state.
		{"id": "clod", "name": "Clod", "ip": "10.255.255.1", "port": "7788", "role": "foreign", "token": "stale", "pending": true, "online": false},
		{"id": "other", "name": "Other", "ip": "89.213.119.35", "port": "7788", "role": "foreign", "pending": false},
	})
	paired := tunnelMeta{ID: "tunclod", Name: "to-clod", Mode: "anytls", Role: "iran", Unit: tunUnit("tunclod"),
		RemoteNodeID: "clod", RemoteNodeIP: "10.255.255.1", RemoteTunnelID: "rem1", Created: "2026-01-01T00:00:00Z"}
	keep := tunnelMeta{ID: "tunother", Name: "to-other", Mode: "anytls", Role: "iran", Unit: tunUnit("tunother"),
		RemoteNodeID: "other", RemoteNodeIP: "89.213.119.35", RemoteTunnelID: "rem2", Created: "2026-01-02T00:00:00Z"}
	plain := tunnelMeta{ID: "tunplain", Name: "plain", Mode: "reality", Role: "foreign", Unit: tunUnit("tunplain"), Created: "2026-01-03T00:00:00Z"}
	for _, m := range []tunnelMeta{paired, keep, plain} {
		if err := saveTunnelMeta(m); err != nil {
			t.Fatal(err)
		}
		// Config + unit of every tunnel must survive a node delete untouched.
		if err := os.WriteFile(filepath.Join(tunnelDir(m.ID), "config.json"), []byte(`{"x":1}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(tmp, "units"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, m := range []tunnelMeta{paired, keep, plain} {
		if err := os.WriteFile(filepath.Join(tmp, "units", m.Unit), []byte("unit"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	unlinked, err := deleteServerNode("clod")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("deleteServerNode(clod): %v", err)
	}
	if elapsed > 750*time.Millisecond {
		t.Fatalf("delete blocked for %v — it must not do remote HTTP validation", elapsed)
	}
	if len(unlinked) != 1 || unlinked[0] != "tunclod" {
		t.Fatalf("unlinked = %v, want [tunclod]", unlinked)
	}
	nodes := readTestServers(tmp)
	for _, n := range nodes {
		if nodeID(n) == "clod" {
			t.Fatal("clod still present in servers.json")
		}
	}
	if len(nodes) != 2 {
		t.Fatalf("nodes left = %d, want 2", len(nodes))
	}
	// Paired tunnel unlinked, config + unit intact (service untouched).
	m1, err := readTunnelMeta("tunclod")
	if err != nil {
		t.Fatal(err)
	}
	if m1.RemoteNodeID != "" || m1.RemoteTunnelID != "" || m1.RemoteNodeIP != "" {
		t.Fatalf("stale remote refs remained: %+v", m1)
	}
	for _, id := range []string{"tunclod", "tunother", "tunplain"} {
		if _, err := os.Stat(filepath.Join(tunnelDir(id), "config.json")); err != nil {
			t.Fatalf("config of %s removed: %v", id, err)
		}
		if _, err := os.Stat(filepath.Join(tmp, "units", tunUnit(id))); err != nil {
			t.Fatalf("unit of %s removed: %v", id, err)
		}
	}
	// Unrelated tunnel keeps its pairing.
	m2, _ := readTunnelMeta("tunother")
	if m2.RemoteNodeID != "other" || m2.RemoteTunnelID != "rem2" {
		t.Fatalf("unrelated tunnel pairing changed: %+v", m2)
	}
	// Idempotent second delete still succeeds.
	if _, err := deleteServerNode("clod"); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

// HTTP DELETE /api/servers/{id} returns unlinked_tunnels and never 4xx/5xx for
// an offline pending node.
func TestV150DeleteNodeHTTPHandler(t *testing.T) {
	tmp := withTmpSB(t)
	writeTestServers(t, tmp, []map[string]interface{}{
		{"id": "clod", "name": "Clod", "ip": "10.255.255.1", "port": "7788", "role": "foreign", "pending": true},
	})
	_ = saveTunnelMeta(tunnelMeta{ID: "paired1", Name: "p1", Mode: "anytls", Role: "iran",
		RemoteNodeID: "clod", RemoteNodeIP: "10.255.255.1", RemoteTunnelID: "r1"})
	sessMu.Lock()
	sessions["v150test"] = time.Now().Add(time.Hour)
	sessMu.Unlock()
	req := httptest.NewRequest(http.MethodDelete, "/api/servers/clod", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "v150test"})
	rec := httptest.NewRecorder()
	apiServersDeleteRouteHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var j struct {
		OK              bool     `json:"ok"`
		ID              string   `json:"id"`
		UnlinkedTunnels []string `json:"unlinked_tunnels"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
		t.Fatal(err)
	}
	if !j.OK || j.ID != "clod" || len(j.UnlinkedTunnels) != 1 || j.UnlinkedTunnels[0] != "paired1" {
		t.Fatalf("unexpected response: %s", rec.Body.String())
	}
	if len(readTestServers(tmp)) != 0 {
		t.Fatal("node not deleted")
	}
	// Deleting an already-gone node is still ok (no failure loop for the UI).
	req2 := httptest.NewRequest(http.MethodDelete, "/api/servers/clod", nil)
	req2.AddCookie(&http.Cookie{Name: "session", Value: "v150test"})
	rec2 := httptest.NewRecorder()
	apiServersDeleteRouteHandler(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("idempotent delete status=%d", rec2.Code)
	}
}

func rustConfigJSONTags(t *testing.T) map[string]bool {
	t.Helper()
	b, err := os.ReadFile("../core/src/config.rs")
	if err != nil {
		t.Skip("core/src/config.rs not present")
	}
	src := string(b)
	i := strings.Index(src, "pub struct Config {")
	if i < 0 {
		t.Fatal("Config struct not found in core/src/config.rs")
	}
	end := strings.Index(src[i:], "\n}")
	block := src[i : i+end]
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*pub\s+([a-z_][a-z0-9_]*)\s*:`).FindAllStringSubmatch(block, -1) {
		out[m[1]] = true
	}
	return out
}

func configKeys(m map[string]interface{}) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

// buildJCConfig must emit exactly the core/src/config.rs schema for both
// directions, all transports, all 4 profiles, IPv6 peers and multi-port lists.
func TestV150CoreConfigSchemaMatchesRust(t *testing.T) {
	rustTags := rustConfigJSONTags(t)
	if len(rustTags) < 15 {
		t.Fatalf("parsed too few rust config tags: %v", rustTags)
	}
	requiredRust := []string{"role", "mode", "transport", "profile", "listen", "peer", "key",
		"peer_key", "psk", "fwd_ports", "fwd_listen", "sni", "ws_path", "alpn", "health_listen"}
	for _, k := range requiredRust {
		if !rustTags[k] {
			t.Fatalf("rust schema missing %s", k)
		}
	}
	ports, err := normPorts("2083, 2000-2002, 2083")
	if err != nil {
		t.Fatal(err)
	}
	transports := []string{"tcp", "tls", "httpupgrade", "ws", "auto"}
	profiles := []string{"adaptive", "balanced", "ultra_speed", "gaming"}
	for _, role := range []string{"entry", "exit"} {
		for _, mode := range []string{"direct", "reverse"} {
			for _, tr := range transports {
				for _, prof := range profiles {
					for _, ip := range []string{"2001:db8::1", "89.213.119.35"} {
						m := jcMeta{
							ID: "c1", Name: "c1", Role: role, Mode: mode, Transport: tr, Profile: prof,
							TunnelPort: "8443", Ports: ports, PeerIP: ip, Sni: "", WsPath: "",
							Key: "privkey", PeerKey: "pubkey", Psk: "pskval",
						}
						cfg := buildJCConfig(m, 9123)
						b, _ := json.Marshal(cfg)
						var raw map[string]interface{}
						if err := json.Unmarshal(b, &raw); err != nil {
							t.Fatal(err)
						}
						keys := configKeys(raw)
						for k := range keys {
							if !rustTags[k] {
								t.Fatalf("%s/%s/%s/%s: emitted key %q is not in core/src/config.rs", role, mode, tr, prof, k)
							}
						}
						for _, k := range requiredRust {
							if !keys[k] {
								t.Fatalf("%s/%s/%s/%s: missing key %q", role, mode, tr, prof, k)
							}
						}
						if raw["role"] != role || raw["mode"] != mode || raw["transport"] != tr || raw["profile"] != prof {
							t.Fatalf("bad identity fields: %v", raw)
						}
						// emitted spec must be parseable by core's own rules: space/comma separated tokens, 4 ports, <=64
						toks := strings.FieldsFunc(ports, func(r rune) bool { return r == ' ' || r == ',' })
						if len(toks) != 4 || len(toks) > 64 || !strings.Contains(ports, "2083") || !strings.Contains(ports, "2000") {
							t.Fatalf("normalized fwd_ports unparsable/unexpected: %q", ports)
						}
						// fwd_ports are bound on entry (Iran) in BOTH modes; exit never binds them
						if role == "entry" {
							if raw["fwd_ports"] != ports {
								t.Fatalf("entry fwd_ports=%v want %q (%s/%s)", raw["fwd_ports"], ports, role, mode)
							}
						} else if raw["fwd_ports"] != "" {
							t.Fatalf("exit should not emit fwd_ports: %v (%s/%s)", raw["fwd_ports"], role, mode)
						}
						if raw["sni"] != "www.microsoft.com" || raw["ws_path"] != "/jooony" || raw["alpn"] != "http/1.1" || raw["fwd_listen"] != "0.0.0.0" {
							t.Fatalf("defaults mismatch: %v", raw)
						}
						if raw["health_listen"] != "127.0.0.1:9123" {
							t.Fatalf("health_listen=%v", raw["health_listen"])
						}
						dialer := jcDialer(role, mode)
						if dialer {
							if raw["listen"] != "" {
								t.Fatalf("dialer must have peer and empty listen: %v", raw)
							}
							wantPeer := "[" + ip + "]:8443"
							if !strings.Contains(ip, ":") {
								wantPeer = ip + ":8443"
							}
							if raw["peer"] != wantPeer {
								t.Fatalf("peer=%v want %s", raw["peer"], wantPeer)
							}
						} else {
							if raw["peer"] != "" || raw["listen"] != "0.0.0.0:8443" {
								t.Fatalf("listener must bind 0.0.0.0:port with empty peer: %v", raw)
							}
						}
						chain, _ := raw["chain"].([]interface{})
						if tr == "auto" {
							if len(chain) != 4 || chain[0] != "tcp" || chain[3] != "ws" {
								t.Fatalf("auto chain=%v", chain)
							}
						} else if len(chain) != 0 {
							t.Fatalf("%s should not emit chain: %v", tr, chain)
						}
					}
				}
			}
		}
	}
}

// jc-tun-* units are isolated from sb-tun-*: separate prefix, dir, regexes.
func TestV150CoreServiceIsolation(t *testing.T) {
	tmp := withTmpSB(t)
	for _, bad := range []string{"jc-tun-.service", "jc-tun-A.service", "jc-tun-a.service.bak", "sb-tun-x.service", "../jc-tun-a.service"} {
		if jcUnitRe.MatchString(bad) {
			t.Fatalf("jcUnitRe accepted %q", bad)
		}
	}
	if !jcUnitRe.MatchString("jc-tun-core1.service") || jcUnitName("core1") != "jc-tun-core1.service" {
		t.Fatal("jcUnitRe rejected jc-tun-core1.service")
	}
	if !serviceUnitAllowed("jc-tun-core1.service") || !serviceUnitAllowed("sb-tun-core1.service") || !serviceUnitAllowed("sb-tunnel.service") {
		t.Fatal("serviceUnitAllowed should allow both families")
	}
	if strings.HasPrefix(jcUnitName("x"), "sb-tun-") || strings.HasPrefix(tunUnit("x"), "jc-tun-") {
		t.Fatal("unit prefixes collide")
	}
	if jcRoot() != tmp+"/core-tunnels" || tunnelDir("x") == jcDir("x") {
		t.Fatalf("jc dir %s not isolated under sbDir()", jcDir("x"))
	}
	// removeJCLocal must not touch same-id sb-tun-* unit or tunnel dir.
	if err := os.MkdirAll(filepath.Join(tmp, "units"), 0700); err != nil {
		t.Fatal(err)
	}
	sbUnit := filepath.Join(tmp, "units", tunUnit("core1"))
	if err := os.WriteFile(sbUnit, []byte("sb"), 0644); err != nil {
		t.Fatal(err)
	}
	sbCfgDir := tunnelDir("core1")
	if err := os.MkdirAll(sbCfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbCfgDir, "config.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	junit := filepath.Join(tmp, "units", jcUnitName("core1"))
	if err := os.WriteFile(junit, []byte("jc"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(jcDir("core1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jcDir("core1"), "config.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeJCLocal("core1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(junit); !os.IsNotExist(err) {
		t.Fatal("jc unit not removed")
	}
	if _, err := os.Stat(jcDir("core1")); !os.IsNotExist(err) {
		t.Fatal("jc dir not removed")
	}
	if _, err := os.Stat(sbUnit); err != nil {
		t.Fatalf("sb-tun unit touched by jc cleanup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sbCfgDir, "config.json")); err != nil {
		t.Fatalf("sb tunnel dir touched by jc cleanup: %v", err)
	}
	if err := removeJCLocal("../bad"); err == nil {
		t.Fatal("removeJCLocal accepted traversal id")
	}
	// jc unit body references jc-tun prefix and never sb-tun.
	body := jcUnitBody(jcMeta{Role: "entry", Mode: "direct", Transport: "tcp", Profile: "balanced"}, "core1")
	if strings.Contains(body, "sb-tun") || !strings.Contains(body, "jc-tun-core1.service") || !strings.Contains(body, " run -c ") {
		t.Fatalf("bad unit body:\n%s", body)
	}
}

func TestV150CoreProfilesFallbackAndRecs(t *testing.T) {
	var j struct {
		Core     string `json:"core"`
		Profiles []struct {
			Name        string `json:"name"`
			LabelFA     string `json:"label_fa"`
			LabelEN     string `json:"label_en"`
			Sessions    int    `json:"sessions"`
			FrameSize   int    `json:"frame_size"`
			Recommended struct {
				Iran struct {
					VCPU  int `json:"vcpu"`
					RAMMB int `json:"ram_mb"`
				} `json:"iran"`
				Exit struct {
					VCPU  int `json:"vcpu"`
					RAMMB int `json:"ram_mb"`
				} `json:"exit"`
			} `json:"recommended"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(coreProfilesFallback), &j); err != nil {
		t.Fatalf("fallback JSON invalid: %v", err)
	}
	want := map[string]string{"adaptive": "هوشمند (تطبیقی)", "balanced": "عادی", "ultra_speed": "اولترا اسپید", "gaming": "گیمینگ / پینگ پایین"}
	if len(j.Profiles) != 4 {
		t.Fatalf("fallback profiles = %d", len(j.Profiles))
	}
	for _, p := range j.Profiles {
		if want[p.Name] == "" || p.LabelFA != want[p.Name] {
			t.Fatalf("profile %s label_fa=%q want %q", p.Name, p.LabelFA, want[p.Name])
		}
		if p.LabelEN == "" || p.Recommended.Iran.VCPU < 1 || p.Recommended.Iran.RAMMB < 512 || p.Recommended.Exit.VCPU < 1 || p.Recommended.Exit.RAMMB < 512 {
			t.Fatalf("profile %s missing recommendations: %+v", p.Name, p)
		}
	}
	if j.Profiles[2].Name != "ultra_speed" || j.Profiles[2].Recommended.Exit.VCPU != 2 || j.Profiles[2].Recommended.Exit.RAMMB != 1024 {
		t.Fatalf("ultra_speed recs mismatch: %+v", j.Profiles[2])
	}
	// aliases must map the legacy profile names onto the 4 profiles
	var al struct {
		Aliases map[string]string `json:"aliases"`
	}
	if err := json.Unmarshal([]byte(coreProfilesFallback), &al); err != nil {
		t.Fatalf("fallback aliases invalid: %v", err)
	}
	if al.Aliases["throughput"] != "ultra_speed" || al.Aliases["low_latency"] != "gaming" {
		t.Fatalf("fallback aliases mismatch: %v", al.Aliases)
	}
	// coreProfiles() must serve the fallback cleanly before install (no binary).
	tmp := withTmpSB(t)
	if _, err := os.Stat(jcBin()); !os.IsNotExist(err) {
		t.Skip("binary unexpectedly present")
	}
	got := coreProfiles()
	if got["source"] != "fallback" {
		t.Fatalf("source=%v want fallback in %s", got["source"], tmp)
	}
	if arr, _ := got["profiles"].([]interface{}); len(arr) != 4 {
		t.Fatalf("profiles len=%d", len(arr))
	}
}

func TestV150UIVersionAndCoreTab(t *testing.T) {
	if panelVersion != "1.9.5" {
		t.Fatalf("panelVersion=%q", panelVersion)
	}
	wants := []string{
		`var panelVersion = "1.9.5"`, `id="hdrVer">v1.9.5<`,
		`data-tab="core"`, `id="panel-core"`, `هسته جووونی`,
		`id="jcTarget"`, `id="jcMode"`, `id="jcTransport"`, `id="jcProfile"`, `id="jcPort"`, `id="jcPorts"`, `id="jcEntry"`, `id="jcExit"`,
		`/api/core/install`, `/api/core/tunnels/create`, `/api/core/tunnels/action`, `/api/core/tunnels/delete`, `/api/core/health`,
		`function loadCore()`, `function jcInstall(`, `function jcCreate(`, `function jcHealth(`, `function jcDelete(`,
		`unlinked_tunnels`,
	}
	for _, w := range wants {
		if !strings.Contains(pageHTML, w) {
			t.Fatalf("index.html missing %q", w)
		}
	}
	// 5 neat nav tabs in the required order: داشبورد / هسته جونی / سرورها / تنظیمات / گزارش‌ها
	order := []string{`data-tab="overview"`, `data-tab="core"`, `data-tab="servers"`, `data-tab="settings"`, `data-tab="reports"`}
	for _, nav := range []string{`<nav class="top-nav"`, `<nav class="bottom-nav"`} {
		i := strings.Index(pageHTML, nav)
		if i < 0 {
			t.Fatalf("missing %s", nav)
		}
		block := pageHTML[i:]
		if e := strings.Index(block, "</nav>"); e > 0 {
			block = block[:e]
		}
		if n := strings.Count(block, `class="tab`); n != 5 {
			t.Fatalf("%s has %d tabs, want 5", nav, n)
		}
		last := -1
		for _, o := range order {
			idx := strings.Index(block, o)
			if idx <= last {
				t.Fatalf("%s tab order wrong at %s", nav, o)
			}
			last = idx
		}
	}
	// core tab logic must not invoke the sing-box tunnel create endpoint.
	if strings.Contains(pageHTML, `jcCreate(btn){`) && strings.Contains(pageHTML[strings.Index(pageHTML, `function jcCreate(btn){`):strings.Index(pageHTML, `function jcDelete(`)], `/api/tunnel/create`) {
		t.Fatal("jcCreate must not touch /api/tunnel/create")
	}
}

// TestV152CoreProtocolPersists verifies v1.9.0 behaviour: every core tunnel
// forwards TCP+UDP together ("both"), legacy meta values (tcp/udp) are
// tolerated on read and normalised, and the config builder always emits both.
func TestV152CoreProtocolPersists(t *testing.T) {
	for _, proto := range []string{"", "tcp", "udp", "both"} {
		m := jcMeta{
			ID: "c1", Name: "c1", Role: "entry", Mode: "direct",
			Transport: "tcp", Profile: "adaptive", Protocol: proto,
			TunnelPort: "8443", Ports: "443", PeerIP: "89.213.119.35",
			Key: "k", PeerKey: "pk", Psk: "psk",
		}
		cfg := buildJCConfig(m, 9123)
		if cfg.Protocol != "both" {
			t.Fatalf("buildJCConfig Protocol=%q want both (meta %q)", cfg.Protocol, proto)
		}
	}
	if normalizeCoreProfile("throughput") != "ultra_speed" || normalizeCoreProfile("low_latency") != "gaming" ||
		normalizeCoreProfile("fast") != "gaming" || normalizeCoreProfile("stealth") != "balanced" ||
		normalizeCoreProfile("extreme") != "ultra_speed" || normalizeCoreProfile("") != "adaptive" {
		t.Fatalf("legacy profile aliases broken: %q %q %q %q %q %q",
			normalizeCoreProfile("throughput"), normalizeCoreProfile("low_latency"), normalizeCoreProfile("fast"),
			normalizeCoreProfile("stealth"), normalizeCoreProfile("extreme"), normalizeCoreProfile(""))
	}
	if !validCoreProfile("throughput") || validCoreProfile("nope") {
		t.Fatal("validCoreProfile mismatch")
	}
}
