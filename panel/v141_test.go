package main

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

func TestV141ForwardPortParser(t *testing.T) {
	cases := []struct {
		in   string
		norm string
		nums []int
	}{
		{"2340", "2340", []int{2340}},
		{"2083,2340,8990", "2083 2340 8990", []int{2083, 2340, 8990}},
		{"8990, 2083 , 2340", "2083 2340 8990", []int{2083, 2340, 8990}},
		{"2000-2005", "2000 2001 2002 2003 2004 2005", []int{2000, 2001, 2002, 2003, 2004, 2005}},
		{"2083, 2000-2005", "2000 2001 2002 2003 2004 2005 2083", []int{2000, 2001, 2002, 2003, 2004, 2005, 2083}},
		{"2340,2083,2340, 2083", "2083 2340", []int{2083, 2340}},
		{"2090-2092,2088", "2088 2090 2091 2092", []int{2088, 2090, 2091, 2092}},
	}
	for _, c := range cases {
		got, err := normPorts(c.in)
		if err != nil {
			t.Fatalf("normPorts(%q) error: %v", c.in, err)
		}
		if got != c.norm {
			t.Fatalf("normPorts(%q) = %q, want %q", c.in, got, c.norm)
		}
		nums, err := parseForwardPorts(c.in)
		if err != nil {
			t.Fatalf("parseForwardPorts(%q) error: %v", c.in, err)
		}
		if len(nums) != len(c.nums) {
			t.Fatalf("parseForwardPorts(%q) = %v, want %v", c.in, nums, c.nums)
		}
		for i := range nums {
			if nums[i] != c.nums[i] {
				t.Fatalf("parseForwardPorts(%q) = %v, want %v", c.in, nums, c.nums)
			}
		}
	}
	// Backward compatibility: an existing single-port spec is untouched.
	if got, err := normPorts("2340"); err != nil || got != "2340" {
		t.Fatalf("single-port backward compatibility broken: %q err=%v", got, err)
	}
	// Legacy mapping remains intact (used by loopback E2E).
	if got, err := normPorts("29000=127.0.0.1:28080"); err != nil || got != "29000=127.0.0.1:28080" {
		t.Fatalf("mapping backward compatibility broken: %q err=%v", got, err)
	}
}

func TestV141ForwardPortValidationErrors(t *testing.T) {
	bad := []string{"", "abc", "20a0", "2000-", "-2000", "2000--2005", "2000-2005-3000", "0", "65536", "70000", "0-5", "65530-65540"}
	for _, in := range bad {
		if _, err := normPorts(in); err == nil {
			t.Fatalf("normPorts(%q) should fail", in)
		} else if !strings.ContainsAny(err.Error(), "پورت") && !strings.ContainsAny(err.Error(), "بازه") {
			t.Fatalf("normPorts(%q) error should be a clear Persian message, got %q", in, err.Error())
		}
	}
	if _, err := normPorts("2010-2000"); err == nil || !strings.Contains(err.Error(), "معکوس") {
		t.Fatalf("inverted range error mismatch: %v", err)
	}
	// Exactly 64 is allowed; 65 is rejected with the Persian cap message.
	if _, err := normPorts("1000-1063"); err != nil {
		t.Fatalf("64 ports should be accepted: %v", err)
	}
	if _, err := normPorts("1000-1064"); err == nil || !strings.Contains(err.Error(), "64") {
		t.Fatalf("65 ports should hit the 64-port cap, got %v", err)
	}
	if _, err := normPorts("2000,2001,2083"); err != nil {
		t.Fatalf("mixed valid list rejected: %v", err)
	}
}

func inboundsFromJSON(t *testing.T, b []byte) []map[string]interface{} {
	t.Helper()
	var cfg map[string]interface{}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("invalid config JSON: %v\n%s", err, b)
	}
	raw, _ := cfg["inbounds"].([]interface{})
	out := make([]map[string]interface{}, 0, len(raw))
	for _, x := range raw {
		if m, ok := x.(map[string]interface{}); ok {
			out = append(out, m)
		}
	}
	return out
}

func outboundsFromJSON(t *testing.T, b []byte) []map[string]interface{} {
	t.Helper()
	var cfg map[string]interface{}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("invalid config JSON: %v\n%s", err, b)
	}
	raw, _ := cfg["outbounds"].([]interface{})
	out := make([]map[string]interface{}, 0, len(raw))
	for _, x := range raw {
		if m, ok := x.(map[string]interface{}); ok {
			out = append(out, m)
		}
	}
	return out
}

func assertForwardInbounds(t *testing.T, b []byte, want []int) {
	t.Helper()
	inbs := inboundsFromJSON(t, b)
	got := map[int]int{}
	for _, in := range inbs {
		if in["type"] != "direct" {
			continue
		}
		lp, _ := in["listen_port"].(float64)
		op, _ := in["override_port"].(float64)
		got[int(lp)] = int(op)
	}
	if len(got) != len(want) {
		t.Fatalf("forward inbounds = %v, want %d ports %v", got, len(want), want)
	}
	for _, p := range want {
		if op, ok := got[p]; !ok || op != p {
			t.Fatalf("missing/wrong forward inbound for %d: %v", p, got)
		}
	}
}

func TestV141MultiPortConfigAnyTLS(t *testing.T) {
	ports := "2083, 2000-2002"
	want := []int{2000, 2001, 2002, 2083}
	entry, err := buildAnyTLSIranConfig("203.0.113.5", "8443", "uuid-x", "sid", "www.bing.com", "pw", "obfs", ports, false)
	if err != nil {
		t.Fatalf("anytls entry config: %v", err)
	}
	assertForwardInbounds(t, entry, want)
	outs := outboundsFromJSON(t, entry)
	if len(outs) != 1 || outs[0]["type"] != "anytls" || int(outs[0]["server_port"].(float64)) != 8443 {
		t.Fatalf("anytls entry outbound mismatch: %v", outs)
	}
	// Exit: single anytls inbound on tunnel port + direct outbound routes all targets.
	exit, err := buildAnyTLSForeignConfig("8443", "", "pw", "obfs", "www.bing.com")
	if err != nil {
		t.Fatalf("anytls exit config: %v", err)
	}
	inbs := inboundsFromJSON(t, exit)
	if len(inbs) != 1 || inbs[0]["type"] != "anytls" || int(inbs[0]["listen_port"].(float64)) != 8443 {
		t.Fatalf("anytls exit inbound mismatch: %v", inbs)
	}
	eouts := outboundsFromJSON(t, exit)
	if len(eouts) != 1 || eouts[0]["type"] != "direct" {
		t.Fatalf("anytls exit must route all forwarded targets via direct outbound: %v", eouts)
	}
	// Exact single-port behavior preserved.
	single, err := buildAnyTLSIranConfig("203.0.113.5", "8443", "uuid-x", "sid", "www.bing.com", "pw", "obfs", "2340", false)
	if err != nil {
		t.Fatalf("anytls single-port config: %v", err)
	}
	assertForwardInbounds(t, single, []int{2340})
}

func TestV141MultiPortConfigRealityAndHysteria2(t *testing.T) {
	ports := "2083,2000-2002"
	want := []int{2000, 2001, 2002, 2083}
	snis := "www.bing.com,www.cloudflare.com"
	uuid := "11111111-2222-3333-4444-555555555555"

	relEntry, err := buildIranConfig("reality", "203.0.113.5", "8443", uuid, "pub", "sid", "www.bing.com", snis, "hyp", "obfs", ports, "", false)
	if err != nil {
		t.Fatalf("reality entry: %v", err)
	}
	assertForwardInbounds(t, relEntry, want)
	relExit, err := buildForeignConfig("reality", "8443", uuid, "priv", "pub", "sid", snis, "hyp", "obfs")
	if err != nil {
		t.Fatalf("reality exit: %v", err)
	}
	if len(inboundsFromJSON(t, relExit)) != 2 {
		t.Fatalf("reality exit should keep one inbound per SNI: %s", relExit)
	}
	relOuts := outboundsFromJSON(t, relExit)
	if len(relOuts) != 1 || relOuts[0]["type"] != "direct" {
		t.Fatalf("reality exit direct outbound missing: %v", relOuts)
	}

	hyEntry, err := buildIranConfig("hysteria2", "203.0.113.5", "8443", uuid, "pub", "sid", "www.bing.com", snis, "hyp", "obfs", ports, "", false)
	if err != nil {
		t.Fatalf("hysteria2 entry: %v", err)
	}
	assertForwardInbounds(t, hyEntry, want)
	hyOuts := outboundsFromJSON(t, hyEntry)
	if len(hyOuts) != 1 || hyOuts[0]["type"] != "hysteria2" {
		t.Fatalf("hysteria2 entry outbound mismatch: %v", hyOuts)
	}
	hyExit, err := buildForeignConfig("hysteria2", "8443", uuid, "priv", "pub", "sid", snis, "hyp", "obfs")
	if err != nil {
		t.Fatalf("hysteria2 exit: %v", err)
	}
	hyInbs := inboundsFromJSON(t, hyExit)
	if len(hyInbs) != 1 || hyInbs[0]["type"] != "hysteria2" {
		t.Fatalf("hysteria2 exit inbound mismatch: %v", hyInbs)
	}
	hyEOuts := outboundsFromJSON(t, hyExit)
	if len(hyEOuts) != 1 || hyEOuts[0]["type"] != "direct" {
		t.Fatalf("hysteria2 exit direct outbound missing: %v", hyEOuts)
	}

	// Single-port reality behavior remains identical (one forward inbound + exact SNI port).
	single, err := buildIranConfig("reality", "203.0.113.5", "8443", uuid, "pub", "sid", "www.cloudflare.com", snis, "hyp", "obfs", "2340", "", false)
	if err != nil {
		t.Fatalf("reality single entry: %v", err)
	}
	assertForwardInbounds(t, single, []int{2340})
	sOuts := outboundsFromJSON(t, single)
	if int(sOuts[0]["server_port"].(float64)) != 8444 {
		t.Fatalf("reality SNI port regression: %v", sOuts[0])
	}
}

func TestV141SniSpoofMultiPortRejected(t *testing.T) {
	uuid := "11111111-2222-3333-4444-555555555555"
	_, err := buildIranConfig("sni-spoof", "203.0.113.5", "8443", uuid, "pub", "sid", "www.bing.com",
		"www.bing.com,www.cloudflare.com", "hyp", "obfs", "2340,2341", "40443", false)
	if err == nil {
		t.Fatal("sni-spoof multi-port should be rejected")
	}
	if !strings.Contains(err.Error(), "sni-spoof") || !strings.Contains(err.Error(), "یک پورت") {
		t.Fatalf("expected concise Persian sni-spoof rejection, got %q", err.Error())
	}
	if _, err := validateFwdPortsForMode("sni-spoof", "2083,2340"); err == nil {
		t.Fatal("validateFwdPortsForMode should reject multi for sni-spoof")
	}
	if n, err := validateFwdPortsForMode("sni-spoof", "2340"); err != nil || n != "2340" {
		t.Fatalf("sni-spoof single port should pass: %q err=%v", n, err)
	}
	// Single-port sni-spoof config still builds cleanly.
	if _, err := buildIranConfig("sni-spoof", "203.0.113.5", "8443", uuid, "pub", "sid", "www.bing.com",
		"www.bing.com,www.cloudflare.com", "hyp", "obfs", "2340", "40443", false); err != nil {
		t.Fatalf("sni-spoof single port regression: %v", err)
	}
}

func TestV141MultiPortConflictAndEditSelfExclusion(t *testing.T) {
	tmp := withTmpSB(t)
	writeActiveMeta(t, tmp, tunnelMeta{
		ID: "multi", Name: "Multi", Mode: "anytls", Role: "iran",
		Ports: "2083 2000 2001 2002 2003 2004 2005",
	})
	if c := checkTunnelPortConflicts("", "anytls", "8443", "2083, 2000-2005", "", "iran"); len(c) != 1 || !strings.Contains(c[0], "Multi") {
		t.Fatalf("expected single grouped multi-port conflict, got %v", c)
	}
	if c := checkTunnelPortConflicts("", "anytls", "8443", "2090, 8990", "", "iran"); len(c) != 0 {
		t.Fatalf("non-overlapping multi list wrongly conflicted: %v", c)
	}
	// Overlap only on the tail of a range must still be detected.
	if c := checkTunnelPortConflicts("", "anytls", "8443", "2004-2009", "", "iran"); len(c) != 1 {
		t.Fatalf("range tail overlap missed: %v", c)
	}
	// Edit-mode self-exclusion: the same tunnel's full multi-port list must not conflict.
	if c := checkTunnelPortConflicts("multi", "anytls", "8443", "2083, 2000-2005", "", "iran"); len(c) != 0 {
		t.Fatalf("self multi-port list should be excluded: %v", c)
	}
	// Role isolation preserved.
	if c := checkTunnelPortConflicts("", "anytls", "8443", "2083, 2000-2005", "", "foreign"); len(c) != 0 {
		t.Fatalf("foreign role must not collide with iran entry ports: %v", c)
	}
}

func TestV141JSMultiPortParserPreviewAndVerdict(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	start := strings.Index(pageHTML, "function parseFwdSpec(raw){")
	end := strings.Index(pageHTML, "\nfunction s5SelfSide(){")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("parseFwdSpec helpers not found in pageHTML")
	}
	helpers := pageHTML[start:end]
	vStart := strings.Index(pageHTML, "function s5PortVerdict(o){")
	vEnd := strings.Index(pageHTML, "\nfunction checkPorts(){")
	if vStart < 0 || vEnd < 0 || vEnd <= vStart {
		t.Fatal("s5PortVerdict not found")
	}
	verdictFn := pageHTML[vStart:vEnd]
	script := `
var lang = "fa";
var I18N = { fa: {
  s5ErrPortEmpty:"خالی", s5ErrPortToken:"نامعتبر %s", s5ErrPortRange:"بازه %s",
  s5ErrPortBounds:"خارج %s", s5ErrPortInverted:"معکوس %s", s5ErrPortCap:"حداکثر 64 پورت",
  s5FwdCount:"%s پورت"
}};
function esc(x){ return String(x); }
function valS5(){ return ""; }
function document(){ return { getElementById: function(){ return null; } }; }
` + helpers + `
var r = parseFwdSpec("2083, 2000-2002, 2083");
if(!r.ok || r.ports.join(",") !== "2000,2001,2002,2083") throw new Error("mixed parse: "+JSON.stringify(r));
if(compactFwdRanges("2000-2002 2083").join(",") !== "2000-2002,2083") throw new Error("compact: "+compactFwdRanges("2000-2002 2083"));
r = parseFwdSpec("2010-2000");
if(r.ok || r.error.indexOf("معکوس") < 0) throw new Error("inverted not rejected: "+JSON.stringify(r));
r = parseFwdSpec("abc");
if(r.ok) throw new Error("bad token accepted");
r = parseFwdSpec("1000-1064");
if(r.ok || r.error.indexOf("64") < 0) throw new Error("cap not enforced: "+JSON.stringify(r));
if(parseFwdSpec("2340").ports.join(",") !== "2340") throw new Error("single parse mismatch");
var verdict = ` + verdictFn + `
var v = verdict({side:"entry", tunPort:"8443", fwdList:["2000","2001","2083"], ownPorts:["8443","2000","2001","2083"],
  local:[{port:"2000",proto:"tcp",free:false},{port:"2001",proto:"tcp",free:false},{port:"2083",proto:"tcp",free:false}],
  exitListening:{"8443":true,"2000":true,"2001":true,"2083":true},
  entryListening:{"2000":true,"2001":true,"2083":true},
  conflicts:["exit 8443/tcp"]});
if(v.blocking.length) throw new Error("multi-port own edit ports blocked: "+v.blocking);
v = verdict({side:"entry", tunPort:"8443", fwdList:["2000","2001","2083"], ownPorts:[],
  local:[{port:"2000",proto:"tcp",free:true},{port:"2001",proto:"tcp",free:false},{port:"2083",proto:"tcp",free:true}],
  exitListening:{"8443":false,"2000":true,"2001":false,"2083":true}, entryListening:null, conflicts:[]});
if(!v.blocking.some(function(b){ return b.indexOf("2001") >= 0; }) || v.blocking.length !== 1)
  throw new Error("multi-port blocking mismatch: "+v.blocking);
console.log("PASS");
`
	out, err := exec.Command("node", "-e", script).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("node multi-port check failed: %v\n%s", err, out)
	}
}
