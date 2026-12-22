package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestV120Step4VerdictEditAndDedup(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	start := strings.Index(pageHTML, "function s5PortVerdict(o){")
	end := strings.Index(pageHTML, "\nfunction checkPorts(){")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("s5PortVerdict not found in pageHTML")
	}
	fn := pageHTML[start:end]
	script := `
var verdict = ` + fn + `
// Edit mode: own tunnel ports bound on both sides must not block.
var v = verdict({side:"entry", tunPort:"8443", fwdList:["2340"], ownPorts:["8443","2340"],
  local:[{port:"2340",proto:"tcp",free:false}],
  exitListening:{"8443":true,"2340":true}, entryListening:{"2340":true},
  conflicts:["exit 8443/tcp"]});
if (v.blocking.length) throw new Error("own ports blocked: "+v.blocking);
// Non-own duplicate blocking strings must be deduplicated.
v = verdict({side:"entry", tunPort:"8443", fwdList:["2340"], ownPorts:[],
  local:[{port:"2340",proto:"tcp",free:false}],
  exitListening:{"8443":true,"2340":false}, entryListening:{"2340":true},
  conflicts:["exit 8443/tcp","exit 8443/tcp"]});
var n = v.blocking.filter(function(x){ return x === "exit 8443/tcp"; }).length;
if (n !== 1) throw new Error("duplicate blocking entry: "+v.blocking);
console.log("PASS");
`
	out, err := exec.Command("node", "-e", script).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("node check failed: %v\n%s", err, out)
	}
}

func TestV120RandomPort(t *testing.T) {
	blocked := map[int]bool{}
	for p := 40000; p <= 60000; p++ {
		blocked[p] = true
	}
	check := func(p int) bool { return p > 1024 && p < 65535 }
	for _, kind := range []string{"tunnel", "fwd"} {
		got, err := pickRandomPort(kind, blocked, check)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		n, err := strconv.Atoi(got)
		if err != nil || n < 20000 || n >= 40000 || blocked[n] || blocked[n+1] {
			t.Fatalf("%s picked bad port %q", kind, got)
		}
	}
	// Exhausted range must error, never return a blocked port.
	all := map[int]bool{}
	for p := 20000; p <= 60000; p++ {
		all[p] = true
	}
	if _, err := pickRandomPort("tunnel", all, check); err == nil {
		t.Fatal("expected error when every port blocked")
	}
}

func TestV120SGOConnectsExitPeerAndPortIndex(t *testing.T) {
	ini := buildSGOIni("203.0.113.9", sniPort("8443", "www.bing.com,www.cloudflare.com", "www.cloudflare.com"), "hcaptcha.com", "true", "40443")
	if !strings.Contains(ini, "connect = 203.0.113.9:8444") {
		t.Fatalf("sgo.ini must connect to Exit peer with SNI-ordered port:\n%s", ini)
	}
	if strings.Contains(ini, "104.16.") {
		t.Fatalf("sgo.ini must not default to Cloudflare edge IP:\n%s", ini)
	}
	if p := sniPort("8443", "www.bing.com,www.cloudflare.com", "www.cloudflare.com"); p != "8444" {
		t.Fatalf("sniPort mismatch: %s", p)
	}
	// UI must not auto-fill CF IP anymore; connect_ip remains only in advanced.
	if strings.Contains(pageHTML, `onclick="scanCFIP(this)"`) {
		t.Fatal("legacy CF auto-fill button still rendered")
	}
	if !strings.Contains(pageHTML, "s5ConnectIpAdv") {
		t.Fatal("advanced manual connect-IP field missing")
	}
}

func TestV120AutoRestartTimer(t *testing.T) {
	tmp := withTmpSB(t)
	_ = tmp
	if err := applyAutoRestartTimer("demo", "2h"); err != nil {
		t.Fatal(err)
	}
	svc := filepath.Join(unitDir(), tunRestartSvcUnit("demo"))
	tmr := filepath.Join(unitDir(), tunRestartTimerUnit("demo"))
	b, err := os.ReadFile(svc)
	if err != nil || !strings.Contains(string(b), "restart sb-tun-demo.service") {
		t.Fatalf("service unit wrong: %v %s", err, b)
	}
	b, err = os.ReadFile(tmr)
	if err != nil || !strings.Contains(string(b), "OnUnitActiveSec=2h") || !strings.Contains(string(b), "Unit="+tunRestartSvcUnit("demo")) {
		t.Fatalf("timer unit wrong: %v %s", err, b)
	}
	if err := applyAutoRestartTimer("demo", "off"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(svc); !os.IsNotExist(err) {
		t.Fatal("service unit not removed on off")
	}
	if _, err := os.Stat(tmr); !os.IsNotExist(err) {
		t.Fatal("timer unit not removed on off")
	}
}
