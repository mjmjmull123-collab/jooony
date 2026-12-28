package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v1.1.0 self-check: run with `go test ./...` in panel/.
func withTmpSB(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	old := sbDirOverride
	sbDirOverride = tmp
	t.Cleanup(func() { sbDirOverride = old })
	return tmp
}

// A reality vless inbound and a hysteria2 inbound on the same port must never
// be emitted together (sing-box exits with "address already in use").
func TestV110ForeignConfigNoPortCollision(t *testing.T) {
	withTmpSB(t)
	for _, mode := range []string{"reality", "hysteria2", "sni-spoof"} {
		b, err := buildForeignConfig(mode, "8443", "uuid-x", "priv", "pub", "sid",
			"a.example.com,b.example.com,c.example.com,d.example.com", "hypass", "obfspass")
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		var cfg struct {
			Inbounds []struct {
				Type       string `json:"type"`
				ListenPort int    `json:"listen_port"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatalf("%s: invalid json: %v", mode, err)
		}
		if len(cfg.Inbounds) == 0 {
			t.Fatalf("%s: no inbounds", mode)
		}
		seen := map[int]string{}
		for _, in := range cfg.Inbounds {
			if prev, dup := seen[in.ListenPort]; dup {
				t.Fatalf("%s: port %d used by both %s and %s", mode, in.ListenPort, prev, in.Type)
			}
			seen[in.ListenPort] = in.Type
			if mode == "hysteria2" && in.Type != "hysteria2" {
				t.Fatalf("hysteria2 mode emitted %s inbound", in.Type)
			}
			if mode != "hysteria2" && in.Type == "hysteria2" {
				t.Fatalf("%s mode emitted hysteria2 inbound", mode)
			}
		}
	}
}

// Hysteria2 ping must report UDP state (active + bound), never TCP dial errors.
func TestV110UDPPingNoTCPDial(t *testing.T) {
	tmp := withTmpSB(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	id := "hy2t"
	dir := filepath.Join(tmp, "tunnels", id)
	if err := os.MkdirAll(filepath.Join(tmp, "units"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	meta := map[string]interface{}{"id": id, "mode": "hysteria2", "role": "foreign", "port": itoa(port)}
	mb, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), mb, 0600); err != nil {
		t.Fatal(err)
	}
	// tunnelActive() in dry-run checks the unit file exists.
	if err := os.WriteFile(filepath.Join(tmp, "units", tunUnit(id)), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	sessMu.Lock()
	sessions["v110test"] = time.Now().Add(time.Hour)
	sessMu.Unlock()
	call := func() map[string]interface{} {
		req := httptest.NewRequest(http.MethodPost, "/api/tunnels/ping", strings.NewReader(`{"id":"`+id+`"}`))
		req.AddCookie(&http.Cookie{Name: "session", Value: "v110test"})
		rec := httptest.NewRecorder()
		apiTunnelsPingHandler(rec, req)
		var j map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
			t.Fatalf("bad response %s: %v", rec.Body.String(), err)
		}
		return j
	}
	j := call()
	if j["udp"] != true {
		t.Fatalf("expected udp=true, got %v", j)
	}
	if j["bound"] != true || j["active"] != true {
		t.Fatalf("expected active+bound, got %v", j)
	}
	if _, has := j["tcp_error"]; has {
		t.Fatalf("hysteria2 ping must not report tcp errors: %v", j)
	}
	if _, has := j["rtt_ms"]; has {
		t.Fatalf("local check must not fabricate rtt_ms: %v", j)
	}
	pc.Close()
	j = call()
	if j["bound"] != false {
		t.Fatalf("expected bound=false after close, got %v", j)
	}
}

// Local (loopback) reality ping must not report a fake 0 ms RTT.
func TestV110LocalTCPPingNoFakeRTT(t *testing.T) {
	tmp := withTmpSB(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	id := "rlt"
	dir := filepath.Join(tmp, "tunnels", id)
	_ = os.MkdirAll(filepath.Join(tmp, "units"), 0700)
	_ = os.MkdirAll(dir, 0700)
	mb, _ := json.Marshal(map[string]interface{}{"id": id, "mode": "reality", "role": "foreign", "port": itoa(port)})
	_ = os.WriteFile(filepath.Join(dir, "meta.json"), mb, 0600)
	_ = os.WriteFile(filepath.Join(tmp, "units", tunUnit(id)), []byte("x"), 0600)
	sessMu.Lock()
	sessions["v110test2"] = time.Now().Add(time.Hour)
	sessMu.Unlock()
	req := httptest.NewRequest(http.MethodPost, "/api/tunnels/ping", strings.NewReader(`{"id":"`+id+`"}`))
	req.AddCookie(&http.Cookie{Name: "session", Value: "v110test2"})
	rec := httptest.NewRecorder()
	apiTunnelsPingHandler(rec, req)
	var j map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
		t.Fatal(err)
	}
	if j["tcp"] != true || j["local"] != true {
		t.Fatalf("expected tcp+local, got %v", j)
	}
	if _, has := j["rtt_ms"]; has {
		t.Fatalf("local dial must not report rtt_ms: %v", j)
	}
}

// Embedded UI and Go constant must agree on the panel version.
func TestV110VersionConsistent(t *testing.T) {
	if panelVersion != "2.1.0" {
		t.Fatalf("panelVersion = %q", panelVersion)
	}
	for _, want := range []string{`var panelVersion = "2.1.0"`, `id="updBadge"`, `/api/probe/random-port`, `/api/probe/exit-ports`, `/api/tuning/`, `/api/tunnels/watchdog`, `tuningAction`} {
		if !strings.Contains(pageHTML, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
}

// All 4 engine configs must pass `sing-box check`. Set SINGBOX_BIN to the
// sing-box binary to enable (skipped otherwise).
func TestV110SingBoxCheck(t *testing.T) {
	bin := os.Getenv("SINGBOX_BIN")
	if bin == "" {
		t.Skip("SINGBOX_BIN not set")
	}
	tmp := withTmpSB(t)
	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
		"-keyout", filepath.Join(tmp, "key.pem"), "-out", filepath.Join(tmp, "cert.pem"),
		"-days", "1", "-subj", "/CN=test.example.com")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	kp, kerr := exec.Command(bin, "generate", "reality-keypair").CombinedOutput()
	if kerr != nil {
		t.Fatalf("generate reality-keypair: %v %s", kerr, kp)
	}
	priv, pub := "", ""
	for _, ln := range strings.Split(string(kp), "\n") {
		if v := strings.SplitN(ln, ":", 2); len(v) == 2 {
			switch strings.TrimSpace(v[0]) {
			case "PrivateKey":
				priv = strings.TrimSpace(v[1])
			case "PublicKey":
				pub = strings.TrimSpace(v[1])
			}
		}
	}
	if priv == "" || pub == "" {
		t.Fatalf("keypair parse failed: %s", kp)
	}
	uuid, sid := "11111111-2222-3333-4444-555555555555", "0123abcd"
	snis := "a.example.com,b.example.com,c.example.com,d.example.com"
	cases := map[string]func() ([]byte, error){
		"foreign-reality": func() ([]byte, error) {
			return buildForeignConfig("reality", "8443", uuid, priv, pub, sid, snis, "hypass", "obfspass")
		},
		"foreign-hysteria2": func() ([]byte, error) {
			return buildForeignConfig("hysteria2", "8443", uuid, priv, pub, sid, snis, "hypass", "obfspass")
		},
		"iran-reality": func() ([]byte, error) {
			return buildIranConfig("reality", "1.2.3.4", "8443", uuid, pub, sid, "a.example.com", "a.example.com,b.example.com", "hypass", "obfspass", "2096 8443", "", false)
		},
		"iran-hysteria2": func() ([]byte, error) {
			return buildIranConfig("hysteria2", "1.2.3.4", "8443", uuid, pub, sid, "a.example.com", "a.example.com", "hypass", "obfspass", "2096", "", false)
		},
		"iran-sni-spoof": func() ([]byte, error) {
			return buildIranConfig("sni-spoof", "1.2.3.4", "8443", uuid, pub, sid, "a.example.com", "a.example.com", "hypass", "obfspass", "2096", "40443", false)
		},
		"foreign-anytls": func() ([]byte, error) {
			return buildAnyTLSForeignConfig("8443", uuid, "hypass", "obfspass", "a.example.com")
		},
		"iran-anytls": func() ([]byte, error) {
			return buildAnyTLSIranConfig("1.2.3.4", "8443", uuid, sid, "a.example.com", "hypass", "obfspass", "2096", false)
		},
	}
	for name, fn := range cases {
		cfg, err := fn()
		if err != nil {
			t.Fatalf("%s: build: %v", name, err)
		}
		if err := validateConfigBytes(bin, cfg); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, cfg)
		}
	}
}

// Updates must only be offered when strictly newer; legacy 3.0.x tags rejected.
func TestV111UpdateSemver(t *testing.T) {
	if !isNewerVersion("1.1.1", "1.1.0") || !isNewerVersion("v1.2.0", "1.1.1") || !isNewerVersion("1.1.10", "1.1.9") {
		t.Fatal("expected newer versions to compare greater")
	}
	if isNewerVersion("1.1.1", "1.1.1") || isNewerVersion("1.1.0", "1.1.1") || isNewerVersion("1.0.2", "1.1.1") {
		t.Fatal("same/older version must not offer update")
	}
	if isNewerVersion("garbage", "1.1.1") || isNewerVersion("1.1.1", "garbage") {
		t.Fatal("invalid version must not offer update")
	}
	if !validUpdateTag("3.0.6") || !validUpdateTag("v2.1.0") || !validUpdateTag("v5.0.1") || !validUpdateTag("v1.1.1") || validUpdateTag("v0.9.0") || validUpdateTag("garbage") {
		t.Fatal("v1/v2/v3/v5 tags accepted, v0/invalid rejected")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
