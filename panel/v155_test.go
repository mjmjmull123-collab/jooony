package main

// v1.7.0 self-check: Cloudflare CDN input rules, free-443 conflict check,
// CDN-aware ping target, end-to-end CDN probe and the 101 Session-Accept.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestV155CDNRules(t *testing.T) {
	cases := []struct {
		mode, tr string
		port     int
		sni      string
		wantErr  bool
	}{
		{"direct", "httpupgrade", 443, "cdn.example.com", false},
		{"direct", "httpupgrade", 2053, "cdn.example.com", false},
		// auto serves tcp on the listener -> can never work behind a CDN
		{"direct", "auto", 443, "cdn.example.com", true},
		{"direct", "tcp", 443, "cdn.example.com", true},
		{"direct", "tls", 443, "cdn.example.com", true},
		// CDN only makes sense when the dialer is the entry side
		{"reverse", "httpupgrade", 443, "cdn.example.com", true},
		// Cloudflare HTTPS edge ports only (443 is the only default origin port)
		{"direct", "httpupgrade", 8447, "cdn.example.com", true},
		{"direct", "httpupgrade", 80, "cdn.example.com", true},
		// sni is both TLS SNI and HTTP Host: never blank, never an IP
		{"direct", "httpupgrade", 443, "", true},
		{"direct", "httpupgrade", 443, "104.16.132.229", true},
		{"direct", "httpupgrade", 443, "cdn.example.com:443", true},
	}
	for _, c := range cases {
		got := jcCDNRuleError(c.mode, c.tr, c.port, c.sni)
		if (got != "") != c.wantErr {
			t.Fatalf("jcCDNRuleError(%q,%q,%d,%q) = %q, wantErr=%v", c.mode, c.tr, c.port, c.sni, got, c.wantErr)
		}
	}
	// buildJCConfig keeps the CDN dial target + TLS wrapper flags
	withTmpSB(t)
	m := jcMeta{ID: "c1", Name: "c1", Role: "entry", Mode: "direct", Transport: "httpupgrade",
		Profile: "balanced", TunnelPort: "443", Ports: "2340", PeerIP: "203.0.113.20",
		Sni: "cdn.example.com", CdnIP: "104.16.132.229", Key: "k", PeerKey: "p", Psk: "s"}
	cfg := buildJCConfig(m, 9123)
	if !cfg.HttpupgradeTLS || cfg.Peer != "104.16.132.229:443" || cfg.Sni != "cdn.example.com" {
		t.Fatalf("cdn config wrong: %+v", cfg)
	}
	// blank sni must never silently become www.microsoft.com on the CDN path
	if jcCDNRuleError("direct", "httpupgrade", 443, " ") == "" {
		t.Fatal("blank sni accepted with cdn_ip")
	}
}

func TestV155Free443NotReserved(t *testing.T) {
	withTmpSB(t)
	if portListening(443) {
		t.Skip("something is listening on 443 on this host")
	}
	// Cloudflare dials the origin on 443: a FREE 443 must be usable by a CDN tunnel.
	if err := jcCheckConflicts("", 443, "2340"); err != nil {
		t.Fatalf("free 443 rejected: %v", err)
	}
	// the panel port stays reserved
	if err := jcCheckConflicts("", atoiSafe(getPanelPort()), "2340"); err == nil {
		t.Fatal("panel port must still conflict")
	}
	// 22 stays reserved
	if err := jcCheckConflicts("", 22, "2340"); err == nil {
		t.Fatal("ssh port 22 must still conflict")
	}
	// another core tunnel's port still conflicts
	if err := saveJCMeta(jcMeta{ID: "own1", Name: "own1", Role: "entry", Mode: "direct",
		Transport: "tcp", Profile: "balanced", TunnelPort: "8443", Ports: "2340"}); err != nil {
		t.Fatal(err)
	}
	if err := jcCheckConflicts("", 8443, "2340"); err == nil {
		t.Fatal("port owned by another jc tunnel must conflict")
	}
	if err := jcCheckConflicts("own1", 8443, "2340"); err != nil {
		t.Fatalf("editing tunnel must not conflict with itself: %v", err)
	}
	// a listener that really answers makes the same port busy
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := l.Addr().(*net.TCPAddr).Port
	if !portListening(p) {
		t.Fatalf("portListening(%d) = false for a live listener", p)
	}
}

func TestV155PingTargetUsesCDNIP(t *testing.T) {
	withTmpSB(t)
	sessions["v155test"] = time.Now().Add(time.Hour)
	defer delete(sessions, "v155test")
	meta := jcMeta{ID: "p1", Name: "p1", Role: "entry", Mode: "direct", Transport: "httpupgrade",
		Profile: "balanced", TunnelPort: "443", Ports: "2340", PeerIP: "203.0.113.20",
		Sni: "cdn.example.com", CdnIP: "127.0.0.1"}
	if err := saveJCMeta(meta); err != nil {
		t.Fatal(err)
	}
	call := func(id string) map[string]interface{} {
		req := httptest.NewRequest(http.MethodGet, "/api/core/tunnels/ping?id="+id, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: "v155test"})
		rec := httptest.NewRecorder()
		apiCorePingHandler(rec, req)
		var j map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
			t.Fatalf("ping body: %v (%s)", err, rec.Body.String())
		}
		return j
	}
	j := call("p1")
	if got := j["target"]; got != "127.0.0.1:443" {
		t.Fatalf("ping target = %v, want cdn 127.0.0.1:443 (not peer)", got)
	}
	if j["cdn_ip"] != "127.0.0.1" {
		t.Fatalf("cdn_ip missing from ping payload: %v", j)
	}
	// without cdn_ip the peer IP is the target
	meta.CdnIP = ""
	meta.ID = "p2"
	if err := saveJCMeta(meta); err != nil {
		t.Fatal(err)
	}
	if got := call("p2")["target"]; got != "203.0.113.20:443" {
		t.Fatalf("non-CDN ping target = %v", got)
	}
}

// kcp/quic ping must not dial tcp (UDP ports always refuse): no tcp_error,
// no false "unreachable"; verdict comes from the health session count.
func TestV156UDPPingNoTCPDial(t *testing.T) {
	withTmpSB(t)
	sessions["v156test"] = time.Now().Add(time.Hour)
	defer delete(sessions, "v156test")
	for _, tr := range []string{"kcp", "quic"} {
		id := "udp" + tr
		meta := jcMeta{ID: id, Name: id, Role: "entry", Mode: "direct", Transport: tr,
			Profile: "balanced", TunnelPort: "22753", Ports: "2340", PeerIP: "203.0.113.20"}
		if err := saveJCMeta(meta); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/core/tunnels/ping?id="+id, nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: "v156test"})
		rec := httptest.NewRecorder()
		apiCorePingHandler(rec, req)
		var j map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
			t.Fatalf("ping body: %v (%s)", err, rec.Body.String())
		}
		if _, has := j["tcp_error"]; has {
			t.Fatalf("%s ping must not report tcp errors: %v", tr, j)
		}
		if j["verdict"] == "unreachable" {
			t.Fatalf("%s ping must not falsely report unreachable: %v", tr, j)
		}
	}
}

// tlsProbeServer serves one canned HTTP reply over TLS on 127.0.0.1.
func tlsProbeServer(t *testing.T, reply string) (string, int) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cdn.example.com"},
		DNSNames:     []string{"cdn.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				sni := ""
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
					if strings.HasPrefix(strings.ToLower(line), "host:") {
						sni = strings.TrimSpace(strings.TrimPrefix(line, "Host:"))
					}
				}
				if strings.Contains(reply, "%SNI%") {
					_, _ = c.Write([]byte(strings.ReplaceAll(reply, "%SNI%", sni)))
				} else {
					_, _ = c.Write([]byte(reply))
				}
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(l.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestV155CDNProbeEndToEnd(t *testing.T) {
	ip, port := tlsProbeServer(t,
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\n")
	res := probeCDNEndToEnd(ip, "cdn.example.com", port, "/jooony")
	if !res.Ok || res.Code != 101 {
		t.Fatalf("101 probe failed: %+v", res)
	}
	if res.Port != port || res.Sni != "cdn.example.com" || res.RttMs <= 0 {
		t.Fatalf("probe report incomplete: %+v", res)
	}

	// a Cloudflare error page (e.g. 526 Full strict) must be reported, not hidden
	ip2, port2 := tlsProbeServer(t, "HTTP/1.1 526 Invalid SSL certificate\r\nConnection: close\r\n\r\n")
	res2 := probeCDNEndToEnd(ip2, "cdn.example.com", port2, "/jooony")
	if res2.Ok || res2.Code != 526 || !strings.Contains(res2.Error, "526") {
		t.Fatalf("526 probe wrong: %+v", res2)
	}

	// plaintext peer: TLS handshake fails loudly
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pl.Close()
	go func() {
		c, err := pl.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		_ = c.Close()
	}()
	ph, pps, _ := net.SplitHostPort(pl.Addr().String())
	pp, _ := strconv.Atoi(pps)
	res3 := probeCDNEndToEnd(ph, "cdn.example.com", pp, "/jooony")
	if res3.Ok || !strings.Contains(res3.Error, "TLS handshake failed") {
		t.Fatalf("plaintext peer must fail at TLS: %+v", res3)
	}

	// targets: validation + entered IP vs built-in edge list
	if _, msg := cdnProbeTargets("", "", 443); msg == "" {
		t.Fatal("empty sni accepted")
	}
	if _, msg := cdnProbeTargets("104.16.132.229", "cdn.example.com", 8447); msg == "" {
		t.Fatal("non-Cloudflare port accepted")
	}
	if tg, msg := cdnProbeTargets("104.16.132.229", "cdn.example.com", 443); msg != "" || len(tg) != 1 || tg[0] != "104.16.132.229" {
		t.Fatalf("entered ip target wrong: %v %q", tg, msg)
	}
	if tg, msg := cdnProbeTargets("", "cdn.example.com", 2053); msg != "" || len(tg) != len(cfEdgeIPs) {
		t.Fatalf("empty ip must probe the edge list: %v %q", tg, msg)
	}

	// unreachable/unknown entry node must error loudly, never scan locally
	sessions["v155test"] = time.Now().Add(time.Hour)
	defer delete(sessions, "v155test")
	withTmpSB(t)
	body := `{"entry_id":"n-does-not-exist","sni":"cdn.example.com","tunnel_port":443}`
	req := httptest.NewRequest(http.MethodPost, "/api/core/cdn-scan", strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "session", Value: "v155test"})
	rec := httptest.NewRecorder()
	apiCoreCDNScanHandler(rec, req)
	var j map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
		t.Fatalf("scan body: %v", err)
	}
	if j["ok"] == true || j["error"] == nil {
		t.Fatalf("unknown entry node must fail loudly: %v", j)
	}
}

func TestV155CoreCarriesAcceptHeaderAndPoolWait(t *testing.T) {
	src, err := os.ReadFile("../core/src/transport.rs")
	if err != nil {
		t.Skip("core sources not available")
	}
	for _, want := range []string{"Sec-WebSocket-Accept", "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", "fn ws_accept"} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("transport.rs missing %q", want)
		}
	}
	px, _ := os.ReadFile("../core/src/proxy.rs")
	if !strings.Contains(string(px), "async fn open_wait") || !strings.Contains(string(px), "POOL_WAIT_MS") {
		t.Fatal("proxy.rs missing bounded pool warm-up wait")
	}
	ver, _ := os.ReadFile("../core/src/lib.rs")
	if !strings.Contains(string(ver), `VERSION: &str = "0.6.2"`) {
		t.Fatal("core VERSION not bumped to 0.6.2")
	}
	if coreTagDefault != "core-v0.6.2" {
		t.Fatalf("coreTagDefault = %q", coreTagDefault)
	}
	// UI must downgrade the misleading green when sessions == 0
	htmlB, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`var showCdn = (tr === "httpupgrade" && jcVal("jcMode") === "direct")`,
		"jcNoSess", "SSL/TLS", "Origin Rule", "SSL/TLS = Full",
		`var panelVersion = "2.1.6"`,
	} {
		if !strings.Contains(string(htmlB), want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
}
