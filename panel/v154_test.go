package main

// v1.5.4 self-check: httpupgrade over TLS for Cloudflare CDN, peer resolution
// in the topology card, compact mobile layout, and the ss -tinp rate parser.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Root cause of rate `—`: `ss -tInp` is invalid (iproute2: invalid option -- 'I').
// Sample below is real `ss -tinp` output shape; parser MUST extract bytes.
const ssSample = `State      Recv-Q Send-Q   Local Address:Port     Peer Address:Port Process
ESTAB      0      0        89.213.119.35:24596     18.239.50.80:443   users:(("hermes",pid=557100,fd=46))
	 bbr wscale:9,13 rto:207 rtt:6.253/3.442 ato:40 mss:1428 bytes_sent:5164 bytes_acked:5165 bytes_received:236900 segs_out:36 segs_in:54
ESTAB      0      0        89.213.119.35:44388     18.239.50.16:443   users:(("hermes",pid=557100,fd=59))
	 bbr wscale:9,13 rto:208 mss:1428 bytes_sent:3075 bytes_acked:3076 bytes_received:666048 segs_out:59 segs_in:141
ESTAB      0      0        127.0.0.1:45452           127.0.0.1:62789    users:(("x-ui",pid=3155501,fd=18))
	 bbr wscale:11,11 mss:32768 bytes_sent:46673 bytes_acked:46674 bytes_received:95437
ESTAB      0      0        10.0.0.1:5555             10.0.0.2:6666      users:(("oldip",pid=99,fd=3))
	 cubic mss:1460 bytes_acked:1111 bytes_received:2222
`

func TestV154SSParserHandlesTinpFormat(t *testing.T) {
	m := parseSSBytes(ssSample)
	if got := m[557100]; got[0] != 236900+666048 || got[1] != 5164+3075 {
		t.Fatalf("hermes pid bytes wrong: %v", got)
	}
	if got := m[3155501]; got[0] != 95437 || got[1] != 46673 {
		t.Fatalf("x-ui pid bytes wrong: %v", got)
	}
	// older iproute2: no bytes_sent → fall back to bytes_acked (real counter)
	if got := m[99]; got[0] != 2222 || got[1] != 1111 {
		t.Fatalf("bytes_acked fallback wrong: %v", got)
	}
	src, _ := os.ReadFile("live.go")
	s := string(src)
	if strings.Contains(s, `"-tInp"`) {
		t.Fatal("live.go must not pass the invalid -tInp flag to ss")
	}
	if !strings.Contains(s, `"-tinp"`) {
		t.Fatal("live.go must use ss -tinp")
	}
}

func TestV154HttpupgradeTLSForCDN(t *testing.T) {
	withTmpSB(t)
	m := jcMeta{ID: "c1", Name: "c1", Role: "entry", Mode: "direct", Transport: "httpupgrade",
		Profile: "balanced", TunnelPort: "2053", Ports: "2340", PeerIP: "203.0.113.20",
		Sni: "cdn.example.com", CdnIP: "104.16.132.229", Key: "k", PeerKey: "p", Psk: "s"}
	cfg := buildJCConfig(m, 9123)
	if !cfg.HttpupgradeTLS {
		t.Fatal("cdn_ip + httpupgrade must set httpupgrade_tls (Cloudflare HTTPS edge)")
	}
	if cfg.Peer != "104.16.132.229:2053" || cfg.Sni != "cdn.example.com" {
		t.Fatalf("dial target wrong: peer=%q sni=%q", cfg.Peer, cfg.Sni)
	}
	// listener side (exit) also needs TLS so Cloudflare Full SSL can reach origin
	exitM := m
	exitM.Role = "exit"
	exitM.Mode = "direct"
	if ec := buildJCConfig(exitM, 9124); !ec.HttpupgradeTLS {
		t.Fatal("exit listener must also speak TLS when cdn_ip is set")
	}
	// SNI set but no clean CDN IP → domain-only CDN: TLS still on
	// (Cloudflare resolves the IP itself).
	sniOnly := m
	sniOnly.CdnIP = ""
	if sc := buildJCConfig(sniOnly, 9125); !sc.HttpupgradeTLS {
		t.Fatal("httpupgrade with SNI but no cdn_ip must speak TLS to Cloudflare")
	}
	// no SNI at all → plain httpupgrade (unchanged behavior)
	plain := m
	plain.Sni = ""
	plain.CdnIP = ""
	if pc := buildJCConfig(plain, 9126); pc.HttpupgradeTLS {
		t.Fatal("httpupgrade without SNI must stay plaintext")
	}
	// tcp transport ignores cdn/sni flags
	tcpM := m
	tcpM.Transport = "tcp"
	if tc := buildJCConfig(tcpM, 9127); tc.HttpupgradeTLS {
		t.Fatal("tcp transport must not set httpupgrade_tls")
	}
	core, _ := os.ReadFile("../core/src/transport.rs")
	if !strings.Contains(string(core), "httpupgrade_tls") {
		t.Fatal("core must implement httpupgrade_tls")
	}
}

func TestV154TopologyPeerFromLinks(t *testing.T) {
	tmp := withTmpSB(t)
	nodes := `{"nodes":[
	  {"id":"n1","name":"شاتل","ip":"198.51.100.10","port":"7788","role":"iran","is_self":true,"online":true,"cpu_load":0.4,"ram_used_pct":41,"rtt_ms":90},
	  {"id":"n2","name":"فنلاند","ip":"203.0.113.20","port":"7788","role":"foreign","online":true,"cpu_load":0.2,"ram_used_pct":33,"rtt_ms":90}
	]}`
	if err := os.MkdirAll(filepath.Join(tmp, "panel"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "panel", "servers.json"), []byte(nodes), 0600); err != nil {
		t.Fatal(err)
	}
	links := []liveLink{{
		Kind: "sb", ID: "t1", Name: "main", Mode: "reality", Role: "entry",
		Entry: "198.51.100.10", Exit: "203.0.113.20", Active: true,
		State: "online", Conns: 6, RateBps: 120000, RateKnown: true,
		RttMs: 90.1, RttKnown: true,
	}}
	sum := liveSummary(links)
	peer, _ := sum["peer"].(map[string]interface{})
	if peer["ip"] != "203.0.113.20" {
		t.Fatalf("peer ip = %v", peer["ip"])
	}
	if peer["name"] != "فنلاند" {
		t.Fatalf("peer name = %v (must resolve from servers.json)", peer["name"])
	}
	if peer["online"] != true {
		t.Fatalf("peer online = %v", peer["online"])
	}
	if _, ok := peer["cpu_load"]; !ok {
		t.Fatalf("peer cpu_load missing: %v", peer)
	}
	local, _ := sum["local"].(map[string]interface{})
	if local["name"] == "" || local["name"] == nil {
		t.Fatalf("local name missing: %v", local)
	}
	// panel on the foreign side: far end is the entry, still resolves Iran node
	links[0].Role = "exit"
	links[0].Entry, links[0].Exit = "198.51.100.10", "203.0.113.20"
	peer2, _ := liveSummary(links)["peer"].(map[string]interface{})
	if peer2["ip"] != "198.51.100.10" {
		t.Fatalf("exit-side peer ip = %v", peer2["ip"])
	}
}

func TestV154UICompactAndCDNWarn(t *testing.T) {
	html, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	h := string(html)
	for _, want := range []string{
		`id="jcCdnWarn"`, "jcCdnWarn:", "ابر نارنجی روی IP خارج",
		"حالت SSL/TLS کلودفلر روی Full", "نه Full (strict)",
		"grid-template-columns:minmax(0,1fr) minmax(0,1fr)",
		".topo-bridge{order:3;grid-column:1/-1",
		"local.name || local.host",
	} {
		if !strings.Contains(h, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
	if strings.Count(h, "jcCdnWarn:") < 2 {
		t.Fatal("jcCdnWarn i18n must exist in both languages")
	}
	if panelVersion != "2.0.0" {
		t.Fatalf("panelVersion = %q", panelVersion)
	}
}
