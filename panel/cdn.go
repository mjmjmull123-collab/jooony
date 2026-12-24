// cdn.go — real Cloudflare clean-IP scanner for the httpupgrade/auto
// «هسته جونی» form. Probes the built-in small set of Cloudflare IPv4 anycast
// ranges from the entry (Iran) node with a TCP/443 connect + TLS handshake
// (~2s each, concurrency capped at 4). Real measured RTT only — never faked.
package main

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	cdnProbeTimeout = 2 * time.Second
	cdnProbeConc    = 4 // 937 MiB box: keep RAM/CPU tiny
)

type cdnScanResult struct {
	IP    string  `json:"ip"`
	RttMs float64 `json:"rtt_ms"`
	TCPMs float64 `json:"tcp_ms"`
	TLSMs float64 `json:"tls_ms"`
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}

// probeCDNIP does a real TCP connect to :443 plus a TLS handshake within
// cdnProbeTimeout total. Cloudflare's anycast edge answers TLS on every IP.
func probeCDNIP(ip string) (cdnScanResult, bool) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "443"), cdnProbeTimeout)
	if err != nil {
		return cdnScanResult{}, false
	}
	defer conn.Close()
	tcpMs := msSince(start)
	_ = conn.SetDeadline(start.Add(cdnProbeTimeout))
	tc := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, // just measuring handshake reachability, no data sent
		ServerName:         "cloudflare.com",
		MinVersion:         tls.VersionTLS12,
	})
	if err := tc.Handshake(); err != nil {
		return cdnScanResult{}, false
	}
	rtt := msSince(start)
	return cdnScanResult{IP: ip, RttMs: rtt, TCPMs: tcpMs, TLSMs: rtt - tcpMs}, true
}

// runCDNScan probes all cfEdgeIPs with a bounded worker set and returns the
// 5 fastest reachable IPs by real RTT.
func runCDNScan() []cdnScanResult {
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, cdnProbeConc)
	out := make([]cdnScanResult, 0, 5)
	for _, ip := range cfEdgeIPs {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if res, ok := probeCDNIP(ip); ok {
				mu.Lock()
				out = append(out, res)
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].RttMs < out[j].RttMs })
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

// POST /api/core/cdn-scan {"entry_id": "<node id>"}
// When the entry node is remote, the probe is executed on that node via
// /api/core/cdn-scan with its node token so the RTT is measured from Iran.
func apiCoreCDNScanHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Node-side invocation from the mother panel.
	hdrTok := strings.TrimSpace(r.Header.Get("X-Node-Token"))
	if hdrTok == "" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		hdrTok = strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	}
	if hdrTok != "" {
		if !requireNodeToken(w, r) {
			return
		}
		res := runCDNScan()
		writeJSON(w, map[string]interface{}{"ok": true, "entry": "node", "scanned": len(cfEdgeIPs), "results": res})
		return
	}
	if !authForAPI(w, r) {
		return
	}
	var req struct {
		EntryID string `json:"entry_id"`
		Local   bool   `json:"local"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if id := strings.TrimSpace(req.EntryID); !req.Local && id != "" && id != "self" {
		if node := findRegisteredNode(id, ""); node != nil {
			if ip := nodeStr(node, "ip"); ip != "" && ip != localIP() {
				res, errMsg := nodePostJSONTimeout(node, "/api/core/cdn-scan", map[string]interface{}{"local": true}, 20*time.Second)
				if errMsg != "" {
					writeJSON(w, map[string]interface{}{"ok": false, "error": errMsg})
					return
				}
				writeJSON(w, res)
				return
			}
		}
	}
	results := runCDNScan()
	writeJSON(w, map[string]interface{}{
		"ok": true, "entry": localIP(), "scanned": len(cfEdgeIPs), "results": results,
	})
}
