// cdn.go — end-to-end Cloudflare CDN probe for the httpupgrade/TLS form.
//
// It performs the SAME dial the core performs: TCP → TLS (SNI = the entered
// orange-cloud domain, ALPN http/1.1) → HTTP upgrade with Host = the domain on
// the REAL tunnel port, then reads the status line. A 101 means the tunnel
// would work; anything else (400/403/521/526/…) is reported with its code, and
// a TLS/handshake failure is reported as an error. Measured RTT + TLS time are
// real; nothing is invented.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cdnProbeTimeout = 5 * time.Second
	cdnProbeConc    = 4 // 937 MiB box: keep RAM/CPU tiny
)

type cdnScanResult struct {
	IP         string  `json:"ip"`
	Port       int     `json:"port"`
	Sni        string  `json:"sni"`
	RttMs      float64 `json:"rtt_ms"`
	TlsMs      float64 `json:"tls_ms"`
	Code       int     `json:"code"`
	HTTPStatus string  `json:"http_status"`
	Ok         bool    `json:"ok"`
	Error      string  `json:"error,omitempty"`
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}

// probeCDNEndToEnd dials ip:port, does TLS with SNI=sni, sends the exact
// httpupgrade request the core sends and reports the HTTP status line.
func probeCDNEndToEnd(ip, sni string, port int, path string) cdnScanResult {
	res := cdnScanResult{IP: ip, Port: port, Sni: sni}
	if path = strings.TrimSpace(path); path == "" {
		path = coreWSDefault
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	bare := strings.Split(strings.TrimSpace(sni), ":")[0]
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), cdnProbeTimeout)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(start.Add(cdnProbeTimeout))
	tc := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, // the core authenticates with Noise, not the cert
		ServerName:         bare,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{coreALPNDefault},
	})
	if err := tc.Handshake(); err != nil {
		res.RttMs = msSince(start)
		res.Error = "tls: " + err.Error()
		return res
	}
	res.TlsMs = msSince(start)
	var key [16]byte
	_, _ = rand.Read(key[:])
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, strings.TrimSpace(sni), base64.StdEncoding.EncodeToString(key[:]))
	if _, err := tc.Write([]byte(req)); err != nil {
		res.RttMs = msSince(start)
		res.Error = "write: " + err.Error()
		return res
	}
	line, err := bufio.NewReader(io.LimitReader(tc, 8192)).ReadString('\n')
	res.RttMs = msSince(start)
	if err != nil {
		res.Error = "read: " + err.Error()
		return res
	}
	res.HTTPStatus = strings.TrimSpace(line)
	if f := strings.Fields(res.HTTPStatus); len(f) >= 2 {
		if n, e := strconv.Atoi(f[1]); e == nil {
			res.Code = n
		}
	}
	res.Ok = res.Code == 101
	if !res.Ok {
		res.Error = "expected 101, got: " + res.HTTPStatus
	}
	return res
}

// runCDNScan probes every candidate IP end to end with a bounded worker set
// and returns the working ones (101) first, fastest first, capped at 5.
func runCDNScan(candidates []string, sni string, port int, path string) []cdnScanResult {
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, cdnProbeConc)
	out := make([]cdnScanResult, 0, len(candidates))
	for _, ip := range candidates {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := probeCDNEndToEnd(ip, sni, port, path)
			mu.Lock()
			out = append(out, res)
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ok != out[j].Ok {
			return out[i].Ok
		}
		return out[i].RttMs < out[j].RttMs
	})
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

// cdnProbeTargets validates the probe inputs and picks the IPs to try: the
// entered CDN IP when given, else the small built-in Cloudflare edge list.
func cdnProbeTargets(cdnIP, sni string, port int) ([]string, string) {
	sni = strings.TrimSpace(sni)
	if !jcValidCDNSNI(sni) {
		return nil, "برای تست CDN فیلد SNI (دامنهٔ ابر نارنجی) را وارد کنید"
	}
	if !cfHTTPSPorts[port] {
		return nil, "پورت تانل با CDN باید یکی از پورت‌های HTTPS کلودفلر باشد: 443، 2053، 2083، 2087، 2096، 8443"
	}
	if cdnIP = strings.TrimSpace(cdnIP); cdnIP != "" {
		if net.ParseIP(cdnIP) == nil {
			return nil, "آی‌پی تمیز کلودفلر نامعتبر است"
		}
		return []string{cdnIP}, ""
	}
	return cfEdgeIPs, ""
}

// POST /api/core/cdn-scan {entry_id, cdn_ip, sni, tunnel_port, ws_path}
// Runs on the entry (Iran) node: when entry_id is a remote registered node the
// request is forwarded there with its node token and the result returned
// as-is; an unreachable entry node is an ERROR (never a silent local scan
// whose RTT would be measured from the wrong country).
func apiCoreCDNScanHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		EntryID    string `json:"entry_id"`
		Local      bool   `json:"local"`
		CdnIP      string `json:"cdn_ip"`
		Sni        string `json:"sni"`
		TunnelPort int    `json:"tunnel_port"`
		WsPath     string `json:"ws_path"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	port := req.TunnelPort
	if port == 0 {
		port = 443
	}
	run := func(tag string) {
		targets, verr := cdnProbeTargets(req.CdnIP, req.Sni, port)
		if verr != "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": verr})
			return
		}
		res := runCDNScan(targets, strings.TrimSpace(req.Sni), port, req.WsPath)
		writeJSON(w, map[string]interface{}{
			"ok": true, "entry": tag, "port": port, "sni": strings.TrimSpace(req.Sni),
			"scanned": len(targets), "results": res,
		})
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
		run("node")
		return
	}
	if !authForAPI(w, r) {
		return
	}
	if id := strings.TrimSpace(req.EntryID); !req.Local && id != "" && id != "self" {
		node := findRegisteredNode(id, "")
		if node == nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "سرور ایران ثبت نشده است؛ ابتدا در تب سرورها اضافه کنید"})
			return
		}
		if ip := nodeStr(node, "ip"); ip != "" && ip != localIP() {
			res, errMsg := nodePostJSONTimeout(node, "/api/core/cdn-scan", map[string]interface{}{
				"local": true, "cdn_ip": req.CdnIP, "sni": strings.TrimSpace(req.Sni),
				"tunnel_port": port, "ws_path": req.WsPath,
			}, 40*time.Second)
			if errMsg != "" {
				writeJSON(w, map[string]interface{}{"ok": false, "error": "سرور ایران در دسترس نیست: " + errMsg})
				return
			}
			writeJSON(w, res)
			return
		}
	}
	run(localIP())
}
