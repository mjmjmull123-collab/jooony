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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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

// cdnErrText condenses low-level dial/TLS/read errors into a short,
// human-readable reason so the UI never shows an empty reason after the ip:port.
// Examples: "timeout", "TLS handshake failed", "connection refused",
// "connection closed before response".
func cdnErrText(stage string, err error) string {
	if err == nil {
		return stage + " failed"
	}
	msg := strings.ToLower(err.Error())
	if ne, ok := err.(net.Error); (ok && ne.Timeout()) || os.IsTimeout(err) ||
		strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") {
		return "timeout"
	}
	switch stage {
	case "tls":
		return "TLS handshake failed"
	case "dial":
		if strings.Contains(msg, "connection refused") {
			return "connection refused"
		}
		if errors.Is(err, io.EOF) || strings.Contains(msg, "eof") {
			return "connection closed"
		}
		return "dial failed"
	case "write":
		return "write failed"
	case "read":
		if errors.Is(err, io.EOF) || strings.Contains(msg, "eof") || strings.Contains(msg, "closed") {
			return "connection closed before response"
		}
		return "read failed"
	}
	return stage + " failed"
}

// cdnFinalizeError guarantees every failed probe carries a concise reason
// (HTTP status when known, else a readable message) and never an empty string.
func cdnFinalizeError(res *cdnScanResult) {
	if res.Ok {
		res.Error = ""
		return
	}
	if res.Code > 0 {
		if res.Error == "" || strings.HasPrefix(strings.ToLower(res.Error), "expected") ||
			strings.HasPrefix(strings.ToLower(res.Error), "read") {
			res.Error = "HTTP " + strconv.Itoa(res.Code)
		}
		return
	}
	if strings.TrimSpace(res.Error) == "" {
		res.Error = "probe failed"
	}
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
		res.RttMs = msSince(start)
		res.Error = cdnErrText("dial", err)
		cdnFinalizeError(&res)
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
		res.Error = cdnErrText("tls", err)
		cdnFinalizeError(&res)
		return res
	}
	res.TlsMs = msSince(start)
	var key [16]byte
	_, _ = rand.Read(key[:])
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nOrigin: https://%s\r\nReferer: https://%s/\r\n\r\n",
		path, bare, base64.StdEncoding.EncodeToString(key[:]), bare, bare)
	if _, err := tc.Write([]byte(req)); err != nil {
		res.RttMs = msSince(start)
		res.Error = cdnErrText("write", err)
		cdnFinalizeError(&res)
		return res
	}
	line, err := bufio.NewReader(io.LimitReader(tc, 8192)).ReadString('\n')
	res.RttMs = msSince(start)
	if err != nil {
		res.Error = cdnErrText("read", err)
		cdnFinalizeError(&res)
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
		if res.Code > 0 {
			res.Error = "HTTP " + strconv.Itoa(res.Code)
		} else {
			res.Error = "unexpected response"
		}
	}
	cdnFinalizeError(&res)
	return res
}

// cdnResultRank groups probe outcomes for the auto-pick ranking:
// 0 = working (101), 1 = non-timeout HTTP response (code > 0), 2 = timeout/error.
func cdnResultRank(r cdnScanResult) int {
	if r.Ok {
		return 0
	}
	if r.Code > 0 {
		return 1
	}
	return 2
}

// cdnSortResults ranks results cleanly: 101 first, then other HTTP responses,
// then timeouts/errors; lowest RTT within each group.
func cdnSortResults(out []cdnScanResult) {
	sort.Slice(out, func(i, j int) bool {
		ri, rj := cdnResultRank(out[i]), cdnResultRank(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i].RttMs < out[j].RttMs
	})
}

// runCDNScan probes every candidate IP end to end with a bounded worker set
// and returns the ranked results capped at 5.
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
	cdnSortResults(out)
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

// cdnIsIPv4 reports whether ip is a valid IPv4 address.
func cdnIsIPv4(ip string) bool {
	p := net.ParseIP(strings.TrimSpace(ip))
	return p != nil && p.To4() != nil
}

// cdnBuildTargets merges the explicit CDN IP, the domain's DNS-resolved IPv4
// addresses, and the curated fast Cloudflare edge pool into a deduped list.
// DNS IPv6 records are dropped (IPv4-only nodes would only fail to dial them)
// and the edge pool is ALWAYS appended in the DNS path so failing DNS IPs can
// never crowd it out of the 5-result window. An explicit CDN IP pins the probe
// to just that IP.
func cdnBuildTargets(cdnIP string, dnsIPs []string) []string {
	var targets []string
	seen := map[string]bool{}
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		targets = append(targets, ip)
	}
	if cdnIP = strings.TrimSpace(cdnIP); cdnIP != "" {
		add(cdnIP)
		return targets
	}
	for _, ip := range dnsIPs {
		if cdnIsIPv4(ip) {
			add(ip)
		}
	}
	for _, ip := range cfEdgeIPs {
		add(ip)
	}
	return targets
}

// cdnProbeTargets validates the probe inputs and picks the IPs to try: the
// entered CDN IP (if any), the SNI domain's IPv4 A records, and the built-in
// fast Cloudflare edge pool.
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
	}
	var dnsIPs []string
	if sni != "" {
		if ips, err := net.LookupHost(sni); err == nil {
			dnsIPs = ips
		}
	}
	return cdnBuildTargets(cdnIP, dnsIPs), ""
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
		srv, err := resolveServerRef(id)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "سرور ایران ثبت نشده است؛ ابتدا در تب سرورها اضافه کنید"})
			return
		}
		if srv.Kind == "self" {
			run(localIP())
			return
		}
		payload := map[string]interface{}{
			"local": true, "cdn_ip": req.CdnIP, "sni": strings.TrimSpace(req.Sni),
			"tunnel_port": port, "ws_path": req.WsPath,
		}
		var errMsg string
		var res map[string]interface{}
		if srv.Kind == "v2" {
			j, err := globalNodeV2.hub.SendWithTimeout(srv.v2ID, "cdn_scan", payload, 60*time.Second)
			if err != nil {
				errMsg = err.Error()
			} else {
				res = j
			}
		} else {
			res, errMsg = nodePostJSONTimeout(srv.rawLegacy, "/api/core/cdn-scan", payload, 40*time.Second)
		}
		if errMsg != "" {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "سرور ایران در دسترس نیست: " + errMsg})
			return
		}
		writeJSON(w, res)
		return
	}
	run(localIP())
}
