package main

// v1.7.4 self-check: Cloudflare CDN scanner audit fixes — IPv4-only DNS
// candidates, always-preserved fast edge pool, and clean 3-group ranking.

import (
	"os"
	"strings"
	"testing"
)

func TestV174Version(t *testing.T) {
	if panelVersion != "2.0.0" {
		t.Fatalf("unexpected panelVersion: %s (want 2.0.0)", panelVersion)
	}
	b, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	for _, want := range []string{`var panelVersion = "2.0.0"`, `id="hdrVer">v2.0.0<`} {
		if !strings.Contains(h, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
}

func TestV174CDNBuildTargetsIPv4Only(t *testing.T) {
	if cdnIsIPv4("2a06:98c1:3120::1") {
		t.Fatal("IPv6 must not be treated as IPv4")
	}
	if !cdnIsIPv4("104.21.90.195") {
		t.Fatal("IPv4 rejected")
	}
	if cdnIsIPv4("not-an-ip") {
		t.Fatal("garbage accepted as IPv4")
	}

	dns := []string{"2a06:98c1:3120::1", "104.21.90.195", "2606:4700::1111", "188.114.97.7"}
	targets := cdnBuildTargets("", dns)
	for _, ip := range targets {
		if !cdnIsIPv4(ip) {
			t.Fatalf("non-IPv4 candidate leaked into targets: %q", ip)
		}
	}
	has := map[string]bool{}
	for _, ip := range targets {
		has[ip] = true
	}
	for _, want := range []string{"104.21.90.195", "188.114.97.7", "162.159.0.1", "104.16.132.229", "172.67.0.1"} {
		if !has[want] {
			t.Fatalf("targets missing %s: %v", want, targets)
		}
	}
}

func TestV174CDNCandidatePreservation(t *testing.T) {
	// Failing/thin DNS A records must never crowd the curated fast edge pool.
	dns := []string{"188.114.96.1", "188.114.97.7"}
	targets := cdnBuildTargets("", dns)
	has := map[string]bool{}
	for _, ip := range targets {
		has[ip] = true
	}
	for _, edge := range cfEdgeIPs {
		if !has[edge] {
			t.Fatalf("curated edge IP %s dropped from candidates: %v", edge, targets)
		}
	}
	if len(targets) < len(cfEdgeIPs) {
		t.Fatalf("targets=%d smaller than edge pool=%d", len(targets), len(cfEdgeIPs))
	}
	// Dedup: an edge IP returned by DNS appears exactly once.
	withDup := cdnBuildTargets("", []string{cfEdgeIPs[0], "104.21.90.195"})
	count := 0
	for _, ip := range withDup {
		if ip == cfEdgeIPs[0] {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("edge IP %s appeared %d times, want 1", cfEdgeIPs[0], count)
	}
	// Explicit CDN IP is included first.
	explicit := cdnBuildTargets("192.0.2.10", []string{"104.21.90.195"})
	if len(explicit) == 0 || explicit[0] != "192.0.2.10" {
		t.Fatalf("explicit CDN IP not first: %v", explicit)
	}
}

func TestV174CDNRanking(t *testing.T) {
	// Groups: 101 first, then non-timeout HTTP responses, then timeouts/errors;
	// lowest RTT within each group.
	in := []cdnScanResult{
		{IP: "err-fast", RttMs: 10, Error: "connection refused"},    // group 2
		{IP: "http-slow", RttMs: 200, Code: 404, Error: "HTTP 404"}, // group 1
		{IP: "ok-slow", RttMs: 150, Code: 101, Ok: true},            // group 0
		{IP: "http-fast", RttMs: 50, Code: 521, Error: "HTTP 521"},  // group 1
		{IP: "ok-fast", RttMs: 100, Code: 101, Ok: true},            // group 0
		{IP: "timeout", RttMs: 5000, Error: "timeout"},              // group 2
	}
	cdnSortResults(in)
	want := []string{"ok-fast", "ok-slow", "http-fast", "http-slow", "err-fast", "timeout"}
	for i, w := range want {
		if in[i].IP != w {
			t.Fatalf("rank[%d] = %s, want %s (full=%v)", i, in[i].IP, w, in)
		}
	}
	// Rank helper sanity.
	if cdnResultRank(cdnScanResult{Ok: true, Code: 101}) != 0 ||
		cdnResultRank(cdnScanResult{Code: 521}) != 1 ||
		cdnResultRank(cdnScanResult{Error: "timeout"}) != 2 {
		t.Fatal("cdnResultRank groups wrong")
	}
}
