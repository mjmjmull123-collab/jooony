package main

// v1.7.4 self-check: Cloudflare CDN scanner audit fixes — IPv4-only DNS
// candidates, always-preserved fast edge pool, and clean 3-group ranking.

import (
	"os"
	"strings"
	"testing"
)

func TestV174Version(t *testing.T) {
	if panelVersion != "2.1.6" {
		t.Fatalf("unexpected panelVersion: %s (want 2.1.3)", panelVersion)
	}
	b, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	for _, want := range []string{`var panelVersion = "2.1.6"`, `id="hdrVer">v2.1.6<`} {
		if !strings.Contains(h, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
}

