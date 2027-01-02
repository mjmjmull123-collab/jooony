package main

import (
	"strings"
	"testing"
)

func TestExactPanelAssetName(t *testing.T) {
	u := githubPanelBinaryURL()
	for _, suffix := range []string{".sha256", ".txt", ".bak", ".tmp"} {
		if strings.HasSuffix(u, suffix) {
			t.Fatalf("asset URL must not end in sidecar extension %q: %s", suffix, u)
		}
	}
	if !strings.HasPrefix(u, "https://github.com/mjmjmull123-collab/jooony/releases/") {
		t.Fatalf("unexpected asset URL base: %s", u)
	}
	if !strings.HasSuffix(u, "jooony-panel-linux-amd64") && !strings.HasSuffix(u, "jooony-panel-linux-arm64") {
		t.Fatalf("asset URL must end in exact binary name: %s", u)
	}
}
