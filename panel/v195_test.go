package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.9.5 self-checks: listener-first ordering, profile/config sync to BOTH
// remote nodes, and accurate remote_pair health/ping/status aggregation.

func fakeCoreV195(t *testing.T, tmp string) {
	t.Helper()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	script := `#!/bin/sh
if [ "$1" = "version" ]; then echo "0.6.1-dryrun"; exit 0; fi
if [ "$1" = "genkey" ]; then echo '{"key":"k","public":"p","psk":"s"}'; exit 0; fi
exit 1
`
	if err := os.WriteFile(filepath.Join(binDir, "jooony-core"), []byte(script), 0755); err != nil {
		t.Fatalf("write jooony-core: %v", err)
	}
}

func rpMeta(id, mode string) jcMeta {
	return jcMeta{
		ID: id, Name: "rp-" + id, Role: "entry", Mode: mode, Transport: "tcp",
		Profile: "balanced", Protocol: "both", TunnelPort: "19555", Ports: "19556",
		Psk: "psk-1", Key: "key-entry", PeerKey: "key-exit", PeerPaired: true,
		RemotePair: true, EntryNode: "node-entry", ExitNode: "node-exit",
	}
}

func rpPost(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	switch path {
	case "/api/core/tunnels/create", "/api/core/tunnels/update":
		apiCoreCreateHandler(rec, req)
	case "/api/core/tunnels/action":
		apiCoreActionHandler(rec, req)
	case "/api/core/tunnels/apply":
		apiCoreApplyHandler(rec, req)
	default:
		t.Fatalf("unexpected path %s", path)
	}
	return rec
}

func rpGet(t *testing.T, path string, h http.HandlerFunc) map[string]interface{} {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("GET %s bad JSON: %v", path, err)
	}
	return out
}

// (a) start/restart goes listener-side FIRST, waits for it, then the dialer.
func TestV195ActionRestartListenerFirst(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCoreV195(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)
	lg := &eventLog{}
	entry.tag, entry.log = "entry", lg
	exit.tag, exit.log = "exit", lg

	for _, tc := range []struct{ mode, first, second string }{
		{"direct", "exit", "entry"},  // direct: exit listens, entry dials
		{"reverse", "entry", "exit"}, // reverse: entry listens, exit dials
	} {
		id := "tun-91"
		if err := saveJCMeta(rpMeta(id, tc.mode)); err != nil {
			t.Fatalf("saveJCMeta: %v", err)
		}
		lg.reset()
		rec := rpPost(t, "/api/core/tunnels/action", fmt.Sprintf(`{"id":%q,"action":"restart"}`, id))
		if !strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Fatalf("mode %s: action failed: %s", tc.mode, rec.Body.String())
		}
		ev := lg.list()
		if len(ev) < 3 {
			t.Fatalf("mode %s: expected listener action + readiness poll + dialer action, got %v", tc.mode, ev)
		}
		if ev[0] != tc.first+" action:restart" {
			t.Fatalf("mode %s: first action must hit the LISTENER (%s), got %v", tc.mode, tc.first, ev)
		}
		if ev[1] != tc.first+" ping" {
			t.Fatalf("mode %s: expected a readiness poll on %s between the two actions, got %v", tc.mode, tc.first, ev)
		}
		if ev[len(ev)-1] != tc.second+" action:restart" {
			t.Fatalf("mode %s: dialer (%s) must be acted on last, got %v", tc.mode, tc.second, ev)
		}
	}
}

// (a2) create applies listener first (exit on direct), then dialer after wait.
func TestV195CreateAppliesListenerFirst(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCoreV195(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)
	lg := &eventLog{}
	entry.tag, entry.log = "entry", lg
	exit.tag, exit.log = "exit", lg

	body, _ := json.Marshal(map[string]interface{}{
		"name": "rp-order", "mode": "direct", "transport": "tcp", "profile": "adaptive",
		"tunnel_port": "19555", "ports": "19556", "protocol": "both",
		"entry_id": "node-entry", "exit_id": "node-exit",
	})
	rec := rpPost(t, "/api/core/tunnels/create", string(body))
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("create failed: %s", rec.Body.String())
	}
	ev := lg.list()
	if len(ev) < 3 || ev[0] != "exit apply" || ev[1] != "exit ping" || ev[2] != "entry apply" {
		t.Fatalf("expected [exit apply, exit ping, entry apply], got %v", ev)
	}
}

// (b) edit syncs the updated profile (and an explicit lanes reset) to BOTH nodes.
func TestV195EditSyncsProfileBothNodes(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCoreV195(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)

	mk := func(editID, profile string, lanes int) string {
		b, _ := json.Marshal(map[string]interface{}{
			"id": editID, "name": "rp-sync", "mode": "direct", "transport": "tcp",
			"profile": profile, "tunnel_port": "19560", "ports": "19561",
			"protocol": "both", "stripe_lanes": lanes,
			"entry_id": "node-entry", "exit_id": "node-exit",
		})
		return string(b)
	}
	rec := rpPost(t, "/api/core/tunnels/create", mk("", "adaptive", 2))
	var cr struct {
		OK  bool   `json:"ok"`
		ID  string `json:"id"`
		Err string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)
	if !cr.OK {
		t.Fatalf("create failed: %s", cr.Err)
	}
	if entry.lastMeta().Profile != "adaptive" || exit.lastMeta().Profile != "adaptive" {
		t.Fatalf("create profile not sent to both: entry=%q exit=%q", entry.lastMeta().Profile, exit.lastMeta().Profile)
	}

	rec2 := rpPost(t, "/api/core/tunnels/update", mk(cr.ID, "balanced", 0))
	if !strings.Contains(rec2.Body.String(), `"ok":true`) {
		t.Fatalf("update failed: %s", rec2.Body.String())
	}
	if entry.lastMeta().Profile != "balanced" || exit.lastMeta().Profile != "balanced" {
		t.Fatalf("edit profile not synced to both nodes: entry=%q exit=%q", entry.lastMeta().Profile, exit.lastMeta().Profile)
	}
	if entry.lastMeta().StripeLanes != 0 || exit.lastMeta().StripeLanes != 0 {
		t.Fatalf("stripe_lanes reset to auto not synced: entry=%d exit=%d", entry.lastMeta().StripeLanes, exit.lastMeta().StripeLanes)
	}
	if m, err := readJCMeta(cr.ID); err != nil || m.Profile != "balanced" {
		t.Fatalf("mother meta profile=%q err=%v, want balanced", m.Profile, err)
	}
}

// (b2) remote apply must not swallow explicit profile / zero-lanes updates.
func TestV195ApplyHonoursExplicitReset(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCoreV195(t, tmp)
	id := "tun-93"
	old := rpMeta(id, "direct")
	old.Profile = "adaptive"
	old.StripeLanes = 2
	old.HealthPort = 21333
	if err := saveJCMeta(old); err != nil {
		t.Fatalf("saveJCMeta: %v", err)
	}
	in := old
	in.Profile = "balanced"
	in.StripeLanes = 0
	b, _ := json.Marshal(map[string]interface{}{"id": id, "meta": in})
	rec := rpPost(t, "/api/core/tunnels/apply", string(b))
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("apply failed: %s", rec.Body.String())
	}
	got, err := readJCMeta(id)
	if err != nil {
		t.Fatalf("readJCMeta: %v", err)
	}
	if got.Profile != "balanced" {
		t.Fatalf("apply did not persist profile=balanced, got %q", got.Profile)
	}
	if got.StripeLanes != 0 {
		t.Fatalf("apply kept stale stripe_lanes=%d after explicit reset to auto", got.StripeLanes)
	}
}

// (c) list status aggregates BOTH remote nodes (sessions/profile/transport),
// even when the first node reports zero sessions.
func TestV195ListAggregatesBothNodes(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCoreV195(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	entry.hSessions, entry.hProfile, entry.hTransport = 0, "balanced", "tcp"
	exit.hSessions, exit.hProfile, exit.hTransport = 4, "balanced", "httpupgrade"
	writeTestServersRemote(t, entry, exit)
	id := "tun-94"
	m := rpMeta(id, "direct")
	m.Profile = "adaptive"
	if err := saveJCMeta(m); err != nil {
		t.Fatalf("saveJCMeta: %v", err)
	}
	out := rpGet(t, "/api/core/tunnels", apiCoreTunnelsHandler)
	tuns, _ := out["tunnels"].([]interface{})
	if len(tuns) != 1 {
		t.Fatalf("want 1 tunnel, got %d", len(tuns))
	}
	row, _ := tuns[0].(map[string]interface{})
	if row["active"] != true || row["state"] != "active" {
		t.Fatalf("expected active=true/state=active from remote health, got active=%v state=%v", row["active"], row["state"])
	}
	if sess, _ := row["sessions"].(float64); int(sess) != 4 {
		t.Fatalf("sessions=%v, want 4 from the second node (first node reported 0)", row["sessions"])
	}
	if row["active_profile"] != "balanced" || row["active_transport"] != "tcp" {
		t.Fatalf("active_profile/active_transport not merged: profile=%v transport=%v", row["active_profile"], row["active_transport"])
	}
}

// (c2) health + ping return a per-node list for remote_pair (what the JS reads).
func TestV195HealthPingReturnBothNodes(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCoreV195(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	entry.hSessions, exit.hSessions = 2, 4
	writeTestServersRemote(t, entry, exit)
	id := "tun-95"
	if err := saveJCMeta(rpMeta(id, "direct")); err != nil {
		t.Fatalf("saveJCMeta: %v", err)
	}
	h := rpGet(t, "/api/core/health?id="+id, apiCoreHealthHandler)
	if h["remote_pair"] != true {
		t.Fatalf("health remote_pair=%v", h["remote_pair"])
	}
	hn, _ := h["nodes"].([]interface{})
	if len(hn) != 2 {
		t.Fatalf("health nodes=%d, want 2", len(hn))
	}
	seen := 0
	for _, x := range hn {
		n, _ := x.(map[string]interface{})
		if n["node"] == "" || n["active"] != true {
			t.Fatalf("health node entry incomplete: %v", n)
		}
		hh, _ := n["health"].(map[string]interface{})
		if hh == nil || hh["ok"] != true {
			t.Fatalf("health node missing health payload: %v", n)
		}
		if s, _ := hh["sessions"].(float64); int(s) > 0 {
			seen++
		}
	}
	if seen != 2 {
		t.Fatalf("want sessions from both nodes, got %d", seen)
	}

	p := rpGet(t, "/api/core/tunnels/ping?id="+id, apiCorePingHandler)
	pn, _ := p["nodes"].([]interface{})
	if len(pn) != 2 {
		t.Fatalf("ping nodes=%d, want 2", len(pn))
	}
	for _, x := range pn {
		n, _ := x.(map[string]interface{})
		if n["node"] == "" || n["verdict"] == nil {
			t.Fatalf("ping node entry incomplete: %v", n)
		}
	}
}
