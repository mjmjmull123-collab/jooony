package main

// v2.1.0 unit tests: update-tag rule, Mother self ⇄ Node v2 pairing, same-node
// rejection, Node v2 resolution in probe/sing-box, deleted-node label fallback,
// and install/update/uninstall script guards.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV210ValidUpdateTag(t *testing.T) {
	for _, tag := range []string{"v1.0.0", "1.9.5", "v2.0.0", "v2.1.0", "v3.0.6", "v5.0.1", "v10.2.3-rc.1"} {
		if !validUpdateTag(tag) {
			t.Fatalf("%s must be accepted", tag)
		}
	}
	for _, tag := range []string{"v0.9.0", "0.1.0", "garbage", "", "v1.2"} {
		if validUpdateTag(tag) {
			t.Fatalf("%s must be rejected", tag)
		}
	}
}

func TestV210SelfNodeAndPairValidation(t *testing.T) {
	_, hub, _ := startV2Mother(t)
	// "self" resolves to the local Mother node (non-empty id + ip).
	selfH, err := hub.orbResolve("self")
	if err != nil {
		t.Fatalf("orbResolve(self): %v", err)
	}
	if selfH.ID != "self" || selfH.IP == "" || selfH.Exec == nil {
		t.Fatalf("unexpected self node: %+v", selfH)
	}
	// self ⇄ self must be rejected.
	bad := pairSpec{ID: "s1", Engine: "core", Mode: "direct", EntryNode: "self", ExitNode: "self"}
	if err := validatePairSpec(bad); err == nil {
		t.Fatal("self-loop must be rejected")
	}
	// node ⇄ same node must be rejected.
	same := pairSpec{ID: "s2", Engine: "core", Mode: "direct", EntryNode: "n1", ExitNode: "n1"}
	if err := validatePairSpec(same); err == nil {
		t.Fatal("same-node pair must be rejected")
	}
	// sing-box is direct-only.
	rev := pairSpec{ID: "s3", Engine: "singbox", Mode: "reverse", EntryNode: "self", ExitNode: "n1"}
	if err := validatePairSpec(rev); err == nil {
		t.Fatal("sing-box reverse must be rejected")
	}
	// self ⇄ v2 node accepted (both engines).
	for _, eng := range []string{"core", "singbox"} {
		ok := pairSpec{ID: "s4-" + eng, Engine: eng, Mode: "direct", EntryNode: "self", ExitNode: "n1"}
		if err := validatePairSpec(ok); err != nil {
			t.Fatalf("%s self<->v2 must be accepted: %v", eng, err)
		}
		ok2 := pairSpec{ID: "s5-" + eng, Engine: eng, Mode: "direct", EntryNode: "n1", ExitNode: "self"}
		if err := validatePairSpec(ok2); err != nil {
			t.Fatalf("%s v2<->self must be accepted: %v", eng, err)
		}
	}
}

// A real Node v2 agent answers probe_listen over the WebSocket; the mother's
// /api/probe/exit-ports must resolve it (sing-box wizard port probe) instead
// of failing "node not registered (id/ip not found)".
func TestV210ProbeResolvesNodeV2(t *testing.T) {
	srv, hub, ts := startV2Mother(t)
	old := globalNodeV2
	globalNodeV2 = srv
	defer func() { globalNodeV2 = old }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := hub.NewBootstrap("v2probe")
	execFn := func(cmd string, payload map[string]interface{}) (map[string]interface{}, error) {
		if cmd == "probe_listen" {
			return map[string]interface{}{"ok": true, "results": []interface{}{
				map[string]interface{}{"port": "443", "listening": true},
			}}, nil
		}
		return nil, fmt.Errorf("unexpected cmd %q", cmd)
	}
	startV2Agent(t, ctx, ts.URL, b.Token, "v2probe", filepath.Join(t.TempDir(), "a"), execFn)
	ids := waitV2Nodes(t, hub, 1)
	nid := ids["v2probe"]

	sessMu.Lock()
	sessions["v210probe"] = time.Now().Add(time.Hour)
	sessMu.Unlock()

	call := func(body map[string]interface{}) map[string]interface{} {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/probe/exit-ports", strings.NewReader(string(raw)))
		req.AddCookie(&http.Cookie{Name: "session", Value: "v210probe"})
		rec := httptest.NewRecorder()
		apiProbeExitPortsHandler(rec, req)
		var j map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
			t.Fatalf("bad response %s: %v", rec.Body.String(), err)
		}
		return j
	}
	j := call(map[string]interface{}{"node_id": nid, "exit_ip": "203.0.113.9", "ports": []string{"443"}})
	if j["ok"] != true || j["via"] != "v2" {
		t.Fatalf("expected v2 probe resolution, got %v", j)
	}
	// self (Mother) resolves locally too.
	j2 := call(map[string]interface{}{"node_id": "self", "exit_ip": localOrchIP(), "ports": []string{"443"}})
	if j2["ok"] != true || j2["via"] != "self" {
		t.Fatalf("expected self probe resolution, got %v", j2)
	}
}

// Deleted legacy node ids must never render raw; JS falls back to peer IP or
// "نود حذف‌شده", and backend reports empty names for unknown ids.
func TestV210DeletedNodeLabelFallback(t *testing.T) {
	js, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(js)
	for _, want := range []string{"function jcNodeLabel(name, ip, id)", "نود حذف‌شده", "deleted node", "entry_node_name, t.entry_ip, t.entry_node", "این سرور (مادر)"} {
		if !strings.Contains(s, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
	if strings.Contains(s, "t.entry_node_name || t.entry_ip || t.entry_node") {
		t.Fatal("raw node id fallback still present")
	}
	// Update checker must surface backend error text, not always the mirror-down text.
	if strings.Contains(s, `if(!j.ok){\n      updMsg(d.stUpdateMirrorDown`) {
		t.Fatal("checkUpdate still hides backend error")
	}
	if !strings.Contains(s, "(j && j.error) ? String(j.error)") {
		t.Fatal("checkUpdate must show j.error")
	}
	// Backend: unknown entry node id resolves to empty name/ip (UI then labels it).
	dir := t.TempDir()
	oldSb := sbDirOverride
	sbDirOverride = dir
	defer func() { sbDirOverride = oldSb }()
	oldHub := globalNodeV2
	globalNodeV2 = nil
	defer func() { globalNodeV2 = oldHub }()
	_ = saveServers([]map[string]interface{}{{"id": "n1798035894526593453", "name": "shuttle", "ip": "203.0.113.5", "is_self": false}})
	meta := jcMeta{ID: "tun2", Name: "tun2", Mode: "direct", Role: "entry", RemotePair: true, EntryNode: "n-deleted", ExitNode: "n1798035894526593453"}
	if err := saveJCMeta(meta); err != nil {
		t.Fatal(err)
	}
	sessMu.Lock()
	sessions["v210core"] = time.Now().Add(time.Hour)
	sessMu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/api/core/tunnels", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "v210core"})
	rec := httptest.NewRecorder()
	apiCoreTunnelsHandler(rec, req)
	var out struct {
		Ok      bool                     `json:"ok"`
		Tunnels []map[string]interface{} `json:"tunnels"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.Ok {
		t.Fatalf("core tunnels: %v %s", err, rec.Body.String())
	}
	var row map[string]interface{}
	for _, x := range out.Tunnels {
		if x["id"] == "tun2" {
			row = x
		}
	}
	if row == nil {
		t.Fatalf("tun2 missing: %s", rec.Body.String())
	}
	if row["entry_node_name"] != "" || row["entry_ip"] != "" {
		t.Fatalf("deleted node should have empty name/ip, got %v / %v", row["entry_node_name"], row["entry_ip"])
	}
	if row["exit_node_name"] != "shuttle" {
		t.Fatalf("existing node name must resolve, got %v", row["exit_node_name"])
	}
}

func TestV210AgentHelloCoreVersionField(t *testing.T) {
	// hello carries core_version; list exposes it (empty when core absent).
	_, hub, ts := startV2Mother(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := hub.NewBootstrap("ver")
	startV2Agent(t, ctx, ts.URL, b.Token, "ver", filepath.Join(t.TempDir(), "v"), func(cmd string, p map[string]interface{}) (map[string]interface{}, error) {
		return map[string]interface{}{"ok": true}, nil
	})
	waitV2Nodes(t, hub, 1)
	list := hub.List()
	if len(list) != 1 {
		t.Fatalf("want 1 node, got %v", list)
	}
	if _, ok := list[0]["core_version"]; !ok {
		t.Fatalf("list must include core_version key: %v", list[0])
	}
}

// Scripts: syntax + guard behaviour (no live-service side effects).
func TestV210ScriptsGuards(t *testing.T) {
	for _, f := range []string{"install.sh", "update.sh", "uninstall.sh", "install-node.sh"} {
		if out, err := exec.Command("bash", "-n", f).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s: %v %s", f, err, out)
		}
	}
	inst, _ := os.ReadFile("install.sh")
	is := string(inst)
	if !strings.Contains(is, "--reinstall") || !strings.Contains(is, "already installed") {
		t.Fatal("install.sh missing existing-install guard")
	}
	gi := strings.Index(is, "# --- existing-install guard")
	pi := strings.Index(is, "PANEL_PORT=\"$(pick_port)\"")
	if gi < 0 || pi < 0 || gi > pi {
		t.Fatal("install.sh guard must run before pick_port")
	}
	upd, _ := os.ReadFile("update.sh")
	us := string(upd)
	for _, want := range []string{"jooony-panel-linux-$ARCH", ".bak", "7f454c46", "systemctl restart jooony-panel.service"} {
		if !strings.Contains(us, want) {
			t.Fatalf("update.sh missing %q", want)
		}
	}
	if strings.Contains(us, "jooony-core-linux") || strings.Contains(us, "rm -rf") {
		t.Fatal("update.sh must not touch jooony-core or delete data")
	}
	un, _ := os.ReadFile("uninstall.sh")
	uns := string(un)
	for _, want := range []string{"[y/N]", "jooony-agent.service", "jc-tun-*.service", "sb-tun-*.service", "/usr/local/bin/jooony"} {
		if !strings.Contains(uns, want) {
			t.Fatalf("uninstall.sh missing %q", want)
		}
	}
	if strings.Contains(uns, "3x-ui") && strings.Contains(uns, "rm -rf /etc/3x-ui") {
		t.Fatal("uninstall.sh must not remove unrelated services")
	}
	// Dry refusal: empty stdin → default NO → abort, nothing removed.
	cmd := exec.Command("bash", "uninstall.sh")
	cmd.Env = append(os.Environ(), "SB_DIR="+filepath.Join(t.TempDir(), "nope"))
	cmd.Stdin = strings.NewReader("")
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "aborted") {
		t.Fatalf("uninstall must abort by default; got: %s", out)
	}
}
