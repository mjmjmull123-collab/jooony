package main

// v2.1.3 unit tests:
//   - every Node v2 frontend /api/nodes/v2/* route is registered and answers JSON
//     (never the SPA HTML fallback that caused "Unexpected token '<'")
//   - atomic self-update path (temp file in same dir + rename, .bak kept, no ETXTBSY)
//   - Iran-only TX/RX aggregation (zero Mother/foreign leak when 0 Iran servers)
//   - Settings/Dashboard wiring of Node v2 + balanced servers grid CSS

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func testAuthedRequest(method, path, body string, authed bool) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if authed {
		r.AddCookie(&http.Cookie{Name: "session", Value: newSession()})
	}
	return r
}

func TestV213NodeV2RoutesAllExistAndJSON(t *testing.T) {
	html, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`/api/nodes/v2/[a-z][a-z-]*`)
	found := map[string]bool{}
	for _, m := range re.FindAllString(string(html), -1) {
		found[m] = true
	}
	for _, want := range []string{
		"/api/nodes/v2/ping", "/api/nodes/v2/edit", "/api/nodes/v2/action",
		"/api/nodes/v2/update", "/api/nodes/v2/clean-tunnels",
		"/api/nodes/v2/bootstrap", "/api/nodes/v2/list",
		"/api/nodes/v2/pairs", "/api/nodes/v2/remove",
	} {
		if !found[want] {
			t.Fatalf("frontend no longer calls %s (test out of sync?)", want)
		}
	}

	h := newNodeV2Hub(t.TempDir())
	h.nodes["n1"] = &nodeV2Record{ID: "n1", Name: "شاتل", Version: panelVersion}
	srv := &nodeV2Server{hub: h}
	routes := nodeV2APIRoutes(srv)
	for p := range found {
		if _, ok := routes[p]; !ok {
			t.Fatalf("frontend calls %s but nodeV2APIRoutes has no handler", p)
		}
	}

	// main.go must register every route through the shared table and guard the
	// prefix with a JSON 404 (no HTML fallback for unknown /api/nodes/v2/*).
	mainSrc, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	ms := string(mainSrc)
	for _, want := range []string{
		"nodeV2APIRoutes(nodeV2Srv)", `mux.HandleFunc("/api/nodes/v2/", nodeV2JSONNotFound)`,
		`if strings.HasPrefix(sub, "api/nodes/v2/")`, "nodeV2JSONNotFound(w, r)",
	} {
		if !strings.Contains(ms, want) {
			t.Fatalf("main.go missing route wiring: %q", want)
		}
	}

	// Every Node v2 button route must answer clean JSON, even on errors.
	cases := []struct {
		path string
		body string
	}{
		{"/api/nodes/v2/ping", `{"id":"missing"}`},
		{"/api/nodes/v2/edit", `{"id":"missing","name":"x"}`},
		{"/api/nodes/v2/action", `{"id":"missing","action":"restart_agent"}`},
		{"/api/nodes/v2/update", `{"id":"missing"}`},
		{"/api/nodes/v2/clean-tunnels", `{"id":"missing"}`},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		routes[c.path](rec, testAuthedRequest(http.MethodPost, c.path, c.body, true))
		body := rec.Body.String()
		if strings.HasPrefix(strings.TrimSpace(body), "<") || strings.Contains(body, "<!DOCTYPE") {
			t.Fatalf("%s returned HTML fallback: %q", c.path, body[:minInt(len(body), 80)])
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Fatalf("%s content-type = %q, want JSON", c.path, ct)
		}
		var j map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
			t.Fatalf("%s invalid JSON: %v body=%q", c.path, err, body)
		}
		if ok, _ := j["ok"].(bool); ok {
			t.Fatalf("%s: unknown node should not be ok=true: %v", c.path, j)
		}
	}

	// Unauthenticated → 401 JSON, never HTML.
	rec := httptest.NewRecorder()
	routes["/api/nodes/v2/ping"](rec, testAuthedRequest(http.MethodPost, "/api/nodes/v2/ping", `{"id":"n1"}`, false))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/json") || strings.Contains(rec.Body.String(), "<") {
		t.Fatalf("unauth response not clean JSON: %q", rec.Body.String())
	}

	// Wrong method → JSON 405, not empty body.
	rec = httptest.NewRecorder()
	routes["/api/nodes/v2/ping"](rec, testAuthedRequest(http.MethodGet, "/api/nodes/v2/ping", "", true))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET ping status = %d, want 405", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &map[string]interface{}{}); err != nil {
		t.Fatalf("405 body not JSON: %q", rec.Body.String())
	}

	// Unknown /api/nodes/v2/* path → JSON 404, not HTML.
	rec = httptest.NewRecorder()
	nodeV2JSONNotFound(rec, testAuthedRequest(http.MethodPost, "/api/nodes/v2/nope", "", true))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("fallback status=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Registered but offline node → Persian offline error.
	rec = httptest.NewRecorder()
	routes["/api/nodes/v2/ping"](rec, testAuthedRequest(http.MethodPost, "/api/nodes/v2/ping", `{"id":"n1"}`, true))
	var pj map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &pj)
	if pj["error"] != v2ErrOffline {
		t.Fatalf("offline ping error = %v, want %q", pj["error"], v2ErrOffline)
	}
	if !strings.Contains(pj["error"].(string), "آفلاین") {
		t.Fatalf("offline error is not Persian: %v", pj["error"])
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestV213AtomicSwapBinary(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "jooony-panel")
	if err := os.WriteFile(target, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	// Simulate a running process holding the old inode open (ETXTBSY source).
	running, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer running.Close()

	if err := atomicSwapBinary(target, []byte("NEW-BINARY")); err != nil {
		t.Fatalf("atomicSwapBinary: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "NEW-BINARY" {
		t.Fatalf("target content = %q err=%v, want NEW-BINARY", got, err)
	}
	bak, err := os.ReadFile(target + ".bak")
	if err != nil || string(bak) != "OLD-BINARY" {
		t.Fatalf("backup = %q err=%v, want OLD-BINARY", bak, err)
	}
	old, _ := os.ReadFile(target + ".bak")
	if string(old) != "OLD-BINARY" {
		t.Fatalf("running inode should keep serving old content, got %q", old)
	}
	st, _ := os.Stat(target)
	if st.Mode().Perm() != 0755 {
		t.Fatalf("mode = %o, want 0755", st.Mode().Perm())
	}
	// No temp leftovers in the same directory.
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".jooony-panel-new-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	// Running handle still reads the old bytes (rename semantics, no truncation).
	buf := make([]byte, 10)
	n, _ := running.ReadAt(buf, 0)
	if string(buf[:n]) != "OLD-BINARY" {
		t.Fatalf("running handle altered: %q", string(buf[:n]))
	}

	// The agent update path must use the atomic helper, not WriteFile(exe+".new").
	src, err := os.ReadFile("agentv2.go")
	if err != nil {
		t.Fatal(err)
	}
	as := string(src)
	if !strings.Contains(as, "atomicSwapBinary(exe, b)") {
		t.Fatal("agentUpdate does not use atomicSwapBinary")
	}
	if strings.Contains(as, `WriteFile(exe+".new"`) || strings.Contains(as, `Rename(exe+".new"`) {
		t.Fatal("agentUpdate still stages with a fixed .new path")
	}
}

func TestV213IranOnlyTrafficAggregation(t *testing.T) {
	withTmpSB(t)
	defer func() { globalNodeV2 = nil }()

	nodes := []map[string]interface{}{
		{"id": "ir1", "name": "ایران-۱", "role": "iran", "tx_bytes": 1000.0, "rx_bytes": 2000.0, "quota_gb": 50.0},
		{"id": "fr1", "name": "خارج", "role": "foreign", "tx_bytes": 99999.0, "rx_bytes": 88888.0, "quota_gb": 10.0},
	}
	if err := saveServers(nodes); err != nil {
		t.Fatal(err)
	}
	h := newNodeV2Hub(t.TempDir())
	h.nodes["v2ir"] = &nodeV2Record{ID: "v2ir", Name: "شاتل", Role: "iran", QuotaGB: 100,
		Telemetry: map[string]interface{}{"tx_bytes": 500.0, "rx_bytes": 700.0, "iface": "eth0"}}
	h.nodes["v2fr"] = &nodeV2Record{ID: "v2fr", Name: "خارج-۲", Role: "foreign",
		Telemetry: map[string]interface{}{"tx_bytes": 55555.0, "rx_bytes": 77777.0, "iface": "wg0"}}
	globalNodeV2 = &nodeV2Server{hub: h}

	stats := netStats()
	iran, ok := stats["iran"].(map[string]interface{})
	if !ok {
		t.Fatalf("netStats missing iran block: %v", stats)
	}
	if got := iran["servers"]; got != 2 {
		t.Fatalf("iran.servers = %v, want 2", got)
	}
	if got := iran["tx_total"]; got != int64(1500) {
		t.Fatalf("iran.tx_total = %v, want 1500 (no foreign leak)", got)
	}
	if got := iran["rx_total"]; got != int64(2700) {
		t.Fatalf("iran.rx_total = %v, want 2700 (no foreign leak)", got)
	}
	if got := iran["quota_total_gb"]; got != 150.0 {
		t.Fatalf("iran.quota_total_gb = %v, want 150", got)
	}
	if got := iran["iface"]; got != "eth0" {
		t.Fatalf("iran.iface = %v, want eth0", got)
	}

	// Zero Iran servers: mother/foreign traffic must NOT leak in.
	if err := saveServers([]map[string]interface{}{
		{"id": "fr1", "name": "خارج", "role": "foreign", "tx_bytes": 99999.0, "rx_bytes": 88888.0},
	}); err != nil {
		t.Fatal(err)
	}
	h.nodes["v2ir"].Role = "foreign"
	stats = netStats()
	iran = stats["iran"].(map[string]interface{})
	if iran["servers"] != 0 || iran["tx_total"] != int64(0) || iran["rx_total"] != int64(0) || iran["iface"] != "" {
		t.Fatalf("zero-Iran aggregation leaked data: %v", iran)
	}
	// Local eth0 totals exist on the host but must be excluded from iran block.
	if lt, _ := stats["tx_total"].(int64); lt < 0 {
		t.Fatalf("unexpected local tx_total: %v", stats["tx_total"])
	}
}

func TestV213NodeV2MetaAndVersionWait(t *testing.T) {
	h := newNodeV2Hub(t.TempDir())
	h.nodes["n1"] = &nodeV2Record{ID: "n1", Name: "شاتل", Version: "2.1.2"}
	q := 75
	if !h.SetMeta("v2:n1", "ایران", &q) {
		t.Fatal("SetMeta failed for registered node")
	}
	rec := h.record("n1")
	if rec.Role != "iran" || rec.QuotaGB != 75 {
		t.Fatalf("SetMeta role=%q quota=%d, want iran/75", rec.Role, rec.QuotaGB)
	}
	if out := h.recordOut(rec); out["role"] != "iran" || out["quota_gb"] != 75 {
		t.Fatalf("recordOut missing role/quota: %v", out)
	}
	if normalizeRole("خارج") != "foreign" || normalizeRole("Foreign") != "foreign" || normalizeRole("ایران") != "iran" {
		t.Fatal("normalizeRole mapping broken")
	}

	srv := &nodeV2Server{hub: h}
	if srv.waitNodeVersion("n1", "2.1.2", 60*time.Millisecond) {
		t.Fatal("offline node must not satisfy waitNodeVersion")
	}
	h.conns["n1"] = &nodeV2Conn{nodeID: "n1", done: make(chan struct{})}
	if !srv.waitNodeVersion("n1", "2.1.2", 200*time.Millisecond) {
		t.Fatal("online node with matching version should satisfy waitNodeVersion")
	}
	if srv.waitNodeVersion("n1", "2.1.6", 60*time.Millisecond) {
		t.Fatal("online node with old version must not satisfy waitNodeVersion for new version")
	}
	h.nodes["n1"].Version = "2.1.6"
	if !srv.waitNodeVersion("n1", "2.1.6", 200*time.Millisecond) {
		t.Fatal("reconnected node with new version should satisfy waitNodeVersion")
	}
}

func TestV213TuningV2Resolution(t *testing.T) {
	withTmpSB(t)
	defer func() { globalNodeV2 = nil }()
	h := newNodeV2Hub(t.TempDir())
	h.nodes["n1"] = &nodeV2Record{ID: "n1", Name: "شاتل", IP: "203.0.113.9"}
	globalNodeV2 = &nodeV2Server{hub: h}

	tg, errStr := resolveTuningTarget("v2:n1")
	if errStr != "" || tg.V2ID != "n1" {
		t.Fatalf("resolveTuningTarget(v2:n1) = %+v, %q", tg, errStr)
	}
	tg, errStr = resolveTuningTarget("n1")
	if errStr != "" || tg.V2ID != "n1" {
		t.Fatalf("resolveTuningTarget(n1 fallback) = %+v, %q", tg, errStr)
	}
	if _, errStr := resolveTuningTarget("v2:missing"); errStr == "" {
		t.Fatal("missing v2 node should error")
	}
	if rec := resolveV2Node("", "203.0.113.9"); rec == nil || rec.ID != "n1" {
		t.Fatalf("resolveV2Node by IP failed: %v", rec)
	}
}

func TestV213ScriptsAndFrontendWiring(t *testing.T) {
	upd, err := os.ReadFile("update.sh")
	if err != nil {
		t.Fatal(err)
	}
	us := string(upd)
	for _, want := range []string{
		"/usr/local/bin/jooony-panel", "jooony-agent.service", "jooony-panel.service",
		"ExecStart=", ".bak", "mktemp", "mv -f", "7f454c46", "systemctl restart jooony-panel.service",
		"jooony-panel-linux-$ARCH",
	} {
		if !strings.Contains(us, want) {
			t.Fatalf("update.sh missing %q", want)
		}
	}
	if strings.Contains(us, "jooony-core-linux") || strings.Contains(us, "rm -rf") {
		t.Fatal("update.sh must not touch jooony-core or delete data")
	}

	html, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	hs := string(html)
	for _, want := range []string{
		`.srv-grid,.grid.srv-grid{grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}`,
		`@media (min-width:1200px)`,
		`class="grid srv-grid"`,
		`data-role="`, `role-txt`,
		`/api/nodes/v2/list`, `Node v2`,
		`dashSlimNoIran`, `v2WaitUpdated`, `v2UpdatingWait`,
	} {
		if !strings.Contains(hs, want) {
			t.Fatalf("index.html missing v2.1.3 wiring: %q", want)
		}
	}
	if strings.Contains(hs, `grid g4 srv-grid`) {
		t.Fatal("index.html still uses g4 on server grids (skewed desktop layout)")
	}
	if strings.Count(hs, `class="grid srv-grid"`) < 2 {
		t.Fatal("both legacy and Node v2 server grids must use grid srv-grid")
	}
	// Each Node v2 button handler must define `d` locally (previous ReferenceError).
	for _, fn := range []string{"v2NodePing", "v2NodeEdit", "v2NodeRestart", "v2NodeUpdate", "v2NodeClean"} {
		idx := strings.Index(hs, "function "+fn+"(")
		if idx < 0 {
			t.Fatalf("missing JS function %s", fn)
		}
		chunk := hs[idx:]
		if end := strings.Index(chunk, "\nfunction "); end > 0 {
			chunk = chunk[:end]
		}
		if !strings.Contains(chunk, "var d = I18N[lang]") {
			t.Fatalf("%s uses undefined `d` (ReferenceError risk)", fn)
		}
	}
}
