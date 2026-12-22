package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeActiveMeta(t *testing.T, tmp string, m tunnelMeta) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(tmp, "units"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveTunnelMeta(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "units", tunUnit(m.ID)), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
}

// v1.1.2: exact integer port matching — 234 must NOT collide with 2340.
func TestV112ExactPortConflict(t *testing.T) {
	tmp := withTmpSB(t)
	writeActiveMeta(t, tmp, tunnelMeta{ID: "spof", Name: "Spof", Mode: "reality", Role: "iran", Ports: "2340"})

	if c := checkTunnelPortConflicts("", "reality", "", "234", "", "iran"); len(c) != 0 {
		t.Fatalf("234 wrongly collided with 2340: %v", c)
	}
	if c := checkTunnelPortConflicts("", "reality", "", "2340", "", "iran"); len(c) != 1 || !strings.Contains(c[0], "Spof") {
		t.Fatalf("expected 2340 collision, got %v", c)
	}
	// Comma lists and ranges compare as integers too.
	if c := checkTunnelPortConflicts("", "reality", "", "200-233", "", "iran"); len(c) != 0 {
		t.Fatalf("range 200-233 wrongly collided: %v", c)
	}
	if c := checkTunnelPortConflicts("", "reality", "", "2330-2350", "", "iran"); len(c) != 1 {
		t.Fatalf("range 2330-2350 should collide on 2340: %v", c)
	}
	if c := checkTunnelPortConflicts("spof", "reality", "", "2340", "", "iran"); len(c) != 0 {
		t.Fatalf("self id should be excluded: %v", c)
	}
	// Main create path must enforce conflicts even when name/id are empty.
	if _, st, err := applyTunnel(&tunnelReq{Mode: "reality", Role: "iran", Ports: "2340"}); st != 409 || err == nil {
		t.Fatalf("unnamed create should return 409, got status=%d err=%v", st, err)
	}
	if _, st, err := applyTunnel(&tunnelReq{Mode: "reality", Role: "iran", Ports: "234"}); st == 409 {
		t.Fatalf("234 must not conflict with 2340: err=%v", err)
	}
}

// v1.1.2: DELETE /api/tunnels removes the local tunnel AND the paired remote tunnel.
func TestV112PairedDeleteBothSides(t *testing.T) {
	tmp := withTmpSB(t)
	deleted := make(chan string, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tunnels/delete" && r.Method == http.MethodPost {
			var b struct {
				ID string `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			deleted <- b.ID
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)

	if err := os.MkdirAll(filepath.Join(tmp, "panel"), 0700); err != nil {
		t.Fatal(err)
	}
	nodes := []map[string]interface{}{{
		"id": "n-clod", "name": "Clod", "ip": "127.0.0.1", "port": u.Port(),
		"token": "tok-clod", "is_self": false, "role": "foreign",
	}}
	if err := saveServers(nodes); err != nil {
		t.Fatal(err)
	}
	writeActiveMeta(t, tmp, tunnelMeta{
		ID: "pair1", Name: "Pair1", Mode: "reality", Role: "iran", Ports: "234",
		RemoteNodeID: "n-clod", RemoteNodeIP: "127.0.0.1", RemoteTunnelID: "remote-pair1",
	})
	sessMu.Lock()
	sessions["v112test"] = time.Now().Add(time.Hour)
	sessMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/tunnels/delete", strings.NewReader(`{"id":"pair1"}`))
	req.AddCookie(&http.Cookie{Name: "session", Value: "v112test"})
	rec := httptest.NewRecorder()
	apiTunnelsDeleteHandler(rec, req)
	if rec.Code != 200 {
		t.Fatalf("delete status %d: %s", rec.Code, rec.Body.String())
	}
	var j map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
		t.Fatal(err)
	}
	if j["ok"] != true || j["remote_ok"] != true {
		t.Fatalf("expected local+remote ok, got %v", j)
	}
	select {
	case id := <-deleted:
		if id != "remote-pair1" {
			t.Fatalf("remote delete got id %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("remote node never received delete")
	}
	if _, err := os.Stat(tunnelDir("pair1")); !os.IsNotExist(err) {
		t.Fatalf("local tunnel dir still exists: %v", err)
	}
}

// v1.1.2: paired create rolls back Side 2 (deletes it) when Side 1 returns 409.
func TestV112PairedCreateRollbackOnSide1Fail(t *testing.T) {
	withTmpSB(t)
	var gotDelete string
	side2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/tunnel/apply-code":
			_, _ = w.Write([]byte(`{"ok":true,"tunnel_id":"exit42","connect_code":"sb2://testcode"}`))
		case "/api/tunnels/delete":
			var b struct {
				ID string `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			gotDelete = b.ID
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer side2.Close()
	side1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tunnel/apply-code" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"ok":false,"error":"port 2340 already used by tunnel \"Spof\""}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer side1.Close()
	u1, _ := url.Parse(side1.URL)
	u2, _ := url.Parse(side2.URL)
	nodes := []map[string]interface{}{
		{"id": "en", "name": "Iran", "ip": "127.0.0.1", "port": u1.Port(), "token": "e1", "is_self": false, "role": "iran"},
		{"id": "ex", "name": "Fin", "ip": "127.0.0.1", "port": u2.Port(), "token": "e2", "is_self": false, "role": "foreign"},
	}
	if err := saveServers(nodes); err != nil {
		t.Fatal(err)
	}
	out, st, err := createPairedTunnel(&tunnelReq{
		Mode: "reality", EntryID: "en", ExitID: "ex",
		EntryIP: "127.0.0.1", ExitIP: "127.0.0.1",
		Port: "8443", Ports: "234", SNI: "a.example.com", TunName: "t112",
	})
	if err != nil || st != 200 {
		t.Fatalf("status=%d err=%v", st, err)
	}
	if out["ok"] != false {
		t.Fatalf("expected ok=false, got %v", out)
	}
	if out["side2_rolled_back"] != true {
		t.Fatalf("expected side2_rolled_back=true, got %v (side2_error=%v)", out["side2_rolled_back"], out["side2_error"])
	}
	if gotDelete != "exit42" {
		t.Fatalf("expected rollback delete of exit42, got %q", gotDelete)
	}
}

// v1.1.2: switching wizard engine clears engine-specific hints (e.g. sni-spoof
// "best clean IP" label must not linger on hysteria2/reality/anytls).
func TestV112EngineSwitchResetsHints(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	start := strings.Index(pageHTML, "function selectS5Engine(eng){")
	end := strings.Index(pageHTML, "\ndocument.getElementById(\"s5Next1\")")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("selectS5Engine not found in pageHTML")
	}
	fn := pageHTML[start:end]
	script := `
var document = { _els: {}, querySelectorAll: function(){ return []; }, getElementById: function(id){ return document._els[id] || (document._els[id] = {innerHTML:"", textContent:"", style:{}}); } };
var s5 = { engine: "" };
function s5Msg(id, txt, bad){ document.getElementById(id).textContent = txt; }
` + fn + `
s5Msg("s5Msg3", "بهترین آی‌پی تمیز: 1.2.3.4", false);
selectS5Engine("hysteria2");
if (document.getElementById("s5Msg3").textContent !== "") throw new Error("s5Msg3 hint leaked: " + document.getElementById("s5Msg3").textContent);
if (s5.engine !== "hysteria2") throw new Error("engine not set");
if (document.getElementById("s5ProtoFields").innerHTML !== "") throw new Error("proto fields not cleared");
console.log("PASS");
`
	out, err := exec.Command("node", "-e", script).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("node check failed: %v\n%s", err, out)
	}
}
