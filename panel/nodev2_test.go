package main

// Node v2 end-to-end tests: an in-process Mother (real HTTP + WebSocket
// server) and real WebSocket Agent nodes on 127.0.0.1 ephemeral ports. The
// only seam is the agent's local command executor (systemd/sing-box/core
// binaries are unavailable in unit tests); the WebSocket transport, HMAC
// signing, token flow, reconnect/heartbeat and the orchestrator are all real.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func startV2Mother(t *testing.T) (*nodeV2Server, *nodeV2Hub, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	srv := newNodeV2Server(filepath.Join(dir, "mother"))
	mux := http.NewServeMux()
	mux.HandleFunc("/node/v2/ws", srv.wsHandler)
	mux.HandleFunc("/api/nodes/v2/bootstrap", srv.bootstrapHandler)
	mux.HandleFunc("/api/nodes/v2/list", srv.listHandler)
	mux.HandleFunc("/api/nodes/v2/pairs", srv.pairHandler)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return srv, srv.hub, ts
}

// v2RecExec is the deterministic local executor injected into each test agent.
type v2RecExec struct {
	node    string
	ev      *eventLog
	mu      sync.Mutex
	fail    bool
	applied map[string]bool
}

func (r *v2RecExec) setFail(v bool) {
	r.mu.Lock()
	r.fail = v
	r.mu.Unlock()
}

func (r *v2RecExec) isApplied(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.applied[id]
}

func (r *v2RecExec) Exec(cmd string, payload map[string]interface{}) (map[string]interface{}, error) {
	id := asStr(payload["id"])
	r.ev.add(r.node + ":" + cmd)
	switch cmd {
	case "apply":
		r.mu.Lock()
		fail := r.fail
		r.mu.Unlock()
		if fail {
			return nil, fmt.Errorf("simulated apply failure on %s", r.node)
		}
		r.mu.Lock()
		if r.applied == nil {
			r.applied = map[string]bool{}
		}
		r.applied[id] = true
		r.mu.Unlock()
		return map[string]interface{}{"ok": true, "id": id}, nil
	case "delete":
		r.mu.Lock()
		delete(r.applied, id)
		r.mu.Unlock()
		return map[string]interface{}{"ok": true}, nil
	case "health", "status":
		r.mu.Lock()
		active := r.applied[id]
		r.mu.Unlock()
		state := "inactive"
		if active {
			state = "active"
		}
		return map[string]interface{}{
			"active":    active,
			"state":     state,
			"sessions":  4,
			"profile":   "balanced",
			"transport": "tcp",
			"health":    map[string]interface{}{"active_profile": "balanced", "sessions": 4},
		}, nil
	case "ping":
		r.mu.Lock()
		active := r.applied[id]
		r.mu.Unlock()
		return map[string]interface{}{"active": active, "ready": active}, nil
	case "start", "restart":
		return map[string]interface{}{"active": true, "state": "active"}, nil
	case "stop":
		return map[string]interface{}{"active": false, "state": "inactive"}, nil
	}
	return map[string]interface{}{"ok": true}, nil
}

func startV2Agent(t *testing.T, ctx context.Context, motherURL, token, name, stateDir string, exec NodeExec) {
	t.Helper()
	go func() {
		_ = runAgent(agentOptions{
			Ctx: ctx, Mother: motherURL, Bootstrap: token, Name: name,
			StateDir: stateDir, Exec: exec,
		})
	}()
}

func waitV2Nodes(t *testing.T, hub *nodeV2Hub, want int) map[string]string {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		nodes := hub.List()
		online := 0
		for _, n := range nodes {
			if n["online"].(bool) {
				online++
			}
		}
		if online >= want {
			out := map[string]string{}
			for _, n := range nodes {
				out[n["name"].(string)] = n["id"].(string)
			}
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d online nodes (have %d): %v", want, online, nodes)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func v2Index(evs []string, s string) int {
	for i, e := range evs {
		if e == s {
			return i
		}
	}
	return -1
}

func v2Before(evs []string, a, b string) bool {
	ia, ib := v2Index(evs, a), v2Index(evs, b)
	return ia >= 0 && ib >= 0 && ia < ib
}

func v2Contains(evs []string, s string) bool { return v2Index(evs, s) >= 0 }

// 1) One-time bootstrap token joins Entry + Exit; a second use is rejected.
func TestNodeV2JoinSingleUseToken(t *testing.T) {
	_, hub, ts := startV2Mother(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	b := hub.NewBootstrap("entry")
	exec := &v2RecExec{node: "entry", ev: &eventLog{}}
	startV2Agent(t, ctx, ts.URL, b.Token, "entry", filepath.Join(t.TempDir(), "entry"), exec.Exec)
	ids := waitV2Nodes(t, hub, 1)
	if ids["entry"] == "" {
		t.Fatal("entry did not register")
	}

	// Second use of the same bootstrap token must be rejected.
	c, _, err := websocket.DefaultDialer.Dial(agentWSURL(ts.URL), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if err := c.WriteJSON(nodeV2HelloMsg{Token: b.Token, Name: "dup"}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ack nodeV2HelloAck
	if err := c.ReadJSON(&ack); err != nil {
		t.Fatalf("read ack: %v", err)
	}
	if ack.OK {
		t.Fatalf("reused bootstrap token was accepted: %+v", ack)
	}
	if !strings.Contains(ack.Error, "already used") {
		t.Fatalf("unexpected rejection reason: %q", ack.Error)
	}

	// A bogus token is rejected too.
	c2, _, err := websocket.DefaultDialer.Dial(agentWSURL(ts.URL), nil)
	if err == nil {
		_ = c2.WriteJSON(nodeV2HelloMsg{Token: "deadbeefbogus", Name: "dup2"})
		var ack2 nodeV2HelloAck
		_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
		_ = c2.ReadJSON(&ack2)
		_ = c2.Close()
		if ack2.OK {
			t.Fatal("bogus token accepted")
		}
	}
}

// 2) Create/apply/start/restart/health/ping/delete for a Remote⇄Remote pair.
func TestNodeV2RemotePairLifecycle(t *testing.T) {
	_, hub, ts := startV2Mother(t)
	ev := &eventLog{}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bEntry := hub.NewBootstrap("entry")
	bExit := hub.NewBootstrap("exit")
	entryExec := &v2RecExec{node: "entry", ev: ev}
	exitExec := &v2RecExec{node: "exit", ev: ev}
	startV2Agent(t, ctx, ts.URL, bEntry.Token, "entry", filepath.Join(dir, "entry"), entryExec.Exec)
	startV2Agent(t, ctx, ts.URL, bExit.Token, "exit", filepath.Join(dir, "exit"), exitExec.Exec)
	ids := waitV2Nodes(t, hub, 2)
	entryID, exitID := ids["entry"], ids["exit"]

	orch := newOrchestrator(hub.handle, "")
	spec := pairSpec{
		ID: "tun2", Engine: "singbox", Mode: "direct",
		EntryNode: entryID, ExitNode: exitID,
		Sides: map[string]map[string]interface{}{
			"entry": {"mode": "ws", "role": "iran"},
			"exit":  {"mode": "ws", "role": "foreign"},
		},
		ReadyTimeout: 2 * time.Second,
	}
	if err := orch.Create(spec); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// apply: listener (exit on direct) must be applied + ready before dialer (entry).
	ev.reset()
	if _, err := orch.Apply(spec); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !v2Before(ev.list(), "exit:apply", "entry:apply") {
		t.Fatalf("listener-first violated: %v", ev.list())
	}
	if !v2Before(ev.list(), "exit:ping", "entry:apply") {
		t.Fatalf("expected listener readiness ping before dialer apply: %v", ev.list())
	}

	// start / restart: listener first.
	ev.reset()
	if err := orch.Action(spec, "start"); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !v2Before(ev.list(), "exit:start", "entry:start") {
		t.Fatalf("start order violated: %v", ev.list())
	}
	ev.reset()
	if err := orch.Action(spec, "restart"); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if !v2Before(ev.list(), "exit:restart", "entry:restart") {
		t.Fatalf("restart order violated: %v", ev.list())
	}

	// health: ONE normalized schema aggregated from both nodes.
	st := orch.Status(spec)
	if !st.Active || st.Sessions != 4 || st.Profile != "balanced" || st.Transport != "tcp" {
		t.Fatalf("status not normalized/merged: %+v", st)
	}
	if st.Listener.NodeID != exitID || st.Dialer.NodeID != entryID {
		t.Fatalf("listener/dialer misassigned: %+v", st)
	}
	if !st.Listener.Active || !st.Dialer.Active {
		t.Fatalf("expected both sides active: %+v", st)
	}

	// ping: same normalized schema.
	pg := orch.Ping(spec)
	if pg["tcp_ok"] != true || pg["active"] != true || pg["sessions"] != 4 {
		t.Fatalf("ping schema wrong: %v", pg)
	}

	// delete: both sides.
	ev.reset()
	if err := orch.Delete(spec); err != nil {
		t.Fatalf("delete: %v", err)
	}
	evs := ev.list()
	if !v2Contains(evs, "exit:delete") || !v2Contains(evs, "entry:delete") {
		t.Fatalf("delete did not hit both sides: %v", evs)
	}
	if entryExec.isApplied("tun2") || exitExec.isApplied("tun2") {
		t.Fatal("tunnel still applied after delete")
	}
}

// 3) Failure on the dialer side cleanly rolls the listener back.
func TestNodeV2RollbackOnDialerFailure(t *testing.T) {
	_, hub, ts := startV2Mother(t)
	ev := &eventLog{}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bEntry := hub.NewBootstrap("entry")
	bExit := hub.NewBootstrap("exit")
	entryExec := &v2RecExec{node: "entry", ev: ev}
	exitExec := &v2RecExec{node: "exit", ev: ev}
	startV2Agent(t, ctx, ts.URL, bEntry.Token, "entry", filepath.Join(dir, "entry"), entryExec.Exec)
	startV2Agent(t, ctx, ts.URL, bExit.Token, "exit", filepath.Join(dir, "exit"), exitExec.Exec)
	ids := waitV2Nodes(t, hub, 2)

	orch := newOrchestrator(hub.handle, "")
	spec := pairSpec{
		ID: "tun2", Engine: "singbox", Mode: "direct",
		EntryNode: ids["entry"], ExitNode: ids["exit"],
		ReadyTimeout: 2 * time.Second,
	}
	// Direct mode → listener=exit, dialer=entry. Make the dialer apply fail.
	entryExec.setFail(true)
	ev.reset()
	if _, err := orch.Apply(spec); err == nil {
		t.Fatalf("expected dialer apply failure; events=%v", ev.list())
	}
	evs := ev.list()
	if !v2Contains(evs, "exit:apply") {
		t.Fatalf("listener should have been applied first: %v", evs)
	}
	if !v2Contains(evs, "entry:apply") {
		t.Fatalf("dialer apply should have been attempted: %v", evs)
	}
	if !v2Contains(evs, "exit:delete") {
		t.Fatalf("listener should have been rolled back (deleted): %v", evs)
	}
	if v2Index(evs, "exit:delete") < v2Index(evs, "exit:apply") {
		t.Fatalf("rollback delete preceded listener apply: %v", evs)
	}
	if exitExec.isApplied("tun2") {
		t.Fatal("listener tunnel left applied after rollback")
	}
	entryExec.setFail(false)
}

// 4) Reconnect after an agent disconnect restores online status.
func TestNodeV2ReconnectRestoresOnline(t *testing.T) {
	_, hub, ts := startV2Mother(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	b := hub.NewBootstrap("entry")
	exec := &v2RecExec{node: "entry", ev: &eventLog{}}
	startV2Agent(t, ctx, ts.URL, b.Token, "entry", filepath.Join(dir, "entry"), exec.Exec)
	ids := waitV2Nodes(t, hub, 1)
	id := ids["entry"]

	gen0 := hub.ConnGen(id)
	if gen0 != 1 {
		t.Fatalf("expected connection generation 1, got %d", gen0)
	}
	if !hub.isOnline(id) {
		t.Fatal("entry should be online")
	}
	if !hub.Kick(id) {
		t.Fatal("kick failed")
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		if hub.ConnGen(id) > gen0 && hub.isOnline(id) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent did not reconnect: gen=%d online=%v", hub.ConnGen(id), hub.isOnline(id))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Reconnect uses the saved secret → same node, no duplicate registry entry.
	if n := len(hub.List()); n != 1 {
		t.Fatalf("expected 1 node after reconnect, got %d", n)
	}
	// Per-node secret is stored chmod 600 on the node.
	st, err := os.Stat(filepath.Join(dir, "entry", "agent_secret.json"))
	if err != nil {
		t.Fatalf("agent secret not saved: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("agent secret mode = %o, want 0600", st.Mode().Perm())
	}
}

// HMAC envelope rejects tampering/replay; bootstrap API requires auth.
func TestNodeV2EnvelopeAndBootstrapAuth(t *testing.T) {
	secret := "s3cr3t"
	env := makeEnv(secret, "req-1", "health", []byte(`{"id":"tun2"}`))
	if !nodeV2Verify(secret, &env) {
		t.Fatal("valid envelope failed verification")
	}
	tampered := env
	tampered.Payload = json.RawMessage(`{"id":"evil"}`)
	if nodeV2Verify(secret, &tampered) {
		t.Fatal("tampered payload verified")
	}
	if nodeV2Verify("wrong-secret", &env) {
		t.Fatal("wrong secret verified")
	}
	// Replay of the same id is rejected.
	seen := &seenSet{}
	if !seen.check(env.ID, env.TS) {
		t.Fatal("first request id should pass")
	}
	if seen.check(env.ID, env.TS) {
		t.Fatal("replayed request id should be rejected")
	}

	_, _, ts := startV2Mother(t)
	// Bootstrap API must reject unauthenticated callers.
	resp, err := http.Post(ts.URL+"/api/nodes/v2/bootstrap", "application/json", strings.NewReader(`{"name":"x"}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bootstrap without auth: got HTTP %d, want 401", resp.StatusCode)
	}
	// Pair API also requires auth.
	resp2, err := http.Post(ts.URL+"/api/nodes/v2/pairs", "application/json", strings.NewReader(`{"op":"status","id":"x"}`))
	if err != nil {
		t.Fatalf("post pairs: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pairs without auth: got HTTP %d, want 401", resp2.StatusCode)
	}
}
