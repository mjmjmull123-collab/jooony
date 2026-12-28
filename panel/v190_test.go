package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// v1.9.0 remote node-to-node orchestration self-checks.
// Uses httptest mock remote nodes — no network, no core binary required.

// localNonLoopbackIP returns a real local non-loopback IPv4 so that
// jcValidPeerIP accepts the mock node IPs while the servers still accept
// connections (bound to 0.0.0.0).
func localNonLoopbackIP() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			ip := ipnet.IP.To4()
			if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				return ip.String()
			}
		}
	}
	return "127.0.0.1"
}

type mockCoreNode struct {
	*httptest.Server
	mu         sync.Mutex
	applies    []jcMeta
	deletes    []string
	actions    []string
	seq        int
	failApply  bool
	localIP    string
	localPort  int
	hActive    bool
	hSessions  int
	hProfile   string
	hTransport string
	tag        string
	log        *eventLog
}

// eventLog records cross-node ordering (apply/action/ping) for v2.1.0 tests.
type eventLog struct {
	mu sync.Mutex
	ev []string
}

func (e *eventLog) add(s string) {
	e.mu.Lock()
	e.ev = append(e.ev, s)
	e.mu.Unlock()
}

func (e *eventLog) reset() {
	e.mu.Lock()
	e.ev = nil
	e.mu.Unlock()
}

func (e *eventLog) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.ev))
	copy(out, e.ev)
	return out
}

func (m *mockCoreNode) record(s string) {
	if m.log == nil {
		return
	}
	m.log.add(m.tag + " " + s)
}

func newMockCoreNode(t *testing.T, failApply bool) *mockCoreNode {
	t.Helper()
	m := &mockCoreNode{failApply: failApply, localIP: localNonLoopbackIP(), hActive: true, hProfile: "balanced", hTransport: "tcp"}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", m.handleHealth)
	mux.HandleFunc("/api/core/health", m.handleCoreHealth)
	mux.HandleFunc("/api/core/tunnels/apply", m.handleApply)
	mux.HandleFunc("/api/core/tunnels/delete", m.handleDelete)
	mux.HandleFunc("/api/core/tunnels/action", m.handleAction)
	mux.HandleFunc("/api/core/tunnels/ping", m.handlePing)
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("mock listen: %v", err)
	}
	m.localPort = ln.Addr().(*net.TCPAddr).Port
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = ln
	srv.Start()
	m.Server = srv
	t.Cleanup(m.Server.Close)
	return m
}

func (m *mockCoreNode) hostPort() string {
	return net.JoinHostPort(m.localIP, fmt.Sprintf("%d", m.localPort))
}

func (m *mockCoreNode) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// handleCoreHealth answers /api/core/health?id= with a per-tunnel payload so
// the v2.1.0 list aggregation can be exercised (sessions/profile/transport).
func (m *mockCoreNode) handleCoreHealth(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	act, sess, prof, tr := m.hActive, m.hSessions, m.hProfile, m.hTransport
	m.mu.Unlock()
	state := "active"
	if !act {
		state = "inactive"
	}
	out := map[string]interface{}{
		"ok": true, "id": r.URL.Query().Get("id"), "active": act, "state": state,
		"health_port": 12345,
	}
	if act {
		out["health"] = map[string]interface{}{
			"ok": true, "core": "0.6.1", "role": "entry", "mode": "direct",
			"active_transport": tr, "active_profile": prof, "sessions": sess,
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (m *mockCoreNode) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID   string `json:"id"`
		Meta jcMeta `json:"meta"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	m.record("apply")
	m.mu.Lock()
	m.seq++
	m.applies = append(m.applies, req.Meta)
	s := m.seq
	m.mu.Unlock()
	if m.failApply {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"ok":false,"error":"mock apply failure"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
	_ = s
}

func (m *mockCoreNode) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID    string `json:"id"`
		Local bool   `json:"local_only"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.deletes = append(m.deletes, req.ID)
	_ = req.Local
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (m *mockCoreNode) handleAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	m.record("action:" + req.Action)
	m.mu.Lock()
	m.actions = append(m.actions, req.Action)
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (m *mockCoreNode) handlePing(w http.ResponseWriter, r *http.Request) {
	m.record("ping")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"verdict":"ok"}`))
}

func (m *mockCoreNode) lastMeta() jcMeta {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.applies) == 0 {
		return jcMeta{}
	}
	return m.applies[len(m.applies)-1]
}

func (m *mockCoreNode) applyCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.applies)
}

func (m *mockCoreNode) deleteCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.deletes)
}

func (m *mockCoreNode) actionCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.actions)
}

func writeTestServersRemote(t *testing.T, entry, exit *mockCoreNode) {
	t.Helper()
	nodes := []map[string]interface{}{
		{"id": "node-entry", "name": "entry-node", "ip": entry.localIP, "port": fmt.Sprintf("%d", entry.localPort), "token": "tok-entry", "role": "foreign"},
		{"id": "node-exit", "name": "exit-node", "ip": exit.localIP, "port": fmt.Sprintf("%d", exit.localPort), "token": "tok-exit", "role": "foreign"},
	}
	if err := saveServers(nodes); err != nil {
		t.Fatalf("saveServers: %v", err)
	}
}

func sessionCookie(t *testing.T) *http.Cookie {
	t.Helper()
	tok := newSession()
	return &http.Cookie{Name: "session", Value: tok}
}

func fakeCore(t *testing.T, tmp string) {
	t.Helper()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	script := `#!/usr/bin/env python3
import sys, json
if len(sys.argv) > 1 and sys.argv[1] == "genkey":
    print(json.dumps({"key":"k","public":"p","psk":"s"}))
    sys.exit(0)
sys.exit(1)
`
	if err := os.WriteFile(filepath.Join(binDir, "jooony-core"), []byte(script), 0755); err != nil {
		t.Fatalf("write jooony-core: %v", err)
	}
}

func TestV190RemotePairCreate(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)

	body := map[string]interface{}{
		"name":        "rp-test",
		"mode":        "direct",
		"transport":   "tcp",
		"profile":     "adaptive",
		"tunnel_port": "18443",
		"ports":       "18080",
		"protocol":    "both",
		"entry_id":    "node-entry",
		"exit_id":     "node-exit",
		"regen_keys":  false,
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/create", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreCreateHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK         bool   `json:"ok"`
		ID         string `json:"id"`
		RemotePair bool   `json:"remote_pair"`
		EntryNode  string `json:"entry_node"`
		ExitNode   string `json:"exit_node"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK {
		t.Fatalf("create not ok: %s", resp.Error)
	}
	if !resp.RemotePair {
		t.Fatalf("expected remote_pair=true in response")
	}
	if resp.EntryNode != "node-entry" || resp.ExitNode != "node-exit" {
		t.Fatalf("unexpected entry/exit node: %q/%q", resp.EntryNode, resp.ExitNode)
	}

	// Apply order: exit (B) first, then entry (A).
	if exit.applyCount() != 1 {
		t.Fatalf("exit node apply count=%d want 1", exit.applyCount())
	}
	if entry.applyCount() != 1 {
		t.Fatalf("entry node apply count=%d want 1", entry.applyCount())
	}
	exitMeta := exit.lastMeta()
	entryMeta := entry.lastMeta()
	if exitMeta.Role != "exit" || exitMeta.PeerNodeID != "node-entry" {
		t.Fatalf("exit meta wrong: role=%q peer_node_id=%q", exitMeta.Role, exitMeta.PeerNodeID)
	}
	if entryMeta.Role != "entry" || entryMeta.PeerNodeID != "node-exit" {
		t.Fatalf("entry meta wrong: role=%q peer_node_id=%q", entryMeta.Role, entryMeta.PeerNodeID)
	}
	// Each side dials the other's real IP (not the mother's).
	if exitMeta.PeerIP != entry.localIP {
		t.Fatalf("exit PeerIP=%q want exit->entry=%q", exitMeta.PeerIP, entry.localIP)
	}
	if entryMeta.PeerIP != exit.localIP {
		t.Fatalf("entry PeerIP=%q want entry->exit=%q", entryMeta.PeerIP, exit.localIP)
	}

	// Mother keeps a lightweight record.
	m, err := readJCMeta(resp.ID)
	if err != nil {
		t.Fatalf("readJCMeta(%s): %v", resp.ID, err)
	}
	if !m.RemotePair {
		t.Fatalf("expected RemotePair=true in stored meta")
	}
	if m.EntryNode != "node-entry" || m.ExitNode != "node-exit" {
		t.Fatalf("stored entry_node=%q exit_node=%q", m.EntryNode, m.ExitNode)
	}
}

func TestV190RemotePairCreateRollback(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, true) // entry (second node) fails
	exit := newMockCoreNode(t, false) // exit (first node) succeeds
	writeTestServersRemote(t, entry, exit)

	body := map[string]interface{}{
		"name":        "rp-rollback",
		"mode":        "direct",
		"transport":   "tcp",
		"profile":     "adaptive",
		"tunnel_port": "18444",
		"ports":       "18081",
		"protocol":    "both",
		"entry_id":    "node-entry",
		"exit_id":     "node-exit",
		"regen_keys":  false,
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/create", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreCreateHandler(rec, req)

	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		ID    string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.OK {
		t.Fatalf("expected create to fail")
	}
	if !strings.Contains(resp.Error, "peer out of sync") {
		t.Fatalf("expected 'peer out of sync' error, got: %s", resp.Error)
	}
	// Exit was applied first, then entry failed → exit's tunnel rolled back (deleted).
	if exit.deleteCount() != 1 {
		t.Fatalf("expected exit node delete (rollback) count=%d want 1", exit.deleteCount())
	}
	// Mother must not persist a local record for a failed create.
	if _, err := readJCMeta(resp.ID); err == nil {
		t.Fatalf("expected no local meta for failed create")
	}
}

func TestV190RemotePairLifecycle(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)

	body := map[string]interface{}{
		"name":        "rp-life",
		"mode":        "reverse",
		"transport":   "auto",
		"profile":     "gaming",
		"tunnel_port": "18445",
		"ports":       "18443",
		"protocol":    "both",
		"entry_id":    "node-entry",
		"exit_id":     "node-exit",
		"regen_keys":  false,
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/create", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreCreateHandler(rec, req)
	var resp struct {
		OK  bool   `json:"ok"`
		ID  string `json:"id"`
		Err string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.OK {
		t.Fatalf("create failed: %s", resp.Err)
	}
	id := resp.ID

	// Restart forwards to both remote nodes.
	actBody := fmt.Sprintf(`{"id":"%s","action":"restart"}`, id)
	areq := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/action", strings.NewReader(actBody))
	areq.Header.Set("Content-Type", "application/json")
	areq.AddCookie(sessionCookie(t))
	arec := httptest.NewRecorder()
	apiCoreActionHandler(arec, areq)
	if entry.actionCount() != 1 || exit.actionCount() != 1 {
		t.Fatalf("expected restart forwarded to both nodes; entry actions=%d exit actions=%d", entry.actionCount(), exit.actionCount())
	}

	// Delete forwards to both remote nodes and drops Mother's record.
	dreq := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/delete", strings.NewReader(`{"id":"`+id+`"}`))
	dreq.Header.Set("Content-Type", "application/json")
	dreq.AddCookie(sessionCookie(t))
	drec := httptest.NewRecorder()
	apiCoreDeleteHandler(drec, dreq)
	if entry.deleteCount() != 1 || exit.deleteCount() != 1 {
		t.Fatalf("expected delete forwarded to both nodes; entry deletes=%d exit deletes=%d", entry.deleteCount(), exit.deleteCount())
	}
	if _, err := readJCMeta(id); err == nil {
		t.Fatalf("expected local meta removed after remote_pair delete")
	}
}

func TestV191RemotePairListStatus(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)

	body := map[string]interface{}{
		"name":        "rp-list",
		"mode":        "direct",
		"transport":   "tcp",
		"profile":     "adaptive",
		"tunnel_port": "18446",
		"ports":       "18082",
		"protocol":    "both",
		"entry_id":    "node-entry",
		"exit_id":     "node-exit",
		"regen_keys":  false,
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/create", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreCreateHandler(rec, req)
	var resp struct {
		OK  bool   `json:"ok"`
		ID  string `json:"id"`
		Err string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.OK {
		t.Fatalf("create failed: %s", resp.Err)
	}
	id := resp.ID

	lreq := httptest.NewRequest(http.MethodGet, "/api/core/tunnels", nil)
	lreq.AddCookie(sessionCookie(t))
	lrec := httptest.NewRecorder()
	apiCoreTunnelsHandler(lrec, lreq)
	if lrec.Code != http.StatusOK {
		t.Fatalf("list status=%d", lrec.Code)
	}
	var list struct {
		OK      bool `json:"ok"`
		Tunnels []struct {
			ID           string `json:"id"`
			RemotePair   bool   `json:"remote_pair"`
			EntryNode    string `json:"entry_node"`
			ExitNode     string `json:"exit_node"`
			EntryNodeNam string `json:"entry_node_name"`
			ExitNodeNam  string `json:"exit_node_name"`
			EntryIP      string `json:"entry_ip"`
			ExitIP       string `json:"exit_ip"`
			Active       bool   `json:"active"`
			State        string `json:"state"`
		} `json:"tunnels"`
	}
	_ = json.Unmarshal(lrec.Body.Bytes(), &list)
	if !list.OK {
		t.Fatalf("list not ok")
	}
	var found *struct {
		ID           string `json:"id"`
		RemotePair   bool   `json:"remote_pair"`
		EntryNode    string `json:"entry_node"`
		ExitNode     string `json:"exit_node"`
		EntryNodeNam string `json:"entry_node_name"`
		ExitNodeNam  string `json:"exit_node_name"`
		EntryIP      string `json:"entry_ip"`
		ExitIP       string `json:"exit_ip"`
		Active       bool   `json:"active"`
		State        string `json:"state"`
	}
	for i := range list.Tunnels {
		if list.Tunnels[i].ID == id {
			found = &list.Tunnels[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("tunnel %s not in list", id)
	}
	if !found.RemotePair {
		t.Fatalf("expected remote_pair=true")
	}
	if found.EntryNode != "node-entry" {
		t.Fatalf("expected entry_node=node-entry, got %q", found.EntryNode)
	}
	if found.ExitNode != "node-exit" {
		t.Fatalf("expected exit_node=node-exit, got %q", found.ExitNode)
	}
	if found.EntryNode == "self" || found.EntryNode == "" {
		t.Fatalf("entry_node must not be self/empty")
	}
	if found.ExitNode == "self" || found.ExitNode == "" {
		t.Fatalf("exit_node must not be self/empty")
	}
	if found.EntryNodeNam != "entry-node" {
		t.Fatalf("expected entry_node_name=entry-node, got %q", found.EntryNodeNam)
	}
	if found.ExitNodeNam != "exit-node" {
		t.Fatalf("expected exit_node_name=exit-node, got %q", found.ExitNodeNam)
	}
	if !found.Active {
		t.Fatalf("expected active=true from remote health, got state=%q", found.State)
	}
}

func TestV191RemotePairEditPreservesNodes(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)

	body := map[string]interface{}{
		"name":        "rp-edit",
		"mode":        "direct",
		"transport":   "tcp",
		"profile":     "adaptive",
		"tunnel_port": "18447",
		"ports":       "18083",
		"protocol":    "both",
		"entry_id":    "node-entry",
		"exit_id":     "node-exit",
		"regen_keys":  false,
	}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/create", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreCreateHandler(rec, req)
	var resp struct {
		OK  bool   `json:"ok"`
		ID  string `json:"id"`
		Err string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.OK {
		t.Fatalf("create failed: %s", resp.Err)
	}
	id := resp.ID

	editBody := map[string]interface{}{
		"id":          id,
		"name":        "rp-edit",
		"mode":        "direct",
		"transport":   "tcp",
		"profile":     "adaptive",
		"tunnel_port": "18447",
		"ports":       "18083",
		"protocol":    "both",
		"entry_id":    "node-entry",
		"exit_id":     "node-exit",
		"regen_keys":  false,
	}
	eb, _ := json.Marshal(editBody)
	ereq := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/update", strings.NewReader(string(eb)))
	ereq.Header.Set("Content-Type", "application/json")
	ereq.AddCookie(sessionCookie(t))
	erec := httptest.NewRecorder()
	apiCoreCreateHandler(erec, ereq)
	var eresp struct {
		OK  bool   `json:"ok"`
		ID  string `json:"id"`
		Err string `json:"error"`
	}
	_ = json.Unmarshal(erec.Body.Bytes(), &eresp)
	if !eresp.OK {
		t.Fatalf("edit failed: %s", eresp.Err)
	}

	lreq := httptest.NewRequest(http.MethodGet, "/api/core/tunnels", nil)
	lreq.AddCookie(sessionCookie(t))
	lrec := httptest.NewRecorder()
	apiCoreTunnelsHandler(lrec, lreq)
	var list struct {
		OK      bool `json:"ok"`
		Tunnels []struct {
			ID        string `json:"id"`
			EntryNode string `json:"entry_node"`
			ExitNode  string `json:"exit_node"`
		} `json:"tunnels"`
	}
	_ = json.Unmarshal(lrec.Body.Bytes(), &list)
	found := false
	for _, tun := range list.Tunnels {
		if tun.ID == id {
			found = true
			if tun.EntryNode != "node-entry" {
				t.Fatalf("after edit entry_node=%q want node-entry", tun.EntryNode)
			}
			if tun.ExitNode != "node-exit" {
				t.Fatalf("after edit exit_node=%q want node-exit", tun.ExitNode)
			}
			if tun.EntryNode == "self" || tun.ExitNode == "self" {
				t.Fatalf("entry/exit must not be 'self' after remote_pair edit")
			}
		}
	}
	if !found {
		t.Fatalf("tunnel %s not in list after edit", id)
	}
}
