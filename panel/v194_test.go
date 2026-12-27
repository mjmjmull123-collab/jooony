package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v1.9.4 regression: remote_pair delete must never surface "entry node not
// found" / "exit node not found" on a remote endpoint whose registry is empty
// of Mother's pair IDs, and Mother must still forward delete to both endpoints.

// TestV194RemotePairDeleteRemoteEndpoint: remote endpoint (empty registry)
// executes local delete only — no node lookup, no "node not found".
func TestV194RemotePairDeleteRemoteEndpoint(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit) // Mother registry has entry+exit

	id := "jc-tun-rp-del-remote"
	body := fmt.Sprintf(`{"id":"%s","local_only":true}`, id)

	remoteMeta := jcMeta{
		ID:         id,
		Name:       "rp-del-remote",
		Mode:       "direct",
		Transport:  "tcp",
		Profile:    "adaptive",
		TunnelPort: "18449",
		Ports:      "18084",
		Protocol:   "both",
		PeerPaired: true,
		Role:       "entry",
		Key:        "k",
		PeerKey:    "p",
		Psk:        "s",
		PeerIP:     exit.localIP,
		PeerNodeID: "node-exit",
		PeerNodeIP: exit.localIP,
		RemotePair: true,
		EntryNode:  "node-entry",
		ExitNode:   "node-exit",
		HealthPort: 19999,
	}
	if err := saveJCMeta(remoteMeta); err != nil {
		t.Fatalf("saveJCMeta: %v", err)
	}
	saveServers([]map[string]interface{}{}) // empty registry -> remote endpoint

	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/delete", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreDeleteHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("remote endpoint delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK  bool   `json:"ok"`
		Err string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode delete: %v", err)
	}
	if !resp.OK {
		t.Fatalf("remote endpoint delete not ok: %s", resp.Err)
	}
	if strings.Contains(rec.Body.String(), "node not found") {
		t.Fatalf("remote endpoint delete surfaced 'node not found': %s", rec.Body.String())
	}
}

// TestV194RemotePairDeleteMother: Mother (both pair nodes registered) forwards
// delete to both remote endpoints and returns ok.
func TestV194RemotePairDeleteMother(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)

	id := "jc-tun-rp-del-mother"
	remoteMeta := jcMeta{
		ID:         id,
		Name:       "rp-del-mother",
		Mode:       "direct",
		Transport:  "tcp",
		Profile:    "adaptive",
		TunnelPort: "18450",
		Ports:      "18085",
		Protocol:   "both",
		PeerPaired: true,
		Role:       "entry",
		Key:        "k",
		PeerKey:    "p",
		Psk:        "s",
		PeerIP:     exit.localIP,
		PeerNodeID: "node-exit",
		PeerNodeIP: exit.localIP,
		RemotePair: true,
		EntryNode:  "node-entry",
		ExitNode:   "node-exit",
		HealthPort: 20000,
	}
	if err := saveJCMeta(remoteMeta); err != nil {
		t.Fatalf("saveJCMeta: %v", err)
	}

	body := fmt.Sprintf(`{"id":"%s","local_only":true}`, id)
	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/delete", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreDeleteHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Mother delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK  bool   `json:"ok"`
		Err string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode delete: %v", err)
	}
	if !resp.OK {
		t.Fatalf("Mother delete not ok: %s", resp.Err)
	}
	if strings.Contains(rec.Body.String(), "node not found") {
		t.Fatalf("Mother delete surfaced 'node not found': %s", rec.Body.String())
	}
	if entry.deleteCount() != 1 || exit.deleteCount() != 1 {
		t.Fatalf("expected delete forwarded to both nodes; entry deletes=%d exit deletes=%d", entry.deleteCount(), exit.deleteCount())
	}
}

// TestV194RemotePairCreateRollbackNoNodeNotFound: create rollback calls remote
// delete on nodes; the returned error must not contain "node not found".
func TestV194RemotePairCreateRollbackNoNodeNotFound(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, true) // failApply -> triggers rollback delete
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit)

	reqBody := map[string]interface{}{
		"name":        "rp-rollback",
		"mode":        "direct",
		"transport":   "tcp",
		"profile":     "adaptive",
		"tunnel_port": "18451",
		"ports":       "18086",
		"protocol":    "both",
		"entry_id":    "node-entry",
		"exit_id":     "node-exit",
		"regen_keys":  false,
	}
	b, _ := json.Marshal(reqBody)
	req := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/create", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie(t))
	rec := httptest.NewRecorder()
	apiCoreCreateHandler(rec, req)
	var resp struct {
		OK  bool   `json:"ok"`
		Err string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if resp.OK {
		t.Fatalf("expected create to fail when entry apply fails; got ok: %s", rec.Body.String())
	}
	if strings.Contains(resp.Err, "node not found") {
		t.Fatalf("create rollback error surfaced 'node not found': %s", resp.Err)
	}
	if exit.deleteCount() != 1 {
		t.Fatalf("expected rollback delete called on exit node once; got %d", exit.deleteCount())
	}
}
