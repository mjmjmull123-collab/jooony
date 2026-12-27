package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v1.9.3: remote_pair must not surface "entry/exit node not found" when a
// remote endpoint node executes start/stop/restart/health/ping locally.
//
// Simulates Mother -> Entry HTTP -> Exit HTTP for remote_pair (create/apply
// on Mother forwards to both endpoints), then simulates a remote endpoint
// whose registry is empty of Mother's pair IDs and verifies ZERO "entry node
// not found" / "exit node not found" errors on action, health and ping.

func TestV193RemotePairNoNodeNotFound(t *testing.T) {
	tmp := withTmpSB(t)
	fakeCore(t, tmp)
	entry := newMockCoreNode(t, false)
	exit := newMockCoreNode(t, false)
	writeTestServersRemote(t, entry, exit) // Mother registry has entry+exit

	body := map[string]interface{}{
		"name":        "rp-nnf",
		"mode":        "direct",
		"transport":   "tcp",
		"profile":     "adaptive",
		"tunnel_port": "18448",
		"ports":       "18084",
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
	var cresp struct {
		OK  bool   `json:"ok"`
		ID  string `json:"id"`
		Err string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cresp); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if !cresp.OK {
		t.Fatalf("create not ok: %s", cresp.Err)
	}
	id := cresp.ID

	notFound := func(b string) bool { return strings.Contains(b, "node not found") }

	// --- Mother orchestrator: start forwards to both remote nodes ---
	actBody := fmt.Sprintf(`{"id":"%s","action":"start"}`, id)
	areq := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/action", strings.NewReader(actBody))
	areq.Header.Set("Content-Type", "application/json")
	areq.AddCookie(sessionCookie(t))
	arec := httptest.NewRecorder()
	apiCoreActionHandler(arec, areq)
	if arec.Code != http.StatusOK {
		t.Fatalf("mother start status=%d body=%s", arec.Code, arec.Body.String())
	}
	var aresp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(arec.Body.Bytes(), &aresp); err != nil {
		t.Fatalf("decode action: %v", err)
	}
	if !aresp.OK {
		t.Fatalf("mother start not ok: %s", aresp.Error)
	}
	if notFound(arec.Body.String()) {
		t.Fatalf("mother action surfaced 'node not found': %s", arec.Body.String())
	}
	if entry.actionCount() != 1 || exit.actionCount() != 1 {
		t.Fatalf("expected start forwarded to both nodes; entry actions=%d exit actions=%d", entry.actionCount(), exit.actionCount())
	}

	// --- Mother health forwards to both remote nodes ---
	hreq := httptest.NewRequest(http.MethodGet, "/api/core/health?id="+id, nil)
	hreq.AddCookie(sessionCookie(t))
	href := httptest.NewRecorder()
	apiCoreHealthHandler(href, hreq)
	if href.Code != http.StatusOK {
		t.Fatalf("mother health status=%d body=%s", href.Code, href.Body.String())
	}
	var hresp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(href.Body.Bytes(), &hresp); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if !hresp.OK {
		t.Fatalf("mother health not ok: %s", hresp.Error)
	}
	if notFound(href.Body.String()) {
		t.Fatalf("mother health surfaced 'node not found': %s", href.Body.String())
	}

	// --- Remote endpoint simulation: registry empty of Mother's pair IDs ---
	// Save a remote_pair meta locally (as if applied on this endpoint), then
	// clear the server registry so findRegisteredNode(entry/exit) -> nil.
	remoteMeta := jcMeta{
		ID:         id,
		Name:       "rp-nnf",
		Mode:       "direct",
		Transport:  "tcp",
		Profile:    "adaptive",
		TunnelPort: "18448",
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
	saveServers([]map[string]interface{}{}) // empty registry -> this node is a remote endpoint

	// Remote endpoint action: start -> execute locally, NO node not found.
	areq2 := httptest.NewRequest(http.MethodPost, "/api/core/tunnels/action", strings.NewReader(actBody))
	areq2.Header.Set("Content-Type", "application/json")
	areq2.AddCookie(sessionCookie(t))
	arec2 := httptest.NewRecorder()
	apiCoreActionHandler(arec2, areq2)
	if arec2.Code != http.StatusOK {
		t.Fatalf("remote endpoint start status=%d body=%s", arec2.Code, arec2.Body.String())
	}
	if notFound(arec2.Body.String()) {
		t.Fatalf("remote endpoint action surfaced 'node not found': %s", arec2.Body.String())
	}

	// Remote endpoint health -> return local health, NO node not found.
	hreq2 := httptest.NewRequest(http.MethodGet, "/api/core/health?id="+id, nil)
	hreq2.AddCookie(sessionCookie(t))
	href2 := httptest.NewRecorder()
	apiCoreHealthHandler(href2, hreq2)
	if href2.Code != http.StatusOK {
		t.Fatalf("remote endpoint health status=%d body=%s", href2.Code, href2.Body.String())
	}
	if notFound(href2.Body.String()) {
		t.Fatalf("remote endpoint health surfaced 'node not found': %s", href2.Body.String())
	}

	// Remote endpoint ping -> return local ping, NO node not found.
	preq := httptest.NewRequest(http.MethodGet, "/api/core/tunnels/ping?id="+id, nil)
	preq.AddCookie(sessionCookie(t))
	prec := httptest.NewRecorder()
	apiCorePingHandler(prec, preq)
	if prec.Code != http.StatusOK {
		t.Fatalf("remote endpoint ping status=%d body=%s", prec.Code, prec.Body.String())
	}
	if notFound(prec.Body.String()) {
		t.Fatalf("remote endpoint ping surfaced 'node not found': %s", prec.Body.String())
	}
}
