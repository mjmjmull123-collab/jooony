package main

// Unified node orchestrator for BOTH jooony-core and sing-box.
//
// One deterministic lifecycle for every pair, regardless of engine or
// topology (self, Mother⇄Remote, Remote⇄Remote):
//
//   1. apply the LISTENER side first (exit on direct, entry on reverse)
//   2. wait until the listener is ready
//   3. apply the DIALER side second
//   4. if the dialer fails, roll the listener back cleanly
//
// A single normalized status/health/ping schema is produced so the UI never
// reports a fake «بدون نشست» / inactive / TCP fail on a healthy tunnel. Mother
// owns the pair metadata; the engine detail lives only inside each node's
// local executor.

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// localOrchNode adapts this Mother to the orchestrator's node endpoint so a
// pair can reference the local node ("self") without a WebSocket hop.
func localOrchNode() *orchNode {
	return &orchNode{
		ID:     selfNodeID,
		Name:   getHostname(),
		IP:     localOrchIP(),
		Online: func() bool { return true },
		Exec:   agentDefaultExec,
	}
}

// localOrchIP returns this Mother's primary IPv4 (interface-based, no network).
func localOrchIP() string {
	v4, _ := detectLocalIPs()
	if v4 != "" {
		return v4
	}
	return "127.0.0.1"
}

// orchNode is a callable node endpoint (a local self node or a remote agent).
type orchNode struct {
	ID     string
	Name   string
	IP     string
	Online func() bool
	Exec   func(cmd string, payload map[string]interface{}) (map[string]interface{}, error)
}

// pairSpec is Mother-owned pair metadata. Sides carries the engine-specific
// config map per role ("entry"/"exit"); the node's local executor turns it
// into a jcMeta (core) or tunnelReq (sing-box).
type pairSpec struct {
	ID           string                            `json:"id"`
	Engine       string                            `json:"engine"` // "core" | "singbox"
	Mode         string                            `json:"mode"`   // "direct" | "reverse"
	EntryNode    string                            `json:"entry_node"`
	ExitNode     string                            `json:"exit_node"`
	Sides        map[string]map[string]interface{} `json:"sides,omitempty"`
	ReadyTimeout time.Duration                     `json:"-"`
}

// normalized status schema — identical shape for both engines.
type normSideStatus struct {
	NodeID     string `json:"node_id"`
	NodeName   string `json:"node_name,omitempty"`
	Role       string `json:"role"`
	Online     bool   `json:"online"`
	Active     bool   `json:"active"`
	State      string `json:"state"`
	Sessions   int    `json:"sessions"`
	Profile    string `json:"profile,omitempty"`
	Transport  string `json:"transport,omitempty"`
	ListenPort int    `json:"listen_port,omitempty"`
	Error      string `json:"error,omitempty"`
}

type normTunnelStatus struct {
	ID        string                 `json:"id"`
	Engine    string                 `json:"engine"`
	Mode      string                 `json:"mode"`
	Active    bool                   `json:"active"`
	Sessions  int                    `json:"sessions"`
	Profile   string                 `json:"profile,omitempty"`
	Transport string                 `json:"transport,omitempty"`
	Listener  normSideStatus         `json:"listener"`
	Dialer    normSideStatus         `json:"dialer"`
	Health    map[string]interface{} `json:"health,omitempty"`
}

type orchestrator struct {
	resolve   func(nodeID string) (*orchNode, error)
	mu        sync.Mutex
	pairs     map[string]pairSpec
	storePath string
}

func newOrchestrator(resolve func(nodeID string) (*orchNode, error), storePath string) *orchestrator {
	o := &orchestrator{resolve: resolve, pairs: map[string]pairSpec{}, storePath: storePath}
	o.loadPairs()
	return o
}

// Create stores/validates Mother-owned pair metadata.
func (o *orchestrator) Create(spec pairSpec) error {
	if err := validatePairSpec(spec); err != nil {
		return err
	}
	o.mu.Lock()
	o.pairs[spec.ID] = spec
	o.savePairs()
	o.mu.Unlock()
	return nil
}

func (o *orchestrator) Pair(id string) (pairSpec, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s, ok := o.pairs[id]
	return s, ok
}

// ListPairs returns stored pair metadata sorted by id (no RPC to nodes).
func (o *orchestrator) ListPairs() []pairSpec {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]pairSpec, 0, len(o.pairs))
	for _, s := range o.pairs {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RemovePair drops one stored pair record (Mother-owned metadata only).
func (o *orchestrator) RemovePair(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.pairs[id]; !ok {
		return false
	}
	delete(o.pairs, id)
	o.savePairs()
	return true
}

// DeletePairsForNode drops every stored pair referencing nodeID.
func (o *orchestrator) DeletePairsForNode(nodeID string) []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var removed []string
	for id, s := range o.pairs {
		if s.EntryNode == nodeID || s.ExitNode == nodeID {
			delete(o.pairs, id)
			removed = append(removed, id)
		}
	}
	if len(removed) > 0 {
		o.savePairs()
	}
	sort.Strings(removed)
	return removed
}

func validatePairSpec(spec pairSpec) error {
	if strings.TrimSpace(spec.ID) == "" {
		return fmt.Errorf("pair id is required")
	}
	if spec.Engine != "core" && spec.Engine != "singbox" {
		return fmt.Errorf("invalid engine %q (want core|singbox)", spec.Engine)
	}
	if spec.Mode != "direct" && spec.Mode != "reverse" {
		return fmt.Errorf("invalid mode %q (want direct|reverse)", spec.Mode)
	}
	if spec.EntryNode == "" || spec.ExitNode == "" {
		return fmt.Errorf("entry_node and exit_node are required")
	}
	if spec.EntryNode == spec.ExitNode {
		return fmt.Errorf("entry and exit must be different nodes (self-loop rejected)")
	}
	if spec.Engine == "singbox" && spec.Mode != "direct" {
		return fmt.Errorf("sing-box pairs are direct-only (got mode %q)", spec.Mode)
	}
	return nil
}

func (o *orchestrator) loadPairs() {
	if o.storePath == "" {
		return
	}
	b, err := os.ReadFile(o.storePath)
	if err != nil {
		return
	}
	var list []pairSpec
	if json.Unmarshal(b, &list) != nil {
		return
	}
	for _, s := range list {
		o.pairs[s.ID] = s
	}
}

func (o *orchestrator) savePairs() {
	if o.storePath == "" {
		return
	}
	list := make([]pairSpec, 0, len(o.pairs))
	for _, s := range o.pairs {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	_ = writeFile0600(o.storePath, mustJSON(list))
}

// orbResolve resolves "self" to the local Mother node and everything else to
// the Node v2 hub. Shared by pairHandler and probe/sing-box helpers.
func (h *nodeV2Hub) orbResolve(nodeID string) (*orchNode, error) {
	if nodeID == selfNodeID {
		return localOrchNode(), nil
	}
	return h.handle(nodeID)
}

// sides splits a pair into listener/dialer nodes + roles per the mode.
func sides(spec pairSpec) (listenerNode, dialerNode, listenerRole, dialerRole string) {
	lrole := jcListenerRole(spec.Mode) // exit on direct, entry on reverse
	if lrole == "exit" {
		return spec.ExitNode, spec.EntryNode, "exit", "entry"
	}
	return spec.EntryNode, spec.ExitNode, "entry", "exit"
}

func sidePayload(spec pairSpec, role string) map[string]interface{} {
	p := map[string]interface{}{
		"engine": spec.Engine,
		"id":     spec.ID,
		"role":   role,
		"mode":   spec.Mode,
	}
	if cfg := spec.Sides[role]; cfg != nil {
		p["config"] = cfg
	} else {
		p["config"] = map[string]interface{}{}
	}
	return p
}

// Apply runs the unified lifecycle: listener -> ready -> dialer (rollback on
// dialer failure). Listener failure aborts before touching the dialer.
func (o *orchestrator) Apply(spec pairSpec) (map[string]interface{}, error) {
	if err := validatePairSpec(spec); err != nil {
		return nil, err
	}
	entryH, err := o.resolve(spec.EntryNode)
	if err != nil {
		return nil, fmt.Errorf("entry node: %w", err)
	}
	exitH, err := o.resolve(spec.ExitNode)
	if err != nil {
		return nil, fmt.Errorf("exit node: %w", err)
	}
	for _, n := range []*orchNode{entryH, exitH} {
		if n.Online != nil && !n.Online() {
			return nil, fmt.Errorf("node %s offline", n.ID)
		}
	}
	switch spec.Engine {
	case "core":
		return o.applyCore(spec, entryH, exitH)
	case "singbox":
		return o.applySingbox(spec, entryH, exitH)
	}
	return nil, fmt.Errorf("invalid engine %q", spec.Engine)
}

func cloneCfg(m map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sbSidePayload(spec pairSpec, role string, cfg map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"engine": spec.Engine, "id": spec.ID, "role": role, "mode": spec.Mode,
		"config": cfg,
	}
}

// applyCore mints the shared keypair (like createPairedTunnel) and applies
// listener first, then dialer with rollback.
func (o *orchestrator) applyCore(spec pairSpec, entryH, exitH *orchNode) (map[string]interface{}, error) {
	ec, xc := cloneCfg(spec.Sides["entry"]), cloneCfg(spec.Sides["exit"])
	ec["id"], xc["id"] = spec.ID, spec.ID
	ec["role"], xc["role"] = "entry", "exit"
	ec["peer_node_id"], ec["peer_node_ip"], ec["peer_ip"] = exitH.ID, exitH.IP, exitH.IP
	xc["peer_node_id"], xc["peer_node_ip"], xc["peer_ip"] = entryH.ID, entryH.IP, entryH.IP
	if asStr(ec["psk"]) == "" || asStr(xc["psk"]) == "" {
		ke, err := coreGenKey()
		if err != nil {
			return nil, err
		}
		kx, err := coreGenKey()
		if err != nil {
			return nil, err
		}
		ec["key"], ec["peer_key"], ec["psk"] = ke["key"], kx["public"], ke["psk"]
		xc["key"], xc["peer_key"], xc["psk"] = kx["key"], ke["public"], ke["psk"]
	}
	spec.Sides = map[string]map[string]interface{}{"entry": ec, "exit": xc}

	first, second := entryH, exitH
	firstRole, secondRole := "entry", "exit"
	if jcListenerRole(spec.Mode) == "exit" {
		first, second, firstRole, secondRole = exitH, entryH, "exit", "entry"
	}
	if _, err := first.Exec("apply", sidePayload(spec, firstRole)); err != nil {
		return nil, fmt.Errorf("listener %s apply failed: %w", first.ID, err)
	}
	if err := o.waitReady(first, spec); err != nil {
		_, _ = first.Exec("delete", map[string]interface{}{"engine": spec.Engine, "id": spec.ID})
		return nil, fmt.Errorf("listener %s not ready (rolled back): %w", first.ID, err)
	}
	if _, err := second.Exec("apply", sidePayload(spec, secondRole)); err != nil {
		_, _ = first.Exec("delete", map[string]interface{}{"engine": spec.Engine, "id": spec.ID})
		return nil, fmt.Errorf("dialer %s apply failed (listener rolled back): %w", second.ID, err)
	}
	return map[string]interface{}{
		"ok": true, "id": spec.ID, "engine": spec.Engine, "mode": spec.Mode,
		"listener": first.ID, "dialer": second.ID,
	}, nil
}

// applySingbox mirrors createPairedTunnel: the foreign (exit) side applies
// first and mints a connect_code; the iran (entry) side applies with it.
// ponytail: always exit-listens/entry-dials (mode direct); add reverse sing-box
// when the engine supports an entry-side listener.
func (o *orchestrator) applySingbox(spec pairSpec, entryH, exitH *orchNode) (map[string]interface{}, error) {
	ec, xc := cloneCfg(spec.Sides["entry"]), cloneCfg(spec.Sides["exit"])
	ec["id"], xc["id"] = spec.ID, spec.ID
	ec["role"], xc["role"] = "iran", "foreign"
	ec["entry_ip"], ec["exit_ip"] = entryH.IP, exitH.IP
	xc["entry_ip"], xc["exit_ip"] = entryH.IP, exitH.IP
	xres, err := exitH.Exec("apply", sbSidePayload(spec, "foreign", xc))
	if err != nil {
		return nil, fmt.Errorf("exit apply failed: %w", err)
	}
	if err := o.waitReady(exitH, spec); err != nil {
		_, _ = exitH.Exec("delete", map[string]interface{}{"engine": spec.Engine, "id": spec.ID})
		return nil, fmt.Errorf("exit %s not ready (rolled back): %w", exitH.ID, err)
	}
	code := asStr(xres["connect_code"])
	if code == "" {
		_, _ = exitH.Exec("delete", map[string]interface{}{"engine": spec.Engine, "id": spec.ID})
		return nil, fmt.Errorf("exit side returned no connect_code (rolled back)")
	}
	ec["connect_code"] = code
	if _, err := entryH.Exec("apply", sbSidePayload(spec, "iran", ec)); err != nil {
		_, _ = exitH.Exec("delete", map[string]interface{}{"engine": spec.Engine, "id": spec.ID})
		return nil, fmt.Errorf("entry apply failed (exit rolled back): %w", err)
	}
	return map[string]interface{}{
		"ok": true, "id": spec.ID, "engine": spec.Engine, "mode": spec.Mode,
		"listener": exitH.ID, "dialer": entryH.ID,
	}, nil
}

func (o *orchestrator) waitReady(n *orchNode, spec pairSpec) error {
	timeout := spec.ReadyTimeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		data, err := n.Exec("ping", map[string]interface{}{"engine": spec.Engine, "id": spec.ID})
		if err == nil && sideReady(data) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("listener %s not ready within %s", n.ID, timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func sideReady(data map[string]interface{}) bool {
	if data == nil {
		return false
	}
	if b, ok := data["ready"].(bool); ok && b {
		return true
	}
	if b, ok := data["active"].(bool); ok && b {
		return true
	}
	if b, ok := data["tcp_ok"].(bool); ok && b {
		return true
	}
	if v, _ := data["verdict"].(string); v == "ok" || v == "waiting_peer" {
		return true
	}
	if v, _ := data["state"].(string); v == "active" {
		return true
	}
	return false
}

func (o *orchestrator) sideStatus(n *orchNode, spec pairSpec, role string, resolveErr error) normSideStatus {
	st := normSideStatus{Role: role}
	if n == nil {
		st.Error = errText(resolveErr)
		return st
	}
	st.NodeID = n.ID
	st.NodeName = n.Name
	if n.Online != nil {
		st.Online = n.Online()
	}
	if !st.Online {
		st.State = "offline"
		st.Error = "node offline"
		return st
	}
	data, err := n.Exec("health", map[string]interface{}{"engine": spec.Engine, "id": spec.ID})
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Active = asBool(data["active"])
	st.State = asStr(data["state"])
	if st.State == "" {
		if st.Active {
			st.State = "active"
		} else {
			st.State = "inactive"
		}
	}
	st.Sessions = asInt(data["sessions"])
	st.Profile = asStr(data["profile"])
	st.Transport = asStr(data["transport"])
	st.ListenPort = asInt(data["listen_port"])
	return st
}

// Status aggregates ONE normalized schema from both sides.
func (o *orchestrator) Status(spec pairSpec) normTunnelStatus {
	out := normTunnelStatus{ID: spec.ID, Engine: spec.Engine, Mode: spec.Mode}
	ln, dn, lrole, drole := sides(spec)
	lh, lerr := o.resolve(ln)
	dh, derr := o.resolve(dn)
	out.Listener = o.sideStatus(lh, spec, lrole, lerr)
	out.Dialer = o.sideStatus(dh, spec, drole, derr)
	out.Active = out.Listener.Active && out.Dialer.Active
	out.Sessions = maxInt(out.Listener.Sessions, out.Dialer.Sessions)
	out.Profile = firstNonEmpty(out.Listener.Profile, out.Dialer.Profile)
	out.Transport = firstNonEmpty(out.Listener.Transport, out.Dialer.Transport)
	if lh != nil && out.Listener.Online {
		if h, err := lh.Exec("health", map[string]interface{}{"engine": spec.Engine, "id": spec.ID}); err == nil {
			if hm, ok := h["health"].(map[string]interface{}); ok && len(hm) > 0 {
				out.Health = hm
			}
		}
	}
	return out
}

// Ping checks both sides and reports the normalized status plus per-side ok.
func (o *orchestrator) Ping(spec pairSpec) map[string]interface{} {
	st := o.Status(spec)
	ok := st.Listener.Active && st.Dialer.Active
	return map[string]interface{}{
		"ok":       true,
		"id":       spec.ID,
		"engine":   st.Engine,
		"mode":     st.Mode,
		"active":   st.Active,
		"tcp_ok":   ok,
		"sessions": st.Sessions,
		"verdict":  verdictFor(ok),
		"listener": st.Listener,
		"dialer":   st.Dialer,
	}
}

func verdictFor(ok bool) string {
	if ok {
		return "ok"
	}
	return "down"
}

// Action applies start/restart/stop to both sides. start/restart keep the
// listener-first ordering; stop tears the dialer down first.
func (o *orchestrator) Action(spec pairSpec, action string) error {
	switch action {
	case "start", "restart", "stop":
	default:
		return fmt.Errorf("invalid action %q", action)
	}
	ln, dn, lrole, drole := sides(spec)
	lh, err := o.resolve(ln)
	if err != nil {
		return err
	}
	dh, err := o.resolve(dn)
	if err != nil {
		return err
	}
	payload := func(role string) map[string]interface{} {
		return map[string]interface{}{"engine": spec.Engine, "id": spec.ID, "role": role, "mode": spec.Mode}
	}
	if action == "stop" {
		if _, err := dh.Exec("stop", payload(drole)); err != nil {
			return fmt.Errorf("dialer stop failed: %w", err)
		}
		if _, err := lh.Exec("stop", payload(lrole)); err != nil {
			return fmt.Errorf("listener stop failed: %w", err)
		}
		return nil
	}
	if _, err := lh.Exec(action, payload(lrole)); err != nil {
		return fmt.Errorf("listener %s failed: %w", action, err)
	}
	if err := o.waitReady(lh, spec); err != nil {
		return fmt.Errorf("listener not ready after %s: %w", action, err)
	}
	if _, err := dh.Exec(action, payload(drole)); err != nil {
		return fmt.Errorf("dialer %s failed: %w", action, err)
	}
	return nil
}

// Delete removes the tunnel on both sides (dialer first, then listener).
func (o *orchestrator) Delete(spec pairSpec) error {
	ln, dn, _, drole := sides(spec)
	lh, lerr := o.resolve(ln)
	dh, derr := o.resolve(dn)
	var firstErr error
	if dh != nil {
		if _, err := dh.Exec("delete", map[string]interface{}{"engine": spec.Engine, "id": spec.ID, "role": drole}); err != nil && firstErr == nil {
			firstErr = err
		}
	} else if derr != nil && firstErr == nil {
		firstErr = derr
	}
	if lh != nil {
		if _, err := lh.Exec("delete", map[string]interface{}{"engine": spec.Engine, "id": spec.ID}); err != nil && firstErr == nil {
			firstErr = err
		}
	} else if lerr != nil && firstErr == nil {
		firstErr = lerr
	}
	return firstErr
}

// ---- tiny helpers (avoid pulling extra imports into this file) ----

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func asStr(v interface{}) string {
	s, _ := v.(string)
	return s
}

func asBool(v interface{}) bool {
	b, _ := v.(bool)
	return b
}

func asInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
