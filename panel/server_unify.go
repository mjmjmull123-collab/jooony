package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ResolvedServer is a unified descriptor for any server reference:
// self (this Mother), a Node v2 agent, or a legacy SSH/v1 server.
// Every handler that resolves entry_node / exit_node / peer_node / a CDN-scan
// target must use resolveServerRef() so Node v2 servers are found exactly like
// legacy servers — ending the legacy/v2 split that caused "node not found",
// false "آفلاین", and "سرور ایران ثبت نشده است" bugs.
type ResolvedServer struct {
	ID          string // canonical: "self", "v2:<id>", or legacy id
	Name        string
	IP          string
	Role        string
	Kind        string // "self" | "v2" | "legacy"
	Online      bool
	CoreVersion string
	// rawLegacy is the legacy servers.json record (nil for v2/self).
	rawLegacy map[string]interface{}
	// v2ID is the bare v2 node id (nil for legacy/self).
	v2ID string
}

// resolveServerRef resolves any server reference into a unified descriptor.
// Accepted forms: "self", "v2:<id>", "node:<id>", bare legacy id, or IP fallback.
func resolveServerRef(ref string) (*ResolvedServer, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, fmt.Errorf("empty server reference")
	}
	// --- self ---
	if ref == selfNodeID {
		return &ResolvedServer{
			ID:     selfNodeID,
			Name:   getHostname(),
			IP:     localOrchIP(),
			Role:   "",
			Kind:   "self",
			Online: true,
		}, nil
	}
	// --- Node v2 ---
	if strings.HasPrefix(ref, "v2:") || strings.HasPrefix(ref, "node:") {
		id := strings.TrimPrefix(strings.TrimPrefix(ref, "v2:"), "node:")
		if srv, ok := resolveV2Ref(id); ok {
			return srv, nil
		}
		return nil, fmt.Errorf("node v2 %q not found", id)
	}
	// --- Node v2 bare id (exact registry id wins over legacy) ---
	if globalNodeV2 != nil && globalNodeV2.hub != nil {
		if globalNodeV2.hub.record(ref) != nil {
			if srv, ok := resolveV2Ref(ref); ok {
				return srv, nil
			}
		}
	}
	// --- legacy: by id, then by IP fallback ---
	nodeMu.Lock()
	res := readServers()
	nodes := res["nodes"].([]map[string]interface{})
	nodeMu.Unlock()

	var found map[string]interface{}
	for _, n := range nodes {
		if nodeID(n) == ref {
			found = n
			break
		}
	}
	if found == nil {
		for _, n := range nodes {
			if nodeStr(n, "ip") == ref {
				found = n
				break
			}
		}
	}
	if found == nil {
		// --- Node v2 by name / IP (stale refs after a rename or re-join) ---
		if globalNodeV2 != nil && globalNodeV2.hub != nil {
			if srv, ok := resolveV2Ref(ref); ok && (srv.Name != "" && strings.EqualFold(srv.Name, ref) || srv.IP == ref) {
				return srv, nil
			}
		}
		return nil, fmt.Errorf("legacy server %q not found", ref)
	}
	return &ResolvedServer{
		ID:        nodeID(found),
		Name:      nodeStr(found, "name"),
		IP:        nodeStr(found, "ip"),
		Role:      nodeStr(found, "role"),
		Kind:      "legacy",
		Online:    nodeBool(found, "online"),
		rawLegacy: found,
	}, nil
}

// resolveV2Ref builds a ResolvedServer for a Node v2 registry reference
// (id, v2:<id>, name or IP).
func resolveV2Ref(ref string) (*ResolvedServer, bool) {
	if globalNodeV2 == nil || globalNodeV2.hub == nil {
		return nil, false
	}
	on, err := globalNodeV2.hub.handle(ref)
	if err != nil {
		return nil, false
	}
	rec := globalNodeV2.hub.record(ref)
	coreVer := ""
	if rec != nil {
		coreVer = rec.CoreVer
	}
	return &ResolvedServer{
		ID:          "v2:" + on.ID,
		Name:        on.Name,
		IP:          on.IP,
		Role:        recRole(rec),
		Kind:        "v2",
		Online:      on.Online(),
		CoreVersion: coreVer,
		v2ID:        on.ID,
	}, true
}

// v2NodesAsLegacy returns every Node v2 record in the legacy /api/servers node
// shape (id "v2:<id>", is_v2:true) so one list feeds the UI, the dropdowns and
// the dashboards. Server-side merge keeps last_seen/port/telemetry intact —
// the old client-side merge dropped them.
func v2NodesAsLegacy() []map[string]interface{} {
	if globalNodeV2 == nil || globalNodeV2.hub == nil {
		return nil
	}
	list := globalNodeV2.hub.List()
	out := make([]map[string]interface{}, 0, len(list))
	for _, n := range list {
		id := nodeStr(n, "id")
		if id == "" {
			continue
		}
		m := map[string]interface{}{}
		for k, v := range n {
			m[k] = v
		}
		online := nodeBool(n, "online")
		m["id"] = "v2:" + id
		m["is_v2"] = true
		m["is_self"] = false
		m["token"] = ""
		m["port"] = "WS"
		m["online"] = online
		m["pending"] = !online
		out = append(out, m)
	}
	return out
}

// nodeV2RecordMap returns a Node v2 record in the legacy /api/servers shape.
func nodeV2RecordMap(id string) map[string]interface{} {
	if globalNodeV2 == nil || globalNodeV2.hub == nil {
		return map[string]interface{}{}
	}
	m := globalNodeV2.hub.recordSummary(id)
	if m == nil {
		return map[string]interface{}{}
	}
	bare := nodeStr(m, "id")
	online := nodeBool(m, "online")
	m["id"] = "v2:" + bare
	m["is_v2"] = true
	m["is_self"] = false
	m["port"] = "WS"
	m["online"] = online
	m["pending"] = !online
	return m
}

// recRole returns the role stored on a v2 node record, or "".
func recRole(rec *nodeV2Record) string {
	if rec == nil {
		return ""
	}
	return rec.Role
}

// -------- execution helpers (self / v2 / legacy) --------

// coreApplyLocal applies a jooony-core meta on this Mother (self side).
func coreApplyLocal(id string, meta jcMeta) (map[string]interface{}, string) {
	hp, err := applyJCLocal(id, meta)
	if err != nil {
		return nil, err.Error()
	}
	return map[string]interface{}{"ok": true, "id": id, "unit": jcUnitName(id), "health_port": hp}, ""
}

// coreApplyOn runs /api/core/tunnels/apply on a resolved server.
func coreApplyOn(srv *ResolvedServer, id string, meta jcMeta) (map[string]interface{}, string) {
	switch srv.Kind {
	case "self":
		return coreApplyLocal(id, meta)
	case "v2":
		payload := map[string]interface{}{
			"engine": "core",
			"id":     id,
			"config": metaToMap(meta),
		}
		j, err := globalNodeV2.hub.Send(srv.v2ID, "apply", payload)
		if err != nil {
			return nil, err.Error()
		}
		return j, ""
	case "legacy":
		j, errStr := nodePostJSONTimeout(srv.rawLegacy, "/api/core/tunnels/apply",
			map[string]interface{}{"id": id, "meta": meta}, 90*time.Second)
		if errStr != "" {
			return nil, errStr
		}
		return j, ""
	}
	return nil, "unknown server kind: " + srv.Kind
}

// coreActionOn runs /api/core/tunnels/action (start/stop/restart) on a resolved server.
func coreActionOn(srv *ResolvedServer, id string, action string) (map[string]interface{}, string) {
	switch srv.Kind {
	case "self":
		unit := jcUnitName(id)
		if !jcUnitRe.MatchString(unit) {
			return nil, "unit not allowed"
		}
		if isLiveServer() {
			if out, err := systemctlWithTimeout(20*time.Second, action, unit); err != nil {
				return nil, strings.TrimSpace(string(out))
			}
		}
		return map[string]interface{}{"ok": true, "id": id, "action": action, "unit": unit}, ""
	case "v2":
		payload := map[string]interface{}{
			"engine": "core",
			"id":     id,
		}
		// restart/stop/start can legitimately take tens of seconds (systemctl
		// under load, core restart); the default 12s produced false
		// "timeout waiting for action on node" on healthy nodes.
		j, err := globalNodeV2.hub.SendWithTimeout(srv.v2ID, action, payload, 90*time.Second)
		if err != nil {
			return nil, err.Error()
		}
		return j, ""
	case "legacy":
		j, errStr := nodePostJSONTimeout(srv.rawLegacy, "/api/core/tunnels/action",
			map[string]interface{}{"id": id, "action": action}, 2500*time.Millisecond)
		if errStr != "" {
			return nil, errStr
		}
		return j, ""
	}
	return nil, "unknown server kind: " + srv.Kind
}

// coreDeleteOn runs /api/core/tunnels/delete on a resolved server.
func coreDeleteOn(srv *ResolvedServer, id string) (map[string]interface{}, string) {
	switch srv.Kind {
	case "self":
		if err := removeJCLocal(id); err != nil {
			return nil, err.Error()
		}
		return map[string]interface{}{"ok": true, "id": id}, ""
	case "v2":
		payload := map[string]interface{}{
			"engine": "core",
			"id":     id,
		}
		j, err := globalNodeV2.hub.Send(srv.v2ID, "delete", payload)
		if err != nil {
			return nil, err.Error()
		}
		return j, ""
	case "legacy":
		j, errStr := nodePostJSONTimeout(srv.rawLegacy, "/api/core/tunnels/delete",
			map[string]interface{}{"id": id, "local_only": true}, 2500*time.Millisecond)
		if errStr != "" {
			return nil, errStr
		}
		return j, ""
	}
	return nil, "unknown server kind: " + srv.Kind
}

// coreHealthOn reads per-tunnel health from a resolved server.
func coreHealthOn(srv *ResolvedServer, id string) (map[string]interface{}, string) {
	switch srv.Kind {
	case "self":
		active, state := jcSystemState(id)
		m, merr := readJCMeta(id)
		out := map[string]interface{}{"node_id": id, "node_name": srv.Name, "role": "", "online": true,
			"active": active, "state": state}
		if merr == nil {
			out["profile"] = m.Profile
			out["transport"] = m.Transport
		}
		return out, ""
	case "v2":
		payload := map[string]interface{}{"engine": "core", "id": id}
		j, err := globalNodeV2.hub.SendWithTimeout(srv.v2ID, "health", payload, 30*time.Second)
		if err != nil {
			return nil, err.Error()
		}
		j["node_id"] = id
		j["node_name"] = srv.Name
		return j, ""
	case "legacy":
		j, errStr := nodePostJSONTimeout(srv.rawLegacy, "/api/core/health",
			map[string]interface{}{"id": id}, 8*time.Second)
		if errStr != "" {
			return nil, errStr
		}
		return j, ""
	}
	return nil, "unknown server kind: " + srv.Kind
}

// metaToMap converts a jcMeta to a plain map for the v2 agent (mapToStruct on
// the agent side turns it back into jcMeta).
func metaToMap(m jcMeta) map[string]interface{} {
	b, _ := json.Marshal(m)
	var out map[string]interface{}
	_ = json.Unmarshal(b, &out)
	return out
}

// waitListenerReadyOn polls a resolved server's tunnel listener until it
// accepts (tcp_ok/active/ok/waiting_peer), bounded by maxWait. Works for
// self, Node v2 (WS health) and legacy (HTTP ping).
func waitListenerReadyOn(srv *ResolvedServer, id string, maxWait time.Duration) {
	if srv == nil {
		return
	}
	deadline := time.Now().Add(maxWait)
	for {
		if ready := listenerReadyOn(srv, id); ready {
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// listenerReadyOn reports whether a tunnel's listener side is accepting on a
// resolved server.
func listenerReadyOn(srv *ResolvedServer, id string) bool {
	switch srv.Kind {
	case "self":
		active, _ := jcSystemState(id)
		return active
	case "v2":
		j, err := globalNodeV2.hub.Send(srv.v2ID, "health",
			map[string]interface{}{"engine": "core", "id": id})
		if err != nil {
			return false
		}
		if asBool(j["active"]) {
			return true
		}
		if v := asStr(j["state"]); v == "active" {
			return true
		}
		if v := asStr(j["verdict"]); v == "ok" || v == "waiting_peer" {
			return true
		}
		return false
	case "legacy":
		pj, perr := nodeGetJSONTimeout(srv.rawLegacy, "/api/core/tunnels/ping?id="+id, 1500*time.Millisecond)
		if perr != "" {
			return false
		}
		if ok, _ := pj["tcp_ok"].(bool); ok {
			return true
		}
		if v, _ := pj["verdict"].(string); v == "ok" || v == "waiting_peer" {
			return true
		}
		return false
	}
	return false
}

// pingSrv reports whether a resolved server is reachable (self=true, v2 via
// online WS status, legacy via http ping).
func pingSrv(srv *ResolvedServer) (bool, string) {
	if srv == nil {
		return false, "nil server"
	}
	switch srv.Kind {
	case "self":
		return true, ""
	case "v2":
		if srv.Online {
			return true, ""
		}
		return false, srv.Name + " offline"
	case "legacy":
		pj, err := nodeGetJSONTimeout(srv.rawLegacy, "/api/core/tunnels/ping", 2500*time.Millisecond)
		if err != "" {
			return false, err
		}
		if asBool(pj["ok"]) {
			return true, ""
		}
		return false, srv.Name + " unreachable"
	}
	return false, "unknown server kind"
}

// tunnelPingOn returns the /api/core/tunnels/ping?id=<id> result from a
// resolved server (self/local system state, v2 via WS health, legacy via HTTP).
func tunnelPingOn(srv *ResolvedServer, id string) (map[string]interface{}, string) {
	if srv == nil {
		return nil, "nil server"
	}
	switch srv.Kind {
	case "self":
		active, state := jcSystemState(id)
		return map[string]interface{}{"id": id, "active": active, "state": state}, ""
	case "v2":
		j, err := globalNodeV2.hub.Send(srv.v2ID, "ping",
			map[string]interface{}{"engine": "core", "id": id})
		if err != nil {
			return nil, err.Error()
		}
		return j, ""
	case "legacy":
		return nodeGetJSONTimeout(srv.rawLegacy, "/api/core/tunnels/ping?id="+id, 4*time.Second)
	}
	return nil, "unknown server kind"
}
