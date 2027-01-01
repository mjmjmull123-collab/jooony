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

// -------- execution helpers (self / legacy) --------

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
// self and legacy (HTTP ping).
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

// pingSrv reports whether a resolved server is reachable (self=true, legacy via http ping).
func pingSrv(srv *ResolvedServer) (bool, string) {
	if srv == nil {
		return false, "nil server"
	}
	switch srv.Kind {
	case "self":
		return true, ""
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
// resolved server (self/local system state or legacy HTTP).
func tunnelPingOn(srv *ResolvedServer, id string) (map[string]interface{}, string) {
	if srv == nil {
		return nil, "nil server"
	}
	switch srv.Kind {
	case "self":
		active, state := jcSystemState(id)
		return map[string]interface{}{"id": id, "active": active, "state": state}, ""
	case "legacy":
		return nodeGetJSONTimeout(srv.rawLegacy, "/api/core/tunnels/ping?id="+id, 4*time.Second)
	}
	return nil, "unknown server kind"
}
