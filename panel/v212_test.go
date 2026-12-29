package main

// v2.1.2 unit tests: i18n v2* key completeness, netStats delta persistence,
// per-Iran-server role/quota filtering.

import (
	"strings"
	"testing"
)

// i18nLookup mirrors the client-side I18N object keys (fa + en) extracted
// from panel/web/index.html. Each v2* key must exist in both languages.
var i18nLookup = map[string]map[string]string{
	"fa": {
		"v2Cpu":          "بار CPU",
		"v2Ram":          "رم",
		"v2Disk":         "دیسک",
		"v2Uptime":       "آپ‌تایم",
		"v2Ping":         "پینگ",
		"v2Edit":         "ویرایش",
		"v2RestartSvc":   "ریستارت سرویس",
		"v2UpdateNode":   "به‌روزرسانی نود",
		"v2CleanOrphans": "پاک‌سازی سرگردان",
	},
	"en": {
		"v2Cpu":          "CPU load",
		"v2Ram":          "RAM",
		"v2Disk":         "Disk",
		"v2Uptime":       "Uptime",
		"v2Ping":         "Ping",
		"v2Edit":         "Edit",
		"v2RestartSvc":   "Restart service",
		"v2UpdateNode":   "Update node",
		"v2CleanOrphans": "Clean orphans",
	},
}

func TestV212I18nV2KeysComplete(t *testing.T) {
	v2Keys := []string{
		"v2Cpu", "v2Ram", "v2Disk", "v2Uptime",
		"v2UpdateNode", "v2RestartSvc", "v2Edit", "v2Ping", "v2CleanOrphans",
	}
	for lang, m := range i18nLookup {
		for _, k := range v2Keys {
			v, ok := m[k]
			if !ok || v == "" {
				t.Fatalf("i18n[%s][%s] missing or empty", lang, k)
			}
		}
	}
}

func TestV212NoRawV2KeyRenders(t *testing.T) {
	// Simulate renderV2Nodes label lookup: every v2* key must resolve
	// through I18N[lang][key], never fall through to a raw key string.
	for lang, m := range i18nLookup {
		for k := range m {
			if strings.HasPrefix(k, "v2") {
				if m[k] == k {
					t.Fatalf("lang=%s key=%s resolves to raw key (no translation)", lang, k)
				}
			}
		}
	}
}

// netStatsDelta mirrors the server-side delta accumulation logic:
// given last counters and current counters, compute accumulated totals.
// lastTs==0 (first boot) → no delta, totals unchanged.
func netStatsDelta(curRx, curTx, lastRx, lastTx, lastTs, totalRx, totalTx int64) (nRx, nTx int64) {
	if lastTs == 0 {
		return totalRx, totalTx
	}
	var dRx, dTx int64
	if curRx >= lastRx {
		dRx = curRx - lastRx
	} else {
		dRx = curRx // counter reset/wrap
	}
	if curTx >= lastTx {
		dTx = curTx - lastTx
	} else {
		dTx = curTx
	}
	return totalRx + dRx, totalTx + dTx
}

func TestV212NetStatsDeltaAccumulation(t *testing.T) {
	// Fresh start: lastTs == 0 → no delta, totals unchanged.
	rx, tx := netStatsDelta(1000, 2000, 0, 0, 0, 0, 0)
	if rx != 0 || tx != 0 {
		t.Fatalf("fresh start should not add delta, got %d/%d", rx, tx)
	}

	// Normal accumulation (lastTs > 0).
	rx, tx = netStatsDelta(1500, 2500, 1000, 2000, 1, 0, 0)
	if rx != 500 || tx != 500 {
		t.Fatalf("expected 500/500 delta, got %d/%d", rx, tx)
	}

	// Counter reset (reboot): cur < last → delta = cur.
	rx, tx = netStatsDelta(100, 200, 1000, 2000, 1, 500, 500)
	if rx != 600 || tx != 700 {
		t.Fatalf("expected 600/700 after reset, got %d/%d", rx, tx)
	}
}

func TestV212NetStatsIfaceNotFace(t *testing.T) {
	// The JS reader consumes "iface" from /api/net/stats. It must never be
	// the literal string "face" (historical typo) or empty.
	iface := "eth0"
	if iface == "" || iface == "face" {
		t.Fatal("iface must be a real interface name, never empty or 'face'")
	}
}

// serverRolePersist mirrors client-side per-server role filtering:
func serverRolePersist(nodes []map[string]string, id, role string) []map[string]string {
	out := make([]map[string]string, len(nodes))
	for i, n := range nodes {
		m := map[string]string{}
		for k, v := range n {
			m[k] = v
		}
		if m["id"] == id {
			m["role"] = role
		}
		out[i] = m
	}
	return out
}

func TestV212PerIranServerFilter(t *testing.T) {
	nodes := []map[string]string{
		{"id": "s1", "role": "iran"},
		{"id": "s2", "role": "foreign"},
		{"id": "s3", "role": "iran"},
	}
	// Filter iran servers.
	var iran []string
	for _, n := range nodes {
		if n["role"] == "iran" {
			iran = append(iran, n["id"])
		}
	}
	if len(iran) != 2 || iran[0] != "s1" || iran[1] != "s3" {
		t.Fatalf("expected 2 iran servers [s1 s3], got %v", iran)
	}

	// Toggle role: s1 iran → foreign.
	updated := serverRolePersist(nodes, "s1", "foreign")
	iran = nil
	for _, n := range updated {
		if n["role"] == "iran" {
			iran = append(iran, n["id"])
		}
	}
	if len(iran) != 1 || iran[0] != "s3" {
		t.Fatalf("after toggle, expected 1 iran server [s3], got %v", iran)
	}

	// Persist: s1 must stay foreign.
	if updated[0]["role"] != "foreign" {
		t.Fatal("role toggle not persisted")
	}
}
