package main

import "encoding/json"

// localOrchIP returns this Mother's primary IPv4 (interface-based, no network).
func localOrchIP() string {
	v4, _ := detectLocalIPs()
	if v4 != "" {
		return v4
	}
	return "127.0.0.1"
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
