package main

// Node v2 has been removed in lite-clean. This minimal compatibility shim
// keeps the remaining Classic/legacy call sites compiling; every v2 entry
// point returns nil so callers fall through to Classic paths.

type nodeV2Server struct{ hub *nodeV2Hub }
type nodeV2Hub struct{ dir string }
type orchNode struct {
	ID     string
	Name   string
	IP     string
	Online func() bool
	Exec   func(cmd string, payload map[string]interface{}) (map[string]interface{}, error)
}

type nodeV2Record struct {
	ID, Name, IP, V2ID, CoreVer, Role string
	Online                            bool
}

var globalNodeV2 *nodeV2Server

func newNodeV2Server(dir string) *nodeV2Server { return &nodeV2Server{hub: &nodeV2Hub{dir: dir}} }
func nodeV2APIRoutes(s *nodeV2Server) map[string]func(interface { /*w */
}, interface { /*r */
}) {
	return map[string]func(interface{}, interface{}){}
}
func nodeV2JSONNotFound(w interface{}, r interface{}) {}

// resolveV2Node reports that no Node v2 agent exists (removed in lite-clean).
func resolveV2Node(id, ip string) *nodeV2Record { return nil }

func (h *nodeV2Hub) handle(id string) (*orchNode, error) { return nil, nil }

func (h *nodeV2Hub) SendWithTimeout(id, cmd string, payload map[string]interface{}, timeout interface{}) (map[string]interface{}, error) {
	return nil, nil
}
func (h *nodeV2Hub) Send(id, cmd string, payload map[string]interface{}) (map[string]interface{}, error) {
	return nil, nil
}
func (h *nodeV2Hub) List() []map[string]interface{}                    { return nil }
func (h *nodeV2Hub) record(id string) *nodeV2Record                    { return nil }
func (h *nodeV2Hub) byIP(ip string) *nodeV2Record                      { return nil }
func (h *nodeV2Hub) recordSummary(id string) map[string]interface{}    { return nil }
func (h *nodeV2Hub) SetName(id, name string) bool                      { return false }
func (h *nodeV2Hub) SetMeta(id, role string, quotaGB interface{}) bool { return false }
func (h *nodeV2Hub) Remove(id string) bool                             { return false }
func (h *nodeV2Hub) Kick(id string) bool                               { return false }
func (h *nodeV2Hub) isOnline(id string) bool                           { return false }
