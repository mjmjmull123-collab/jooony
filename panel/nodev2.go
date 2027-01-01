package main

// Node v2 control plane — reverse WebSocket transport.
//
// Design (deliberately small, no gRPC/proto/mTLS):
//   - A remote node runs the SAME binary in `agent` mode. It opens ONE
//     persistent outbound WebSocket to Mother (/node/v2/ws) and reconnects
//     automatically with backoff + heartbeat.
//   - Messages are a minimal JSON RPC envelope {id,cmd,payload,ts,mac}.
//     Every post-join message is HMAC-SHA256 signed with the per-node secret
//     and carries a timestamp; the receiver rejects clock skew and replays.
//   - Joining: the user creates a 15-minute one-time bootstrap token (Add
//     Server). The first hello carrying that token makes Mother mint a
//     per-node secret and invalidate the token. The node stores the secret
//     chmod 600 and uses it for every reconnect.
//   - Ownership boundary: nodes only execute local commands for themselves;
//     they never learn about other nodes or Mother's registry.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	nodeV2BootstrapTTL = 15 * time.Minute
	nodeV2RPCTimeout   = 12 * time.Second
	nodeV2ApplyTimeout = 90 * time.Second
	nodeV2Heartbeat    = 15 * time.Second
	nodeV2ReadWait     = 45 * time.Second
	nodeV2ClockSkew    = 90 * time.Second
)

// ---------- envelope + HMAC ----------

type rpcEnvelope struct {
	ID      string          `json:"id"`
	Cmd     string          `json:"cmd"`
	Payload json.RawMessage `json:"payload,omitempty"`
	TS      int64           `json:"ts"`
	MAC     string          `json:"mac"`
}

// rpcReply is the payload carried by a reply envelope (cmd == "reply").
type rpcReply struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

func mustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func nodeV2Sign(secret, id, cmd string, ts int64, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%s\n%s\n%d\n", id, cmd, ts)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func nodeV2Verify(secret string, e *rpcEnvelope) bool {
	if secret == "" || e == nil || e.ID == "" {
		return false
	}
	want := nodeV2Sign(secret, e.ID, e.Cmd, e.TS, e.Payload)
	return subtle.ConstantTimeCompare([]byte(want), []byte(e.MAC)) == 1
}

func makeEnv(secret, id, cmd string, payload []byte) rpcEnvelope {
	if payload == nil {
		payload = []byte("{}")
	}
	ts := time.Now().Unix()
	return rpcEnvelope{
		ID: id, Cmd: cmd, Payload: json.RawMessage(payload), TS: ts,
		MAC: nodeV2Sign(secret, id, cmd, ts, payload),
	}
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is fatal for secrets; fall back to time so we
		// never hand back an empty credential.
		return fmt.Sprintf("t%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func newReqID() string  { return randToken(12) }
func newNodeID() string { return "n" + randToken(12) }

// seenSet rejects replayed request ids and stale timestamps.
type seenSet struct {
	mu sync.Mutex
	m  map[string]int64
}

func (s *seenSet) check(id string, ts int64) bool {
	if id == "" {
		return false
	}
	now := time.Now().Unix()
	skew := int64(nodeV2ClockSkew.Seconds())
	if ts < now-skew || ts > now+skew {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]int64{}
	}
	if _, dup := s.m[id]; dup {
		return false
	}
	s.m[id] = ts
	if len(s.m) > 512 {
		for k, v := range s.m {
			if v < now-2*skew {
				delete(s.m, k)
			}
		}
	}
	return true
}

// ---------- websocket write helper (one concurrent writer) ----------

type wsConn struct {
	c   *websocket.Conn
	wmu sync.Mutex
}

func (w *wsConn) writeJSON(v interface{}) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	_ = w.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return w.c.WriteJSON(v)
}

func (w *wsConn) writePing() error {
	// WriteControl is safe to call concurrently with WriteJSON (gorilla), and
	// a ping must never queue behind a slow reply write: give it its own short
	// deadline instead of the shared writer mutex.
	_ = w.c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	return w.c.WriteControl(websocket.PingMessage, nil, time.Now().Add(2*time.Second))
}

func (w *wsConn) writePong(data []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return w.c.WriteControl(websocket.PongMessage, data, time.Now().Add(5*time.Second))
}

func (w *wsConn) Close() error { return w.c.Close() }

// ---------- IPv4/IPv6 detection helpers ----------

// ipv4FromHello extracts the agent's real global unicast IPv4 from hello,
// preferring hello.IPv4 over remoteIP. Returns "" when absent/non-global.
func ipv4FromHello(hello nodeV2HelloMsg, remoteIP string) string {
	if hello.IPv4 != "" && isGlobalIPv4(hello.IPv4) {
		return hello.IPv4
	}
	if isGlobalIPv4(remoteIP) {
		return remoteIP
	}
	return ""
}

// ipv6FromHello extracts the agent's real global unicast IPv6 from hello.
// Returns "" when absent/ULA/link-local (backward-compatible: old agents
// never send IPv6, so they simply show "no IPv6").
func ipv6FromHello(hello nodeV2HelloMsg) string {
	if hello.IPv6 != "" && isGlobalIPv6(hello.IPv6) {
		return hello.IPv6
	}
	return ""
}

// isGlobalIPv4 reports whether ip is a valid, non-loopback, non-private
// IPv4 address (excludes 10/8, 172.16/12, 192.168/16, 127/8, CGNAT 100.64/10,
// link-local 169.254/16, and documentation ranges).
func isGlobalIPv4(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	v4 := p.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 10 || v4[0] == 127 || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) ||
		(v4[0] == 192 && v4[1] == 168) || (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
		(v4[0] == 169 && v4[1] == 254) {
		return false
	}
	return true
}

// isGlobalIPv6 reports whether ip is a valid, non-loopback, non-ULA,
// non-link-local global unicast IPv6 address (excludes fe80::/10 and fc00::/7).
func isGlobalIPv6(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return false
	}
	if p.IsLoopback() || p.IsUnspecified() {
		return false
	}
	if p.IsLinkLocalUnicast() || p.IsLinkLocalMulticast() {
		return false
	}
	if filterPrivateIPv6(p) {
		return false
	}
	return true
}

// ipModeAuto picks "IPv6" only when both endpoints have real global IPv6,
// otherwise "IPv4" (Auto fallback).
func ipModeAuto(ipv4a, ipv6a, ipv4b, ipv6b string) string {
	if isGlobalIPv6(ipv6a) && isGlobalIPv6(ipv6b) {
		return "IPv6"
	}
	_ = ipv4a
	_ = ipv4b
	return "IPv4"
}

// formatEndpoint renders host:port with IPv6 bracketed: 1.2.3.4:443, [::1]:443.
func formatEndpoint(host, port string) string {
	if host == "" || port == "" {
		return host + ":" + port
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

// applyHelloIPs updates a record's IPv4/IPv6 from hello when provided, falling
// back to remoteIP when it is the real global unicast address. Safe on
// reconnect: only overwrites when hello carries a valid value.
func applyHelloIPs(rec *nodeV2Record, hello nodeV2HelloMsg, remoteIP string) {
	if hello.IPv4 != "" && isGlobalIPv4(hello.IPv4) {
		rec.IPv4 = hello.IPv4
	} else if rec.IPv4 == "" && isGlobalIPv4(remoteIP) {
		rec.IPv4 = remoteIP
	}
	if hello.IPv6 != "" && isGlobalIPv6(hello.IPv6) {
		rec.IPv6 = hello.IPv6
	}
}

// ---------- registry ----------

type nodeV2Record struct {
	ID        string                 `json:"id"`
	Name      string                 `json:"name"`
	Secret    string                 `json:"secret"`
	Arch      string                 `json:"arch,omitempty"`
	Version   string                 `json:"version,omitempty"`
	CoreVer   string                 `json:"core_version,omitempty"`
	IP        string                 `json:"ip,omitempty"`
	IPv4      string                 `json:"ipv4,omitempty"`
	IPv6      string                 `json:"ipv6,omitempty"`
	Role      string                 `json:"role,omitempty"`
	QuotaGB   int                    `json:"quota_gb,omitempty"`
	CreatedAt string                 `json:"created_at"`
	LastSeen  string                 `json:"last_seen,omitempty"`
	Telemetry map[string]interface{} `json:"telemetry,omitempty"`
}

type nodeV2Bootstrap struct {
	Token     string `json:"token"`
	Name      string `json:"name"`
	ExpiresAt int64  `json:"expires_at"`
	Used      bool   `json:"used,omitempty"`
	NodeID    string `json:"node_id,omitempty"`
}

type nodeV2HelloMsg struct {
	Token   string `json:"token"`
	Name    string `json:"name,omitempty"`
	Arch    string `json:"arch,omitempty"`
	Version string `json:"version,omitempty"`
	CoreVer string `json:"core_version,omitempty"`
	IPv4    string `json:"ipv4,omitempty"`
	IPv6    string `json:"ipv6,omitempty"`
}

type nodeV2HelloAck struct {
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	NodeID      string `json:"node_id,omitempty"`
	Secret      string `json:"secret,omitempty"`
	Reconnected bool   `json:"reconnected,omitempty"`
}

type nodeV2Conn struct {
	ws         *wsConn
	nodeID     string
	secret     string
	seen       *seenSet
	done       chan struct{}
	lastActive time.Time
	inflight   int
}

// nodeV2Hub owns the server registry, the bootstrap tokens and the live
// WebSocket connections. Mother is the single source of truth.
type nodeV2Hub struct {
	mu        sync.Mutex
	dir       string
	nodes     map[string]*nodeV2Record
	boot      map[string]*nodeV2Bootstrap
	conns     map[string]*nodeV2Conn
	pending   map[string]chan *rpcReply
	gen       map[string]int
	closed    chan struct{}
	closeOnce sync.Once
}

func newNodeV2Hub(dir string) *nodeV2Hub {
	// The hub owns its state dir: create it once here, so saveLocked can skip
	// writes after the dir is removed instead of resurrecting it.
	_ = os.MkdirAll(dir, 0700)
	h := &nodeV2Hub{
		dir:     dir,
		nodes:   map[string]*nodeV2Record{},
		boot:    map[string]*nodeV2Bootstrap{},
		conns:   map[string]*nodeV2Conn{},
		pending: map[string]chan *rpcReply{},
		gen:     map[string]int{},
		closed:  make(chan struct{}),
	}
	h.load()
	return h
}

// Close stops the hub for good: drops every live connection and freezes
// persistence. Without it a late disconnect/heartbeat save can rewrite state
// files after the state dir was removed (shutdown, test TempDir cleanup).
func (h *nodeV2Hub) Close() {
	h.closeOnce.Do(func() {
		close(h.closed)
		h.mu.Lock()
		conns := make([]*nodeV2Conn, 0, len(h.conns))
		for _, c := range h.conns {
			conns = append(conns, c)
		}
		h.conns = map[string]*nodeV2Conn{}
		h.mu.Unlock()
		for _, c := range conns {
			if c != nil && c.ws != nil {
				_ = c.ws.Close()
			}
		}
	})
}

// closedLocked reports whether Close() ran (caller holds h.mu).
func (h *nodeV2Hub) closedLocked() bool {
	select {
	case <-h.closed:
		return true
	default:
		return false
	}
}

func (h *nodeV2Hub) nodesFile() string { return filepath.Join(h.dir, "nodes.json") }
func (h *nodeV2Hub) bootFile() string  { return filepath.Join(h.dir, "bootstrap.json") }

func (h *nodeV2Hub) load() {
	if b, err := os.ReadFile(h.nodesFile()); err == nil {
		var recs []nodeV2Record
		if json.Unmarshal(b, &recs) == nil {
			for i := range recs {
				r := recs[i]
				h.nodes[r.ID] = &r
			}
		}
	}
	if b, err := os.ReadFile(h.bootFile()); err == nil {
		var toks []nodeV2Bootstrap
		if json.Unmarshal(b, &toks) == nil {
			for i := range toks {
				t := toks[i]
				h.boot[t.Token] = &t
			}
		}
	}
}

func (h *nodeV2Hub) saveLocked() {
	if h.closedLocked() {
		return
	}
	// Never resurrect a state directory that was removed underneath us (test
	// cleanup, uninstall): a late save from a disconnect goroutine must not
	// recreate the dir. The dir itself is created once at construction.
	if _, err := os.Stat(h.dir); err != nil {
		return
	}
	recs := make([]nodeV2Record, 0, len(h.nodes))
	for _, r := range h.nodes {
		recs = append(recs, *r)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].CreatedAt < recs[j].CreatedAt })
	_ = writeFile0600(h.nodesFile(), mustJSON(recs))
	toks := make([]nodeV2Bootstrap, 0, len(h.boot))
	for _, t := range h.boot {
		toks = append(toks, *t)
	}
	_ = writeFile0600(h.bootFile(), mustJSON(toks))
}

func writeFile0600(path string, b []byte) error {
	tmp := path + ".part"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// NewBootstrap mints a one-time 15-minute bootstrap token for a new node.
func (h *nodeV2Hub) NewBootstrap(name string) nodeV2Bootstrap {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "node"
	}
	tok := randToken(16)
	b := nodeV2Bootstrap{
		Token:     tok,
		Name:      name,
		ExpiresAt: time.Now().Add(nodeV2BootstrapTTL).Unix(),
	}
	h.mu.Lock()
	h.boot[tok] = &b
	h.saveLocked()
	h.mu.Unlock()
	return b
}

// acceptHello authenticates a joining/reconnecting node. On a valid bootstrap
// token it mints the per-node secret and immediately invalidates the token.
func (h *nodeV2Hub) acceptHello(hello nodeV2HelloMsg, remoteIP string) (*nodeV2Record, string, error) {
	tok := strings.TrimSpace(hello.Token)
	if tok == "" {
		return nil, "", fmt.Errorf("missing token")
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if b := h.boot[tok]; b != nil {
		if b.Used {
			return nil, "", fmt.Errorf("bootstrap token already used")
		}
		if now.Unix() > b.ExpiresAt {
			return nil, "", fmt.Errorf("bootstrap token expired")
		}
		name := strings.TrimSpace(hello.Name)
		if name == "" {
			name = b.Name
		}
		// Re-bootstrapping a node that already exists (same name) must reuse its
		// record id. Minting a second id orphans every pair / core tunnel that
		// still points at the old id — the node stays online and live in the UI
		// while every action on it answers "node <old id> offline".
		for _, old := range h.nodes {
			if !strings.EqualFold(strings.TrimSpace(old.Name), name) {
				continue
			}
			old.Secret = randToken(32)
			if hello.Arch != "" {
				old.Arch = hello.Arch
			}
			if hello.Version != "" {
				old.Version = hello.Version
			}
			if hello.CoreVer != "" {
				old.CoreVer = hello.CoreVer
			}
			if remoteIP != "" {
				old.IP = remoteIP
			}
			if v4 := ipv4FromHello(hello, remoteIP); v4 != "" {
				old.IPv4 = v4
			}
			if v6 := ipv6FromHello(hello); v6 != "" {
				old.IPv6 = v6
			}
			old.LastSeen = now.UTC().Format(time.RFC3339)
			b.Used = true
			b.NodeID = old.ID
			h.saveLocked()
			return old, old.Secret, nil
		}
		rec := &nodeV2Record{
			ID:        newNodeID(),
			Name:      name,
			Secret:    randToken(32),
			Arch:      hello.Arch,
			Version:   hello.Version,
			CoreVer:   hello.CoreVer,
			IP:        remoteIP,
			IPv4:      ipv4FromHello(hello, remoteIP),
			IPv6:      ipv6FromHello(hello),
			CreatedAt: now.UTC().Format(time.RFC3339),
			LastSeen:  now.UTC().Format(time.RFC3339),
		}
		b.Used = true
		b.NodeID = rec.ID
		h.nodes[rec.ID] = rec
		h.saveLocked()
		return rec, rec.Secret, nil
	}
	for _, rec := range h.nodes {
		if subtle.ConstantTimeCompare([]byte(rec.Secret), []byte(tok)) == 1 {
			if hello.Arch != "" {
				rec.Arch = hello.Arch
			}
			if hello.Version != "" {
				rec.Version = hello.Version
			}
			if hello.CoreVer != "" {
				rec.CoreVer = hello.CoreVer
			}
			if remoteIP != "" {
				rec.IP = remoteIP
			}
			if hello.IPv4 != "" {
				rec.IPv4 = hello.IPv4
			} else if rec.IPv4 == "" && isGlobalIPv4(remoteIP) {
				rec.IPv4 = remoteIP
			}
			if hello.IPv6 != "" {
				rec.IPv6 = hello.IPv6
			}
			rec.LastSeen = now.UTC().Format(time.RFC3339)
			h.saveLocked()
			return rec, "", nil
		}
	}
	return nil, "", fmt.Errorf("invalid token")
}

func (h *nodeV2Hub) registerConn(rec *nodeV2Record, secret string, ws *wsConn) *nodeV2Conn {
	c := &nodeV2Conn{ws: ws, nodeID: rec.ID, secret: secret, seen: &seenSet{}, done: make(chan struct{}), lastActive: time.Now()}
	h.mu.Lock()
	old := h.conns[rec.ID]
	// Protect an actively alive session from churn kills (e.g. a duplicate
	// agent process) while still allowing genuine reconnects: only replace the
	// old connection if it has been quiet for a while OR has no in-flight work.
	if old != nil && old.secret == secret && time.Since(old.lastActive) < 3*time.Second && old.inflight == 0 {
		// Late/duplicate registration while the old session is healthy and
		// idle: reject the new one so the agent backs off instead of killing
		// the live conn (and any in-flight 90s apply).
		h.mu.Unlock()
		closeConnDone(c)
		_ = ws.Close()
		return nil
	}
	h.conns[rec.ID] = c
	h.gen[rec.ID]++
	h.mu.Unlock()
	if old != nil {
		select {
		case <-old.done:
		default:
			close(old.done)
		}
		_ = old.ws.Close()
	}
	return c
}

// ConnGen returns how many times a node has connected (reconnect detector).
func (h *nodeV2Hub) ConnGen(nodeID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gen[nodeID]
}

var errConnReplaced = errors.New("connection replaced by a newer session")

// closeConnDone closes a conn's done channel exactly once.
func closeConnDone(c *nodeV2Conn) {
	if c == nil {
		return
	}
	select {
	case <-c.done:
	default:
		close(c.done)
	}
}

func (h *nodeV2Hub) dropConn(c *nodeV2Conn) {
	h.mu.Lock()
	if cur := h.conns[c.nodeID]; cur == c {
		delete(h.conns, c.nodeID)
		// Do NOT stamp LastSeen=now on disconnect: that fabricates liveness
		// ("nodes.json fresh but UI offline"). Keep the real last-seen from the
		// last successful telemetry/hello; store disconnect time separately if
		// ever needed.
		h.saveLocked()
	}
	h.mu.Unlock()
	closeConnDone(c)
	if c != nil {
		_ = c.ws.Close()
	}
}

// Remove drops a node from the registry and closes any live connection.
func (h *nodeV2Hub) Remove(nodeID string) bool {
	h.mu.Lock()
	if _, ok := h.nodes[nodeID]; !ok {
		h.mu.Unlock()
		return false
	}
	c := h.conns[nodeID]
	delete(h.nodes, nodeID)
	delete(h.conns, nodeID)
	h.saveLocked()
	h.mu.Unlock()
	closeConnDone(c)
	if c != nil {
		_ = c.ws.Close()
	}
	return true
}

// Kick force-closes a node's live connection (used by tests / ops).
func (h *nodeV2Hub) Kick(nodeID string) bool {
	h.mu.Lock()
	c := h.conns[nodeID]
	h.mu.Unlock()
	if c == nil {
		return false
	}
	closeConnDone(c)
	_ = c.ws.Close()
	return true
}

func (h *nodeV2Hub) isOnline(nodeID string) bool {
	h.mu.Lock()
	_, ok := h.conns[nodeID]
	h.mu.Unlock()
	return ok
}

// Send performs one request/response RPC to a node with the default timeout.
func (h *nodeV2Hub) Send(nodeID, cmd string, payload map[string]interface{}) (map[string]interface{}, error) {
	timeout := nodeV2RPCTimeout
	switch strings.ToLower(cmd) {
	case "apply", "action", "core_install", "update":
		timeout = nodeV2ApplyTimeout
	case "delete":
		// Deleting an orphaned tunnel must fail fast, never hang the pair card.
		timeout = 8 * time.Second
	}
	return h.SendWithTimeout(nodeID, cmd, payload, timeout)
}

// SendWithTimeout performs one request/response RPC with a caller timeout
// (probe_pair needs longer than the default 12s).
func (h *nodeV2Hub) SendWithTimeout(nodeID, cmd string, payload map[string]interface{}, timeout time.Duration) (map[string]interface{}, error) {
	nodeID = h.resolveID(nodeID)
	deadline := time.Now().Add(timeout)
	attempts := 0
	for {
		h.mu.Lock()
		c := h.conns[nodeID]
		gen := h.gen[nodeID]
		h.mu.Unlock()
		if c == nil {
			return nil, fmt.Errorf("node %s offline", nodeID)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			remaining = time.Second
		}
		out, err := h.sendRPC(c, nodeID, cmd, payload, remaining)
		if err == nil {
			return out, nil
		}
		// If this node reconnected mid-flight, our conn was superseded: retry on
		// the live connection (a few times — reconnects can churn a few times
		// before settling) instead of failing the operation as "disconnected".
		h.mu.Lock()
		nowGen := h.gen[nodeID]
		h.mu.Unlock()
		// If the node hasn't registered a newer conn yet (reconnect backoff),
		// wait for one before giving up.
		if nowGen == gen {
			waitUntil := time.Now().Add(5 * time.Second)
			for time.Now().Before(waitUntil) {
				time.Sleep(100 * time.Millisecond)
				h.mu.Lock()
				nowGen = h.gen[nodeID]
				c2 := h.conns[nodeID]
				h.mu.Unlock()
				if nowGen != gen || c2 != nil {
					break
				}
				if time.Until(deadline) < 2*time.Second {
					break
				}
			}
		}
		// Idempotency guard: before re-running a mutating command whose reply
		// was lost, probe the node's actual state so we don't blindly
		// re-apply a side that already exists (or delete an already-gone one).
		if attempts > 0 && (strings.EqualFold(cmd, "apply") || strings.EqualFold(cmd, "action") || strings.EqualFold(cmd, "delete")) {
			if _, ok := payload["id"]; ok {
				// Best-effort probe; ignore errors and fall through to retry.
				if res, perr := h.sendRPC(h.conns[nodeID], nodeID, "health", payload, 3*time.Second); perr == nil && res != nil {
					return res, nil
				}
			}
		}
		if attempts < 4 && time.Until(deadline) > 3*time.Second && (errors.Is(err, errConnReplaced) || c == nil) && nowGen >= gen {
			attempts++
			continue
		}
		return nil, err
	}
}

// sendRPC writes one request to c and waits for its reply. Returns errConnReplaced
// (wrapped) when the connection dies mid-flight.
func (h *nodeV2Hub) sendRPC(c *nodeV2Conn, nodeID, cmd string, payload map[string]interface{}, timeout time.Duration) (map[string]interface{}, error) {
	id := newReqID()
	raw := mustJSON(payload)
	if payload == nil {
		raw = []byte("{}")
	}
	env := makeEnv(c.secret, id, cmd, raw)
	ch := make(chan *rpcReply, 1)
	h.mu.Lock()
	h.pending[id] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.pending, id)
		h.mu.Unlock()
	}()
	if err := c.ws.writeJSON(env); err != nil {
		return nil, fmt.Errorf("%w: %v", errConnReplaced, err)
	}
	h.mu.Lock()
	c.inflight++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		c.inflight--
		h.mu.Unlock()
	}()
	select {
	case r := <-ch:
		if !r.OK {
			return nil, fmt.Errorf("%s", r.Error)
		}
		var out map[string]interface{}
		if len(r.Data) > 0 {
			_ = json.Unmarshal(r.Data, &out)
		}
		if out == nil {
			out = map[string]interface{}{}
		}
		return out, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout waiting for %s on node %s", cmd, nodeID)
	case <-c.done:
		return nil, fmt.Errorf("%w: node %s disconnected", errConnReplaced, nodeID)
	}
}

// recordOut serializes a record for the API, including any cached telemetry.
func (h *nodeV2Hub) recordOut(r *nodeV2Record) map[string]interface{} {
	out := map[string]interface{}{
		"id": r.ID, "name": r.Name, "arch": r.Arch, "version": r.Version,
		"core_version": r.CoreVer, "ip": r.IP,
		"ipv4": r.IPv4, "ipv6": r.IPv6,
		"role": r.Role, "quota_gb": r.QuotaGB,
		"created_at": r.CreatedAt, "last_seen": r.LastSeen,
	}
	if r.Telemetry != nil {
		for k, v := range r.Telemetry {
			out[k] = v
		}
	}
	return out
}

// List returns the registry with live online status (for the API).
func (h *nodeV2Hub) List() []map[string]interface{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]map[string]interface{}, 0, len(h.nodes))
	for _, r := range h.nodes {
		_, online := h.conns[r.ID]
		m := h.recordOut(r)
		m["online"] = online
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["created_at"].(string) < out[j]["created_at"].(string)
	})
	return out
}

// setTelemetry stores a fresh telemetry sample reported by the agent. Old
// agents (v2.0.0) never send "telemetry", so their records simply keep
// showing no metrics — the UI renders "—" instead of crashing.
func (h *nodeV2Hub) setTelemetry(nodeID string, m map[string]interface{}) {
	if m == nil {
		m = map[string]interface{}{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.nodes[nodeID]
	if rec == nil {
		return
	}
	rec.Telemetry = m
	rec.LastSeen = time.Now().UTC().Format(time.RFC3339)
	h.saveLocked()
}

// telemetryPoller refreshes cached telemetry for every online node every
// interval. Old agents (v2.0.0) don't understand "telemetry" — Send returns
// an error and their cards simply show "—". No UI crash.
func (h *nodeV2Hub) telemetryPoller(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-h.closed:
			return
		case <-ticker.C:
		}
		h.mu.Lock()
		ids := make([]string, 0, len(h.nodes))
		for id := range h.nodes {
			ids = append(ids, id)
		}
		h.mu.Unlock()
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Add(1)
			go func(nodeID string) {
				defer wg.Done()
				if !h.isOnline(nodeID) {
					return
				}
				data, err := h.Send(nodeID, "telemetry", nil)
				if err != nil || data == nil {
					return
				}
				h.setTelemetry(nodeID, data)
			}(id)
		}
		wg.Wait()
	}
}

// ---------- node-level APIs (auth-gated) ----------

// v2JSONError writes a Persian JSON error with an explicit HTTP status.
// Every /api/nodes/v2/* route must answer JSON, never the SPA HTML fallback.
func v2JSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": false, "error": msg})
}

func decodeNodeID(r *http.Request) (string, bool) {
	var p struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		return "", false
	}
	id := strings.TrimSpace(p.ID)
	return id, id != ""
}

const (
	v2ErrMethod  = "متد مجاز نیست"
	v2ErrBadReq  = "درخواست نامعتبر است"
	v2ErrNoNode  = "نود یافت نشد"
	v2ErrOffline = "نود آفلاین است؛ اتصال برقرار نیست"
)

func (s *nodeV2Server) requireNode(w http.ResponseWriter, nodeID string) (*nodeV2Record, bool) {
	rec := s.hub.record(nodeID)
	if rec == nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrNoNode})
		return nil, false
	}
	return rec, true
}

// POST /api/nodes/v2/ping {id} -> {ok, rtt_ms, online}
func (s *nodeV2Server) pingHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	id, ok := decodeNodeID(r)
	if !ok {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	if _, ok := s.requireNode(w, id); !ok {
		return
	}
	if !s.hub.isOnline(id) {
		writeJSON(w, map[string]interface{}{"ok": false, "online": false, "error": v2ErrOffline})
		return
	}
	start := time.Now()
	_, err := s.hub.Send(id, "node_ping", nil)
	out := map[string]interface{}{"ok": err == nil, "rtt_ms": time.Since(start).Milliseconds()}
	if err != nil {
		out["error"] = err.Error()
	} else {
		out["online"] = true
	}
	writeJSON(w, out)
}

// POST /api/nodes/v2/edit {id, name} -> {ok, node}
func (s *nodeV2Server) editHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var p struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	id := strings.TrimSpace(p.ID)
	if id == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	s.hub.mu.Lock()
	rec := s.hub.nodes[id]
	if rec == nil {
		s.hub.mu.Unlock()
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrNoNode})
		return
	}
	rec.Name = strings.TrimSpace(p.Name)
	s.hub.saveLocked()
	out := s.hub.recordOut(rec)
	s.hub.mu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true, "node": out})
}

// POST /api/nodes/v2/action {id, action}  (action: restart_agent)
func (s *nodeV2Server) actionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var p struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	id := strings.TrimSpace(p.ID)
	if id == "" || p.Action != "restart_agent" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	if _, ok := s.requireNode(w, id); !ok {
		return
	}
	if !s.hub.isOnline(id) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrOffline})
		return
	}
	_, err := s.hub.Send(id, "restart_agent", nil)
	if err != nil && (strings.Contains(err.Error(), "disconnect") || strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "closed")) && s.waitNodeVersion(id, "", 10*time.Second) {
		// Old agents restart synchronously and drop the socket mid-RPC.
		writeJSON(w, map[string]interface{}{"ok": true, "restarted": true, "reconnected": true})
		return
	}
	out := map[string]interface{}{"ok": err == nil}
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(w, out)
}

// POST /api/nodes/v2/update {id} -> {ok, updated, version}
// In-place agent binary safe swap via Mother's /download/; never touches
// config or tunnels. Keeps the request open until the agent reconnects with
// the new version (<=15s), so v2.1.2 agents that restart sync still succeed.
func (s *nodeV2Server) updateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	id, ok := decodeNodeID(r)
	if !ok {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	rec, ok := s.requireNode(w, id)
	if !ok {
		return
	}
	writeJSON(w, s.updateByID(rec, publicHost(r)))
}

// updateByID is the shared Node v2 update flow: also called by the unified
// /api/nodes/update-all route so a Node v2 card's "به‌روزرسانی نود" works.
func (s *nodeV2Server) updateByID(rec *nodeV2Record, host string) map[string]interface{} {
	id := rec.ID
	if !s.hub.isOnline(id) {
		return map[string]interface{}{"ok": false, "online": false, "error": v2ErrOffline}
	}
	arch := strings.TrimSpace(rec.Arch)
	if arch == "" {
		arch = runtime.GOARCH
	}
	url := "http://" + host + "/download/jooony-panel-linux-" + arch
	data, err := s.hub.Send(id, "update", map[string]interface{}{"url": url, "version": panelVersion})
	if err == nil && data != nil {
		if dry, _ := data["dry_run"].(bool); dry {
			return map[string]interface{}{"ok": false, "error": "نود در حالت آزمایشی اجرا می‌شود (dry-run)؛ به‌روزرسانی باینری انجام نشد"}
		}
	}
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unknown command") {
			return map[string]interface{}{
				"ok": false, "code": "old_agent",
				"error": "نسخه ایجنت قدیمی است و به‌روزرسانی از پنل را پشتیبانی نمی‌کند (old agent / unsupported). یک بار panel/update.sh را روی همین نود اجرا کنید.",
			}
		}
		// A v2.1.2 agent restarts synchronously and drops the socket before replying.
		if s.waitNodeVersion(id, panelVersion, 12*time.Second) {
			return map[string]interface{}{"ok": true, "updated": true, "version": panelVersion, "restarted": true}
		}
		return map[string]interface{}{"ok": false, "error": err.Error()}
	}
	if !s.waitNodeVersion(id, panelVersion, 15*time.Second) {
		return map[string]interface{}{"ok": false, "error": "به‌روزرسانی اجرا شد ولی نود تا ۱۵ ثانیه دوباره وصل نشد"}
	}
	return map[string]interface{}{"ok": true, "updated": true, "version": panelVersion, "restarted": true}
}

// waitNodeVersion polls until node id is online again and reports want version.
func (s *nodeV2Server) waitNodeVersion(id, want string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		s.hub.mu.Lock()
		rec := s.hub.nodes[id]
		_, online := s.hub.conns[id]
		ver := ""
		if rec != nil {
			ver = rec.Version
		}
		s.hub.mu.Unlock()
		if rec != nil && online && (want == "" || ver == want) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// POST /api/nodes/v2/clean-tunnels {id} -> {ok, cleaned:[...]}
// Removes orphan jooony-owned tunnel units/files only (unit without meta).
func (s *nodeV2Server) cleanTunnelsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	id, ok := decodeNodeID(r)
	if !ok {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	if _, ok := s.requireNode(w, id); !ok {
		return
	}
	if !s.hub.isOnline(id) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrOffline})
		return
	}
	data, err := s.hub.Send(id, "clean_tunnels", nil)
	out := map[string]interface{}{"ok": err == nil}
	if err != nil {
		out["error"] = err.Error()
	} else if data != nil {
		for k, v := range data {
			out[k] = v
		}
		out["ok"] = true
	}
	writeJSON(w, out)
}

// nodeV2APIRoutes is the single route table for the Node v2 API. Both the root
// mux and the PANEL_PATH-prefixed handler use it, so a frontend button can
// never hit an unregistered route (which fell through to the HTML page and
// produced "Unexpected token '<', "<!DOCTYPE ..."").
func nodeV2APIRoutes(s *nodeV2Server) map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"/api/nodes/v2/bootstrap":     s.bootstrapHandler,
		"/api/nodes/v2/list":          s.listHandler,
		"/api/nodes/v2/pairs":         s.pairHandler,
		"/api/nodes/v2/remove":        s.removeHandler,
		"/api/nodes/v2/ping":          s.pingHandler,
		"/api/nodes/v2/edit":          s.editHandler,
		"/api/nodes/v2/action":        s.actionHandler,
		"/api/nodes/v2/update":        s.updateHandler,
		"/api/nodes/v2/clean-tunnels": s.cleanTunnelsHandler,
	}
}

// nodeV2JSONNotFound answers any unknown /api/nodes/v2/* request with JSON,
// never the SPA HTML fallback.
func nodeV2JSONNotFound(w http.ResponseWriter, r *http.Request) {
	v2JSONError(w, http.StatusNotFound, "مسیر API نود یافت نشد")
}

// resolveV2Node finds a Node v2 record by id ("v2:<id>"/"node:<id>"/bare) or IP.
func resolveV2Node(id, ip string) *nodeV2Record {
	if globalNodeV2 == nil || globalNodeV2.hub == nil {
		return nil
	}
	id = strings.TrimSpace(id)
	id = strings.TrimPrefix(id, "v2:")
	id = strings.TrimPrefix(id, "node:")
	if id != "" {
		if rec := globalNodeV2.hub.record(id); rec != nil {
			return rec
		}
	}
	if ip = strings.TrimSpace(ip); ip != "" {
		return globalNodeV2.hub.byIP(ip)
	}
	return nil
}

// SetMeta updates editable role/quota fields on a registered Node v2 record.
func (h *nodeV2Hub) SetMeta(id, role string, quotaGB *int) bool {
	id = strings.TrimSpace(strings.TrimPrefix(id, "v2:"))
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.nodes[id]
	if rec == nil {
		return false
	}
	if strings.TrimSpace(role) != "" {
		rec.Role = normalizeRole(role)
	}
	if quotaGB != nil {
		if *quotaGB < 0 {
			*quotaGB = 0
		}
		rec.QuotaGB = *quotaGB
	}
	h.saveLocked()
	return true
}

// normalizeRole maps both Persian and English role words to "iran"/"foreign".
func normalizeRole(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "iran", "ایران", "ir", "inside":
		return "iran"
	case "foreign", "خارج", "abroad", "outside":
		return "foreign"
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// resolveID maps any node reference ("<id>", "v2:<id>", "node:<id>", name, or
// IP) onto a registry id. A live connection wins over an offline duplicate so
// stale pair/tunnel references still reach the node that is actually up.
func (h *nodeV2Hub) resolveID(ref string) string {
	ref = strings.TrimSpace(ref)
	ref = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(ref, "v2:"), "node:"))
	if ref == "" {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.nodes[ref]; ok {
		return ref
	}
	fallback := ""
	for id, r := range h.nodes {
		if !strings.EqualFold(strings.TrimSpace(r.Name), ref) && r.IP != ref && r.IPv4 != ref {
			continue
		}
		if _, online := h.conns[id]; online {
			return id
		}
		if fallback == "" {
			fallback = id
		}
	}
	if fallback != "" {
		return fallback
	}
	return ref
}

// SetName renames a node record; used by the unified /api/servers/update.
func (h *nodeV2Hub) SetName(id, name string) bool {
	id = h.resolveID(id)
	name = strings.TrimSpace(name)
	if id == "" || name == "" {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.nodes[id]
	if rec == nil {
		return false
	}
	rec.Name = name
	h.saveLocked()
	return true
}

// recordSummary returns one record in the API shape including live online
// state (nil when unknown). Lock-safe counterpart of recordOut().
func (h *nodeV2Hub) recordSummary(id string) map[string]interface{} {
	id = h.resolveID(id)
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.nodes[id]
	if rec == nil {
		return nil
	}
	_, online := h.conns[id]
	m := h.recordOut(rec)
	m["online"] = online
	return m
}

// record returns a node record by id or nil.
func (h *nodeV2Hub) record(id string) *nodeV2Record {
	id = h.resolveID(id)
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.nodes[id]
}

// byIP returns a node record matching ip, or nil.
func (h *nodeV2Hub) byIP(ip string) *nodeV2Record {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.nodes {
		if r.IP == ip {
			return r
		}
	}
	return nil
}

// nodeHandle resolves a node id into a callable endpoint for the orchestrator.
func (h *nodeV2Hub) handle(nodeID string) (*orchNode, error) {
	nodeID = h.resolveID(nodeID)
	h.mu.Lock()
	rec := h.nodes[nodeID]
	h.mu.Unlock()
	if rec == nil {
		return nil, fmt.Errorf("unknown node %q", nodeID)
	}
	id, name, ip := rec.ID, rec.Name, rec.IP
	return &orchNode{
		ID:     id,
		Name:   name,
		IP:     ip,
		Online: func() bool { return h.isOnline(id) },
		Exec: func(cmd string, payload map[string]interface{}) (map[string]interface{}, error) {
			return h.Send(id, cmd, payload)
		},
	}, nil
}

// ---------- HTTP handlers ----------

type nodeV2Server struct {
	hub  *nodeV2Hub
	orch *orchestrator
}

func newNodeV2Server(dir string) *nodeV2Server {
	h := newNodeV2Hub(dir)
	s := &nodeV2Server{hub: h, orch: newOrchestrator(h.orbResolve, filepath.Join(dir, "pairs.json"))}
	go s.hub.telemetryPoller(30 * time.Second)
	return s
}

func (s *nodeV2Server) wsHandler(w http.ResponseWriter, r *http.Request) {
	up := websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		// Machine-to-machine endpoint; auth is the token in the hello frame.
		CheckOrigin: func(*http.Request) bool { return true },
	}
	c, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws := &wsConn{c: c}
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	var hello nodeV2HelloMsg
	if err := c.ReadJSON(&hello); err != nil {
		_ = c.Close()
		return
	}
	ip := r.RemoteAddr
	if h, _, e := splitHostPort(ip); e == nil {
		ip = h
	}
	rec, secret, err := s.hub.acceptHello(hello, ip)
	if err != nil {
		_ = ws.writeJSON(nodeV2HelloAck{OK: false, Error: err.Error()})
		_ = c.Close()
		return
	}
	ack := nodeV2HelloAck{OK: true, NodeID: rec.ID, Secret: secret, Reconnected: secret == ""}
	if secret == "" {
		secret = rec.Secret
	}
	if err := ws.writeJSON(ack); err != nil {
		_ = c.Close()
		return
	}
	conn := s.hub.registerConn(rec, secret, ws)
	if conn == nil {
		// Duplicate/late registration rejected: keep the live session.
		_ = c.Close()
		return
	}
	defer s.hub.dropConn(conn)
	s.hub.readLoop(conn)
}

func (s *nodeV2Hub) readLoop(c *nodeV2Conn) {
	c.ws.c.SetPingHandler(func(data string) error {
		_ = c.ws.c.SetReadDeadline(time.Now().Add(nodeV2ReadWait))
		return c.ws.writePong([]byte(data))
	})
	_ = c.ws.c.SetReadDeadline(time.Now().Add(nodeV2ReadWait))
	for {
		_, msg, err := c.ws.c.ReadMessage()
		if err != nil {
			return
		}
		s.mu.Lock()
		c.lastActive = time.Now()
		s.mu.Unlock()
		_ = c.ws.c.SetReadDeadline(time.Now().Add(nodeV2ReadWait))
		var env rpcEnvelope
		if json.Unmarshal(msg, &env) != nil {
			continue
		}
		if env.Cmd != "reply" {
			continue
		}
		if !nodeV2Verify(c.secret, &env) {
			continue
		}
		if !c.seen.check(env.ID, env.TS) {
			continue
		}
		var rep rpcReply
		if json.Unmarshal(env.Payload, &rep) != nil {
			continue
		}
		s.mu.Lock()
		ch := s.pending[env.ID]
		s.mu.Unlock()
		if ch != nil {
			select {
			case ch <- &rep:
			default:
			}
		}
	}
}

// POST /api/nodes/v2/bootstrap {name} -> {token, command, ws_url, expires_in}
func (s *nodeV2Server) bootstrapHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	b := s.hub.NewBootstrap(body.Name)
	mother := publicHost(r)
	if !strings.Contains(mother, "://") {
		mother = "http://" + mother
	}
	mother = strings.TrimRight(mother, "/")
	if pp := strings.TrimRight(os.Getenv("PANEL_PATH"), "/"); pp != "" {
		mother += pp
	}
	writeJSON(w, map[string]interface{}{
		"ok":         true,
		"token":      b.Token,
		"command":    buildAgentOneLiner(mother, b.Token, b.Name),
		"ws_url":     agentWSURL(mother),
		"name":       b.Name,
		"expires_in": int(nodeV2BootstrapTTL.Seconds()),
	})
}

// GET /api/nodes/v2/list -> registered nodes with live online status
func (s *nodeV2Server) listHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "nodes": s.hub.List()})
}

// POST /api/nodes/v2/remove {id} — unregister a node (kicks live conn) and
// drop any stored pairs that reference it.
func (s *nodeV2Server) removeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.ID) == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrBadReq})
		return
	}
	if !s.hub.Remove(strings.TrimSpace(body.ID)) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": v2ErrNoNode})
		return
	}
	removed := s.orch.DeletePairsForNode(strings.TrimSpace(body.ID))
	writeJSON(w, map[string]interface{}{"ok": true, "id": body.ID, "removed_pairs": removed})
}

// POST /api/nodes/v2/pairs — drive the unified orchestrator for a
// Mother-owned pair. op = create|apply|status|ping|action|delete.
func (s *nodeV2Server) pairHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		v2JSONError(w, http.StatusMethodNotAllowed, v2ErrMethod)
		return
	}
	if !requireAuth(w, r) {
		return
	}
	var req struct {
		Op             string                            `json:"op"`
		ID             string                            `json:"id"`
		Engine         string                            `json:"engine"`
		Mode           string                            `json:"mode"`
		EntryNode      string                            `json:"entry_node"`
		ExitNode       string                            `json:"exit_node"`
		Action         string                            `json:"action"`
		Sides          map[string]map[string]interface{} `json:"sides"`
		ReadyTimeoutMs int                               `json:"ready_timeout_ms"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "bad json"})
		return
	}
	spec := pairSpec{
		ID: req.ID, Engine: req.Engine, Mode: req.Mode,
		EntryNode: req.EntryNode, ExitNode: req.ExitNode, Sides: req.Sides,
	}
	if req.ReadyTimeoutMs > 0 {
		spec.ReadyTimeout = time.Duration(req.ReadyTimeoutMs) * time.Millisecond
	}
	if stored, ok := s.orch.Pair(req.ID); ok {
		if spec.Engine == "" {
			spec.Engine = stored.Engine
		}
		if spec.Mode == "" {
			spec.Mode = stored.Mode
		}
		if spec.EntryNode == "" {
			spec.EntryNode = stored.EntryNode
		}
		if spec.ExitNode == "" {
			spec.ExitNode = stored.ExitNode
		}
		if spec.Sides == nil {
			spec.Sides = stored.Sides
		}
	}
	switch req.Op {
	case "list":
		ps := s.orch.ListPairs()
		out := make([]map[string]interface{}, 0, len(ps))
		for _, p := range ps {
			out = append(out, map[string]interface{}{
				"id": p.ID, "engine": p.Engine, "mode": p.Mode,
				"entry_node": p.EntryNode, "exit_node": p.ExitNode,
			})
		}
		writeJSON(w, map[string]interface{}{"ok": true, "pairs": out})
	case "create":
		if err := s.orch.Create(spec); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "pair": spec})
	case "apply":
		res, err := s.orch.Apply(spec)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, res)
	case "status":
		writeJSON(w, map[string]interface{}{"ok": true, "status": s.orch.Status(spec)})
	case "ping":
		writeJSON(w, s.orch.Ping(spec))
	case "action":
		if err := s.orch.Action(spec, req.Action); err != nil {
			writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true})
	case "delete":
		err := s.orch.Delete(spec)
		// The Mother-owned pair record is always dropped: an orphaned card whose
		// node is offline or whose tunnel folder is already gone must never stay
		// forever. Remote cleanup failures are reported, not fatal.
		s.orch.RemovePair(req.ID)
		if err != nil {
			writeJSON(w, map[string]interface{}{"ok": true, "deleted": true, "warning": err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "deleted": true})
	default:
		writeJSON(w, map[string]interface{}{"ok": false, "error": "unknown op " + req.Op})
	}
}

// agentWSURL derives ws:// (or wss:// when Mother is HTTPS) from a Mother URL.
func agentWSURL(mother string) string {
	m := strings.TrimSpace(mother)
	if m == "" {
		return ""
	}
	if !strings.Contains(m, "://") {
		m = "http://" + m
	}
	u, err := url.Parse(m)
	if err != nil {
		return ""
	}
	scheme := "ws"
	if u.Scheme == "https" || u.Scheme == "wss" {
		scheme = "wss"
	}
	host := u.Host
	if host == "" {
		host = u.Path
	}
	prefix := strings.TrimRight(u.Path, "/")
	if host == u.Path {
		prefix = ""
	}
	return scheme + "://" + host + prefix + "/node/v2/ws"
}

// buildAgentOneLiner returns the copy-paste command for a new node. It pulls
// the same binary from Mother's own /download/ endpoint, installs a dedicated
// jooony-agent.service unit (touches no tunnel units) and starts it; falls
// back to nohup when systemd is unavailable.
func buildAgentOneLiner(mother, token, name string) string {
	m := strings.TrimSpace(mother)
	if !strings.Contains(m, "://") {
		m = "http://" + m
	}
	m = strings.TrimRight(m, "/")
	bin := "/usr/local/bin/jooony-panel"
	dl := m + `/download/jooony-panel-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')`
	unitFmt := `[Unit]\nDescription=Jooony Node v2 Agent\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s agent --mother "%s" --token "%s" --name "%s"\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n`
	return fmt.Sprintf(
		`( set -e; M=%s; T=%s; N=%s; B=%s; U=%s; curl -fsSL "%s" -o "$B"; chmod 755 "$B"; printf "$U" "$B" "$M" "$T" "$N" > /etc/systemd/system/jooony-agent.service; if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload && systemctl enable jooony-agent.service && systemctl restart jooony-agent.service; else nohup "$B" agent --mother "$M" --token "$T" --name "$N" > /var/log/jooony-agent.log 2>&1 & fi )`,
		shQuote(m), shQuote(token), shQuote(name), bin, shQuote(unitFmt), dl)
}

func splitHostPort(addr string) (string, string, error) {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return strings.Trim(addr[:i], "[]"), addr[i+1:], nil
	}
	return addr, "", nil
}
