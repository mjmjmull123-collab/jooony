# jooony-panel — v1.5.1

Single-binary web panel for **Iran ⇄ Foreign** tunnels, powered by **[sing-box](https://github.com/SagerNet/sing-box)**.
One command installs the panel, generates a password + `NODE_TOKEN`, and prints the Web Panel URL. No Docker, no bloated dependencies — safe next to `3x-ui`, Marzban, or an existing tunnel stack.

نسخهٔ فارسی: [README_FA.md](README_FA.md)

## v1.5.0 highlights

- **New «هسته جونی» (jooony-core) tab** — a separate, compact tab in the Warm Daylight navigation (now 5 short tabs: Dashboard / Core / Servers / Settings / Reports) for running the Rust chameleon core alongside existing tunnels. Existing sing-box / anytls / reality / sni-spoof / hysteria2 tunnels are untouched.
- **Core binary manager** — checks `binPath("jooony-core")` and shows the installed version (`jooony-core version`); one-click **Install / Update** downloads the matching prebuilt binary (`jooony-core-linux-amd64` / `jooony-core-linux-arm64`) strictly from GitHub Releases (`core-v*`, default `core-v0.1.0`), `chmod +x`, verifies with `version`. Works for this node and for registered remote nodes.
- **Isolated jooony-core tunnels** — separate systemd prefix `jc-tun-<id>.service` and config dir `$SB_DIR/core-tunnels/<id>/` (never collides with `sb-tun-*`), paired create across Iran (entry) and Foreign (exit) nodes, real keys from `jooony-core genkey`, forwarded ports reuse the v1.4.1 multi-port/range parser, `direct` and `reverse` directions, `tcp` / `tls` / `httpupgrade` / `ws` / `auto` transports with optional SNI + `ws_path`, IPv4 and IPv6 (bracketed) peers, and the 4 profiles (balanced / fast / stealth / extreme) with Iran/Exit min CPU/RAM recommendations loaded from `jooony-core --list-profiles` (static fallback before install). Config JSON matches `core/src/config.rs` exactly.
- **Per-card actions** — Start / Stop / Restart, Health status from the loopback `health_listen` JSON, and paired Delete that cleans the local side even when the peer is offline.
- **Offline node delete fix** — deleting a node (e.g. an unreachable/pending node stuck in «در انتظار اتصال») now always succeeds on the mother panel: the node record write is locked against concurrent refresh, no remote HTTP validation is performed, stale paired-tunnel references pointing at the deleted node are unlinked (reported back to the UI) without touching unrelated active tunnels or configs, and the UI confirms + surfaces errors instead of silently swallowing them.

## v1.4.1 highlights

- **Multi-port & port-range forwarding in one tunnel** — Step 4 now accepts a single port (`2340`), a comma list (`2083,2340,8990`), a range (`2000-2005`), or a mix (`2083, 2000-2005`). Ports are trimmed, deduplicated, sorted ascending and capped at 64 per tunnel with clear Persian validation errors.
- **Shared Go parser + live UI preview** — the backend normalizes/ranges into explicit direct forward inbounds for anytls, reality, and hysteria2 (Entry binds every forwarded port over the single tunnel core; Exit routes every target port through its direct outbound). Single-port state stays 100% backward compatible (`"2340"` is unchanged). Step 4 shows a live parsed chip preview with port count, resolves every forwarded port in conflict checks, edit self-exclusion, random free port, and ping/watchdog listener checks.
- **sni-spoof guard** — multi-port input is rejected cleanly with a Persian message on both sides instead of emitting a broken single-port config.
- **Compact port chips on tunnel cards** — contiguous runs collapse to ranges (e.g. `2000-2005`) so cards stay readable on mobile; the Warm Daylight 4-tab UI is unchanged.

## v1.4.0 highlights

- **Warm Daylight UI redesign** — airy ivory/cream canvas (`#FAF7F2`), white cards with warm sand borders (`#E8DFD3`), amber/terracotta primary accent (`#C26A27`), and emerald/amber/red semantic status tints. Single cohesive theme (no theme toggle).
- **Mobile-first 4-tab navigation** — fixed bottom tab bar on phones (`<768px`) and a clean horizontal top bar on desktop with **Dashboard / Servers / Settings / Reports**. The dashboard now combines compact 2-up server health cards (online dot, thin CPU/RAM/Disk meters, ping, tuned chip), the tunnel accordion list with inline 3-mode watchdog controls, and a prominent rounded **+ Create Tunnel** button.
- **Honest Reports tab** — a read-only activity view built only from live client/API state already fetched by the panel: tunnel health/latency/watchdog rows, latest path-probe metrics, optimizer status, SNI health, and the existing logs viewer, plus quick refresh and copy-report actions. No new backend endpoints, no fabricated percentages or timelines.
- **Every existing flow preserved** — login, 5-step paired tunnel wizard (port checks, edit self-exclusion, random free port, UDP forward), ping/restart/edit/delete, orphan cleanup, server add modal + one-line join command, update badge/in-place updater, optimizer apply/rollback + pair probe + 3-mode watchdog + auto-restart timer. Zero backend or tunnel engine logic changed.

## v1.3.1 highlights

- **Real pair path measurement & adaptive tuning** — new read-only `POST /api/tuning/probe-pair` measures from the selected source node to a target peer: ICMP RTT (min/avg/max), jitter and packet loss, with a clearly labelled TCP-connect RTT fallback when ICMP is blocked; bounded binary-search Path MTU discovery (reports Unknown / ICMP blocked instead of guessing); kernel/host snapshot (kernel, BBR, conntrack, `default_qdisc`, `tcp_congestion_control`, `somaxconn`, `file-max`, RAM tier, `sb-tun-*` LimitNOFILE). The adaptive recommended profile sizes socket buffers at 2×BDP using a conservative per-tier design rate, rounded to a power of two and hard-capped by the node's RAM tier; MTU is only suggested when the measured path is truly below 1500 — the NIC MTU is never rewritten.
- **Transparent optimizer checklist** — Settings → Server optimizer shows a grouped **Before → After** checklist in plain Persian: network speed/queueing (BBR + fq), concurrent capacity (`file-max`, `somaxconn`, `syn_backlog`, outbound port range, `LimitNOFILE=1048576`), memory/buffers sized to RAM and real path latency, and connection stability/recovery (`tcp_tw_reuse`, keepalive, `tcp_fastopen`, `tcp_mtu_probing`). Scope is explicit: kernel keys live only in `/etc/sysctl.d/99-jooony-tuning.conf` + limits drop-ins and are fully reversible with one-click Rollback; the systemd limits drop-in targets **only** jooony tunnel services (`sb-tun-*`). `/etc/sysctl.conf`, SSH, firewall rules and 3x-ui/Marzban/gre-panel are never touched, and live tunnels are never restarted.
- **Smart watchdog 3-mode permission** — each tunnel now chooses **off** / **alert** (check and alert only, never restarts automatically) / **auto** (safe automatic restart, Exit first → verify up → Entry), with a plain-Persian inline description: checks service state, TCP/UDP port, socket queue pressure and paired peer health every ~60–90s, acts after 3 consecutive failures, and respects the 4-minute cooldown and 3-per-hour cap. Backward compatible with v1.3.0 saved state: `watchdog_enabled: true` → **auto**, `false`/unset → **off**; new tunnels default to **off**.
- **v1.3.0 features kept** — RAM-tiered optimizer with Apply/Status/Rollback, isolated drop-in files and no tunnel restarts; existing anytls, reality, hysteria2 and sni-spoof tunnels remain intact.

## Install (one line)

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | bash
```

The installer finishes with **three lines only**:

```
Web Panel URL : http://<server-ip>:7788/
Password      : <auto-generated>
NODE_TOKEN    : <auto-generated>
```

Defaults: `SB_DIR=/opt/sb-tunnel`, `PANEL_PORT=7788` (auto-picks a free port, skips 7777/8443). It reuses an existing sing-box if one is already installed, otherwise downloads `sing-box 1.14.9`. Everything lives inside `/opt/sb-tunnel/` with its own systemd service.

Override anything at install time:

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | \
  PANEL_PORT=7788 SB_DIR=/opt/sb-tunnel bash -
```

## Uninstall

```bash
jooony uninstall            # asks y/N; add -y to skip
```

Remote 1-line fallback:

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash
```

It removes **only** `jooony-panel`, `sb-tunnel`, `/opt/sb-tunnel`, and `/usr/local/bin/jooony` — nothing else (3x-ui, Marzban, gre-panel, Docker and other folders are untouched).

## Engines (4 focused transports)

- **VLESS + Reality** — real TLS camouflage, SNI **multi-pick scanner** (primary + backups), **auto-failover** to the next healthy SNI every 10 minutes or on failure.
- **Hysteria2 (UDP/QUIC)** — obfuscated with Salamander for lossy / high-jitter networks.
- **AnyTLS** — TLS padding-based transport for strict DPI.
- **SNI-Spoofing-Go** — TCP camouflage with a decoy SNI when direct TLS is fingerprinted.

Each engine is validated with `sing-box check` and probed for real reachability before it is offered.

## Multi-node in 1 line

1. **Servers tab → copy the join command**, run it on the second server (Iran entry, foreign exit, or hub):

```bash
curl -fsSL http://<mother>:7788/install-node.sh | \
  MOTHER_URL=http://<mother>:7788 NODE_TOKEN=<token> PANEL_PORT=7788 ROLE=iran bash -
```

The node downloads its binary **from the mother panel first**, then GitHub — so joining works even when GitHub is blocked. Enter Name / Role / IP / Port, press **Add Node**.

2. Nodes update from the mother too: *Servers → Update all nodes* pushes the binary straight from the panel's own `/download/` endpoint, falling back to GitHub.

## Panel features

- **5-step tunnel wizard** with live **مسیرسنج (pair probe)** between entry and exit — ranks the 4 engines by real latency/loss/jitter and picks the best.
- **Ping** button for live node reachability, **Edit** with full prefill, **Delete** with confirmation.
- **TCP + UDP forward** rules (single port, comma list, ranges, `443=127.0.0.1:2096`).
- **SNI scanner** with multi-pick primary/backups and timed refresh, RTT + HTTP/2 badges.
- **Update check / apply** (`بررسی به‌روزرسانی`) reads the latest GitHub Release only and offers an update only when it is strictly newer than the running version; hard 8s server timeout and 10s client abort — it never hangs, and you get an honest message if GitHub is unreachable.
- **Mobile-first Persian / English UI** (RTL/LTR).
- **Zero Docker bloat**: one static Go binary + sing-box, isolated in `/opt/sb-tunnel/`.

## Management

```bash
systemctl status jooony-panel     # panel service
systemctl restart jooony-panel    # restart after config edits
```

Config & secrets stay outside git: `panel.conf`, `servers.json`, `state.conf`, `config.json` and keys are git-ignored.

## Legacy CLI (still supported)

The terminal manager `jooony.sh` (stable `v2.0.0`) still works for direct/reverse/spoof tunnels without the web panel:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh)
```

Commands: `jooony` / `sb-tunnel`.

## Credits

- Upstream tunnel scripts: **Erfan XRay**
- Core proxy engine: **SagerNet / sing-box**
- Panel, engines integration, scanner and installer: **jooony** contributors

## License

MIT
