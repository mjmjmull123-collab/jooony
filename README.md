# jooony-panel — v2.0.0

Single-binary web panel for **Iran ⇄ Foreign** tunnels, powered by **[sing-box](https://github.com/SagerNet/sing-box)** and the optional **jooony-core** (`core-v0.6.1`, Rust).
One command installs everything; no Docker, no bloat — safe next to `3x-ui`, Marzban, or an existing tunnel stack.

نسخهٔ فارسی: [README_FA.md](README_FA.md) · تاریخچهٔ نسخه‌ها: [CHANGELOG.md](CHANGELOG.md) · [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases)

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | bash
```

Prints three lines when done: Web Panel URL, password, `NODE_TOKEN`. Defaults: `SB_DIR=/opt/sb-tunnel`, port `7788` (auto-picks a free port, skips 7777/8443). Override with `PANEL_PORT=... SB_DIR=... bash -`.

## Upgrade (in place)

Update from **Settings → Update** in the panel, or re-run the one-line installer above.

**Never run `uninstall.sh` to upgrade** — it removes `/opt/sb-tunnel`, which holds your nodes, tunnels and config. An in-place update keeps every existing node, tunnel and unit (`jc-tun-*`, `sb-tunnel`, `jooony-panel.service`) untouched. v2.0.0 stays on **core-v0.6.1** (no core change).

## What's new in v2.0.0 — Node v2

Node v2 replaces the legacy node HTTP bridge with a single outbound **WebSocket from each node to the mother panel** (`/node/v2/ws`):

- **Reverse agent:** the node dials out to the mother panel — no inbound port to open on the node. Every frame after `hello` is HMAC-SHA256 signed with a per-node secret; replays and clock skew are rejected.
- **15-minute one-time token:** **Servers → Add Server** calls `/api/nodes/v2/bootstrap` and prints one exact command. Run it on the fresh server; it downloads the panel binary from the mother panel, installs `jooony-agent.service` (systemd, `Restart=always`, nohup fallback) and joins. The token is single-use, valid for 15 minutes, and burned by the first `hello` — the node then keeps its own `agent_secret.json` (chmod 600) and reconnects with it.
- **Node list:** connected v2 nodes show an online/offline badge, panel version, last seen and a safe remove action (drops the connection and prunes pairs referencing that node; tunnels on the server itself are untouched). Legacy nodes stay visible and compatible — nothing you already added disappears.
- **Unified orchestrator (jooony-core + sing-box):** Remote⇄Remote pairs are created, applied, started, stopped, restarted, pinged and deleted through `/api/nodes/v2/pairs`. One lifecycle for both engines: listener side first → wait until ready → dialer side → automatic rollback of the listener if the dialer fails. jooony-core pairs use a mother-minted shared keypair; sing-box pairs let the exit side mint the `connect_code` and hand it to the entry side. Status and ping return one normalized schema (active, sessions, tcp_ok, active profile, active transport, per-side entry/exit lines), so the UI never shows a fake «بدون نشست» / inactive on a healthy tunnel.
- **Installer safety:** the one-liner only installs and restarts `jooony-agent.service`. It never references or restarts `jooony-core`, `sing-box` or any tunnel unit.

## Features

- **Panel:** 5-step paired tunnel wizard with live pair probe · VLESS+Reality, Hysteria2, AnyTLS, SNI-Spoof engines · multi-port & range forwarding · SNI scanner · smart 3-mode watchdog · honest Reports tab · mobile-first fa/en RTL UI · Warm Daylight theme, triple calendar (Solar Hijri / Lunar Hijri / Gregorian), live tunnel roads · one-click update check + apply.
- **«هسته جووونی» / جووونی‌کور (`core-v0.6.1`):** a small Rust core for paired Iran ⇄ Foreign tunnels in `jc-tun-*` units — `direct` and `reverse` modes, always-on TCP+UDP ("both") forwarding, transports auto / tcp / httpupgrade (+TLS, auto-enabled when SNI is set) / kcp, profiles adaptive (default) / balanced / ultra_speed / gaming, TCPMux stripe auto (0) or 1–8, live traffic strip, binary install straight from GitHub Releases. Optional: sing-box tunnels work without it.
- **Nodes:** Node v2 reverse-WebSocket agents (above) plus the legacy node registry (quick-join command or manual connect by IP / port / `NODE_TOKEN`), node ping / restart / update / clean actions.
- **Donate:** global ♥ حمایت button in the header and on the login screen.

## When to use it

- You run one or more **foreign VPS** and an **Iran VPS** and want paired tunnels without editing configs by hand.
- You want the panel to sit **next to** 3x-ui / Marzban / Hashem Panel without touching them.
- You want honest status (real sessions, real active transport/profile) instead of guessing why a tunnel is down.
- You want a Rust core (`jooony-core`) for lean paired tunnels, or plain sing-box protocols — both are managed from the same panel.

## Adding nodes (2 methods)

Servers tab → **Add Server** → pick one:

- **Node v2 (recommended):** enter a name → the panel calls `/api/nodes/v2/bootstrap` and shows the exact one-line command with a one-tap copy button and a 15-minute expiry note. Run it on the new server; the node joins over a reverse WebSocket and appears in the v2 nodes card.
- **Manual connect (legacy):** for servers where `install.sh` was already run. Enter Address/IP, Port, `NODE_TOKEN` and an optional name; the panel verifies connectivity and adds the node. Legacy nodes stay fully visible.

The node downloads its binary **from the mother panel first**, then GitHub — so joining works even when GitHub is blocked.

## Details

- [Changelog](CHANGELOG.md) — full per-version history (v1.3.1 → v2.0.0) and core releases
- [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases) — binaries (`jooony-panel-linux-amd64|arm64`, `jooony-core-linux-amd64|arm64`) + notes
- Legacy CLI: `jooony.sh` (`bash <(curl -fsSL .../main/jooony.sh)`) still works without the web panel.
- Management: `systemctl status|restart jooony-panel` · `systemctl status jooony-agent` (Node v2 agents) · config/secrets are git-ignored.

## Support (optional — no pressure)

jooony-panel is free and will stay free. If it helps you and you'd like to keep development going, a small donation means a lot — starring the repo helps too.

- **USDT (BEP20 / BNB Smart Chain):** `0xA4427887465Debc20534641A1F2A035C8141097b` — send on BNB Smart Chain only.
- **USDT (TRC20 / Tron):** `TW12gL7wawPkd41nJUKhyJLLcLQyR3AbS6` — send on Tron only.

Please send each asset on its matching network only; tokens sent on the wrong network can't be recovered. No obligation — using and starring already helps.

## License

`core/` (jooony-core) is under the PolyForm Noncommercial License 1.0.0
(see `core/LICENSE`): free for personal / non-commercial use with attribution;
commercial use, resale, or bundling into paid panels requires written permission
commercial licensing is available on request: https://github.com/mjmjmull123-collab/jooony/issues.
`panel/` is NOT covered by this license; it remains under its own terms.
