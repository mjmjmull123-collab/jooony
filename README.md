# jooony-panel — v1.9.5

Single-binary web panel for **Iran ⇄ Foreign** tunnels, powered by **[sing-box](https://github.com/SagerNet/sing-box)** and the optional **jooony-core** (Rust).
One command installs everything; no Docker, no bloat — safe next to `3x-ui`, Marzban, or an existing tunnel stack.

نسخهٔ فارسی: [README_FA.md](README_FA.md) · تاریخچهٔ نسخه‌ها: [CHANGELOG.md](CHANGELOG.md)

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | bash
```

Prints three lines when done: Web Panel URL, password, `NODE_TOKEN`. Defaults: `SB_DIR=/opt/sb-tunnel`, port `7788` (auto-picks a free port, skips 7777/8443). Override with `PANEL_PORT=... SB_DIR=... bash -`.

## Uninstall

```bash
jooony uninstall            # asks y/N; add -y to skip
```

Removes **only** `jooony-panel`, `sb-tunnel`, `/opt/sb-tunnel`, and `/usr/local/bin/jooony` — 3x-ui, Marzban, gre-panel, Docker and everything else stay untouched.

## Features

|| | |
|---|---|---|
| **Panel** | 5-step paired tunnel wizard with live pair probe · VLESS+Reality, Hysteria2, AnyTLS, SNI-Spoof engines · multi-port & range forwarding · SNI scanner · smart 3-mode watchdog · honest Reports tab · mobile-first fa/en UI · update check + apply |
| **«هسته جووونی»** | jooony-core (Rust) paired Iran ⇄ Foreign tunnels in `jc-tun-*` · `direct` / `reverse` · always-on TCP+UDP ("both") forwarding on every tunnel — no protocol dropdown · clean transports: auto (recommended), tcp, httpupgrade (+TLS toggle, auto-enabled when SNI is set), kcp (quic removed; legacy configs stay compatible) · profiles: adaptive (default), balanced, ultra_speed, gaming (legacy aliases accepted) · TCPMux Stripe Auto (0) or 1..8 · live traffic strip · binary install from GitHub Releases |
**v1.8.9:** remote node-to-node tunnel orchestration between any two added nodes (exit-first apply with rollback on peer failure).
**v1.8.10:** fix — removed the extra 1-line install helper box from Add Server (restores the clean «نصب سریع (تک خطی)» auto-join flow); fix remote_pair edit/list so entry/exit servers always resolve to the selected nodes (never fall back to "this server"), remote_pair tunnel cards show both sides (e.g. شاتل ⇄ هلند) with a clean RTL "ریموت" badge, and live status is forwarded from entry_node/exit_node with a short timeout so the card never shows stale "inactive".
**v1.9.0:** Warm-Daylight UI redesign — connected-servers grid, real-data straight tunnel roads (cars animate only on real byte-counter deltas; idle shows «آرام · 0 B/s» with zero cars, down shows قطع/خاموش), unified tunnel search/filter/list (jooony-core + sing-box + remote), Tunnels tab segmented switcher (هسته جووونی | sing-box) with install-aware core bar, Donate modal (USDT BEP20/TRC20), and all seasonal particle effects fully removed (triple calendar kept).
**v1.9.1:** UI polish — true two-way road animations (green rx right→left, amber tx left→right, each lane gated on its own real rx_bps/tx_bps; zero cars at 0 B/s), persistent ♥ حمایت donate button in the top header + login-screen footer opening the same Donate modal, and an accurate Dashboard «تانل‌های فعال» KPI counting both sing-box and jooony-core tunnels with a sing-box/core breakdown.
**v1.9.5:** remote_pair listener-first start/restart with a listener-ready wait so the dialer never races into Connection refused; accurate health/ping/badge aggregating both entry and exit nodes (sessions, transport, profile); in-place smooth road animations with 2–3s idle smoothing and zero cars at 0 B/s; profile/config sync (including explicit lane/ratio resets) to both remote nodes on edit/apply.
**v1.9.2 / v1.9.3 / v1.9.4:** stability fixes — Nodes tab and jooony-core tab no longer crash on `d is not defined`; Donate modal opens above the login card (Esc + z-index); remote_pair tunnel actions, health, ping and delete no longer fail with «entry/exit node not found» when the remote endpoint has an empty node registry.

## Upgrade to v1.9.5

Update in-place from Settings — never run `uninstall.sh`. Panel v1.9.5 stays on **core-v0.6.1** (no core change); update the panel from Settings or re-run the one-line installer.

## Adding Nodes (2 methods)

Servers tab → “Add Server” → pick one:

**Method 1 — Quick Join (default):** Enter a name only. The panel generates a one-line join command; run it on the new server. Public IP, arch, and free port are detected automatically.

**Method 2 — Manual Connect:** For servers where `install.sh` was already run. Enter Address/IP, Port, NODE_TOKEN, and optional Name. Click “Connect Server” to verify connectivity and add the node directly.

The node downloads its binary **from the mother panel first**, then GitHub — so joining works even when GitHub is blocked.

## Details

- [Changelog](CHANGELOG.md) — per-version history (v1.3.1 → v1.9.5)
- [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases) — binaries + release notes
- Legacy CLI: `jooony.sh` (`bash <(curl -fsSL .../main/jooony.sh)`) still works without the web panel.
- Management: `systemctl status|restart jooony-panel` · config/secrets are git-ignored.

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
