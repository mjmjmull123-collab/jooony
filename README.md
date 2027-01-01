# jooony-panel — v2.1.3 (جووونی‌پنل)

Single-binary web panel for **Iran ⇄ Foreign** tunnels, powered by **sing-box** and the optional **jooony-core** (`core-v0.6.2`, Rust). One command installs everything — no Docker, no bloat — safe next to `3x-ui`, Marzban, or an existing tunnel stack.

**Quick links:** [📖 Docs](https://mjmjmull123-collab.github.io/jooony/) · [🤖 Support & Donate Bot](https://t.me/Ss124support_bot) · [📝 Release History](CHANGELOG.md) · [📦 Releases](https://github.com/mjmjmull123-collab/jooony/releases) · [فارسی](README_FA.md)

> ⚠️ **Temporary Recommendation (prominent):** For the best stability right now, please use **manual (classic) node setup** instead of Node v2. Install the main **Jooony** panel on your Iran server, install the panel/node on each foreign server, and add their address and token manually into the Iran panel. Node v2 is currently experimental / under stabilization and is temporarily not recommended.

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | bash
```

Prints the panel URL, password, and `NODE_TOKEN`. Defaults: `SB_DIR=/opt/sb-tunnel`, port `7788` (auto-picks a free port, skips 7777/8443). Override with `PANEL_PORT=... SB_DIR=... bash -`.

## Update & Uninstall

```bash
# update — only the panel binary; tunnels, config, password and Node v2 agents are untouched
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/update.sh | bash
# uninstall — previews what will be removed and asks [y/N] (default NO) before deleting
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash
```

Update swaps only the panel binary (backed up to `jooony-panel.bak`) and restarts only `jooony-panel.service` — never jooony-core or tunnels. **Never run `uninstall.sh` to upgrade**: it removes `/opt/sb-tunnel`. Uninstall now shows a preview and supports `--dry-run`; full wipe vs. keep-config backup is chosen interactively.

## Key Features

- **جووونی‌کور (`core-v0.6.2`, Rust):** paired Iran ⇄ Foreign tunnels in `jc-tun-*` — `direct`/`reverse`, always-on TCP+UDP ("both"), transports auto/tcp/httpupgrade+TLS/kcp, profiles adaptive/balanced/ultra_speed/gaming.
- **sing-box tab:** VLESS+REALITY, Hysteria2, AnyTLS, SNI-Spoofing-Go engines with a 5-step wizard and live port probe.
- **Node v2:** reverse-WebSocket agents (single outbound WS, HMAC-signed, 15-min one-time bootstrap token), unified orchestrator with listener-first lifecycle + rollback, per-tunnel status/ping.
- **Iran TX/RX monitor:** dashboard sums only `role=iran` servers (legacy + Node v2), never Mother's eth0.
- **Optional Let's Encrypt HTTPS (autocert):** fail-safe — if it fails, HTTP keeps running and the panel is never locked out.
- **Mobile-first Warm Daylight UI:** fa/en RTL/LTR, slim dashboard bar, smart 3-mode watchdog, honest Reports tab.

## Support & Donate

Free and will stay free. For ideas, bug reports, or card-to-card/crypto help: **https://t.me/Ss124support_bot**.

- **USDT (BEP20 / BNB Smart Chain):** `0xA4427887465Debc20534641A1F2A035C8141097b` — send on BNB Smart Chain only.
- **USDT (TRC20 / Tron):** `TW12gL7wawPkd41nJUKhyJLLcLQyR3AbS6` — send on Tron only.

Send each asset on its matching network only; wrong-network transfers can't be recovered.

## License

`core/` (jooony-core) is under **PolyForm Noncommercial 1.0.0** (see `core/LICENSE`): free for personal/non-commercial use with attribution; commercial use/resale requires written permission (available on request via https://github.com/mjmjmull123-collab/jooony/issues). `panel/` is NOT covered by this license; it remains under its own terms.