# jooony-panel — v2.1.3

Single-binary web panel for **Iran ⇄ Foreign** tunnels, powered by **[sing-box](https://github.com/SagerNet/sing-box)** and the optional **jooony-core** (`core-v0.6.1`, Rust).
One command installs everything; no Docker, no bloat — safe next to `3x-ui`, Marzban, or an existing tunnel stack.

نسخهٔ فارسی: [README_FA.md](README_FA.md) · تاریخچهٔ نسخه‌ها: [CHANGELOG.md](CHANGELOG.md) · [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases)

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | bash
```

Prints three lines when done: Web Panel URL, password, `NODE_TOKEN`. Defaults: `SB_DIR=/opt/sb-tunnel`, port `7788` (auto-picks a free port, skips 7777/8443). Override with `PANEL_PORT=... SB_DIR=... bash -`.

## Upgrade (in place)

Update from **Settings → Update** in the panel, from the terminal with `jooony update` (updates ONLY the panel binary — never jooony-core), or re-run the one-line installer above (safe on v2.1.0+: it refuses to overwrite a live panel unless you pass `--reinstall`, which preserves port, `panel.conf` and credentials).

**Never run `uninstall.sh` to upgrade** — it removes `/opt/sb-tunnel`, which holds your nodes, tunnels and config. An in-place update keeps every existing node, tunnel and unit (`jc-tun-*`, `sb-tunnel`, `jooony-panel.service`) untouched. v2.1.x stays on **core-v0.6.1** (no core change).

## What's new in v2.1.0 — fixes, terminal update & uninstall

- **Mother ⇄ Node v2 pairing:** pairs with this server as one side (entry or exit) now work for both jooony-core and sing-box — `self ⇄ v2` and `v2 ⇄ self`. A node can no longer be paired with itself (self-loop rejected in UI and backend), and edits map stored node ids correctly so both sides never show the same name.
- **Wizard + port probe resolve Node v2 and Mother:** the 5-step sing-box wizard, port probe and paired creation understand legacy nodes, Node v2 agents (via the v2 hub `probe_listen` RPC) and this server — no more "node not registered (id/ip not found)".
- **Deleted-node labels:** legacy tunnels that reference a deleted node id (e.g. `n1798035894526593453`) show the peer IP if known, otherwise «نود حذف‌شده» — never a raw internal id.
- **Update checker fixed for good:** `validUpdateTag` now accepts every `vN.x.y` with N ≥ 1 (v2, v3, v5 … forever), and the Settings tab shows the real backend error text instead of always "سرور به‌روزرسانی گیت‌هاب در دسترس نیست".
- **Node v2 metadata:** the agent hello now reports the installed jooony-core version (`core_version`), so node cards show panel + core version instead of a blank.
- **Installer safety:** `install.sh` detects an existing jooony-panel first, never treats the live panel's own port as "busy", never switches a live panel to a random port and never regenerates credentials. It exits with "run jooony update" unless `--reinstall` is given (which preserves port, `panel.conf`, nodes and tunnels).

### Node v2 in brief

## What's new in v2.1.1

- **Node v2 server card parity:** v2 node cards match legacy nodes — live CPU/RAM/Disk/Uptime via agent heartbeat/status RPC, plus actions پینگ, ویرایش, ریستارت, به‌روزرسانی نود, پاک‌سازی سرگردان, and keptIP/پنل نسخه/هسته نسخه/آخرین به‌روزرسانی/Arch/حذف ایمن. Old v2.0.0 agents that never send telemetry render «—» gracefully (no UI crash).
- **Node v2 pair cards by tab:** `#v2PairsCard` is strictly filtered — هسته جووونی (core) pairs under the هسته جووونی tab, sing-box pairs under the sing-box tab.
- **Live Upload/Download (TX/RX) + asymmetric ratio:** primary non-loopback interface counters from `/proc/net/dev` on the Dashboard and Server section (amber TX, blue RX, ratio % pill). Settings has an upload warning threshold (default 90%) with a soft amber badge when exceeded — informational only, no synthetic traffic.
- **Optional Let's Encrypt HTTPS (autocert):** Settings lets users with a domain pointing to the server enable automatic TLS on :443. Fail-safe: empty/invalid domain or DNS mismatch keeps HTTP running and shows a Persian error — the panel is never locked out.

## What's new in v2.1.3 — Node v2 buttons, zero-SSH updates & Iran-only stats

- **Node v2 buttons fixed:** every `/api/nodes/v2/*` route (ping/edit/action/update/clean-tunnels/…) is registered on both the main mux and `PANEL_PATH` and always returns clean Persian JSON — the `Unexpected token '<', "<!DOCTYPE "` HTML fallback is gone.
- **Zero-SSH atomic updates:** panel `update.sh` handles both `jooony-agent.service` (`/usr/local/bin/jooony-panel`, or the unit's `ExecStart`) and `jooony-panel.service` (`/opt/sb-tunnel/bin/jooony-panel`) — temp file in the same dir, `chmod 0755`, `.bak`, atomic rename (no `Text file busy`), restart of the owning unit. "به‌روزرسانی نود" updates any v2.1.2+ Node v2 agent atomically, restarts it, auto-reconnects and shows the new version within 15s.
- **Node v2 in Settings & Dashboard:** Node v2 agents appear in Settings → بهینه‌سازی سرور and سنجش مسیر دو سرور dropdowns, and in the Dashboard connected-servers cards. Server cards carry the editable ایران ✎ / خارج ✎ role pill and quota box.
- **Iran-only TX/RX:** the Dashboard slim bar sums only `role=iran` servers (legacy + Node v2); with 0 Iran servers it shows «سرور ایران ثبت نشده» and never Mother's eth0 traffic.
- **Servers desktop grid:** legacy and Node v2 cards share the same balanced responsive grid (1 col mobile, auto-fit 320px+ desktop, 340px+ wide screens).
- **Legacy terminal CLI removed from GitHub:** `jooony.sh` / `sb-tunnel.sh` deleted from the repo (backup kept locally in `/root/backup-cli/`); README no longer advertises the old CLI.

## What's new in v2.1.2 — UI polish, net/stats fix & per-server quota

- **Node v2 i18n fixed:** v2 card labels (CPU/RAM/Disk/Uptime, Ping/Edit/Restart/Update/Clean) now resolve through `I18N[lang]` — no raw `v2*` keys ever render. fa + en translations added.
- **`/api/net/stats` fixed:** `iface` now returns the real primary interface (never empty / never "face"); JSON fields match the JS reader (`rx_bytes`/`tx_bytes` + `rx_total`/`tx_total`/`rx_rate`/`tx_rate`). Delta accumulation persists TX/RX totals in `panel.conf` so a reboot does not reset accumulated usage. New `POST /api/net/stats/reset` + "ریست ماهانه" button.
- **Slim Dashboard summary bar:** one slim card shows "مصرف سرورهای ایران (N سرور)" with combined TX/RX progress bars, quota bar, and "مشاهده جزئیات ←" → Servers tab.
- **Per-Iran-server card:** auto-detected Iran/foreign role with 1-click editable pill (ایران ✎ / خارج ✎). Iran servers show live TX/RX mini-box, optional quota GB with % bar, and "ویرایش سقف" / "ریست ماهانه".
- **Old v2.0.0 agent message:** clicking "به‌روزرسانی نود" on a v2.0.0 agent that lacks `node_update` RPC shows a clear Persian message telling the user to run `panel/update.sh` on that node once — never fails silently.
- **SSL/HTTPS cleanup:** "آستانه هشدار آپلود (%)" moved out of the SSL accordion into its own row. RTL fixed: "خاموش (فقط HTTP)". SSL status shows "فعال تا <expiry>" or clear Persian error.

Node v2 replaces the legacy node HTTP bridge with a single outbound **WebSocket from each node to the mother panel** (`/node/v2/ws`):

- **Reverse agent:** the node dials out to the mother panel — no inbound port to open on the node. Every frame after `hello` is HMAC-SHA256 signed with a per-node secret; replays and clock skew are rejected.
- **15-minute one-time token:** **Servers → Add Server** calls `/api/nodes/v2/bootstrap` and prints one exact command. Run it on the fresh server; it downloads the panel binary from the mother panel, installs `jooony-agent.service` (systemd, `Restart=always`, nohup fallback) and joins. The token is single-use, valid for 15 minutes, and burned by the first `hello` — the node then keeps its own `agent_secret.json` (chmod 600) and reconnects with it.
- **Node list:** connected v2 nodes show an online/offline badge, panel version, last seen and a safe remove action (drops the connection and prunes pairs referencing that node; tunnels on the server itself are untouched). Legacy nodes stay visible and compatible — nothing you already added disappears.
- **Unified orchestrator (jooony-core + sing-box):** Remote⇄Remote pairs are created, applied, started, stopped, restarted, pinged and deleted through `/api/nodes/v2/pairs`. One lifecycle for both engines: listener side first → wait until ready → dialer side → automatic rollback of the listener if the dialer fails. jooony-core pairs use a mother-minted shared keypair; sing-box pairs let the exit side mint the `connect_code` and hand it to the entry side. Status and ping return one normalized schema (active, sessions, tcp_ok, active profile, active transport, per-side entry/exit lines), so the UI never shows a fake «بدون نشست» / inactive on a healthy tunnel.
- **Installer safety:** the one-liner only installs and restarts `jooony-agent.service`. It never references or restarts `jooony-core`, `sing-box` or any tunnel unit.

## Terminal commands (update / uninstall)

```bash
# update ONLY the panel binary (never jooony-core, config, password, NODE_TOKEN or tunnels)
jooony update
# or one-liner:
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/update.sh | bash
```

`update` reads `/releases/latest` from the GitHub API, downloads the matching arch binary (amd64/arm64), verifies it is a non-empty ELF, backs up the current binary to `jooony-panel.bak`, swaps atomically, and restarts only `jooony-panel.service`.

```bash
# uninstall — lists what will be removed and asks [y/N] (default NO)
jooony uninstall
# or one-liner:
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash
```

Removes only jooony-owned items: `jooony-panel.service`, `jooony-agent.service`, legacy `sb-tunnel-panel.service` / `sb-tunnel.service`, `jc-tun-*` and `sb-tun-*` units, `/usr/local/bin/jooony*` and panel/agent binaries, `/opt/sb-tunnel`, and `/var/log/jooony-*.log`. 3x-ui, Marzban, Docker, gre-panel, SSH, nginx and other services are never touched. Pass `-y` to skip the prompt.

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

- [Changelog](CHANGELOG.md) — full per-version history (v1.3.1 → v2.1.3) and core releases
- [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases) — binaries (`jooony-panel-linux-amd64|arm64`, `jooony-core-linux-amd64|arm64`) + notes
- Management: `systemctl status|restart jooony-panel` · `systemctl status jooony-agent` (Node v2 agents) · config/secrets are git-ignored.
- Telegram support & donate bot: https://t.me/Ss124support_bot (isolated, interactive admin panel).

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
