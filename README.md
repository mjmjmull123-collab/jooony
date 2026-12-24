# jooony-panel — v1.7.2

Single-binary web panel for **Iran ⇄ Foreign** tunnels, powered by **[sing-box](https://github.com/SagerNet/sing-box)** and the optional **jooony-core** (Rust, anti-DPI).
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

| | |
|---|---|
| **Panel** | 5-step paired tunnel wizard with live pair probe · VLESS+Reality, Hysteria2, AnyTLS, SNI-Spoof engines · multi-port & range forwarding · SNI scanner · smart 3-mode watchdog · honest Reports tab · mobile-first fa/en UI · update check + apply |
| **«هسته جونی»** | jooony-core (Rust) tunnels in `jc-tun-*` · `direct` / `reverse` · `tcp`/`tls`/`httpupgrade`/`ws`/`auto` · 4 profiles: عادی (balanced) / گیمینگ (gaming) / پهنای‌باند بالا (throughput) / ضد-DPI سنگین (stealth) · live traffic strip (real Mbps, connections, state) · binary install from GitHub Releases |

## Multi-node in 1 line

Servers tab → copy the join command → run it on the second server:

```bash
curl -fsSL http://<mother>:7788/install-node.sh | MOTHER_URL=http://<mother>:7788 NODE_TOKEN=<token> ROLE=iran bash -
```

The node downloads its binary **from the mother panel first**, then GitHub — so joining works even when GitHub is blocked.

## Details

- [Changelog](CHANGELOG.md) — per-version history (v1.3.1 → v1.7.2)
- [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases) — binaries + release notes
- Legacy CLI: `jooony.sh` (`bash <(curl -fsSL .../main/jooony.sh)`) still works without the web panel.
- Management: `systemctl status|restart jooony-panel` · config/secrets are git-ignored.

## License

`core/` (jooony-core) is under the PolyForm Noncommercial License 1.0.0
(see `core/LICENSE`): free for personal / non-commercial use with attribution;
commercial use, resale, or bundling into paid panels requires written permission
from the author (commercial licensing available on request).
`panel/` is NOT covered by this license; it remains under its own terms.
