# jooony

A lightweight, isolated, zero-bloat CLI tunnel manager for **Iran ⇄ Foreign** servers powered by **sing-box** and **BackPack**.

اسکریپت سبک، ایزوله و بدون وابستگی برای راه‌اندازی سریع تانل‌های مستقیم و معکوس بین سرور **ایران و خارج** (بدون تداخل با پنل‌های `3x-ui` یا مرزبان).

**Current stable release: `v1.2.1`**

## Quick Install

**Primary (GitHub — stable):**

    bash <(curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh)

**Backup (ghfast.top mirror — for GitHub outages):**

    bash <(curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh)

**Fallback (direct domain):**

    bash <(curl -fsSL http://sb.jooony.ir/jooony.sh)

Run menu anytime:

    jooony          # new command
    sb-tunnel       # legacy alias (still works)

## Features

- **Fully Isolated:** All binaries and configs live strictly inside `/opt/sb-tunnel/` (no `apt` bloat, safe alongside `3x-ui`, `Marzban`, or Docker).
- **1-Line Connect Code:** Generates a single copy-paste code (`SB2:...` / `SB3R:...`) on Step 1 for fast setup on Step 2.
- **Multi-Port & Port Range:** Supports single ports (`443`), comma-separated ports (`443,8443,2096`), ranges (`10000-10005`), and mappings (`443=127.0.0.1:2096`).
- **Auto-Heal + live stats:** Optional 60s watchdog restarts a tunnel that fails its service and peer-port check twice in a row. Status reports the heal timer plus live uptime, RAM, CPU load, and ping/TLS tests.
- **Backup / Restore:** One-click export and reimport of `/opt/sb-tunnel` configs, keys, and state (binaries excluded).
- **Enhanced Benchmark + BBR/TCP/UDP tuning:** Pre-install ICMP loss, latency, jitter, TCP, and TLS probe with a mode recommendation. Optional sysctl profile enables BBR and larger TCP/UDP buffers.

## Tunnel Modes & Setup Order

### 1. Direct Tunnels (`Foreign first -> Iran second`)
Run on the **Foreign (Exit)** server first, copy the generated `SB2:...` code, then run on the **Iran (Entry)** server:
- **VLESS + Reality + Auto-SNI:** Daily use with real TLS camouflage and automatic SNI failover.
- **Hysteria2 (UDP + Salamander):** High-speed UDP/QUIC transport for lossy networks.

### 2. Reverse Tunnel (`Iran first -> Foreign second`)
Run on the **Iran (Entry)** server first, copy the generated `SB3R:...` code, then run on the **Foreign (Exit)** server:
- **BackPack Reverse:**
  - `TCP Mux` *(Recommended — fast, low resource usage)*
  - `TCP + Stealth` *(Noise obfuscation for stricter DPI)*
  - `WSS` *(WebSocket + TLS)*
  - `PCK` *(Heavy filtering only — High CPU/RAM)*
  - `ICMP / xDi` *(Emergency only when TCP/UDP are blocked — High CPU/RAM)*

## Management
- **Status/Test:** Check active services, listening ports, and live connection logs.
- **Edit / Switch:** Change ports, SNI, Auto-Heal, or fast-swap the direct mode without a reinstall.
- **Stop/Remove:** Cleanly removes `/opt/sb-tunnel/` and its systemd services without touching other apps.
- **Update:** Menu 7 option 1 always downloads `jooony.sh` (stable). Option 2 always downloads `jooony-beta.sh` (testing). Active configs and tunnels are kept.
