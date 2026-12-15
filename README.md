# jooony

A lightweight, isolated, zero-bloat CLI tunnel manager for **Iran ⇄ Foreign** servers powered by **sing-box**, **SNI-Spoofing-Go**, and **BackPack**.

اسکریپت سبک، ایزوله و بدون وابستگی برای راه‌اندازی سریع تانل‌های مستقیم و معکوس بین سرور **ایران و خارج** (بدون تداخل با پنل‌های `3x-ui` یا مرزبان).

**Current beta build: `v1.2.0-beta.1`** — test before switching from stable.

## Quick Install

**Primary (via jooony domain — beta):**

    bash <(curl -fsSL http://sb.jooony.ir/jooony-beta.sh)

**Backup (GitHub, with Iran mirror fallback — for outages on sb.jooony.ir):**

    mkdir -p /opt/sb-tunnel && (curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/jooony-beta.sh -o /opt/sb-tunnel/jooony-beta.sh || curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/jooony-beta.sh -o /opt/sb-tunnel/jooony-beta.sh) && chmod +x /opt/sb-tunnel/jooony-beta.sh && /opt/sb-tunnel/jooony-beta.sh

Run menu anytime:

    jooony          # new command
    sb-tunnel       # legacy alias (still works)

## Features

- **Fully Isolated:** All binaries and configs live strictly inside `/opt/sb-tunnel/` (no `apt` bloat, safe alongside `3x-ui`, `Marzban`, or Docker).
- **1-Line Connect Code:** Generates a single copy-paste code (`SB2:...` / `SB3R:...`) on Step 1 for fast setup on Step 2.
- **Multi-Port & Port Range:** Supports single ports (`443`), comma-separated ports (`443,8443,2096`), ranges (`10000-10005`), and mappings (`443=127.0.0.1:2096`).
- **BBR & Auto-Update:** Built-in BBR (`fq`) tuning and non-destructive script updates.

## Tunnel Modes & Setup Order

### 1. Direct Tunnels (`Foreign first -> Iran second`)
Run on the **Foreign (Exit)** server first, copy the generated `SB2:...` code, then run on the **Iran (Entry)** server:
- **VLESS + Reality + Auto-SNI:** Daily use with real TLS camouflage and automatic SNI failover.
- **Hysteria2 (UDP + Salamander):** High-speed UDP/QUIC transport for lossy networks.
- **SNI-Spoofing-Go (SNI Spoof):** Direct TLS SNI spoofing (with optional Fragment) for DPI-filtered routes.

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
- **Stop/Remove:** Cleanly removes `/opt/sb-tunnel/` and its systemd services without touching other apps.
- **Update:** Updates `sb-tunnel.sh` while preserving active configs and tunnels.
