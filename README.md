# jooony

A lightweight, isolated, zero-bloat CLI tunnel manager for **Iran ⇄ Foreign** servers powered by **sing-box** and **BackPack**.

اسکریپت سبک، ایزوله و بدون وابستگی برای راه‌اندازی سریع تانل‌های مستقیم و معکوس بین سرور **ایران و خارج** (بدون تداخل با پنل‌های `3x-ui` یا مرزبان).

**Current stable release: `v2.0.0`**

## v2.0.0 Release Notes

**3-category menu** — Direct, Reverse, and Spoof & Emergency are grouped into three clear categories.

- **Direct:** VLESS + Reality + Auto-SNI and Hysteria2 (Hy2) — UDP/QUIC with Salamander for lossy networks.
- **Reverse:** BackPack v2.0.0 (TCP Mux, TCP+Stealth, WSS).
- **Spoof & Emergency:** SNI-Spoofing-Go, SMTP, and DNS — for when TCP/UDP are filtered.
- **Auto-Heal + Auto-Switch failover:** 60s watchdog restarts on repeated failures; auto-switches to a fallback transport when one goes down.
- **Zero-dependency CLI:** no `apt` bloat, safe alongside `3x-ui`, Marzban, or Docker.

> **Notes:** DNS live traffic requires a delegated `A`/`NS` domain (see the DNS Spoof guide below — the two records are mandatory). SMTP is fixed for IPv4 and uses its dedicated framing.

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

## Upgrading from v1.x to v2.0.0

If you're on an older `v1.x` / `v1.2.1-beta` install, the legacy updater has a known bug that mis-wires the `/usr/local/bin/jooony` wrapper when switching to Stable `v2.0.0`. Run this one-time command to upgrade cleanly — it rewrites the wrapper to the new stable script and **keeps your existing tunnels and configs intact**:

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh -o /opt/sb-tunnel/jooony.sh || curl -fsSL http://sb.jooony.ir/jooony.sh -o /opt/sb-tunnel/jooony.sh; printf '#!/usr/bin/env bash\nexec bash /opt/sb-tunnel/jooony.sh "$@"\n' > /usr/local/bin/jooony && chmod +x /opt/sb-tunnel/jooony.sh /usr/local/bin/jooony && jooony
```

From `v2.0.0` onward, switching between **Stable** and **Beta** inside the Update menu works automatically — no manual wrapper fixes needed.

برای ارتقا از نسخه‌های `v1.x` به `v2.0.0`، کافی است دستور بالا را یک‌بار اجرا کنید؛ تانل‌ها و تنظیمات فعلی دست‌نخورده می‌مانند و آپدیت‌ر صحیح می‌شود.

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

### 3. DNS Request Spoof (Setup Guide / راهنمای راه‌اندازی)

A DNS tunnel hides traffic inside normal DNS lookups — useful when TCP/UDP are filtered but DNS is not.
The terminal guide is 100% English (to keep SSH/RTL safe). This section mirrors those 4 steps in Persian.

**مثال:** دامنه‌ی `example.com` و آی‌پی سرور خارجی `1.2.3.4`

**گام ۱ — رکورد A (فقط DNS، بدون پروکسی Cloudflare):**

| نوع | Name | مقدار | پروکسی |
|------|------|-------|--------|
| A | `ns1` (یعنی `ns1.example.com`) | `1.2.3.4` | خاموش — ابر خاکستری / DNS Only |

**گام ۲ — رکورد NS (واگذاری ساب‌دامنه‌ی تونل):**

| نوع | Name | مقدار |
|------|------|-------|
| NS | `t` (یعنی `t.example.com`) | `ns1.example.com` |

> **چرا هر دو رکورد لازم است؟** رکورد A نشانی `ns1.example.com` را به آی‌پی سرور شما می‌رساند؛ رکورد NS به اینترنت می‌گوید که تمام کوئری‌های DNS برای `*.t.example.com` فقط به همان نام‌سرور (سرور شما) ارسال شوند.

**گام ۳ — باز کردن پورت UDP 53 روی سرور خارجی:**

    ufw allow 53/udp
    # یا
    iptables -I INPUT -p udp --dport 53 -j ACCEPT

**گام ۴ — تست (بعد از ۲ تا ۵ دقیقه پراپگیشن DNS):**

    dig test.t.example.com @8.8.8.8

اگر خروجی، آی‌پی سرور خارجی شما باشد (`1.2.3.4`)، راه‌اندازی کامل است.

## Management
- **Status/Test:** Check active services, listening ports, and live connection logs.
- **Edit / Switch:** Change ports, SNI, Auto-Heal, or fast-swap the direct mode without a reinstall.
- **Stop/Remove:** Cleanly removes `/opt/sb-tunnel/` and its systemd services without touching other apps.
- **Update:** Menu 7 option 1 always downloads `jooony.sh` (stable). Option 2 (Beta) is **currently paused** and routes to Stable — Beta is frozen; use Stable v2.0.0 only.
