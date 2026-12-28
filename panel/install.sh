#!/usr/bin/env bash
#
# jooony-panel — official one-line panel installer
#
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | \
#       [GITHUB_URL=..] [SB_DIR=..] [PANEL_PORT=..] [SINGBOX_VER=..] bash -
#
#   Defaults:
#     SB_DIR      /opt/sb-tunnel
#     PANEL_PORT  7788 (picks a free port if busy; skips 7777/8443)
#     GITHUB_URL  https://github.com/mjmjmull123-collab/jooony/releases/latest/download/jooony-panel-linux-<arch>
#   Installs jooony-panel binary + sing-box (if missing), creates & starts
#   jooony-panel.service, waits for healthy boot, prints URL / password / NODE_TOKEN.
set -uo pipefail

LOG() { printf '[jooony-install] %s\n' "$*" >&2; }

have() { command -v "${1:-}" >/dev/null 2>&1; }

# --- arch detection -----------------------------------------------------------
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) LOG "unsupported architecture: $ARCH (amd64/arm64 required)"; exit 1 ;;
esac

# --- config (clean env overrides) --------------------------------------------
SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
PANEL_PORT="${PANEL_PORT:-7788}"
GITHUB_URL="${GITHUB_URL:-https://github.com/mjmjmull123-collab/jooony/releases/latest/download/jooony-panel-linux-${ARCH}}"
SINGBOX_VER="${SINGBOX_VER:-1.14.9}"
SINGBOX_URL="${SINGBOX_URL:-https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VER}/sing-box-${SINGBOX_VER}-linux-${ARCH}.tar.gz}"

# --- arg parsing -------------------------------------------------------------
REINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PANEL_PORT="$2"; shift 2 ;;
    --port=*) PANEL_PORT="${1#--port=}"; shift ;;
    --reinstall) REINSTALL=1; shift ;;
    *) shift ;;
  esac
done

# --- existing-install guard ---------------------------------------------------
# A live jooony-panel already listens on its port. Never treat that as "port
# busy", never silently switch a live panel to a random port, never regenerate
# credentials. Detect the existing install first and either bail out (default)
# or preserve its config/port/credentials on explicit --reinstall.
EXISTING=0
EXISTING_PORT=""
if [ -f /etc/systemd/system/jooony-panel.service ] || [ -x "${SB_DIR}/bin/jooony-panel" ] \
   || [ -f "${SB_DIR}/panel.conf" ]; then
  EXISTING=1
fi
if [ "$EXISTING" = 1 ]; then
  EXISTING_PORT="$(grep -o 'PANEL_PORT=[0-9]*' /etc/systemd/system/jooony-panel.service 2>/dev/null | head -1 | cut -d= -f2)"
  if [ -n "$EXISTING_PORT" ]; then PANEL_PORT="$EXISTING_PORT"; fi
fi
if [ "$EXISTING" = 1 ] && [ "$REINSTALL" != 1 ]; then
  LOG "jooony-panel is already installed on this server (port ${EXISTING_PORT:-existing})."
  LOG "Nothing was changed. To upgrade the panel binary safely, run:"
  LOG "    jooony update"
  LOG "    # or: curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/update.sh | bash"
  LOG "To re-run the installer while keeping your port, panel.conf and credentials, use: --reinstall"
  echo "Refusing to reinstall over an existing panel without --reinstall (run 'jooony update' to upgrade)." >&2
  exit 1
fi
if [ "$EXISTING" = 1 ] && [ "$REINSTALL" = 1 ]; then
  LOG "reinstall mode: preserving existing port ${PANEL_PORT:-?}, panel.conf, nodes and tunnels"
  systemctl stop jooony-panel.service >/dev/null 2>&1 || true
  sleep 1
fi

mkdir -p "$SB_DIR/bin"

# --- helpers -----------------------------------------------------------------
download_file() { # url out
  local url="$1" out="$2"
  if have curl; then
    curl -fsSL --retry 2 --connect-timeout 15 --max-time 300 -o "$out" "$url"
  elif have wget; then
    wget -q -O "$out" "$url"
  else
    LOG "curl or wget is required"; return 1
  fi
}

# pick a free port: explicit PANEL_PORT/--port first; else 7788 if free;
# else an unused random port in 20000-49999; last resort ephemeral/7799.
port_busy() {
  ss -Hltn "sport = :$1" 2>/dev/null | grep -q .
}
pick_port() {
  local p n
  # explicit port (PANEL_PORT env or --port) first
  if [ -n "${PANEL_PORT:-}" ]; then
    if ! port_busy "$PANEL_PORT"; then
      echo "$PANEL_PORT"; return 0
    fi
    LOG "پورت مشخص شده شلوغ است، انتخاب پورت آزاد تصادفی (۲۰۰۰۰–۴۹۹۹۹): $PANEL_PORT"
  fi
  # default 7788 if free
  if ! port_busy 7788; then echo 7788; return 0; fi
  # random ports 20000-49999
  n=0
  while [ $n -lt 60 ]; do
    p=$((20000 + RANDOM % 30000))
    if ! port_busy "$p"; then echo "$p"; return 0; fi
    n=$((n+1))
  done
  # last resort: ephemeral via python3
  if have python3; then
    python3 -c 'import socket;s=socket.socket();s.bind(("",0));print(s.getsockname()[1]);s.close()' 2>/dev/null && return 0
  fi
  echo 7799
}
# Never re-pick a port on a reinstall — the old panel was stopped above, so its
# recorded port is now free and must be reused verbatim.
if [ "$EXISTING" = 1 ]; then
  PANEL_PORT="${PANEL_PORT:-7788}"
else
  PANEL_PORT="$(pick_port)"
fi

# --- install jooony-panel binary ---------------------------------------------
# GitHub releases only (no mirror).
install_jooony() {
  local tmp="${1:-}" bin="$SB_DIR/bin/jooony-panel" url ok=0
  tmp="$(mktemp)"
  local urls=("$GITHUB_URL")
  for url in "${urls[@]}"; do
    [ -n "$url" ] || continue
    if download_file "$url" "$tmp" && [ -s "$tmp" ] \
       && [ "$(stat -c %s "$tmp" 2>/dev/null || echo 0)" -gt 1000000 ]; then
      install -m 0755 "$tmp" "$bin"
      ok=1; break
    fi
    LOG "download failed/unreachable: $url"
  done
  rm -f "$tmp"
  [ "$ok" = 1 ] || { LOG "failed to download jooony-panel binary"; return 1; }
  LOG "jooony-panel -> $bin"
}

install_jooony

# --- install sing-box if missing ---------------------------------------------
if [ ! -s "$SB_DIR/bin/sing-box" ]; then
  LOG "installing sing-box ${SINGBOX_VER} ..."
  tmp_tar="$(mktemp)"; dir="$(mktemp -d)"
  if download_file "$SINGBOX_URL" "$tmp_tar" && tar -xzf "$tmp_tar" -C "$dir" 2>/dev/null; then
    found="$(find "$dir" -name sing-box -type f 2>/dev/null | head -1)"
    if [ -n "$found" ]; then
      install -m 0755 "$found" "$SB_DIR/bin/sing-box"
      LOG "sing-box -> $SB_DIR/bin/sing-box"
    else
      LOG "sing-box binary not found in archive"
    fi
  else
    LOG "sing-box download failed (panel works without it; install manually)"
  fi
  rm -rf "$tmp_tar" "$tmp_tar.tar.gz" "$dir"
fi

# --- systemd unit ------------------------------------------------------------
cat > /etc/systemd/system/sb-tunnel.service <<EOF
[Unit]
Description=sb-tunnel (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${SB_DIR}
ExecStart=${SB_DIR}/bin/sing-box run -c ${SB_DIR}/config.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/jooony-panel.service <<EOF
[Unit]
Description=jooony-panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=SB_DIR=${SB_DIR} PANEL_PORT=${PANEL_PORT}
ExecStart=${SB_DIR}/bin/jooony-panel
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload 2>/dev/null || true
systemctl enable sb-tunnel.service 2>/dev/null || true
systemctl enable --now jooony-panel.service 2>/dev/null || true

# --- jooony CLI wrapper (status / update / uninstall) ------------------------
cat > /usr/local/bin/jooony <<'JOOONY_CLI_EOF'
#!/usr/bin/env bash
# jooony — panel CLI: status | update (panel binary only) | uninstall [-y]
set -uo pipefail
REPO="mjmjmull123-collab/jooony"
SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
BIN="$SB_DIR/bin/jooony-panel"
have() { command -v "${1:-}" >/dev/null 2>&1; }

jooony_update() {
  local arch tmp tag url size magic port raw=""
  arch="$(uname -m)"; case "$arch" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported arch: $arch" >&2; return 1 ;; esac
  [ -x "$BIN" ] || { echo "jooony-panel not found at $BIN" >&2; return 1; }
  if have curl; then raw="$(curl -fsSL --max-time 30 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null || true)"
  elif have wget; then raw="$(wget -q -O - "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null || true)"; fi
  tag="$(printf '%s' "$raw" | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | cut -d'"' -f4)"
  [ -n "$tag" ] || { echo "could not resolve latest release tag" >&2; return 1; }
  url="https://github.com/$REPO/releases/download/$tag/jooony-panel-linux-$arch"
  tmp="$(mktemp)"
  if have curl; then curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 -o "$tmp" "$url" || { rm -f "$tmp"; echo "download failed: $url" >&2; return 1; }
  else wget -q -O "$tmp" "$url" || { rm -f "$tmp"; echo "download failed: $url" >&2; return 1; }; fi
  size="$(stat -c %s "$tmp" 2>/dev/null || echo 0)"
  magic="$(od -An -tx1 -N4 "$tmp" 2>/dev/null | tr -d ' \n')"
  if [ "$size" -lt 1000000 ] || [ "$magic" != "7f454c46" ]; then rm -f "$tmp"; echo "invalid binary download ($size bytes)" >&2; return 1; fi
  cp -a "$BIN" "$BIN.bak" || { rm -f "$tmp"; echo "backup failed" >&2; return 1; }
  install -m 0755 "$tmp" "$BIN.new" && mv -f "$BIN.new" "$BIN" || { rm -f "$tmp"; echo "swap failed" >&2; return 1; }
  rm -f "$tmp"
  echo "jooony-panel updated to $tag (backup: $BIN.bak)"
  if have systemctl && [ -f /etc/systemd/system/jooony-panel.service ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl restart jooony-panel.service >/dev/null 2>&1 || echo "warning: restart failed; run systemctl restart jooony-panel" >&2
    port="$(grep -o 'PANEL_PORT=[0-9]*' /etc/systemd/system/jooony-panel.service | head -1 | cut -d= -f2)"; port="${port:-7788}"
    for i in $(seq 1 15); do
      if have curl && curl -fsS --max-time 2 "http://127.0.0.1:${port}/api/health" >/dev/null 2>&1; then echo "panel healthy on port $port"; break; fi
      sleep 1
    done
  fi
  echo "config, port, password, NODE_TOKEN, jooony-core and tunnels untouched."
}

jooony_uninstall() {
  local ans="${1:-}" u
  if [ -z "$ans" ]; then
    echo "This will remove ONLY jooony-owned items:"
    echo "  - systemd units: jooony-panel.service, jooony-agent.service, sb-tunnel-panel.service, sb-tunnel.service (legacy), jc-tun-*.service, sb-tun-*.service"
    echo "  - binaries: /usr/local/bin/jooony, jooony-panel, jooony-core, $SB_DIR/bin/*"
    echo "  - data dir: $SB_DIR (nodes, tunnels, panel.conf, configs, keys) and /var/log/jooony*.log"
    echo "Unrelated services (3x-ui, Marzban, Docker, gre-panel, SSH, nginx, ...) are NOT touched."
    printf "Are you sure? [y/N] "
    read -r ans || true
  fi
  case "${ans:-}" in -y|--yes|yes|YES|y|Y) ;; *) echo "aborted (nothing removed)."; return 1 ;; esac
  if have systemctl; then
    for u in jooony-panel jooony-agent sb-tunnel-panel sb-tunnel $(systemctl list-units --all --no-legend --no-pager 'jc-tun-*.service' 'sb-tun-*.service' 2>/dev/null | awk '{print $1}' | sed 's/\.service$//'); do
      [ -n "$u" ] || continue
      systemctl stop "$u.service" >/dev/null 2>&1 || true
      systemctl disable "$u.service" >/dev/null 2>&1 || true
    done
  fi
  rm -f /etc/systemd/system/jooony-panel.service /etc/systemd/system/jooony-agent.service \
        /etc/systemd/system/sb-tunnel-panel.service /etc/systemd/system/sb-tunnel.service \
        /etc/systemd/system/jc-tun-*.service /etc/systemd/system/sb-tun-*.service \
        /usr/local/bin/jooony-panel /usr/local/bin/jooony-core /usr/local/bin/jooony \
        /var/log/jooony-*.log 2>/dev/null || true
  rm -rf "$SB_DIR"
  if have systemctl; then systemctl daemon-reload >/dev/null 2>&1 || true; systemctl reset-failed 'jc-tun-*.service' 'sb-tun-*.service' >/dev/null 2>&1 || true; fi
  echo "jooony uninstalled: jooony units, binaries, $SB_DIR and jooony logs removed. Unrelated services untouched."
}

case "${1:-}" in
  update) jooony_update ;;
  uninstall) jooony_uninstall "${2:-}" ;;
  status) systemctl status jooony-panel sb-tunnel --no-pager ;;
  *) echo "Usage: jooony {status|update|uninstall [-y]}"; exit 1 ;;
esac
JOOONY_CLI_EOF
chmod 0755 /usr/local/bin/jooony

# --- wait for healthy boot ---------------------------------------------------
LOG "waiting for panel to boot on port ${PANEL_PORT} ..."
healthy=0
for i in $(seq 1 30); do
  if port_busy "$PANEL_PORT"; then
    if have curl && curl -s -o /dev/null --max-time 3 "http://127.0.0.1:${PANEL_PORT}/api/health" >/dev/null 2>&1; then
      healthy=1; break
    fi
    if [ "$i" -gt 5 ]; then healthy=1; break; fi
  fi
  sleep 1
done
[ "$healthy" = 1 ] && LOG "panel healthy" || LOG "panel not responding on /api/health yet (check journal)"

# --- read credentials --------------------------------------------------------
PASS=""
TOKEN=""
if [ -f "$SB_DIR/panel.conf" ]; then
  PASS="$(grep -v '=' "$SB_DIR/panel.conf" | head -1 | tr -d '[:space:]')"
  TOKEN="$(grep '^NODE_TOKEN=' "$SB_DIR/panel.conf" | cut -d= -f2-)"
fi

HOST="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$HOST" ] || HOST="127.0.0.1"

# stdout: exactly three lines — Web Panel URL, password, NODE_TOKEN.
echo "Web Panel URL : http://${HOST}:${PANEL_PORT}/"
echo "Password      : ${PASS:-<auto-generated on first boot>}"
echo "NODE_TOKEN    : ${TOKEN:-<auto-generated on first boot>}"
