#!/usr/bin/env bash
#
# jooony-panel — official one-line panel installer
#
#   curl -fsSL <mirror|github>/panel/install.sh | \
#       [MIRROR_URL=..] [GITHUB_URL=..] [SB_DIR=..] [PANEL_PORT=..] [SINGBOX_VER=..] bash -
#
#   Defaults:
#     SB_DIR      /opt/sb-tunnel
#     PANEL_PORT  7788 (picks a free port if busy; skips 7777/8443)
#     GITHUB_URL  https://github.com/mjmjmull123-collab/jooony/releases/latest/download/jooony-panel-linux-<arch>
#     MIRROR_URL  http://sb.jooony.ir/jooony-panel-linux-<arch>   (tried when GitHub is slow/unreachable)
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
MIRROR_URL="${MIRROR_URL:-http://sb.jooony.ir/jooony-panel-linux-${ARCH}}"
SINGBOX_VER="${SINGBOX_VER:-1.14.9}"
SINGBOX_URL="${SINGBOX_URL:-https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VER}/sing-box-${SINGBOX_VER}-linux-${ARCH}.tar.gz}"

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

# pick a free port: default 7788, skip busy ports (7777, 8443, etc.)
port_busy() {
  ss -Hltn "sport = :$1" 2>/dev/null | grep -q .
}
pick_port() {
  local p
  for p in "$PANEL_PORT" 7789 7790 7791 7792 7793 8080 8081; do
    [ -n "$p" ] || continue
    if ! port_busy "$p"; then
      echo "$p"; return 0
    fi
  done
  if have python3; then
    python3 -c 'import socket;s=socket.socket();s.bind(("",0));print(s.getsockname()[1]);s.close()' 2>/dev/null
    return 0
  fi
  echo 7799
}
PANEL_PORT="$(pick_port)"

# --- install jooony-panel binary ---------------------------------------------
# Order: GitHub -> Iran mirror -> GitHub fallback (mirror used when GitHub is slow/unreachable)
install_jooony() {
  local tmp="${1:-}" bin="$SB_DIR/bin/jooony-panel" url ok=0
  tmp="$(mktemp)"
  local urls=("$GITHUB_URL" "$MIRROR_URL")
  [ "$GITHUB_URL" != "$MIRROR_URL" ] && urls+=("$GITHUB_URL")  # GitHub fallback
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

# --- jooony CLI wrapper (status / uninstall) ---------------------------------
cat > /usr/local/bin/jooony <<'EOF'
#!/usr/bin/env bash
set -uo pipefail

uninstall_panel() {
  local ans="${1:-}"
  if [ -z "$ans" ]; then
    read -r -p "Remove jooony-panel, sb-tunnel and /opt/sb-tunnel? [y/N] " ans || true
  fi
  case "${ans:-}" in
    -y|y|Y|yes|YES) ;;
    *) echo "aborted"; return 1 ;;
  esac
  systemctl stop jooony-panel sb-tunnel 2>/dev/null || true
  systemctl disable jooony-panel sb-tunnel 2>/dev/null || true
  for u in $(systemctl list-unit-files 'sb-tun-*.service' --no-legend --no-pager 2>/dev/null | awk '{print $1}'); do
    systemctl stop "$u" 2>/dev/null || true
    systemctl disable "$u" 2>/dev/null || true
  done
  rm -f /etc/systemd/system/jooony-panel.service \
        /etc/systemd/system/sb-tunnel.service \
        /etc/systemd/system/sb-tunnel-*.service \
        /etc/systemd/system/sb-tun-*.service \
        /usr/local/bin/jooony
  systemctl daemon-reload 2>/dev/null || true
  rm -rf /opt/sb-tunnel
  echo "jooony uninstalled: jooony-panel, sb-tunnel, sb-tun-*, /opt/sb-tunnel removed. Other services untouched."
}

case "${1:-}" in
  uninstall) uninstall_panel "${2:-}" ;;
  status) systemctl status jooony-panel sb-tunnel --no-pager ;;
  *) echo "Usage: jooony {uninstall [-y]|status}"; exit 1 ;;
esac
EOF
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
