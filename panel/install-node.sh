#!/usr/bin/env bash
# jooony-panel node join — run on a FOREIGN/IRAN server to join a mother panel.
# Usage: curl -fsSL <mother>/install-node.sh | MOTHER_URL=<mother> NODE_TOKEN=<token> PANEL_PORT=<port> [ROLE=foreign] [SB_DIR=/opt/sb-tunnel] [GITHUB_URL=..] bash -
set -uo pipefail
LOG(){ printf '[node-join] %s\n' "$*" >&2; }
have(){ command -v "$1" >/dev/null 2>&1; }
: "${MOTHER_URL:?missing MOTHER_URL}"
: "${NODE_TOKEN:?missing NODE_TOKEN}"
PANEL_PORT="${PANEL_PORT:-7788}"
ROLE="${ROLE:-foreign}"
SERVER_NAME="${SERVER_NAME:-}"
SERVER_IP="${SERVER_IP:-}"
SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
ARCH="$(uname -m)"
# Auto-detect public IPv4 when SERVER_IP is not provided (fixes "IP: -" on join).
if [ -z "$SERVER_IP" ]; then
  if have curl; then
    SERVER_IP="$(curl -4s --max-time 4 https://api.ipify.org 2>/dev/null || true)"
  fi
  if [ -z "$SERVER_IP" ] && have wget; then
    SERVER_IP="$(wget -q -T 4 -O - https://api.ipify.org 2>/dev/null || true)"
  fi
  if [ -z "$SERVER_IP" ]; then
    SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  [ -n "$SERVER_IP" ] && LOG "اشکار خودکار آی‌پی: $SERVER_IP / auto-detected IP: $SERVER_IP"
fi
case "$ARCH" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) LOG "unsupported arch: $ARCH"; exit 1 ;;
esac
GITHUB_URL="${GITHUB_URL:-https://github.com/mjmjmull123-collab/jooony/releases/latest/download/jooony-panel-linux-${ARCH}}"
MOTHER_URL="${MOTHER_URL%/}"
# Mother host + port parsed straight from MOTHER_URL (never from PANEL_PORT,
# which may have been overwritten by pick_port() to a local free port).
MOTHER_HOST="${MOTHER_URL#*://}"
MOTHER_HOST="${MOTHER_HOST%%/*}"
MOTHER_PORT="${MOTHER_URL##*:}"
[ "$MOTHER_PORT" = "$MOTHER_HOST" ] && MOTHER_PORT=7788
MOTHER_HOST="${MOTHER_HOST%%:*}"
MOTHER_BIN_URL="${MOTHER_BIN_URL:-${MOTHER_URL}/download/jooony-panel-linux-${ARCH}}"
SINGBOX_VER="${SINGBOX_VER:-1.14.9}"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VER}/sing-box-${SINGBOX_VER}-linux-${ARCH}.tar.gz"
mkdir -p "$SB_DIR/bin"
download_file(){
  local url="$1" out="$2"
  if have curl; then
    # --connect-timeout 10: fail fast if the host/port is firewalled
    # --max-time 180: bounded download; -# shows a progress bar
    curl -fsSL# --retry 3 --connect-timeout 10 --max-time 180 -o "$out" "$url"
  elif have wget; then
    wget -q -O "$out" "$url"
  else LOG "curl/wget required"; return 1
  fi
}
port_busy(){
  ss -Hltn "sport = :$1" 2>/dev/null | grep -q .
}
pick_port(){
  local p
  for p in "$PANEL_PORT" 7789 7790 7791 7792 7793 8080 8081; do
    [ -n "$p" ] || continue
    if ! port_busy "$p"; then echo "$p"; return 0; fi
  done
  echo 7799
}
# Re-running install-node must reuse the configured port: pick a free local
# port without touching an already-working jooony-panel.service (restarted at
# the end of this script anyway). Do NOT stop/disable jooony-panel here — a
# pre-check failure must not take down a working panel.
ACTUAL_PORT="$(pick_port)"
PANEL_PORT="$ACTUAL_PORT"
# Fast peer-panel handshake: if the mother panel port is firewalled/blocked,
# fail FAST with a crystal-clear Persian+English error instead of hanging.
# Accept any real HTTP response (200/301/302/401/403/404) as reachable — only
# fail on connection refused/timeout/000. /api/health may return 401 (auth
# required) while TCP/HTTP itself works fine.
MOTHER_HOST="${MOTHER_URL#*://}"
MOTHER_HOST="${MOTHER_HOST%%/*}"
MOTHER_HOST="${MOTHER_HOST%%:*}"
if [ -n "$MOTHER_HOST" ]; then
  LOG "بررسی دسترسی به پنل-mère: ${MOTHER_HOST}:${MOTHER_PORT} ..."
  http_code="$(curl -sS -o /dev/null --connect-timeout 8 --max-time 25 -w "%{http_code}" "http://${MOTHER_HOST}:${MOTHER_PORT}/api/health" 2>/dev/null || echo 000)"
  if [ "$http_code" = "000" ] || [ -z "$http_code" ]; then
    LOG "خطا: پنلーマ با آدرس ${MOTHER_HOST}:${MOTHER_PORT} قابل دسترسی نیست."
    LOG "Error: mother panel port ${MOTHER_PORT} is firewalled/blocked — open ${MOTHER_PORT}/tcp on the mother panel (ufw allow ${MOTHER_PORT}/tcp or datacenter security group), then retry."
    exit 1
  fi
  LOG "دسترسی به پنل-mère تایید شد / mother panel reachable on ${MOTHER_HOST}:${MOTHER_PORT} (HTTP $http_code)"
fi
# install jooony-panel binary: GitHub Releases first (mother panel kept only for registration/token handshake)
tmp="$(mktemp)"; ok=0
for url in "$GITHUB_URL" "$MOTHER_BIN_URL"; do
  [ -n "$url" ] || continue
  if download_file "$url" "$tmp" && [ -s "$tmp" ] && [ "$(stat -c %s "$tmp" 2>/dev/null || echo 0)" -gt 1000000 ]; then
    install -m 0755 "$tmp" "$SB_DIR/bin/jooony-panel"; ok=1; break
  fi
  LOG "download failed/unreachable: $url"
done
rm -f "$tmp"
[ "$ok" = 1 ] || { LOG "failed to download jooony-panel binary"; exit 1; }
LOG "jooony-panel -> $SB_DIR/bin/jooony-panel"
# install sing-box if missing
if [ ! -s "$SB_DIR/bin/sing-box" ]; then
  LOG "installing sing-box ${SINGBOX_VER} ..."
  tmp_tar="$(mktemp)"; dir="$(mktemp -d)"
  if download_file "$SINGBOX_URL" "$tmp_tar" && tar -xzf "$tmp_tar" -C "$dir" 2>/dev/null; then
    found="$(find "$dir" -name sing-box -type f 2>/dev/null | head -1)"
    if [ -n "$found" ]; then install -m 0755 "$found" "$SB_DIR/bin/sing-box"; LOG "sing-box -> $SB_DIR/bin/sing-box"; fi
  fi
  rm -rf "$tmp_tar" "$dir"
fi
# panel.conf: raw password line (no "=") first, then KEY=value lines; upsert keys
pw=""
if [ -f "$SB_DIR/panel.conf" ]; then
  pw="$(grep -v '=' "$SB_DIR/panel.conf" | head -1 | tr -d '[:space:]')"
fi
[ -n "$pw" ] || pw="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)"
{
  echo "$pw"
  if [ -f "$SB_DIR/panel.conf" ]; then grep '=' "$SB_DIR/panel.conf" | grep -v -E '^(NODE_TOKEN|PANEL_PORT|ROLE_OVERRIDE|NODE_NAME|NODE_IP)='; fi
  echo "NODE_TOKEN=$NODE_TOKEN"
  echo "PANEL_PORT=$ACTUAL_PORT"
  echo "ROLE_OVERRIDE=$ROLE"
  [ -n "$SERVER_NAME" ] && echo "NODE_NAME=$SERVER_NAME"
  [ -n "$SERVER_IP" ] && echo "NODE_IP=$SERVER_IP"
} > "$SB_DIR/panel.conf"
chmod 600 "$SB_DIR/panel.conf"
# systemd unit
cat > /etc/systemd/system/sb-tunnel.service <<UNIT
[Unit]
Description=sb-tunnel (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$SB_DIR
ExecStart=$SB_DIR/bin/sing-box run -c $SB_DIR/config.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
# Never repoint/restart an existing admin panel on this server unless it is
# this script's own unit and the operator explicitly asked for it.
if [ -f /etc/systemd/system/jooony-panel.service ] && ! [ "${FORCE_INSTALL:-0}" = "1" ]; then
  # Back up the panel config first so the admin credentials can be recovered.
  if [ -f "$SB_DIR/panel.conf" ]; then
    cp -f "$SB_DIR/panel.conf" "$SB_DIR/panel.conf.bak" 2>/dev/null || true
  fi
  if grep -q 'Description=jooony-panel node' /etc/systemd/system/jooony-panel.service 2>/dev/null; then
    # Existing node panel unit: leave it running untouched (do not rewrite
    # PANEL_PORT, do not restart, do not overwrite config).
    echo "[install-node] existing jooony-panel.service found; leaving it untouched (backup: $SB_DIR/panel.conf.bak)"
    exit 0
  fi
fi
cat > /etc/systemd/system/jooony-panel.service <<UNIT
[Unit]
Description=jooony-panel node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=SB_DIR=${SB_DIR} PANEL_PORT=${ACTUAL_PORT}
ExecStart=${SB_DIR}/bin/jooony-panel
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload 2>/dev/null || true
systemctl enable sb-tunnel.service 2>/dev/null || true
systemctl enable jooony-panel.service 2>/dev/null || true
systemctl restart jooony-panel.service 2>/dev/null || true

# jooony CLI wrapper (status / uninstall)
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

# wait for healthy boot — /api/health must actually succeed; never fake online
healthy=0
for i in $(seq 1 30); do
  if have curl && curl -fsS --max-time 3 -H "X-Node-Token: ${NODE_TOKEN}" "http://127.0.0.1:${ACTUAL_PORT}/api/health" >/dev/null 2>&1; then healthy=1; break; fi
  if have wget && wget -q -T 3 -O /dev/null --header="X-Node-Token: ${NODE_TOKEN}" "http://127.0.0.1:${ACTUAL_PORT}/api/health" 2>/dev/null; then healthy=1; break; fi
  sleep 1
done
if [ "$healthy" != 1 ]; then
  LOG "panel failed /api/health check on port ${ACTUAL_PORT}; last 15 journal lines:"
  journalctl -u jooony-panel --no-pager -n 15 >&2 2>/dev/null || true
  exit 1
fi
LOG "panel healthy on port ${ACTUAL_PORT}"

# report back to mother panel so the pending card flips online with live stats
json_esc() { printf '%s' "${1:-}" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\n\r'; }
LOAD1="$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0)"
UP_STR="$(awk '{s=int($1); d=int(s/86400); h=int((s%86400)/3600); m=int((s%3600)/60); if(d>0) printf "%d d %02d:%02d", d,h,m; else if(h>0) printf "%02d:%02d:%02d", h,m,s%60; else printf "%d m", int(s/60)}' /proc/uptime 2>/dev/null || echo "")"
MEM_STATS="$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{u=t-a; printf "%.1f %d %d", (t>0? u*100/t:0), int(u/1024), int(t/1024)}' /proc/meminfo 2>/dev/null || echo "0 0 0")"
read -r RAM_PCT RAM_USED_MB RAM_TOTAL_MB <<< "$MEM_STATS"
PAYLOAD="$(printf '{"name":"%s","ip":"%s","role":"%s","port":"%s","hostname":"%s","cpu_load":%s,"ram_used_pct":%s,"ram_used_mb":%s,"ram_total_mb":%s,"uptime":"%s"}' \
  "$(json_esc "$SERVER_NAME")" "$(json_esc "$SERVER_IP")" "$ROLE" "$ACTUAL_PORT" \
  "$(json_esc "$(hostname 2>/dev/null || echo unknown)")" "${LOAD1:-0}" "${RAM_PCT:-0}" "${RAM_USED_MB:-0}" "${RAM_TOTAL_MB:-0}" "$(json_esc "$UP_STR")")"
REPORTED=0
if have curl; then
  if curl -fsS --connect-timeout 8 --max-time 8 -X POST -H "Content-Type: application/json" -H "X-Node-Token: ${NODE_TOKEN}" -d "$PAYLOAD" "${MOTHER_URL}/api/nodes/report" >/dev/null 2>&1; then REPORTED=1; fi
elif have wget; then
  if wget -q -T 8 -O /dev/null --header="Content-Type: application/json" --header="X-Node-Token: ${NODE_TOKEN}" --post-data="$PAYLOAD" "${MOTHER_URL}/api/nodes/report" 2>/dev/null; then REPORTED=1; fi
fi
[ "$REPORTED" = 1 ] && LOG "reported online to mother panel" || LOG "report to mother panel deferred (will show online on next poll)"

HOST="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$HOST" ] || HOST="127.0.0.1"
echo "Web Panel URL : http://${HOST}:${ACTUAL_PORT}/"
echo "Password      : ${pw}"
echo "NODE_TOKEN    : ${NODE_TOKEN}"
