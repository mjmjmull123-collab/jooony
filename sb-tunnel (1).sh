#!/usr/bin/env bash
# sb-tunnel v4.0 — تانل ضدتشخیص sing-box / BackPack / SNI-Spoofing
# هسته Backhaul حذف شد؛ BackPack باینری رسمی AminMGMT/BackPack فقط داخل /opt/sb-tunnel/bin.
# همه باینری‌ها و کانفیگ‌ها فقط داخل /opt/sb-tunnel (بدون apt).
# مجوز: GPL-3.0

set -uo pipefail
umask 022

DIR=/opt/sb-tunnel
BIN=$DIR/bin
CONF=$DIR/config.json
BPCONF=$DIR/backpack.toml
BPUCONF=$DIR/backpack-udp.toml
SGOCONF=$DIR/sgo.ini
STATE=$DIR/state.conf
CERT=$DIR/cert.pem
KEY=$DIR/key.pem
LOG=$DIR/sb-tunnel.log
UNIT=/etc/systemd/system/sb-tunnel.service
SGOUNIT=/etc/systemd/system/sb-tunnel-sgo.service
BPUUNIT=/etc/systemd/system/sb-tunnel-udp.service
WDUNIT=/etc/systemd/system/sb-tunnel-watchdog.service
WDTIMER=/etc/systemd/system/sb-tunnel-watchdog.timer
WRAP=/usr/local/bin/sb-tunnel
SVC=sb-tunnel
SGOSVC=sb-tunnel-sgo
BPSVC=sb-tunnel-udp

VER_SB=v1.14.9
VER_BP=v2.0.0
VER_SGO=v0.7.2

# UPDATE priority: GitHub → میرورهای گیت‌هاب (ghfast/gh-proxy) → fallback آخر
UPDATE_URL="https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/sb-tunnel.sh"
UPDATE_URLS=(
  "$UPDATE_URL"
  "https://ghfast.top/$UPDATE_URL"
  "https://gh-proxy.com/$UPDATE_URL"
  "http://194.77.220.230/sb-tunnel.sh"
)

# Binary mirror chain: SB_MIRROR → 194.77.220.230 → GitHub → ghfast/gh-proxy
MIRROR_FALLBACK="https://raw.githubusercontent.com"
MIRROR_URL=http://194.77.220.230/bin
MIRRORS=("https://ghfast.top/" "https://gh-proxy.com/")

R='\033[1;31m'; G='\033[1;32m'; Y='\033[1;33m'; B='\033[1;36m'; M='\033[1;35m'; D='\033[0;90m'; N='\033[0m'
ok()   { printf "${G}  ✔${N} %s\n" "$*"; }
warn() { printf "${Y}  !${N} %s\n" "$*"; }
die()  { printf "${R}  ✘${N} %s\n" "$*" >&2; exit 1; }
ttl()  { printf "\n${B}┌─ %s${N}\n" "$*"; }
hr()   { printf "${D}%s${N}\n" "────────────────────────────────────────────────────"; }
kv()   { printf "   ${D}%-14s${N} %s\n" "$1" "$2"; }
ask()  {
  local __v=$1 __p=$2 __d=${3-} __in
  if [ -n "$__d" ]; then printf "  ${B}?${N} %s ${D}[%s]${N}: " "$__p" "$__d"; else printf "  ${B}?${N} %s: " "$__p"; fi
  IFS= read -r __in || true
  [ -z "$__in" ] && __in=$__d
  printf -v "$__v" '%s' "$__in"
}
need_root() { [ "$(id -u)" = 0 ] || die "با root اجرا کن."; }
logmsg() { printf '%s %s\n' "$(date -Is)" "$*" >> "$LOG" 2>/dev/null; command -v logger >/dev/null && logger -t sb-tunnel -- "$*"; }

# ─────────────────────────── وضعیت ───────────────────────────
load_state() { [ -f "$STATE" ] && . "$STATE"; }

save_state() {
  install -d -m 0700 "$DIR"
  {
    local k
    for k in ROLE MODE IP PEER PORT UUID PRIV PUB SID SNI SNI_LIST HYPASS OBFS \
             BP_TOKEN BP_TRANSPORT BP_SNI BP_UDP SGO_PORT FAKE_SNI FRAGMENT PORTS; do
      printf '%s="%s"\n' "$k" "${!k:-}"
    done
  } > "$STATE"
  chmod 0600 "$STATE"
}

mode_name() {
  case ${MODE:-} in
    reality)  echo "VLESS + Reality + Auto-SNI" ;;
    hy2)      echo "Hysteria2 (UDP + Salamander)" ;;
    backpack) echo "BackPack Reverse (${BP_TRANSPORT:-tcpmux})" ;;
    sgo)      echo "SNI-Spoofing-Go (وایت‌لیست)" ;;
    *)        echo "—" ;;
  esac
}

svc_state() {
  if systemctl is-active --quiet "$SVC" 2>/dev/null; then printf "${G}●${N} ${G}فعال${N}"
  else printf "${R}●${N} ${R}خاموش${N}"; fi
}

header() {
  load_state
  printf "\n${M}"
  cat <<'EOF'
  ╔══════════════════════════════════════════════════╗
  ║          s b - t u n n e l   •   v4.0            ║
  ╚══════════════════════════════════════════════════╝
EOF
  printf "${N}"
  if [ -n "${ROLE:-}" ]; then
    local role extra
    [ "$ROLE" = iran ] && role="ایران (In)" || role="خارج (Kharej)"
    if [ "$ROLE" = iran ]; then extra="خارج: ${PEER:-?}:${PORT:-?}"; else extra="پورت: ${PORT:-?}"; fi
    printf "   وضعیت: %s   ${D}|${N}   سرور: ${B}%s${N}   ${D}|${N}   ${D}%s${N}\n" "$(svc_state)" "$role" "$extra"
    printf "   حالت : ${Y}%s${N}\n" "$(mode_name)"
    [ -n "${PORTS:-}" ] && printf "   پورت‌ها: ${D}%s${N}\n" "$PORTS"
    if [ "$ROLE" = iran ] && [ "$MODE" = reality ]; then
      printf "   SNI  : ${D}%s${N}  ${D}(لیست: %s)${N}\n" "${SNI:-?}" "${SNI_LIST:-—}"
    fi
  else
    printf "   وضعیت: %s   ${D}|${N}   هنوز نصبی انجام نشده\n" "$(svc_state)"
  fi
  hr
}

# ─────────────────────────── دانلود باینری‌ها ───────────────────────────
arch_tag() {
  case $(uname -m) in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) die "معماری $(uname -m) پشتیبانی نمی‌شود (فقط amd64/arm64)." ;;
  esac
}

# fetch <asset-filename> <tar|plain> <github-url> <dest> [inner-binary-name]
fetch() {
  local asset=$1 kind=$2 url=$3 dest=$4 inner=${5:-$1} tmp c found cand=()
  tmp=$(mktemp -d) || die "mktemp ناموفق"
  [ -n "${SB_MIRROR:-}" ] && cand+=("${SB_MIRROR%/}/$asset")
  cand+=("$MIRROR_URL/$asset" "$url")
  for c in "${MIRRORS[@]}"; do cand+=("$c$url"); done
  for c in "${cand[@]}"; do
    printf "  ${D}↓ %s${N}\n" "$c"
    curl -fsSL --max-time 180 -o "$tmp/part" "$c" 2>/dev/null || continue
    install -d -m 0755 "$BIN"
    if [ "$kind" = tar ]; then
      tar -xzf "$tmp/part" -C "$tmp" 2>/dev/null || continue
      found=$(find "$tmp" -type f -name "$inner" 2>/dev/null | head -1)
      [ -n "$found" ] || continue
      install -m 0755 "$found" "$dest" || continue
    else
      [ "$(stat -c%s "$tmp/part")" -gt 500000 ] || continue
      install -m 0755 "$tmp/part" "$dest" || continue
    fi
    rm -rf "$tmp"; return 0
  done
  rm -rf "$tmp"; return 1
}

core_singbox() {
  if [ -x "$BIN/sing-box" ] && "$BIN/sing-box" version >/dev/null 2>&1; then
    ok "sing-box: $("$BIN/sing-box" version | head -1)"; return 0
  fi
  local a; a=$(arch_tag)
  ttl "نصب هسته sing-box (پرتابل) در $BIN"
  fetch "sing-box-${VER_SB#v}-linux-$a.tar.gz" tar \
        "https://github.com/SagerNet/sing-box/releases/download/$VER_SB/sing-box-${VER_SB#v}-linux-$a.tar.gz" \
        "$BIN/sing-box" sing-box || return 1
  "$BIN/sing-box" version >/dev/null 2>&1 || die "باینری sing-box اجرا نشد."
  ok "sing-box نصب شد: $("$BIN/sing-box" version | head -1)"
}

core_backpack() {
  if [ -x "$BIN/backpack" ]; then ok "backpack موجود است: $("$BIN/backpack" -v 2>/dev/null | head -1)"; return 0; fi
  local a; a=$(arch_tag)
  ttl "نصب هسته BackPack v$VER_BP در $BIN"
  fetch "backpack_linux_$a.tar.gz" tar \
        "https://github.com/AminMGMT/BackPack/releases/download/$VER_BP/backpack_linux_$a.tar.gz" \
        "$BIN/backpack" backpack || return 1
  [ -x "$BIN/backpack" ] || die "باینری backpack نصب نشد."
  ok "backpack نصب شد: $("$BIN/backpack" -v 2>/dev/null | head -1)"
}

core_sgo() {
  if [ -x "$BIN/sni-spoofing" ]; then ok "sni-spoofing موجود است."; return 0; fi
  local a; a=$(arch_tag)
  ttl "نصب هسته SNI-Spoofing-Go در $BIN"
  fetch "sni-spoofing-linux-$a" plain \
        "https://github.com/aleskxyz/SNI-Spoofing-Go/releases/download/$VER_SGO/sni-spoofing-linux-$a" \
        "$BIN/sni-spoofing" || return 1
  [ -x "$BIN/sni-spoofing" ] || die "باینری sni-spoofing نصب نشد."
  ok "sni-spoofing نصب شد."
}

# ─────────────────────────── ابزار ───────────────────────────
new_uuid() { "$BIN/sing-box" generate uuid; }
new_kp()   { "$BIN/sing-box" generate reality-keypair; }
new_sid()  { "$BIN/sing-box" generate rand --hex 8; }
new_pass() { tr -dc 'a-f0-9' < /dev/urandom | head -c 32; }
valid_host() { [[ $1 =~ ^[A-Za-z0-9._:-]{1,253}$ ]]; }
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_safe() { [[ $1 =~ ^[A-Za-z0-9._:/+,=-]{1,512}$ ]]; }
port_busy()  { ss -lntu 2>/dev/null | awk '{print $5}' | grep -qE "[:.]$1$"; }
public_ip()  {
  local ip
  # ponytail: avoid curl eating stdin in interactive flows; try curl with </dev/null
  ip=$(curl -fsS4 --max-time 6 https://api.ipify.org </dev/null 2>/dev/null || true)
  [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo "$ip"
}
write_cert() {
  install -d -m 0700 "$DIR"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 -nodes \
    -keyout "$KEY" -out "$CERT" -subj "/CN=$1" -addext "subjectAltName=DNS:$1" >/dev/null 2>&1 \
    || die "تولید گواهی TLS ناموفق بود."
  chmod 0600 "$KEY" "$CERT"
}
install_wrapper() {
  printf '#!/usr/bin/env bash\nexec bash %s/sb-tunnel.sh "$@"\n' "$DIR" > "$WRAP"
  chmod 0755 "$WRAP"
}

# ─────────────────────────── کانفیگ sing-box ───────────────────────────
sni_port() {
  local i=0 s
  for s in $(printf '%s' "${SNI_LIST:-}" | tr ',' ' '); do
    [ "$s" = "$1" ] && { echo $((PORT + i)); return 0; }
    i=$((i+1))
  done
  echo "$PORT"
}

gen_foreign_config() {
  local i=0 sni first=1 inb=""
  for sni in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do
    [ $first = 1 ] && first=0 || inb+=$',\n'
    inb+="    {\"type\": \"vless\", \"tag\": \"reality-$i\", \"listen\": \"::\", \"listen_port\": $((PORT + i)),
      \"users\": [ { \"name\": \"sb\", \"uuid\": \"$UUID\" } ],
      \"tls\": { \"enabled\": true, \"server_name\": \"$sni\",
        \"reality\": { \"enabled\": true, \"handshake\": { \"server\": \"$sni\", \"server_port\": 443 },
          \"private_key\": \"$PRIV\", \"short_id\": [ \"$SID\" ] } },
      \"multiplex\": { \"enabled\": true, \"padding\": true } }"
    i=$((i+1))
  done
  cat > "$CONF" <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [
$inb,
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": "::",
      "listen_port": $PORT,
      "users": [ { "name": "sb", "password": "$HYPASS" } ],
      "obfs": { "type": "salamander", "password": "$OBFS" },
      "tls": { "enabled": true, "alpn": [ "h3" ], "certificate_path": "$CERT", "key_path": "$KEY" }
    }
  ],
  "outbounds": [ { "type": "direct", "tag": "direct" } ]
}
EOF
}

gen_iran_config() {
  local p first=1 inb="" out rp
  rp=$(sni_port "$SNI")
  for p in $PORTS; do
    if [ $first = 1 ]; then first=0; else inb+=$',\n'; fi
    inb+="    { \"type\": \"direct\", \"tag\": \"fwd-$p\", \"listen\": \"::\", \"listen_port\": $p, \"override_address\": \"127.0.0.1\", \"override_port\": $p }"
  done
  case $MODE in
    hy2)
      out=$(cat <<EOF
    {
      "type": "hysteria2", "tag": "tunnel", "server": "$PEER", "server_port": $PORT,
      "password": "$HYPASS",
      "obfs": { "type": "salamander", "password": "$OBFS" },
      "tls": { "enabled": true, "server_name": "$SNI", "alpn": [ "h3" ], "insecure": true }
    }
EOF
)
      ;;
    sgo)
      out=$(cat <<EOF
    {
      "type": "vless", "tag": "tunnel", "server": "127.0.0.1", "server_port": $SGO_PORT,
      "uuid": "$UUID",
      "tls": {
        "enabled": true, "server_name": "$SNI",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "$PUB", "short_id": "$SID" }
      },
      "multiplex": { "enabled": true, "protocol": "smux", "max_connections": 4, "padding": true }
    }
EOF
)
      ;;
    *)
      out=$(cat <<EOF
    {
      "type": "vless", "tag": "tunnel", "server": "$PEER", "server_port": $rp,
      "uuid": "$UUID",
      "tls": {
        "enabled": true, "server_name": "$SNI",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "$PUB", "short_id": "$SID" }
      },
      "multiplex": { "enabled": true, "protocol": "smux", "max_connections": 4, "padding": true }
    }
EOF
)
      ;;
  esac
  cat > "$CONF" <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [
$inb
  ],
  "outbounds": [
$out
  ]
}
EOF
}

# ─────────────────────────── کانفیگ BackPack ───────────────────────────
bp_ports_list() {
  local p ports="" first=1
  for p in $PORTS; do [ $first = 1 ] || ports+=","; first=0; ports+="\"$p\""; done
  printf '%s' "$ports"
}

# UDP companion: TCP transport روی PORT+1 با accept_udp=true
# فوروارد همزمان TCP (ترانسپورت اصلی روی PORT) + UDP (همراه روی PORT+1)
bp_udp_enabled() { [ "${BP_UDP:-}" = true ]; }

gen_bp_server() {
  local pl tls=""
  pl=$(bp_ports_list)
  case $BP_TRANSPORT in
    wssmux)
      tls=$'\ntls_cert = "'"$CERT"'"
tls_key = "'"$KEY"'"
' ;;
  esac
  cat > "$BPCONF" <<EOF
[server]
bind_addr = "0.0.0.0:$PORT"
transport = "$BP_TRANSPORT"
accept_udp = false
token = "$BP_TOKEN"
nodelay = true
keepalive_period = 75
channel_size = 2048
log_level = "info"
ports = [$pl]$tls
EOF
}

gen_bp_server_udp() {
  local pl up
  up=$((PORT + 1))
  pl=$(bp_ports_list)
  cat > "$BPUCONF" <<EOF
[server]
bind_addr = "0.0.0.0:$up"
transport = "tcp"
accept_udp = true
token = "$BP_TOKEN"
nodelay = true
keepalive_period = 75
channel_size = 2048
log_level = "info"
ports = [$pl]
EOF
}

gen_bp_client() {
  local remote="$PEER:$PORT"
  if [ -n "${BP_SNI:-}" ]; then remote="$BP_SNI:$PORT"; fi
  cat > "$BPCONF" <<EOF
[client]
remote_addr = "$remote"
transport = "$BP_TRANSPORT"
token = "$BP_TOKEN"
connection_pool = 8
retry_interval = 3
nodelay = true
log_level = "info"
EOF
}

gen_bp_client_udp() {
  local remote="$PEER:$((PORT + 1))"
  if [ -n "${BP_SNI:-}" ]; then remote="$BP_SNI:$((PORT + 1))"; fi
  cat > "$BPUCONF" <<EOF
[client]
remote_addr = "$remote"
transport = "tcp"
token = "$BP_TOKEN"
connection_pool = 8
retry_interval = 3
nodelay = true
log_level = "info"
EOF
}

# ─────────────────────────── کانفیگ SGO ───────────────────────────
gen_sgo_config() {
  cat > "$SGOCONF" <<EOF
listen = 127.0.0.1:$SGO_PORT
connect = $PEER:$(sni_port "$SNI")
fake-sni = $FAKE_SNI
utls = chrome
fake-repeat = 1
fake-delay = 2ms
ack-timeout = 2s
injector = active
enable-fragment = $FRAGMENT
fragment-delay = 500ms
sni-chunk = 3
EOF
}

# ─────────────────────────── سرویس‌ها ───────────────────────────
write_unit() {
  local exec
  case $MODE in
    backpack) exec="$BIN/backpack -c $BPCONF" ;;
    sgo|reality|hy2) exec="$BIN/sing-box run -c $CONF" ;;
  esac
  cat > "$UNIT" <<EOF
[Unit]
Description=sb-tunnel ($MODE)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$exec
WorkingDirectory=$DIR
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$SVC" >/dev/null 2>&1
  systemctl restart "$SVC"
}

write_sgo_unit() {
  cat > "$SGOUNIT" <<EOF
[Unit]
Description=sb-tunnel SNI-Spoofing helper
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$DIR
ExecStart=$BIN/sni-spoofing -config $SGOCONF
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$SGOSVC" >/dev/null 2>&1
  systemctl restart "$SGOSVC"
}

# سرویس ایزوله UDP برای BackPack (هر دو سمت)
write_bp_udp_unit() {
  cat > "$BPUUNIT" <<EOF
[Unit]
Description=sb-tunnel BackPack UDP (همراه، PORT+1)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN/backpack -c $BPUCONF
WorkingDirectory=$DIR
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$BPSVC" >/dev/null 2>&1
  systemctl restart "$BPSVC"
}

# پاک‌سازی سرویس UDP (وقتی UDP غیرفعال است)
clear_bp_udp() {
  systemctl disable --now "$BPSVC" >/dev/null 2>&1
  rm -f "$BPUUNIT" "$BPUCONF"
  systemctl daemon-reload 2>/dev/null
}

install_watchdog() {
  printf '#!/usr/bin/env bash\nexec bash %s/sb-tunnel.sh --auto-sni\n' "$DIR" > "$DIR/watchdog.sh"
  chmod 0755 "$DIR/watchdog.sh"
  cat > "$WDUNIT" <<EOF
[Unit]
Description=sb-tunnel Auto-SNI watchdog
After=network-online.target

[Service]
Type=oneshot
ExecStart=$DIR/watchdog.sh
EOF
  cat > "$WDTIMER" <<EOF
[Unit]
Description=sb-tunnel Auto-SNI watchdog (هر ۱۰ دقیقه)

[Timer]
OnBootSec=2min
OnUnitActiveSec=10min
Unit=sb-tunnel-watchdog.service

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now sb-tunnel-watchdog.timer >/dev/null 2>&1
}

svc_up() {
  sleep 1
  systemctl is-active --quiet "$SVC" || {
    warn "سرویس بالا نیامد؛ لاگ:"
    journalctl -u "$SVC" -n 15 --no-pager --output cat
    return 1
  }
  if [ "$MODE" = sgo ]; then
    systemctl is-active --quiet "$SGOSVC" || {
      warn "سرویس کمکی sni-spoofing بالا نیامد؛ لاگ:"
      journalctl -u "$SGOSVC" -n 15 --no-pager --output cat
      return 1
    }
  fi
  if bp_udp_enabled; then
    systemctl is-active --quiet "$BPSVC" || {
      warn "سرویس UDP BackPack بالا نیامد؛ لاگ:"
      journalctl -u "$BPSVC" -n 15 --no-pager --output cat
      return 1
    }
  fi
  ok "سرویس‌ها فعال‌اند."
}

# ─────────────────────────── پروب / Auto-SNI ───────────────────────────
probe_tcp() { timeout 6 bash -c ": <>/dev/tcp/$1/$2" 2>/dev/null; }

probe_tls() {
  local out p
  p=$(sni_port "$1")
  out=$(timeout 9 openssl s_client -connect "$PEER:$p" -servername "$1" -tls1_3 </dev/null 2>/dev/null) || return 1
  printf '%s' "$out" | grep -qE "CONNECTION ESTABLISHED|Cipher is"
}

auto_sni() {
  load_state
  [ "${ROLE:-}" = iran ] && [ "${MODE:-}" = reality ] || exit 0
  [ -n "${SNI_LIST:-}" ] || exit 0
  systemctl is-active --quiet "$SVC" || { logmsg "سرویس خاموش بود؛ ری‌استارت."; systemctl restart "$SVC"; sleep 2; }
  if probe_tls "$SNI"; then
    logmsg "SNI=$SNI سالم است."
    exit 0
  fi
  logmsg "SNI=$SNI مختل شد؛ بررسی لیست: $SNI_LIST"
  local cand
  for cand in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do
    [ "$cand" = "$SNI" ] && continue
    if probe_tls "$cand"; then
      SNI=$cand; save_state; gen_iran_config
      systemctl restart "$SVC"; sleep 2
      if systemctl is-active --quiet "$SVC" && probe_tls "$cand"; then
        logmsg "SNI به $cand تغییر کرد و سرویس ریلود شد."
        exit 0
      fi
      logmsg "تغییر به $cand ناموفق بود."
    fi
  done
  logmsg "هیچ SNI سالمی در لیست نبود؛ تغییری اعمال نشد."
  exit 1
}

# ─────────────────────────── نمایش مشخصات ───────────────────────────
b64_code() { printf '%s' "$1" | base64 -w0; }

show_foreign_specs() {
  local ip code
  ip=${IP:-$(public_ip)}
  IP=$ip
  hr
  printf "${B}  مشخصات اتصال (سرور خارج)${N}\n"
  kv "آی‌پی" "$ip"
  kv "پورت تانل" "$PORT  (UDP=Hysteria2)"
  local i=0 s2 lst=""
  for s2 in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do lst+="$s2 → TCP $((PORT + i))   "; i=$((i+1)); done
  kv "SNI / پورت" "$lst"
  hr
  printf "${G}  Reality${N}\n"; kv "uuid" "$UUID"; kv "public key" "$PUB"; kv "short id" "$SID"; kv "fingerprint" "chrome + smux"
  printf "${G}  Hysteria2${N}\n"; kv "password" "$HYPASS"; kv "obfs" "$OBFS"
  hr
  code=$(b64_code "SB2|$ip|$PORT|$UUID|${SNI_LIST%%,*}|$SNI_LIST|$PUB|$SID|$HYPASS|$OBFS")
  printf "${B}  کد اتصال (در سرور ایران Paste کن)${N}\n${G}  %s${N}\n" "$code"
  printf '%s' "$code" > "$DIR/connect-code.txt"; chmod 0600 "$DIR/connect-code.txt"
  printf "${D}  ذخیره شد: %s/connect-code.txt${N}\n" "$DIR"
}

# ─────────────────────────── نصب سرور خارج ───────────────────────────
install_foreign() {
  local kp rcode f
  ttl "نصب سرور خارج (Kharej)"

  # ── BackPack reverse client ──
  if [ "$MODE" = backpack ]; then
    ask rcode "کد معکوس BackPack" ""
    [ -n "$rcode" ] || die "کد معکوس لازم است."
    core_backpack || die "نصب BackPack ناموفق بود."
    rcode=$(printf '%s' "${rcode#SB3R:}" | base64 -d 2>/dev/null) || die "کد معکوس نامعتبر است."
    rcode=${rcode#SB3R|}
    IFS='|' read -r PEER PORT BP_TRANSPORT BP_TOKEN BP_SNI PORTS BP_UDP <<< "$rcode"
    [ "${BP_UDP:-}" = true ] || BP_UDP=false
    valid_host "${PEER:-}" && valid_port "${PORT:-}" || die "کد معکوس ناقص است."
    ROLE=foreign; MODE=backpack
    install -d -m 0700 "$DIR"
    gen_bp_client; save_state; write_unit
    if bp_udp_enabled; then gen_bp_client_udp; write_bp_udp_unit; else clear_bp_udp; fi
    svc_up || return 1
    hr
    kv "نقش" "خارج (کلاینت BackPack)"
    kv "سرور ایران" "$PEER:$PORT"
    kv "ترانسپورت" "$BP_TRANSPORT"
    case $BP_UDP in true) kv "UDP" "فعال (همراه روی PORT+1)" ;; *) kv "UDP" "غیرفعال" ;; esac
    [ -n "${BP_SNI:-}" ] && kv "Host/SNI" "$BP_SNI"
    ok "آماده است؛ سرویس کاربران باید روی 127.0.0.1:<همان پورت‌ها> اینجا Listen کند."
    return 0
  fi

  # ── Direct modes (reality / hy2 / sgo) ──

  core_singbox || die "نصب هسته ناموفق بود."
  IP=$(public_ip)
  ask PORT "پورت تانل (TCP+UDP)" "8443"
  valid_port "$PORT" || die "پورت نامعتبر."
  port_busy "$PORT" && warn "پورت $PORT همین حالا اشغال است."
  ask SNI_LIST "دامنه‌های سفید SNI (کاما)" "www.bing.com,www.cloudflare.com,cdn.jsdelivr.net"
  [ -n "$SNI_LIST" ] || SNI_LIST="www.bing.com,www.cloudflare.com,cdn.jsdelivr.net"
  local i=0
  for f in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do
    valid_host "$f" || die "دامنه نامعتبر: $f"
    port_busy $((PORT + i)) && warn "پورت TCP $((PORT + i)) اشغال است (SNI: $f)."
    i=$((i+1))
  done

  ROLE=foreign; MODE=reality; PEER=""; PORTS=""
  UUID=$(new_uuid); kp=$(new_kp)
  PRIV=$(printf '%s\n' "$kp" | awk '/PrivateKey/{print $2}')
  PUB=$(printf '%s\n' "$kp" | awk '/PublicKey/{print $2}')
  SID=$(new_sid); HYPASS=$(new_pass); OBFS=$(new_pass)
  [ -n "$PRIV" ] && [ -n "$PUB" ] || die "تولید کلید Reality ناموفق بود."
  install -d -m 0700 "$DIR"
  systemctl stop "$SVC" >/dev/null 2>&1
  write_cert "${SNI_LIST%%,*}"; save_state
  gen_foreign_config
  "$BIN/sing-box" check -c "$CONF" || die "کانفیگ نامعتبر."
  write_unit; svc_up || return 1
  show_foreign_specs
}

# ─────────────────────────── نصب سرور ایران ───────────────────────────
parse_code() {
  local raw=$1 payload
  raw=${raw#SB2:}
  payload=$(printf '%s' "$raw" | base64 -d 2>/dev/null) || die "کد اتصال نامعتبر است."
  payload=${payload#SB2|}
  IFS='|' read -r PEER PORT UUID SNI SNI_LIST PUB SID HYPASS OBFS <<< "$payload"
  valid_host "${PEER:-}" && valid_port "${PORT:-}" && [ -n "${UUID:-}" ] || die "کد اتصال ناقص است."
}

ask_ports() {
  local p seen="" out=""
  PORTS=${1:-}
  ask PORTS "پورت‌های کاربران (TCP+UDP، جدا با فاصله)" "$PORTS"
  [ -n "$PORTS" ] || die "حداقل یک پورت لازم است."
  for p in $PORTS; do
    valid_port "$p" || { warn "مقدار نامعتبر: $p"; continue; }
    [ "$p" = "$PORT" ] && { warn "پورت $p = پورت تانل؛ رد شد."; continue; }
    case " $seen " in *" $p "*) warn "پورت تکراری $p."; continue ;; esac
    seen="$seen $p"; out="$out $p"
  done
  PORTS=${out# }
  [ -n "$PORTS" ] || die "پورت معتبری نماند."
}

# BackPack submenu: transport selection
bp_transport_menu() {
  local t
  ttl "انتخاب ترانسپورت BackPack"
  printf "  1) ${G}TCP Mux${N}          ${D}پیشنهادی — سریع، کم‌مصرف و پایدار${N}\n"
  printf "  2) ${G}TCP + Stealth${N}    ${D}امنیت و ضد-DPI بالا با لایه Noise — وقتی TCP عادی محدود می‌شود${N}\n"
  printf "  3) ${G}WSS${N}               ${D}پوشش WebSocket + TLS${N}\n"
  printf "  4) ${G}PCK${N}               ${D}فقط شرایط سخت و اختلال شدید — مصرف CPU/RAM بالا${N}\n"
  printf "  5) ${G}ICMP / xDi${N}        ${D}فقط شرایط اضطراری و قطع کامل TCP/UDP — مصرف CPU/RAM بالا${N}\n"
  ask t "انتخاب ترانسپورت" "1"
  case $t in
    2) BP_TRANSPORT=stealth ;;
    3) BP_TRANSPORT=wssmux ;;
    4) BP_TRANSPORT=pck ;;
    5) BP_TRANSPORT=xdi ;;
    *) BP_TRANSPORT=tcpmux ;;
  esac
  ok "ترانسپورت: $BP_TRANSPORT"
}

install_iran() {
  local m code t rc u
  ttl "نصب سرور ایران (Iran)"

  # show what's selected (menu already set MODE, or user picks here)
  if [ -z "${MODE:-}" ]; then
    printf "  ${B}[تانل مستقیم]${N}\n"
    printf "    1) VLESS + Reality + Auto-SNI\n"
    printf "    2) Hysteria2 (UDP + Salamander)\n"
    printf "    3) SNI-Spoofing-Go\n"
    printf "  ${B}[تانل معکوس]${N}\n"
    printf "    4) BackPack Reverse\n\n"
    ask m "حالت: 1/2/3/4" "1"
    case $m in
      2) MODE=hy2 ;; 3) MODE=sgo ;; 4) MODE=backpack ;; *) MODE=reality ;;
    esac
  else
    kv "حالت انتخابی" "$(mode_name)"
  fi

  # ── BackPack reverse ──
  if [ "$MODE" = backpack ]; then
    core_backpack || die "نصب BackPack ناموفق بود."
    ROLE=iran
    PEER=$(public_ip); ask PEER "آی‌پی عمومی این سرور ایران" "$PEER"
    valid_host "$PEER" || die "آی‌پی نامعتبر."
    ask PORT "پورت شنود تانل" "8443"; valid_port "$PORT" || die "پورت نامعتبر."
    bp_transport_menu
    ask BP_SNI "دامنه Host/SNI (اختیاری، خالی = IP خام)" ""
    [ -n "$BP_SNI" ] && { valid_host "$BP_SNI" || die "دامنه نامعتبر."; }
    ask u "فوروارد همزمان UDP؟ (yes/no)" "no"
    case "$(printf '%s' "$u" | tr 'A-Z' 'a-z')" in
      yes|true|1) BP_UDP=true ;;
      *) BP_UDP=false ;;
    esac
    [ "$BP_UDP" = true ] && port_busy $((PORT + 1)) && warn "پورت UDP $((PORT + 1)) اشغال است."
    BP_TOKEN=$(new_pass)$(new_pass)
    ask_ports "${PORTS:-}"
    install -d -m 0700 "$DIR"
    [ "$BP_TRANSPORT" = wssmux ] && write_cert "${BP_SNI:-$PEER}"
    gen_bp_server; save_state; write_unit
    if bp_udp_enabled; then gen_bp_server_udp; write_bp_udp_unit; else clear_bp_udp; fi
    svc_up || return 1
    rc=$(b64_code "SB3R|$PEER|$PORT|$BP_TRANSPORT|$BP_TOKEN|${BP_SNI:-}|$PORTS|$BP_UDP")
    hr
    printf "${B}  سرور ایران (BackPack Server) آماده است${N}\n"
    kv "پورت شنود" "$PORT"; kv "ترانسپورت" "$BP_TRANSPORT"; kv "پورت‌ها" "$PORTS"
    [ -n "${BP_SNI:-}" ] && kv "Host/SNI" "$BP_SNI"
    case $BP_UDP in true) kv "UDP" "فعال (همراه روی $((PORT + 1)))" ;; *) kv "UDP" "غیرفعال" ;; esac
    printf "\n${B}  کد معکوس (در گزینه ۱ روی سرور خارج Paste کن)${N}\n${G}  %s${N}\n" "$rc"
    printf '%s' "$rc" > "$DIR/reverse-code.txt"; chmod 0600 "$DIR/reverse-code.txt"
    return 0
  fi

  # ── Direct modes (reality / hy2 / sgo) ──
  if [ "$MODE" = sgo ]; then
    ask PEER "آی‌پی سرور خارج (هدف SGO)" ""
    valid_host "$PEER" || die "آی‌پی نامعتبر."
    ask PORT "پورت هدف" "443"; valid_port "$PORT" || die "پورت نامعتبر."
    ROLE=foreign; MODE=sgo
    ok "SGO روی سرور ایران نصب می‌شود (گزینه ۳، سمت ایران). هدف: $PEER:$PORT"
    return 0
  fi
  core_singbox || die "نصب هسته ناموفق بود."
  [ "$MODE" = sgo ] && { core_sgo || die "نصب SNI-Spoofing ناموفق بود."; }
  echo "  کد اتصال SB2 را از سرور خارج Paste کن (ورود دستی = خالی):"
  ask code "کد اتصال" ""
  if [ -n "$code" ]; then
    parse_code "$code"
    [ -z "${SNI_LIST:-}" ] && SNI_LIST=$SNI
    SNI=${SNI_LIST%%,*}
    ok "کد خوانده شد: $PEER:$PORT"
  else
    ask PEER "آی‌پی سرور خارج" ""; valid_host "$PEER" || die "آی‌پی نامعتبر."
    ask PORT "پورت تانل" "8443"; valid_port "$PORT" || die "پورت نامعتبر."
    ask SNI "دامنه SNI" "www.bing.com"; valid_host "$SNI" || die "دامنه نامعتبر."
    SNI_LIST=$SNI
    ask UUID "UUID" ""; ask PUB "Reality public key" ""; ask SID "Reality short id" ""
    ask HYPASS "Hysteria2 password" ""; ask OBFS "Salamander obfs password" ""
    [ -n "$UUID" ] && [ -n "$PUB" ] || die "مقادیر Reality ناقص است."
    [ -n "$HYPASS" ] || die "مقادیر Hysteria2 ناقص است."
  fi
  for t in "$UUID" "$SNI" "$SNI_LIST" "$PUB" "$SID" "$HYPASS" "$OBFS"; do
    [ -z "$t" ] || valid_safe "$t" || die "مقدار نامعتبر: $t"
  done

  if [ "$MODE" = sgo ]; then
    ask FAKE_SNI "دامنه سفید fake-sni" "hcaptcha.com"; valid_host "$FAKE_SNI" || die "دامنه نامعتبر."
    ask SGO_PORT "پورت محلی SNI-Spoofing (فقط 127.0.0.1)" "40443"; valid_port "$SGO_PORT" || die "پورت نامعتبر."
    ask FRAGMENT "enable-fragment (true/false)" "false"
  fi
  ask_ports ""
  ROLE=iran; install -d -m 0700 "$DIR"
  save_state; gen_iran_config
  "$BIN/sing-box" check -c "$CONF" || die "کانفیگ نامعتبر."
  write_unit
  if [ "$MODE" = sgo ]; then gen_sgo_config; write_sgo_unit; else systemctl disable --now "$SGOSVC" >/dev/null 2>&1; fi
  clear_bp_udp
  install_watchdog
  svc_up || return 1
  hr
  printf "${B}  سرور ایران آماده است${N}\n"
  kv "سرور خارج" "$PEER:$PORT"
  kv "حالت" "$(mode_name)"
  kv "پورت‌ها" "$PORTS"
  [ "$MODE" = sgo ] && { kv "fake-sni" "$FAKE_SNI"; kv "listen" "127.0.0.1:$SGO_PORT"; kv "fragment" "$FRAGMENT"; }
  [ "$MODE" = reality ] && kv "Auto-SNI" "هر ۱۰ دقیقه روی: $SNI_LIST"
}

# ─────────────────────────── تغییر حالت / SNI ───────────────────────────
switch_mode() {
  load_state
  [ "${ROLE:-}" = iran ] || die "این گزینه روی سرور ایران است."
  [ "${MODE:-}" = backpack ] && { warn "تغییر حالت BackPack باید روی هر دو سرور انجام شود (گزینه ۴)."; return 0; }
  local m t
  ttl "تغییر حالت تانل / مدیریت SNI"
  kv "حالت فعلی" "$(mode_name)"
  printf "  1) Reality   2) Hysteria2   3) SNI-Spoofing   4) ویرایش لیست SNI   5) اجرای فوری Auto-SNI\n"
  ask m "انتخاب" "1"
  case $m in
    4)
      ask SNI_LIST "لیست دامنه‌های SNI (کاما)" "${SNI_LIST:-}"
      for t in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do valid_host "$t" || die "دامنه نامعتبر: $t"; done
      save_state; ok "لیست ذخیره شد: $SNI_LIST"; return 0 ;;
    5)
      auto_sni || true; ok "اجرای watchdog تمام شد؛ لاگ: $LOG"; return 0 ;;
  esac
  case $m in
    2) [ -n "${HYPASS:-}" ] || die "اعتبارنامه Hysteria2 موجود نیست؛ دوباره نصب کن."; MODE=hy2 ;;
    3) [ -x "$BIN/sni-spoofing" ] || core_sgo || die "نصب SNI-Spoofing ناموفق بود."
       SGO_PORT=${SGO_PORT:-40443}; FAKE_SNI=${FAKE_SNI:-hcaptcha.com}; FRAGMENT=${FRAGMENT:-false}
       MODE=sgo ;;
    *) [ -n "${PUB:-}" ] && [ -n "${UUID:-}" ] || die "اعتبارنامه Reality موجود نیست؛ دوباره نصب کن."
       MODE=reality ;;
  esac
  save_state; gen_iran_config
  "$BIN/sing-box" check -c "$CONF" || die "کانفیگ نامعتبر."
  write_unit
  if [ "$MODE" = sgo ]; then gen_sgo_config; write_sgo_unit; else systemctl disable --now "$SGOSVC" >/dev/null 2>&1; fi
  clear_bp_udp
  svc_up || return 1
  ok "حالت تانل: $(mode_name)"
}

# ─────────────────────────── وضعیت / تست / لاگ ───────────────────────────
show_status() {
  load_state
  [ -n "${ROLE:-}" ] || die "تانلی نصب نشده است."
  ttl "وضعیت"
  kv "نقش" "$( [ "$ROLE" = iran ] && echo 'ایران' || echo 'خارج' )"
  kv "حالت" "$(mode_name)"
  kv "سرویس" "$(systemctl is-active "$SVC" 2>/dev/null)"
  [ "$MODE" = sgo ] && kv "کمکی" "$(systemctl is-active "$SGOSVC" 2>/dev/null)"
  [ "$MODE" = backpack ] && kv "UDP" "$(systemctl is-active "$BPSVC" 2>/dev/null)"
  [ "$MODE" = reality ] && kv "watchdog" "$(systemctl is-active sb-tunnel-watchdog.timer 2>/dev/null)"
  kv "باینری‌ها" "$(ls "$BIN" 2>/dev/null | tr '\n' ' ')"
  hr
  ttl "تست زنده"
  if [ "$ROLE" = iran ]; then
    printf "   ping %-16s " "$PEER"
    if ping -c 3 -W 2 "$PEER" >/dev/null 2>&1; then printf "${G}OK${N}\n"; else printf "${R}FAIL${N}\n"; fi
    local rp2; rp2=$PORT; [ "$MODE" = reality ] && rp2=$(sni_port "$SNI")
    printf "   tcp  %-16s " "$PEER:$rp2"
    if probe_tcp "$PEER" "$rp2"; then printf "${G}OK${N}\n"; else printf "${R}FAIL${N}\n"; fi
    if [ "$MODE" = reality ]; then
      printf "   tls  %-16s " "SNI=$SNI"
      if probe_tls "$SNI"; then printf "${G}OK${N}\n"; else printf "${R}FAIL${N}\n"; fi
    fi
  fi
  echo "   Listen:"
  ss -lntup 2>/dev/null | grep -E "sing-box|backpack|sni-spoof" | awk '{print "     ",$1,$5}' | sort -u | head -20
  echo "   آخرین لاگ سرویس:"
  journalctl -u "$SVC" -n 10 --no-pager --output cat 2>/dev/null | sed 's/^/     /'
  hr
  local a
  ask a "لاگ زنده (follow)؟ (y/N)" "n"
  case $a in
    [yY]*) warn "Ctrl+C برای خروج"; sleep 1; journalctl -u "$SVC" -f --output cat ;;
  esac
}

# ─────────────────────────── BBR ───────────────────────────
do_bbr() {
  ttl "فعال‌سازی BBR و بهینه‌سازی کرنل"
  modprobe tcp_bbr 2>/dev/null || true
  cat > /etc/sysctl.d/99-sb-tunnel-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
net.ipv4.tcp_fastopen=3
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_slow_start_after_idle=0
EOF
  sysctl --system >/dev/null 2>&1
  local cc qd
  cc=$(sysctl -n net.ipv4.tcp_congestion_control); qd=$(sysctl -n net.core.default_qdisc)
  kv "congestion" "$cc"; kv "qdisc" "$qd"
  [ "$cc" = bbr ] && ok "BBR فعال و پایدار شد." || warn "BBR فعال نشد (کرنل: $(uname -r))."
}

# ─────────────────────────── توقف / حذف ───────────────────────────
remove_all() {
  ttl "حذف کامل"
  warn "پاک می‌شود: سرویس‌ها، /opt/sb-tunnel (کلید/کانفیگ/باینری) و میان‌بر $WRAP"
  warn "فایروال، سرویس‌های دیگر و بسته‌های سیستم دست نمی‌خورند."
  local a
  ask a "برای تأیید تایپ کن: yes" ""
  [ "$a" = yes ] || { warn "لغو شد."; return 0; }
  local u
  for u in "$SVC" "$SGOSVC" "$BPSVC" sb-tunnel-watchdog.timer sb-tunnel-watchdog.service; do
    systemctl disable --now "$u" >/dev/null 2>&1
  done
  rm -f "$UNIT" "$SGOUNIT" "$WDUNIT" "$WDTIMER" "$WRAP" "$BPUUNIT"
  systemctl daemon-reload
  systemctl reset-failed "$SVC" "$SGOSVC" "$BPSVC" >/dev/null 2>&1
  cd /; rm -rf "$DIR"
  ok "همه‌چیز حذف شد."
}

# ─────────────────────────── توقف فقط ───────────────────────────
stop_tunnel() {
  ttl "توقف تانل"
  warn "سرویس sb-tunnel (و همراه‌ها) متوقف می‌شود؛ کانفیگ‌ها پاک نمی‌شوند."
  local u
  for u in "$SVC" "$SGOSVC" "$BPSVC" sb-tunnel-watchdog.timer; do
    systemctl disable --now "$u" >/dev/null 2>&1
  done
  ok "توقف شد. برای شروع دوباره: sb-tunnel → گزینه ۵ (وضعیت) یا reinstall."
}

# ─────────────────────────── بروزرسانی ───────────────────────────
update_self() {
  ttl "بروزرسانی اسکریپت"
  local tmp=$DIR/.sb-tunnel.new url ok_dl=0
  for url in "${UPDATE_URLS[@]}"; do
    printf "  ${D}↓ %s${N}\n" "$url"
    if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
      [ "$(stat -c%s "$tmp")" -gt 5000 ] && grep -q "sb-tunnel" "$tmp" && ok_dl=1 && break
    fi
  done
  [ "$ok_dl" = 1 ] || die "دانلود از هیچ URL موفق نبود."
  bash -n "$tmp" || die "سینتکس نسخه جدید معتبر نیست؛ تغییری اعمال نشد."
  mv -f "$tmp" "$DIR/sb-tunnel.sh"; chmod 0755 "$DIR/sb-tunnel.sh"
  install_wrapper
  ok "بروزرسانی شد: $(grep -m1 'sb-tunnel v' "$DIR/sb-tunnel.sh" | cut -c3-40)"
  ok "کانفیگ/کلید/سرویس دست نخورد."
  sleep 1; exec bash "$DIR/sb-tunnel.sh"
}

# ─────────────────────────── منو ───────────────────────────
menu() {
  local ch
  while true; do
    header
    printf "\n"
    printf "  ${M}[تانل مستقیم — سرور ایران به خارج وصل می‌شود | سرعت و پینگ بهتر وقتی پورت خارج باز است]${N}\n"
    printf "  ${G}1${N}) VLESS + Reality + Auto-SNI   ${D}استفاده عادی و روزمره؛ استتار کامل TLS + سوئیچ خودکار SNI${N}\n"
    printf "  ${G}2${N}) Hysteria2 (UDP + Salamander)  ${D}سرعت بالا و مقاوم در برابر پکت‌لاس؛ نیازمند باز بودن UDP${N}\n"
    printf "  ${G}3${N}) SNI-Spoofing-Go (جعل SNI)   ${D}مناسب وقتی مسیر مستقیم روی SNI عادی محدود است${N}\n"
    printf "\n"
    printf "  ${M}[تانل معکوس — سرور خارج به ایران وصل می‌شود | وقتی دسترسی مستقیم به سرور خارج بسته یا محدود است]${N}\n"
    printf "  ${G}4${N}) BackPack Reverse              ${D}جایگزین کامل Backhaul؛ باینری رسمی AminMGMT/BackPack${N}\n"
    printf "\n"
    printf "  ${M}[مدیریت و نگهداری]${N}\n"
    printf "  ${G}5${N}) وضعیت سرویس‌ها و تست اتصال\n"
    printf "  ${G}6${N}) توقف / حذف تانل\n"
    printf "  ${G}7${N}) آپدیت اسکریپت\n"
    printf "  ${D}0) خروج${N}\n"
    hr
    ask ch "انتخاب" ""
    case $ch in
      1|2|3|4)
        case $ch in 1) MODE=reality ;; 2) MODE=hy2 ;; 3) MODE=sgo ;; 4) MODE=backpack ;; esac
        ask side "کدام سمت؟ 1) سرور خارج  2) سرور ایران" "1"
        case $side in
          2) install_iran ;;
          *) install_foreign ;;
        esac ;;
      5) show_status ;;
      6)
        local s
        ttl "توقف / حذف"
        printf "  1) فقط توقف تانل\n  2) حذف کامل تانل\n"
        ask s "انتخاب" "1"
        case $s in
          2) remove_all ;;
          *) stop_tunnel ;;
        esac ;;
      7) update_self ;;
      0|"")  exit 0 ;;
      *)     warn "گزینه نامعتبر." ;;
    esac
  done
}

# ─────────────────────────── نقطه ورود ───────────────────────────
need_root
install -d -m 0700 "$DIR"
install_wrapper
case ${1:-} in
  --auto-sni) auto_sni ;;
  --status)   show_status ;;
  *)          header; menu ;;
esac
