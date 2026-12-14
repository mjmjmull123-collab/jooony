#!/usr/bin/env bash
# sb-tunnel v1.0.0 - sing-box / BackPack / SNI-Spoofing-Go anti-DPI tunnel helper
# Portable, isolated, English-only. GPL-3.0.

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

VER=v1.0.0
VER_SB=v1.14.9
VER_BP=v2.0.0
VER_SGO=v0.7.2

# Update download priority: GitHub raw -> ghfast.top / gh-proxy.com mirrors -> final web fallback.
UPDATE_URL="https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/sb-tunnel.sh"
UPDATE_URLS=(
  "$UPDATE_URL"
  "https://ghfast.top/$UPDATE_URL"
  "https://gh-proxy.com/$UPDATE_URL"
  "http://194.77.220.230/sb-tunnel.sh"
)

# Binary mirror chain: SB_MIRROR -> 194.77.220.230 -> GitHub -> ghfast/gh-proxy.
MIRROR_FALLBACK="https://raw.githubusercontent.com"
MIRROR_URL=http://194.77.220.230/bin
MIRRORS=("https://ghfast.top/" "https://gh-proxy.com/")

R='\033[1;31m'; G='\033[1;32m'; Y='\033[1;33m'; B='\033[1;36m'; M='\033[1;35m'; D='\033[0;90m'; N='\033[0m'
ok()   { printf "${G}  [ OK ]${N} %s\n" "$*"; }
warn() { printf "${Y}  [ !! ]${N} %s\n" "$*"; }
die()  { printf "${R}  [ XX ]${N} %s\n" "$*" >&2; exit 1; }
ttl()  { printf "\n${B}==================================================\n"; printf "${B}  %s${N}\n" "$*"; }
hr()   { printf "${D}--------------------------------------------------${N}\n"; }
kv()   { printf "   ${D}%-14s${N} %s\n" "$1" "$2"; }
box()  {
  local w=52
  printf "\n${B}${D}+${N}"
  printf "${D}%.${w}s${N}\n" "x"
  while IFS= read -r line; do
    printf "${B}|${N} %s ${B}|${N}\n" "$line"
  done
  printf "${B}${D}+${N}"
  printf "${D}%.${w}s${N}\n" "x"
}
ask()  {
  local __v=$1 __p=$2 __d=${3-} __in
  if [ -n "$__d" ]; then printf "  ${B}?${N} %s ${D}[%s]${N}: " "$__p" "$__d"; else printf "  ${B}?${N} %s: " "$__p"; fi
  IFS= read -r __in || true
  [ -z "$__in" ] && __in=$__d
  printf -v "$__v" '%s' "$__in"
}
need_root() { [ "$(id -u)" = 0 ] || die "Run as root."; }
logmsg() { printf '%s %s\n' "$(date -Is)" "$*" >> "$LOG" 2>/dev/null; command -v logger >/dev/null && logger -t sb-tunnel -- "$*"; }

load_state() { [ -f "$STATE" ] && . "$STATE"; }
save_state() {
  install -d -m 0700 "$DIR"
  local k
  {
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
    sgo)      echo "SNI-Spoofing-Go" ;;
    *)        echo "-" ;;
  esac
}

svc_state() {
  if systemctl is-active --quiet "$SVC" 2>/dev/null; then printf "${G}ACTIVE${N}"
  else printf "${R}INACTIVE${N}"; fi
}

header() {
  load_state
  printf "\n${M}==================================================\n"
  printf "  sb-tunnel  v${VER}\n"
  printf "==================================================${N}\n"
  if [ -n "${ROLE:-}" ]; then
    local role extra
    [ "$ROLE" = iran ] && role="Iran (In)" || role="Foreign (Exit)"
    if [ "$ROLE" = iran ]; then extra="peer: ${PEER:-?}:${PORT:-?}"; else extra="listen port: ${PORT:-?}"; fi
    printf "   State: %s   ${D}|${N}   Role: ${B}%s${N}   ${D}|${N}   ${D}%s${N}\n" "$(svc_state)" "$role" "$extra"
    printf "   Mode : ${Y}%s${N}\n" "$(mode_name)"
    [ -n "${PORTS:-}" ] && printf "   Ports: ${D}%s${N}\n" "$PORTS"
    if [ "$ROLE" = iran ] && [ "$MODE" = reality ]; then
      printf "   SNI  : ${D}%s${N}  ${D}(list: %s)${N}\n" "${SNI:-?}" "${SNI_LIST:-none}"
    fi
  else
    printf "   State: %s   ${D}|${N}   No tunnel installed yet.\n" "$(svc_state)"
  fi
  hr
}

# ---------- Port helpers: support single, comma list, range, mapping ----------
# normalize ports input: accepts "443", "443,8443", "10000-10005", "443=127.0.0.1:2096"
# Returns a space-separated list of tokens; each token is either a bare port or a mapping.
expand_ports() {
  local raw=$1 out="" tok
  set -f
  for tok in $(echo "$raw" | tr ',' ' '); do
    tok=$(echo "$tok" | tr -d ' ')
    [ -z "$tok" ] && continue
    if [[ $tok =~ ^([0-9]+)-([0-9]+)$ ]]; then
      local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} i
      for ((i=a; i<=b; i++)); do out+="$i "; done
    else
      out+="$tok "
    fi
  done
  set +f
  echo "${out% }"
}

valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_host() { [[ $1 =~ ^[A-Za-z0-9._:-]{1,253}$ ]]; }
valid_safe() { [[ $1 =~ ^[A-Za-z0-9._:/+,=-]{1,512}$ ]]; }
port_busy()  { ss -lntu 2>/dev/null | awk '{print $5}' | grep -qE "[:.]$1$"; }

# Ask user for forwarded ports. Supports: 443 / 443,8443 / 10000-10005 / 443=127.0.0.1:2096
# Result: PORTS is a space-separated list of tokens (bare or mapping).
ask_ports() {
  local raw seen="" out="" tok p
  ask raw "Forwarded ports (443 | 443,8443 | 10000-10005 | 443=127.0.0.1:2096)" "${1:-}"
  [ -n "$raw" ] || die "At least one port is required."
  for tok in $(expand_ports "$raw"); do
    if [[ $tok == *=* ]]; then
      p=${tok%%=*}
      valid_port "$p" || { warn "Invalid mapping port: $tok"; continue; }
    else
      p=$tok
      valid_port "$p" || { warn "Invalid port: $p"; continue; }
    fi
    [ "$p" = "${PORT:-}" ] && { warn "Port $p equals tunnel port; skipped."; continue; }
    case " $seen " in *"$tok "*) warn "Duplicate: $tok"; continue ;; esac
    seen="$seen $tok"; out="$out $tok"
  done
  PORTS=${out# }
  [ -n "$PORTS" ] || die "No valid ports left."
}

# ---------- BackPack ----------
bp_ports_list() {
  local p ports="" first=1
  for p in $PORTS; do
    [ $first = 1 ] || ports+=","
    first=0
    ports+="\"$p\""
  done
  printf '%s' "$ports"
}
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
  [ -n "${BP_SNI:-}" ] && remote="$BP_SNI:$PORT"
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
  [ -n "${BP_SNI:-}" ] && remote="$BP_SNI:$((PORT + 1))"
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
    if [[ $p == *=* ]]; then
      local listen=${p%%=*} target=${p#*=}
      local tgt_addr=127.0.0.1 tgt_port=$target
      if [[ $target == *:* ]]; then
        tgt_addr=${target%%:*}; tgt_port=${target#*:}
      fi
      [ $first = 1 ] && first=0 || inb+=$',\n'
      inb+="    { \"type\": \"direct\", \"tag\": \"fwd-$listen\", \"listen\": \"::\", \"listen_port\": $listen, \"override_address\": \"$tgt_addr\", \"override_port\": $tgt_port }"
    else
      [ $first = 1 ] && first=0 || inb+=$',\n'
      inb+="    { \"type\": \"direct\", \"tag\": \"fwd-$p\", \"listen\": \"::\", \"listen_port\": $p, \"override_address\": \"127.0.0.1\", \"override_port\": $p }"
    fi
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

# ---------- Binaries ----------
arch_tag() {
  case $(uname -m) in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) die "Architecture $(uname -m) not supported (amd64/arm64 only)." ;;
  esac
}

fetch() {
  local asset=$1 kind=$2 url=$3 dest=$4 inner=${5:-$1} tmp c found cand=()
  tmp=$(mktemp -d) || die "mktemp failed"
  [ -n "${SB_MIRROR:-}" ] && cand+=("${SB_MIRROR%/}/$asset")
  cand+=("$MIRROR_URL/$asset" "$url")
  for c in "${MIRRORS[@]}"; do cand+=("$c$url"); done
  for c in "${cand[@]}"; do
    printf "  ${D}downloading %s${N}\n" "$c"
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
  ttl "Installing sing-box (portable) into $BIN"
  fetch "sing-box-${VER_SB#v}-linux-$a.tar.gz" tar \
        "https://github.com/SagerNet/sing-box/releases/download/$VER_SB/sing-box-${VER_SB#v}-linux-$a.tar.gz" \
        "$BIN/sing-box" sing-box || return 1
  "$BIN/sing-box" version >/dev/null 2>&1 || die "sing-box binary did not start."
  ok "sing-box installed: $("$BIN/sing-box" version | head -1)"
}

core_backpack() {
  if [ -x "$BIN/backpack" ]; then ok "backpack present: $("$BIN/backpack" -v 2>/dev/null | head -1)"; return 0; fi
  local a; a=$(arch_tag)
  ttl "Installing BackPack v$VER_BP into $BIN"
  fetch "backpack_linux_$a.tar.gz" tar \
        "https://github.com/AminMGMT/BackPack/releases/download/$VER_BP/backpack_linux_$a.tar.gz" \
        "$BIN/backpack" backpack || return 1
  [ -x "$BIN/backpack" ] || die "backpack binary not installed."
  ok "backpack installed: $("$BIN/backpack" -v 2>/dev/null | head -1)"
}

core_sgo() {
  if [ -x "$BIN/sni-spoofing" ]; then ok "sni-spoofing present."; return 0; fi
  local a; a=$(arch_tag)
  ttl "Installing SNI-Spoofing-Go into $BIN"
  fetch "sni-spoofing-linux-$a" plain \
        "https://github.com/aleskxyz/SNI-Spoofing-Go/releases/download/$VER_SGO/sni-spoofing-linux-$a" \
        "$BIN/sni-spoofing" || return 1
  [ -x "$BIN/sni-spoofing" ] || die "sni-spoofing binary not installed."
  ok "sni-spoofing installed."
}

new_uuid() { "$BIN/sing-box" generate uuid; }
new_kp()   { "$BIN/sing-box" generate reality-keypair; }
new_sid()  { "$BIN/sing-box" generate rand --hex 8; }
new_pass() { tr -dc 'a-f0-9' < /dev/urandom | head -c 32; }

public_ip() {
  local ip
  ip=$(curl -fsS4 --max-time 6 https://api.ipify.org </dev/null 2>/dev/null || true)
  [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo "$ip"
}

write_cert() {
  install -d -m 0700 "$DIR"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 -nodes \
    -keyout "$KEY" -out "$CERT" -subj "/CN=$1" -addext "subjectAltName=DNS:$1" >/dev/null 2>&1 \
    || die "TLS certificate generation failed."
  chmod 0600 "$KEY" "$CERT"
}

install_wrapper() {
  printf '#!/usr/bin/env bash\nexec bash %s/sb-tunnel.sh "$@"\n' "$DIR" > "$WRAP"
  chmod 0755 "$WRAP"
}

# ---------- Services ----------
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

write_bp_udp_unit() {
  cat > "$BPUUNIT" <<EOF
[Unit]
Description=sb-tunnel BackPack UDP (companion, PORT+1)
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
Description=sb-tunnel Auto-SNI watchdog (every 10 min)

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
    warn "Service did not start; log:"
    journalctl -u "$SVC" -n 15 --no-pager --output cat
    return 1
  }
  if [ "$MODE" = sgo ]; then
    systemctl is-active --quiet "$SGOSVC" || {
      warn "sni-spoofing helper did not start; log:"
      journalctl -u "$SGOSVC" -n 15 --no-pager --output cat
      return 1
    }
  fi
  if bp_udp_enabled; then
    systemctl is-active --quiet "$BPSVC" || {
      warn "BackPack UDP service did not start; log:"
      journalctl -u "$BPSVC" -n 15 --no-pager --output cat
      return 1
    }
  fi
  ok "Services are active."
}

# ---------- Probe / Auto-SNI ----------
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
  systemctl is-active --quiet "$SVC" || { logmsg "Service was inactive; restarting."; systemctl restart "$SVC"; sleep 2; }
  if probe_tls "$SNI"; then
    logmsg "SNI=$SNI healthy."
    exit 0
  fi
  logmsg "SNI=$SNI broken; checking list: $SNI_LIST"
  local cand
  for cand in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do
    [ "$cand" = "$SNI" ] && continue
    if probe_tls "$cand"; then
      SNI=$cand; save_state; gen_iran_config
      systemctl restart "$SVC"; sleep 2
      if systemctl is-active --quiet "$SVC" && probe_tls "$cand"; then
        logmsg "SNI switched to $cand; service reloaded."
        exit 0
      fi
      logmsg "Switch to $cand failed."
    fi
  done
  logmsg "No healthy SNI in list; no change made."
  exit 1
}

b64_code() { printf '%s' "$1" | base64 -w0; }

# ---------- Handoff boxes ----------
show_foreign_box() {
  local ip
  ip=${IP:-$(public_ip)}
  IP=$ip
  local i=0 s2 lst=""
  for s2 in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do lst+="  $s2 -> TCP $((PORT + i))\n"; i=$((i+1)); done
  box
  printf "Foreign (Exit) tunnel ready\n"
  printf "IP: %s\n" "$ip"
  printf "Tunnel port: %s\n" "$PORT"
  printf "%s" "$lst"
  printf "Reality uuid: %s\n" "$UUID"
  printf "Reality public key: %s\n" "$PUB"
  printf "Reality short id: %s\n" "$SID"
  printf "Hysteria2 password: %s\n" "$HYPASS"
  printf "Salamander obfs: %s\n" "$OBFS"
  printf "SNI list: %s\n" "$SNI_LIST"
  local code
  code=$(b64_code "SB2|$ip|$PORT|$UUID|${SNI_LIST%%,*}|$SNI_LIST|$PUB|$SID|$HYPASS|$OBFS")
  printf "Connect code (paste on Iran side):\n%s\n" "$code"
  box
  printf '%s' "$code" > "$DIR/connect-code.txt"; chmod 0600 "$DIR/connect-code.txt"
  printf "  ${D}Saved: %s/connect-code.txt${N}\n" "$DIR"
}

show_iran_bp_box() {
  local rc
  rc=$(b64_code "SB3R|$PEER|$PORT|$BP_TRANSPORT|$BP_TOKEN|${BP_SNI:-}|$PORTS|$BP_UDP")
  box
  printf "Iran (Entry) BackPack server ready\n"
  printf "Iran IP: %s\n" "$PEER"
  printf "Tunnel port: %s\n" "$PORT"
  printf "Transport: %s\n" "$BP_TRANSPORT"
  printf "Ports: %s\n" "$PORTS"
  [ -n "${BP_SNI:-}" ] && printf "Host/SNI: %s\n" "$BP_SNI"
  printf "UDP: %s\n" "$([ "$BP_UDP" = true ] && echo "enabled (companion on PORT+1)" || echo "disabled")"
  printf "Token: %s\n" "$BP_TOKEN"
  printf "Reverse code (paste on Foreign side):\n%s\n" "$rc"
  box
  printf '%s' "$rc" > "$DIR/reverse-code.txt"; chmod 0600 "$DIR/reverse-code.txt"
  printf "  ${D}Saved: %s/reverse-code.txt${N}\n" "$DIR"
}

# ---------- Foreign install ----------
install_foreign() {
  local rcode
  ttl "Install Foreign (Exit) server"

  if [ "$MODE" = backpack ]; then
    ask rcode "BackPack reverse code (from Iran side)" ""
    [ -n "$rcode" ] || die "Reverse code is required."
    core_backpack || die "BackPack install failed."
    rcode=$(printf '%s' "${rcode#SB3R:}" | base64 -d 2>/dev/null) || die "Invalid reverse code."
    rcode=${rcode#SB3R|}
    IFS='|' read -r PEER PORT BP_TRANSPORT BP_TOKEN BP_SNI PORTS BP_UDP <<< "$rcode"
    [ "${BP_UDP:-}" = true ] || BP_UDP=false
    valid_host "${PEER:-}" && valid_port "${PORT:-}" || die "Reverse code is incomplete."
    ROLE=foreign; MODE=backpack
    install -d -m 0700 "$DIR"
    gen_bp_client; save_state; write_unit
    if bp_udp_enabled; then gen_bp_client_udp; write_bp_udp_unit; else clear_bp_udp; fi
    svc_up || return 1
    box
    printf "Foreign (Exit) BackPack client ready\n"
    printf "Iran server: %s:%s\n" "$PEER" "$PORT"
    printf "Transport: %s\n" "$BP_TRANSPORT"
    printf "Ports: %s\n" "$PORTS"
    [ -n "${BP_SNI:-}" ] && printf "Host/SNI: %s\n" "$BP_SNI"
    printf "UDP: %s\n" "$([ "$BP_UDP" = true ] && echo "enabled" || echo "disabled")"
    box
    ok "Ready. Services must listen on 127.0.0.1:<same ports> on this box."
    return 0
  fi

  core_singbox || die "sing-box install failed."
  IP=$(public_ip)
  ask PORT "Tunnel port (TCP+UDP)" "8443"
  valid_port "$PORT" || die "Invalid port."
  port_busy "$PORT" && warn "Port $PORT is currently in use."
  ask SNI_LIST "Whitelisted SNI domains (comma-separated)" "www.bing.com,www.cloudflare.com,cdn.jsdelivr.net"
  [ -n "$SNI_LIST" ] || SNI_LIST="www.bing.com,www.cloudflare.com,cdn.jsdelivr.net"
  local i=0
  for f in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do
    valid_host "$f" || die "Invalid domain: $f"
    port_busy $((PORT + i)) && warn "TCP port $((PORT + i)) in use (SNI: $f)."
    i=$((i+1))
  done
  ROLE=foreign; MODE=reality; PEER=""; PORTS=""
  UUID=$(new_uuid); local kp; kp=$(new_kp)
  PRIV=$(printf '%s\n' "$kp" | awk '/PrivateKey/{print $2}')
  PUB=$(printf '%s\n' "$kp" | awk '/PublicKey/{print $2}')
  SID=$(new_sid); HYPASS=$(new_pass); OBFS=$(new_pass)
  [ -n "$PRIV" ] && [ -n "$PUB" ] || die "Reality keypair generation failed."
  install -d -m 0700 "$DIR"
  systemctl stop "$SVC" >/dev/null 2>&1
  write_cert "${SNI_LIST%%,*}"; save_state
  gen_foreign_config
  "$BIN/sing-box" check -c "$CONF" || die "Config is invalid."
  write_unit; svc_up || return 1
  show_foreign_box
}

# ---------- Iran install ----------
parse_code() {
  local raw=$1 payload
  raw=${raw#SB2:}
  payload=$(printf '%s' "$raw" | base64 -d 2>/dev/null) || die "Invalid connect code."
  payload=${payload#SB2|}
  IFS='|' read -r PEER PORT UUID SNI SNI_LIST PUB SID HYPASS OBFS <<< "$payload"
  valid_host "${PEER:-}" && valid_port "${PORT:-}" && [ -n "${UUID:-}" ] || die "Connect code is incomplete."
}

bp_transport_menu() {
  local t
  ttl "BackPack transport selection"
  printf "  1) ${G}TCP Mux${N}          ${D}Recommended - fast, low overhead, stable${N}\n"
  printf "  2) ${G}TCP + Stealth${N}    ${D}Anti-DPI with Noise layer - when plain TCP is throttled${N}\n"
  printf "  3) ${G}WSS${N}               ${D}WebSocket + TLS coverage${N}\n"
  printf "  4) ${G}PCK${N}               ${D}Heavy filtering only - High CPU/RAM${N}\n"
  printf "  5) ${G}ICMP / xDi${N}        ${D}Emergency only when TCP/UDP blocked - High CPU/RAM${N}\n"
  ask t "Transport choice" "1"
  case $t in
    2) BP_TRANSPORT=stealth ;;
    3) BP_TRANSPORT=wssmux ;;
    4) BP_TRANSPORT=pck ;;
    5) BP_TRANSPORT=xdi ;;
    *) BP_TRANSPORT=tcpmux ;;
  esac
  ok "Transport: $BP_TRANSPORT"
}

install_iran() {
  local m code t
  ttl "Install Iran (Entry) server"

  if [ -z "${MODE:-}" ]; then
    printf "  ${B}[Direct Tunnels]${N}\n"
    printf "    1) VLESS + Reality + Auto-SNI\n"
    printf "    2) Hysteria2 (UDP + Salamander)\n"
    printf "    3) SNI-Spoofing-Go\n"
    printf "  ${B}[Reverse Tunnel]${N}\n"
    printf "    4) BackPack Reverse\n\n"
    ask m "Mode: 1/2/3/4" "1"
    case $m in
      2) MODE=hy2 ;; 3) MODE=sgo ;; 4) MODE=backpack ;; *) MODE=reality ;;
    esac
  else
    kv "Selected mode" "$(mode_name)"
  fi

  if [ "$MODE" = backpack ]; then
    core_backpack || die "BackPack install failed."
    ROLE=iran
    PEER=$(public_ip); ask PEER "Public IP of this Iran server" "$PEER"
    valid_host "$PEER" || die "Invalid IP."
    ask PORT "Tunnel listen port" "8443"; valid_port "$PORT" || die "Invalid port."
    bp_transport_menu
    ask BP_SNI "Host/SNI domain (optional, blank = raw IP)" ""
    [ -n "$BP_SNI" ] && { valid_host "$BP_SNI" || die "Invalid domain."; }
    ask BP_UDP "Forward UDP as well as TCP? (yes/no)" "no"
    case "$(printf '%s' "$BP_UDP" | tr 'A-Z' 'a-z')" in
      yes|true|1) BP_UDP=true ;;
      *) BP_UDP=false ;;
    esac
    [ "$BP_UDP" = true ] && port_busy $((PORT + 1)) && warn "UDP port $((PORT + 1)) is in use."
    BP_TOKEN=$(new_pass)$(new_pass)
    ask_ports "${PORTS:-}"
    install -d -m 0700 "$DIR"
    [ "$BP_TRANSPORT" = wssmux ] && write_cert "${BP_SNI:-$PEER}"
    gen_bp_server; save_state; write_unit
    if bp_udp_enabled; then gen_bp_server_udp; write_bp_udp_unit; else clear_bp_udp; fi
    svc_up || return 1
    show_iran_bp_box
    return 0
  fi

  if [ "$MODE" = sgo ]; then
    ask PEER "Foreign server IP (SGO target)" ""
    valid_host "$PEER" || die "Invalid IP."
    ask PORT "Target port" "443"; valid_port "$PORT" || die "Invalid port."
    ROLE=foreign; MODE=sgo
    ok "SNI-Spoofing installed on Iran side. Target: $PEER:$PORT"
    return 0
  fi

  core_singbox || die "sing-box install failed."
  [ "$MODE" = sgo ] && { core_sgo || die "SNI-Spoofing install failed."; }
  echo "  Paste the SB2 connect code from the Foreign server (blank = manual entry):"
  ask code "Connect code" ""
  if [ -n "$code" ]; then
    parse_code "$code"
    [ -z "${SNI_LIST:-}" ] && SNI_LIST=$SNI
    SNI=${SNI_LIST%%,*}
    ok "Code read: $PEER:$PORT"
  else
    ask PEER "Foreign server IP" ""; valid_host "$PEER" || die "Invalid IP."
    ask PORT "Tunnel port" "8443"; valid_port "$PORT" || die "Invalid port."
    ask SNI "SNI domain" "www.bing.com"; valid_host "$SNI" || die "Invalid domain."
    SNI_LIST=$SNI
    ask UUID "UUID" ""; ask PUB "Reality public key" ""; ask SID "Reality short id" ""
    ask HYPASS "Hysteria2 password" ""; ask OBFS "Salamander obfs password" ""
    [ -n "$UUID" ] && [ -n "$PUB" ] || die "Reality values incomplete."
    [ -n "$HYPASS" ] || die "Hysteria2 values incomplete."
  fi
  for t in "$UUID" "$SNI" "$SNI_LIST" "$PUB" "$SID" "$HYPASS" "$OBFS"; do
    [ -z "$t" ] || valid_safe "$t" || die "Invalid value: $t"
  done
  if [ "$MODE" = sgo ]; then
    ask FAKE_SNI "Whitelisted fake-sni domain" "hcaptcha.com"; valid_host "$FAKE_SNI" || die "Invalid domain."
    ask SGO_PORT "Local SNI-Spoofing port (127.0.0.1 only)" "40443"; valid_port "$SGO_PORT" || die "Invalid port."
    ask FRAGMENT "enable-fragment (true/false)" "false"
  fi
  ask_ports ""
  ROLE=iran; install -d -m 0700 "$DIR"
  save_state; gen_iran_config
  "$BIN/sing-box" check -c "$CONF" || die "Config is invalid."
  write_unit
  if [ "$MODE" = sgo ]; then gen_sgo_config; write_sgo_unit; else systemctl disable --now "$SGOSVC" >/dev/null 2>&1; fi
  clear_bp_udp
  install_watchdog
  svc_up || return 1
  box
  printf "Iran (Entry) tunnel ready\n"
  printf "Foreign server: %s:%s\n" "$PEER" "$PORT"
  printf "Mode: %s\n" "$(mode_name)"
  printf "Ports: %s\n" "$PORTS"
  [ "$MODE" = sgo ] && { printf "fake-sni: %s\nlisten: 127.0.0.1:%s\nfragment: %s\n" "$FAKE_SNI" "$SGO_PORT" "$FRAGMENT"; }
  [ "$MODE" = reality ] && printf "Auto-SNI: every 10 min on: %s\n" "$SNI_LIST"
  box
}

switch_mode() {
  load_state
  [ "${ROLE:-}" = iran ] || die "This option is for the Iran server."
  [ "${MODE:-}" = backpack ] && { warn "BackPack mode switch must be done on both servers (menu 4)."; return 0; }
  local m t
  ttl "Switch tunnel mode / manage SNI"
  kv "Current mode" "$(mode_name)"
  printf "  1) Reality   2) Hysteria2   3) SNI-Spoofing   4) Edit SNI list   5) Run Auto-SNI now\n"
  ask m "Choice" "1"
  case $m in
    4)
      ask SNI_LIST "SNI domain list (comma-separated)" "${SNI_LIST:-}"
      for t in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do valid_host "$t" || die "Invalid domain: $t"; done
      save_state; ok "SNI list saved: $SNI_LIST"; return 0 ;;
    5)
      auto_sni || true; ok "Watchdog run finished; log: $LOG"; return 0 ;;
  esac
  case $m in
    2) [ -n "${HYPASS:-}" ] || die "No Hysteria2 credentials; reinstall."; MODE=hy2 ;;
    3) [ -x "$BIN/sni-spoofing" ] || core_sgo || die "SNI-Spoofing install failed."
       SGO_PORT=${SGO_PORT:-40443}; FAKE_SNI=${FAKE_SNI:-hcaptcha.com}; FRAGMENT=${FRAGMENT:-false}
       MODE=sgo ;;
    *) [ -n "${PUB:-}" ] && [ -n "${UUID:-}" ] || die "No Reality credentials; reinstall."
       MODE=reality ;;
  esac
  save_state; gen_iran_config
  "$BIN/sing-box" check -c "$CONF" || die "Config is invalid."
  write_unit
  if [ "$MODE" = sgo ]; then gen_sgo_config; write_sgo_unit; else systemctl disable --now "$SGOSVC" >/dev/null 2>&1; fi
  clear_bp_udp
  svc_up || return 1
  ok "Tunnel mode: $(mode_name)"
}

show_status() {
  load_state
  [ -n "${ROLE:-}" ] || die "No tunnel installed."
  ttl "Status"
  kv "Role" "$([ "$ROLE" = iran ] && echo "Iran" || echo "Foreign")"
  kv "Mode" "$(mode_name)"
  kv "Service" "$(systemctl is-active "$SVC" 2>/dev/null)"
  [ "$MODE" = sgo ] && kv "Helper" "$(systemctl is-active "$SGOSVC" 2>/dev/null)"
  [ "$MODE" = backpack ] && kv "UDP" "$(systemctl is-active "$BPSVC" 2>/dev/null)"
  [ "$MODE" = reality ] && kv "watchdog" "$(systemctl is-active sb-tunnel-watchdog.timer 2>/dev/null)"
  kv "Binaries" "$(ls "$BIN" 2>/dev/null | tr '\n' ' ')"
  hr
  ttl "Live test"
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
  echo "   Last service log:"
  journalctl -u "$SVC" -n 10 --no-pager --output cat 2>/dev/null | sed 's/^/     /'
  hr
  local a
  ask a "Follow live log? (y/N)" "n"
  case $a in
    [yY]*) warn "Ctrl+C to stop"; sleep 1; journalctl -u "$SVC" -f --output cat ;;
  esac
}

remove_all() {
  ttl "Full remove"
  warn "Removes: services, /opt/sb-tunnel (keys/config/binaries) and $WRAP shortcut."
  warn "Firewall, other services and system packages are untouched."
  local a
  ask a "Type 'yes' to confirm:" ""
  [ "$a" = yes ] || { warn "Cancelled."; return 0; }
  local u
  for u in "$SVC" "$SGOSVC" "$BPSVC" sb-tunnel-watchdog.timer sb-tunnel-watchdog.service; do
    systemctl disable --now "$u" >/dev/null 2>&1
  done
  rm -f "$UNIT" "$SGOUNIT" "$WDUNIT" "$WDTIMER" "$WRAP" "$BPUUNIT"
  systemctl daemon-reload
  systemctl reset-failed "$SVC" "$SGOSVC" "$BPSVC" >/dev/null 2>&1
  cd /; rm -rf "$DIR"
  ok "Everything removed."
}

stop_tunnel() {
  ttl "Stop tunnel"
  warn "sb-tunnel services stop; configs are kept."
  local u
  for u in "$SVC" "$SGOSVC" "$BPSVC" sb-tunnel-watchdog.timer; do
    systemctl disable --now "$u" >/dev/null 2>&1
  done
  ok "Stopped. Restart via menu 5 (Status) or reinstall."
}

update_self() {
  ttl "Update script"
  local tmp=$DIR/.sb-tunnel.new url ok_dl=0
  for url in "${UPDATE_URLS[@]}"; do
    printf "  ${D}downloading %s${N}\n" "$url"
    if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
      [ "$(stat -c%s "$tmp")" -gt 5000 ] && grep -q "sb-tunnel" "$tmp" && ok_dl=1 && break
    fi
  done
  [ "$ok_dl" = 1 ] || die "Download failed from all URLs."
  bash -n "$tmp" || die "New version syntax is invalid; no change made."
  mv -f "$tmp" "$DIR/sb-tunnel.sh"; chmod 0755 "$DIR/sb-tunnel.sh"
  install_wrapper
  ok "Updated: $(grep -m1 'sb-tunnel v' "$DIR/sb-tunnel.sh" | cut -c3-40)"
  ok "Config/keys/services untouched."
  sleep 1; exec bash "$DIR/sb-tunnel.sh"
}

# ---------- Menu ----------
menu() {
  local ch
  while true; do
    header
    printf "\n"
    printf "  ${M}[Direct Tunnels | Setup Order: 1. Foreign (Exit) first -> 2. Iran (Entry) second]${N}\n"
    printf "  ${G}1${N}) VLESS + Reality + Auto-SNI  ${D}Daily use; real TLS camouflage + auto SNI failover${N}\n"
    printf "  ${G}2${N}) Hysteria2 (UDP + Salamander) ${D}High speed on lossy networks; requires open UDP${N}\n"
    printf "  ${G}3${N}) SNI-Spoofing-Go (SNI Spoof)  ${D}Direct TLS SNI spoofing for filtered routes${N}\n"
    printf "\n"
    printf "  ${M}[Reverse Tunnel | Setup Order: 1. Iran (Entry) first -> 2. Foreign (Exit) second]${N}\n"
    printf "  ${G}4${N}) BackPack Reverse (TCP Mux, TCP+Stealth, WSS, PCK, ICMP/xDi)\n"
    printf "       ${D}Sub-menu: PCK = heavy filtering only; ICMP/xDi = emergency only (both High CPU/RAM)${N}\n"
    printf "\n"
    printf "  ${M}[Management]${N}\n"
    printf "  ${G}5${N}) Service Status & Connection Test\n"
    printf "  ${G}6${N}) Stop / Uninstall Tunnel\n"
    printf "  ${G}7${N}) Update Script\n"
    printf "  ${D}0) Exit${N}\n"
    hr
    ask ch "Choice" ""
    case $ch in
      1|2|3|4)
        case $ch in 1) MODE=reality ;; 2) MODE=hy2 ;; 3) MODE=sgo ;; 4) MODE=backpack ;; esac
        ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
        case $side in
          2) install_iran ;;
          *) install_foreign ;;
        esac ;;
      5) show_status ;;
      6)
        local s
        ttl "Stop / Uninstall"
        printf "  1) Stop tunnel only\n  2) Full remove\n"
        ask s "Choice" "1"
        case $s in
          2) remove_all ;;
          *) stop_tunnel ;;
        esac ;;
      7) update_self ;;
      0|"")  exit 0 ;;
      *)     warn "Invalid choice." ;;
    esac
  done
}

# ---------- Entry point ----------
need_root
install -d -m 0700 "$DIR"
install_wrapper
case ${1:-} in
  --auto-sni) auto_sni ;;
  --status)   show_status ;;
  *)          header; menu ;;
esac
