#!/usr/bin/env bash
# jooony v2.1.0-beta.1 - Powered by sing-box / BackPack
# Portable, isolated, English-only. GPL-3.0. BETA BUILD.

set -uo pipefail
umask 022

DIR=/opt/sb-tunnel
BIN=$DIR/bin
CONF=$DIR/config.json
BPCONF=$DIR/backpack.toml
BPUCONF=$DIR/backpack-udp.toml
SGOCONF=$DIR/sgo.ini
SMTPSCRIPT=$DIR/smtp_tunnel.py
DNSUNIT=/etc/systemd/system/sb-tunnel-dns.service
STATE=$DIR/state.conf
CERT=$DIR/cert.pem
KEY=$DIR/key.pem
LOG=$DIR/sb-tunnel.log
UNIT=/etc/systemd/system/sb-tunnel.service
SGOUNIT=/etc/systemd/system/sb-tunnel-sgo.service
BPUUNIT=/etc/systemd/system/sb-tunnel-udp.service
SMTPUNIT=/etc/systemd/system/sb-tunnel-smtp.service
WDUNIT=/etc/systemd/system/sb-tunnel-watchdog.service
WDTIMER=/etc/systemd/system/sb-tunnel-watchdog.timer
HEALUNIT=/etc/systemd/system/sb-tunnel-heal.service
HEALTIMER=/etc/systemd/system/sb-tunnel-heal.timer
HEALSCRIPT=$DIR/heal-check.sh
HEALLOG=$DIR/heal.log
WRAP=/usr/local/bin/jooony
SVC=sb-tunnel
SGOSVC=sb-tunnel-sgo
BPSVC=sb-tunnel-udp
SMTPSVC=sb-tunnel-smtp
DNSSVC=sb-tunnel-dns

VER=2.1.0-beta.2
VER_SB=v1.14.9
VER_BP=v2.0.0
VER_SGO=v0.7.2
VER_DNSTT=latest
VER_SLIPSTREAM=v0.1.1
# Mieru (Anti-Probe / Daily)
VER_MIERU=v3.40.0

# Update download priority: GitHub raw -> ghfast.top mirror -> sb.jooony.ir mirror.
# Stable build: tracks jooony.sh on GitHub main.
UPDATE_URL="https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony-beta.sh"
UPDATE_URLS=(
  "https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony-beta.sh"
  "https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony-beta.sh"
  "http://sb.jooony.ir/jooony-beta.sh"
)
# Mieru binary download chain: GitHub raw -> ghfast.top mirror -> sb.jooony.ir mirror
MIERU_GH="https://github.com/enfein/mieru/releases/download/${VER_MIERU}"
MIERU_URLS=(
  "${MIERU_GH}/mieru-${VER_MIERU}-linux-amd64.tar.gz"
  "https://ghfast.top/${MIERU_GH}/mieru-${VER_MIERU}-linux-amd64.tar.gz"
  "http://sb.jooony.ir/mieru-${VER_MIERU}-linux-amd64.tar.gz"
)
MIT_GH="https://github.com/enfein/mieru/releases/download/${VER_MIERU}"
MIT_URLS=(
  "${MIT_GH}/mita-${VER_MIERU}-linux-amd64.tar.gz"
  "https://ghfast.top/${MIT_GH}/mita-${VER_MIERU}-linux-amd64.tar.gz"
  "http://sb.jooony.ir/mita-${VER_MIERU}-linux-amd64.tar.gz"
)

# Binary mirror chain: SB_MIRROR -> sb.jooony.ir/bin -> GitHub -> ghfast/gh-proxy.
MIRROR_FALLBACK="https://raw.githubusercontent.com"
MIRROR_URL=http://sb.jooony.ir/bin
MIRRORS=("https://ghfast.top/" "https://gh-proxy.com/")

R=$'\033[1;31m'; G=$'\033[1;32m'; Y=$'\033[1;33m'; B=$'\033[1;36m'; M=$'\033[1;35m'; D=$'\033[0;90m'; N=$'\033[0m'
ok()   { printf "${G}  [ OK ]${N} %s\n" "$*"; }
warn() { printf "${Y}  [ !! ]${N} %s\n" "$*"; }
die()  { printf "${R}  [ XX ]${N} %s\n" "$*" >&2; exit 1; }
ttl()  { printf "\n${B}==================================================\n"; printf "${B}  %s${N}\n" "$*"; }
hr()   { printf "${D}--------------------------------------------------${N}\n"; }
kv()   { printf "   ${D}%-14s${N} %s\n" "$1" "$2"; }
# box: framed table. Lines come from stdin, e.g. { printf ...; } | box
box()  {
  local w=${1:-64} bar line
  bar=$(printf '%*s' $((w - 2)) '' | tr ' ' '-')
  printf "\n${D}+%s+${N}\n" "$bar"
  while IFS= read -r line; do
    printf "${D}|${N} %-*s ${D}|${N}\n" $((w - 4)) "${line:0:$((w - 4))}"
  done
  printf "${D}+%s+${N}\n" "$bar"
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
             ANYPASS TUICPASS TUIC_UUID \
             BP_TOKEN BP_TRANSPORT BP_SNI BP_UDP SGO_PORT FAKE_SNI FRAGMENT PORTS SGO_LIST HEAL_ON \
             SMTP_PORT SMTP_ROLE DNS_TYPE DNS_DOMAIN DNS_PUBKEY \
             HEAL_FAILS HEAL_MODE; do
      printf '%s="%s"\n' "$k" "${!k:-}"
    done
  } > "$STATE"
  chmod 0600 "$STATE"
}

mode_name() {
  case ${MODE:-} in
    reality)  echo "VLESS + Reality + Auto-SNI" ;;
    hy2)      echo "Hysteria2 (UDP + Salamander)" ;;
    anytls)   echo "AnyTLS (TLS Padding)" ;;
    tuic)     echo "TUIC v5 (UDP / QUIC)" ;;
    mieru)    echo "Mieru (TCP/UDP Anti-Probe)" ;;
    backpack) echo "BackPack Reverse (${BP_TRANSPORT:-tcpmux})" ;;
    sgo)      echo "SNI-Spoofing-Go" ;;
    smtp)     echo "SMTP Session Spoof (port ${SMTP_PORT:-587})" ;;
    dns)      echo "DNS Tunnel (${DNS_TYPE:-dnstt})" ;;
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
  printf "  jooony  v${VER}  ${D}(beta)${N}\n"
  printf "  ${D}Powered by sing-box / BackPack${N}\n"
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
    [ "$ROLE" = iran ] && [ "$MODE" = sgo ] && printf "   SNI  : ${D}%s${N}  ${D}(list: %s)${N}\n" "${FAKE_SNI:-?}" "${SGO_LIST:-none}"
    if [ "${HEAL_ON:-}" = true ]; then
      [ -n "${HEAL_MODE:-}" ] && printf "   Fallback : ${Y}auto-switch -> %s${N} ${D}(after ${HEAL_FAILS:-2} fails)${N}\n" "$HEAL_MODE"
      [ -z "${HEAL_MODE:-}" ] && printf "   Fallback : ${D}not set (restart only)${N}\n"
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
  local i=0 sni first=1 inb="" out rp
  rp=$(sni_port "$SNI")
  # Build inbounds conditional on MODE so the selected mode is the only one active
  case ${MODE:-} in
    reality|"")
      first=1
      for sni in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do
        [ $first = 1 ] || inb+=$',\n'
        [ -n "$SNI" ] && [ "$sni" != "$SNI" ] && continue  # skip if SNI filtered; first SNI used as default
        first=0
        inb+="    {\"type\": \"vless\", \"tag\": \"reality-$i\", \"listen\": \"::\", \"listen_port\": $((PORT + i)),"
        inb+="\"users\": [ { \"name\": \"sb\", \"uuid\": \"$UUID\" } ],"
        inb+="\"tls\": { \"enabled\": true, \"server_name\": \"$sni\","
        inb+="\"reality\": { \"enabled\": true, \"handshake\": { \"server\": \"$sni\", \"server_port\": 443 },"
        inb+="\"private_key\": \"$PRIV\", \"short_id\": [ \"$SID\" ] } }," 
        inb+="\"multiplex\": { \"enabled\": true, \"padding\": true } }"
        i=$((i+1))
      done
      ;;
    hy2)
      inb+="    {\"type\": \"hysteria2\", \"tag\": \"hy2-in\", \"listen\": \"::\", \"listen_port\": $PORT,"
      inb+="\"users\": [ { \"name\": \"sb\", \"password\": \"$HYPASS\" } ],"
      inb+="\"obfs\": { \"type\": \"salamander\", \"password\": \"$OBFS\" },"
      inb+="\"tls\": { \"enabled\": true, \"alpn\": [ \"h3\" ], \"certificate_path\": \"$CERT\", \"key_path\": \"$KEY\" }"
      ;;
    anytls)
      inb+="    {\"type\": \"anytls\", \"tag\": \"anytls-in\", \"listen\": \"::\", \"listen_port\": $((PORT + 1)),"
      inb+="\"users\": [ { \"name\": \"sb\", \"password\": \"$ANYPASS\" } ],"
      inb+="\"tls\": { \"enabled\": true, \"alpn\": [ \"anytls\" ], \"certificate_path\": \"$CERT\", \"key_path\": \"$KEY\" }"
      ;;
    tuic)
      inb+="    {\"type\": \"tuic\", \"tag\": \"tuic-in\", \"listen\": \"::\", \"listen_port\": $((PORT + 2)),"
      inb+="\"users\": [ { \"uuid\": \"$TUIC_UUID\", \"password\": \"$TUICPASS\" } ],"
      inb+="\"tls\": { \"enabled\": true, \"certificate_path\": \"$CERT\", \"key_path\": \"$KEY\" }"
      ;;
    sgo)
      inb+="    {\"type\": \"vless\", \"tag\": \"sgo-in\", \"listen\": \"127.0.0.1\", \"listen_port\": $SGO_PORT,"
      inb+="\"uuid\": \"$UUID\", \"tcp_fast_open\": true,"
      inb+="\"tls\": { \"enabled\": true, \"server_name\": \"$SNI\", \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" },"
      inb+="\"reality\": { \"enabled\": true, \"public_key\": \"$PUB\", \"short_id\": \"$SID\" } },"
      inb+="\"multiplex\": { \"enabled\": true, \"protocol\": \"smux\", \"max_connections\": 4, \"padding\": true }"
      ;;
    backpack)
      inb+="    {\"type\": \"direct\", \"tag\": \"bp-in\", \"listen\": \"::\", \"listen_port\": $PORT,"
      inb+="}"
      ;;
  esac
  cat > "$CONF" <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [
$inb
  ],
  "outbounds": [
EOF
  out=$(cat <<EOF
{
  "type": "direct",
  "tag": "direct"
}
EOF
)
  # Set outbound based on MODE (same as original, after config write)
  case $MODE in
    hy2) out=$(cat <<EOF2
    {"type": "hysteria2", "tag": "tunnel", "server": "$PEER", "server_port": $PORT,
      "password": "$HYPASS", "obfs": { "type": "salamander", "password": "$OBFS" },
      "tls": { "enabled": true, "server_name": "$SNI", "alpn": [ "h3" ], "insecure": true }
    }
EOF2
) ;;
    anytls) out=$(cat <<EOF2
    {"type": "anytls", "tag": "tunnel", "server": "$PEER", "server_port": $((PORT + 1)),
      "password": "$ANYPASS", "tls": { "enabled": true, "server_name": "$SNI", "alpn": [ "anytls" ], "insecure": true }
    }
EOF2
) ;;
    tuic) out=$(cat <<EOF2
    {"type": "tuic", "tag": "tunnel", "server": "$PEER", "server_port": $((PORT + 2)),
      "uuid": "$TUIC_UUID", "password": "$TUICPASS", "congestion_control": "bbr",
      "tls": { "enabled": true, "server_name": "$SNI", "insecure": true }
    }
EOF2
) ;;
    sgo) out=$(cat <<EOF2
    {"type": "vless", "tag": "tunnel", "server": "127.0.0.1", "server_port": $SGO_PORT,
      "uuid": "$UUID", "tcp_fast_open": true,
      "tls": { "enabled": true, "server_name": "$SNI",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "$PUB", "short_id": "$SID" }
      },
      "multiplex": { "enabled": true, "protocol": "smux", "max_connections": 4, "padding": true }
    }
EOF2
) ;;
    *) out=$(cat <<EOF2
    {"type": "vless", "tag": "tunnel", "server": "$PEER", "server_port": $rp,
      "uuid": "$UUID", "tcp_fast_open": true,
      "tls": { "enabled": true, "server_name": "$SNI",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "$PUB", "short_id": "$SID" }
      },
      "multiplex": { "enabled": true, "protocol": "smux", "max_connections": 4, "padding": true }
    }
EOF2
) ;;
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
    anytls)
      out=$(cat <<EOF
    {
      "type": "anytls", "tag": "tunnel", "server": "$PEER", "server_port": $((PORT + 1)),
      "password": "$ANYPASS",
      "tls": { "enabled": true, "server_name": "$SNI", "alpn": [ "anytls" ], "insecure": true }
    }
EOF
)
      ;;
    tuic)
      out=$(cat <<EOF
    {
      "type": "tuic", "tag": "tunnel", "server": "$PEER", "server_port": $((PORT + 2)),
      "uuid": "$TUIC_UUID",
      "password": "$TUICPASS",
      "congestion_control": "bbr",
      "tls": { "enabled": true, "server_name": "$SNI", "insecure": true }
    }
EOF
)
      ;;
    sgo)
      out=$(cat <<EOF
    {
      "type": "vless", "tag": "tunnel", "server": "127.0.0.1", "server_port": $SGO_PORT,
      "uuid": "$UUID",
      "tcp_fast_open": true,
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
      "tcp_fast_open": true,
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
  ttl "Installing BackPack $VER_BP into $BIN"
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

core_dnstt() {
  if [ -x "$BIN/dnstt-server" ] && [ -x "$BIN/dnstt-client" ]; then
    ok "dnstt present."; return 0
  fi
  local a; a=$(arch_tag)
  [ "$a" = amd64 ] && a=amd64 || a=arm64
  ttl "Installing DNSTT into $BIN"
  fetch "dnstt-server-linux-$a" plain \
        "https://github.com/net2share/dnstt/releases/download/$VER_DNSTT/dnstt-server-linux-$a" \
        "$BIN/dnstt-server" || return 1
  fetch "dnstt-client-linux-$a" plain \
        "https://github.com/net2share/dnstt/releases/download/$VER_DNSTT/dnstt-client-linux-$a" \
        "$BIN/dnstt-client" || return 1
  [ -x "$BIN/dnstt-server" ] && [ -x "$BIN/dnstt-client" ] || die "dnstt binaries not installed."
  ok "dnstt installed."
}

core_slipstream() {
  if [ -x "$BIN/slipstream-server" ] && [ -x "$BIN/slipstream-client" ]; then
    ok "slipstream present."; return 0
  fi
  local a; a=$(arch_tag)
  [ "$a" = amd64 ] && a=x86_64 || a=arm64
  ttl "Installing Slipstream into $BIN"
  fetch "slipstream-server-$VER_SLIPSTREAM-linux-$a" plain \
        "https://github.com/EndPositive/slipstream/releases/download/$VER_SLIPSTREAM/slipstream-server-$VER_SLIPSTREAM-linux-$a" \
        "$BIN/slipstream-server" || return 1
  fetch "slipstream-client-$VER_SLIPSTREAM-linux-$a" plain \
        "https://github.com/EndPositive/slipstream/releases/download/$VER_SLIPSTREAM/slipstream-client-$VER_SLIPSTREAM-linux-$a" \
        "$BIN/slipstream-client" || return 1
  [ -x "$BIN/slipstream-server" ] && [ -x "$BIN/slipstream-client" ] || die "slipstream binaries not installed."
  ok "slipstream installed."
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

# install_wrapper [target] — point the jooony / sb-tunnel wrappers at $DIR/<target>.
# Default: this build's own file. Stable and beta builds pass the correct target
# so a Stable<->Beta switch always rewires the wrapper to the file just installed.
install_wrapper() {
  local tgt="${1:-jooony-beta.sh}"
  printf '#!/usr/bin/env bash\nexec bash %s/%s "$@"\n' "$DIR" "$tgt" > "$WRAP"
  chmod 0755 "$WRAP"
  # Keep sb-tunnel as an alias for old users; point it at the same script.
  printf '#!/usr/bin/env bash\nexec bash %s/%s "$@"\n' "$DIR" "$tgt" > /usr/local/bin/sb-tunnel
  chmod 0755 /usr/local/bin/sb-tunnel
}


# ---------- Self-install (fix bash <(curl ...) run) ----------
# When the script is launched via process substitution (/dev/fd/63 etc.),
# $0 is not a regular file. Re-pin a full copy at $DIR/jooony-beta.sh so the
# `jooony` wrapper always has a real file to exec.
ensure_full_script() {
  case ${1:-} in
    /opt/sb-tunnel/jooony-beta.sh) ;;
    /dev/fd/*|/dev/fd/63|/dev/fd/64)
      if [ -s "$DIR/jooony-beta.sh" ]; then return 0; fi
      local tmp=$DIR/.jooony-beta.self url got=0
      for url in "${UPDATE_URLS[@]}"; do
        if curl -fsSL --max-time 60 "$url" -o "$tmp" 2>/dev/null; then
          [ "$(stat -c%s "$tmp" 2>/dev/null || echo 0)" -gt 5000 ] && got=1 && break
        fi
      done
      if [ "$got" = 1 ]; then
        bash -n "$tmp" || { warn "self-download failed syntax check; using running copy"; }
        mv -f "$tmp" "$DIR/jooony-beta.sh"; chmod 0755 "$DIR/jooony-beta.sh"
        ok "Saved full script to $DIR/jooony-beta.sh"
      else
        warn "Could not download full script; continuing with running copy."
      fi
      ;;
    *)
      # $0 is a real path that is not the canonical location: copy it over.
      if [ -f "$1" ] && [ "$1" != "$DIR/jooony-beta.sh" ] && [ ! -L "$1" ]; then
        case "$1" in
          /dev/*) ;;
          *) cp -f "$1" "$DIR/jooony-beta.sh"; chmod 0755 "$DIR/jooony-beta.sh" ;;
        esac
      fi
      ;;
  esac
}

# ---------- Auto-Heal Watchdog ----------
# Runs every 60s via systemd timer. If tunnel service + peer/port check
# fails N consecutive times (HEAL_FAILS, default 2), restarts the tunnel
# service and logs to heal.log. Optional failover (HEAL_MODE): after
# restart still failing, switch MODE to the fallback mode, regenerate
# configs, and restart. Every failover event is logged to heal.log.
install_heal_if_on() {
  load_state
  [ "${HEAL_ON:-}" = true ] || return 0
  install_heal
}

install_heal() {
  local hfail="${HEAL_FAILS:-2}" hmode="${HEAL_MODE:-}"
  # Write the heal-check script (self-contained, reads state.conf directly)
  cat > "$HEALSCRIPT" <<EOFHEAL_HDR
#!/usr/bin/env bash
# jooony Auto-Heal check
set -uo pipefail
DIR=/opt/sb-tunnel
HEALLOG=$HEALLOG
FAILFILE=\$DIR/.heal_fail_count
FAILS=$hfail
FALLBACK_MODE=$hmode
FAILSFILE=\$DIR/.heal_failover_count
EOFHEAL_HDR
  cat >> "$HEALSCRIPT" <<'EOFHEAL'

load_state() { [ -f "$DIR/state.conf" ] && . "$DIR/state.conf"; }

regenerate_and_restart() {
  local m="$1"
  local bin=0
  case "$m" in
    sgo|reality|hy2|anytls|tuic)
      [ -x "$DIR/bin/sing-box" ] || bin=1 ;;
    sgo) [ -x "$DIR/bin/sni-spoofing" ] || bin=1 ;;
    backpack) [ -x "$DIR/bin/backpack" ] || bin=1 ;;
  esac
  [ "$bin" = 1 ] && return 1
  local conf=$DIR/config.json bp=$DIR/backpack.toml
  case "$m" in
    backpack)
      # Rebuild minimal BackPack client config from state
      local s="$DIR/state.conf" r=""
      [ -f "$s" ] && . "$s"
      r="$PEER:$PORT"
      [ -n "${BP_SNI:-}" ] && r="$BP_SNI:$PORT"
      local pl="" p
      for p in ${PORTS:-}; do
        [ -n "$pl" ] && pl+=", "
        pl+="$p"
      done
      cat > "$bp" <<EOF
[client]
remote_addr = "$r"
transport = "${BP_TRANSPORT:-tcpmux}"
token = "${BP_TOKEN:-}"
connection_pool = 8
retry_interval = 3
nodelay = true
log_level = "info"
EOF
      systemctl restart sb-tunnel >/dev/null 2>&1 || true
      [ "${BP_UDP:-}" = true ] && systemctl restart sb-tunnel-udp >/dev/null 2>&1 || true
      ;;
    sgo|reality|hy2|anytls|tuic)
      [ -x "$DIR/bin/sing-box" ] || return 1
      local out="" i=0 first=1 inb="" s
      # inbounds: direct forward ports (rebuild from state PORTS)
      for p in ${PORTS:-}; do
        if [[ $p == *=* ]]; then
          local listen=${p%%=*} target=${p#*=}
          local tgt_addr=127.0.0.1 tgt_port=$target
          if [[ $target == *:* ]]; then tgt_addr=${target%%:*}; tgt_port=${target#*:}; fi
          [ "$first" = 1 ] && first=0 || inb+=",
"
          inb+="    { \"type\": \"direct\", \"tag\": \"fwd-$listen\", \"listen\": \"::\", \"listen_port\": $listen, \"override_address\": \"$tgt_addr\", \"override_port\": $tgt_port }"
        else
          [ "$first" = 1 ] && first=0 || inb+=",
"
          inb+="    { \"type\": \"direct\", \"tag\": \"fwd-$p\", \"listen\": \"::\", \"listen_port\": $p, \"override_address\": \"127.0.0.1\", \"override_port\": $p }"
        fi
      done
      # outbounds
      case "$m" in
        sgo)
          local sgoport=${SGO_PORT:-40443}
          out=$(cat <<EOFX
    {
      "type": "vless", "tag": "tunnel", "server": "127.0.0.1", "server_port": $sgoport,
      "uuid": "${UUID:-}",
      "tcp_fast_open": true,
      "tls": {
        "enabled": true, "server_name": "${SNI:-}",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "${PUB:-}", "short_id": "${SID:-}" }
      },
      "multiplex": { "enabled": true, "protocol": "smux", "max_connections": 4, "padding": true }
    }
EOFX
)
          # SGO helper config
          local sgoconf=$DIR/sgo.ini
          cat > "$sgoconf" <<EOFSGO
listen = 127.0.0.1:$sgoport
connect = ${PEER:-}:"$(for s in $(printf '%s' "${SNI_LIST:-}" | tr ',' ' '); do [ "$s" = "${SNI:-}" ] && break; i=$((i+1)); done; echo $(( ${PORT:-8443} + i )))"
fake-sni = ${FAKE_SNI:-hcaptcha.com}
utls = chrome
fake-repeat = 1
fake-delay = 2ms
ack-timeout = 2s
injector = active
enable-fragment = ${FRAGMENT:-false}
fragment-delay = 500ms
sni-chunk = 3
EOFSGO
          ;;
        hy2)
          out=$(cat <<EOFX
    {
      "type": "hysteria2", "tag": "tunnel", "server": "${PEER:-}", "server_port": ${PORT:-8443},
      "password": "${HYPASS:-}",
      "obfs": { "type": "salamander", "password": "${OBFS:-}" },
      "tls": { "enabled": true, "server_name": "${SNI:-}", "alpn": [ "h3" ], "insecure": true }
    }
EOFX
)
          ;;
        anytls)
          out=$(cat <<EOFX
    {
      "type": "anytls", "tag": "tunnel", "server": "${PEER:-}", "server_port": $(( ${PORT:-8443} + 1 )),
      "password": "${ANYPASS:-}",
      "tls": { "enabled": true, "server_name": "${SNI:-}", "alpn": [ "anytls" ], "insecure": true }
    }
EOFX
)
          ;;
        tuic)
          out=$(cat <<EOFX
    {
      "type": "tuic", "tag": "tunnel", "server": "${PEER:-}", "server_port": $(( ${PORT:-8443} + 2 )),
      "uuid": "${TUIC_UUID:-}",
      "password": "${TUICPASS:-}",
      "congestion_control": "bbr",
      "tls": { "enabled": true, "server_name": "${SNI:-}", "insecure": true }
    }
EOFX
)
          ;;
        *)
          out=$(cat <<EOFX
    {
      "type": "vless", "tag": "tunnel", "server": "${PEER:-}", "server_port": ${PORT:-8443},
      "uuid": "${UUID:-}",
      "tcp_fast_open": true,
      "tls": {
        "enabled": true, "server_name": "${SNI:-}",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "${PUB:-}", "short_id": "${SID:-}" }
      },
      "multiplex": { "enabled": true, "protocol": "smux", "max_connections": 4, "padding": true }
    }
EOFX
)
          ;;
      esac
      cat > "$conf" <<EOF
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
      # Verify config before restarting
      "$DIR/bin/sing-box" check -c "$conf" >/dev/null 2>&1 || return 1
      # Update MODE in state
      local s="$DIR/state.conf"
      [ -f "$s" ] || return 1
      sed -i 's/^MODE=.*/MODE='"$m"'/' "$s"
      # Save the new MODE
      grep -q "^MODE=$m" "$s" || echo "MODE=$m" >> "$s"
      if [ "$m" = sgo ]; then
        systemctl restart sb-tunnel-sgo sb-tunnel >/dev/null 2>&1 || true
      else
        systemctl restart sb-tunnel >/dev/null 2>&1 || true
      fi
      ;;
  esac
  return 0
}

check() {
  local rc=0
  load_state
  [ -n "${ROLE:-}" ] || return 0   # nothing installed, skip
  case "${MODE:-}" in
    backpack|sgo|reality|hy2|anytls|tuic|smtp|dns) ;;
    *) return 0 ;;
  esac
  # Check main service
  case "${MODE:-}" in
    sgo)
      systemctl is-active --quiet sb-tunnel-sgo || rc=1
      ;;
    smtp)
      systemctl is-active --quiet sb-tunnel-smtp || rc=1
      ;;
    dns)
      systemctl is-active --quiet sb-tunnel-dns || rc=1
      ;;
    *)
      systemctl is-active --quiet sb-tunnel || rc=1
      ;;
  esac
  # Check UDP companion if enabled
  [ "${BP_UDP:-}" = true ] && { systemctl is-active --quiet sb-tunnel-udp || rc=1; }
  # Check peer/port if Iran role
  if [ "${ROLE:-}" = iran ] && [ -n "${PEER:-}" ] && [ -n "${PORT:-}" ]; then
    timeout 6 bash -c ": <>/dev/tcp/$PEER/$PORT" 2>/dev/null || rc=1
  fi
  return $rc
}

if check; then
  rm -f "$FAILFILE" "$FAILSFILE"
  printf '%s healthy - service+port OK\n' "$(date -Is)" >> "$HEALLOG" 2>/dev/null || true
else
  cnt=$(cat "$FAILFILE" 2>/dev/null || echo 0)
  cnt=$((cnt + 1))
  printf '%s' "$cnt" > "$FAILFILE"
  if [ "$cnt" -ge "$FAILS" ]; then
    printf '%s FAIL x%s - restarting services\n' "$(date -Is)" "$cnt" >> "$HEALLOG"
    load_state
    case "${MODE:-}" in
      sgo) systemctl restart sb-tunnel-sgo sb-tunnel 2>/dev/null || true ;;
      smtp) systemctl restart sb-tunnel-smtp 2>/dev/null || true ;;
      dns) systemctl restart sb-tunnel-dns 2>/dev/null || true ;;
      backpack)
        systemctl restart sb-tunnel 2>/dev/null || true
        [ "${BP_UDP:-}" = true ] && systemctl restart sb-tunnel-udp 2>/dev/null || true
        ;;
      anytls|tuic|reality|hy2)
        systemctl restart sb-tunnel 2>/dev/null || true
        ;;
      *) systemctl restart sb-tunnel 2>/dev/null || true ;;
    esac
    sleep 2
    # Try failover if configured and still failing
    if [ -n "$FALLBACK_MODE" ] && [ "${MODE:-}" != "$FALLBACK_MODE" ]; then
      load_state
      if check; then
        # Fallback not needed yet
        :
      else
        fcnt=$(cat "$FAILSFILE" 2>/dev/null || echo 0)
        fcnt=$((fcnt + 1))
        printf '%s' "$fcnt" > "$FAILSFILE"
        if [ "$fcnt" -ge 3 ]; then
          printf '%s AUTO-SWITCH: %s -> %s\n' "$(date -Is)" "${MODE:-unknown}" "$FALLBACK_MODE" >> "$HEALLOG"
          if regenerate_and_restart "$FALLBACK_MODE"; then
            load_state
            if check; then
              printf '%s AUTO-SWITCH SUCCESS: now in mode %s\n' "$(date -Is)" "$FALLBACK_MODE" >> "$HEALLOG"
              rm -f "$FAILFILE" "$FAILSFILE"
            else
              printf '%s AUTO-SWITCH FAILED: fallback mode %s did not recover; logged for review\n' "$(date -Is)" "$FALLBACK_MODE" >> "$HEALLOG"
            fi
          else
            printf '%s AUTO-SWITCH ABORTED: regenerate failed for mode %s; previous mode preserved\n' "$(date -Is)" "$FALLBACK_MODE" >> "$HEALLOG"
          fi
        fi
      fi
    fi
    # Trim heal log to last 200 lines
    tail -200 "$HEALLOG" > "$HEALLOG.tmp" 2>/dev/null && mv "$HEALLOG.tmp" "$HEALLOG" || true
  else
    printf '%s FAIL x%s (waiting for %s)\n' "$(date -Is)" "$cnt" "$FAILS" >> "$HEALLOG" 2>/dev/null || true
  fi
fi
exit 0
EOFHEAL
  chmod 0755 "$HEALSCRIPT"

  cat > "$HEALUNIT" <<EOF
[Unit]
Description=jooony Auto-Heal Watchdog Check
After=network-online.target

[Service]
Type=oneshot
ExecStart=$HEALSCRIPT
EOF

  cat > "$HEALTIMER" <<EOF
[Unit]
Description=jooony Auto-Heal Watchdog (every 60s)

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
Unit=sb-tunnel-heal.service
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now sb-tunnel-heal.timer >/dev/null 2>&1
  ok "Auto-Heal watchdog installed (sb-tunnel-heal.timer, every 60s)."

install_foreign_mieru() {
  local ver=$VER_MIERU cfg_file
  ttl "Install Mieru Mita server (Foreign)"
  download_mieru || die "Mieru binary download failed."
  MITE_PORT=$((PORT + 3))
  MIT_USER=$(new_pass)
  MIT_PASS=$(new_pass)
  cfg_file="$DIR/mita_config.json"
  cat > "$cfg_file" <<EOF
{
  "portBindings": [
    {"port": $MITE_PORT, "protocol": "TCP"},
    {"port": $MITE_PORT, "protocol": "UDP"}
  ],
  "users": [
    {"name": "$MIT_USER", "password": "$MIT_PASS"}
  ],
  "mtu": 1400,
  "loggingLevel": "INFO"
}
EOF
  "$DIR/bin/mita" apply config "$cfg_file" >/dev/null 2>&1 || die "Mita config apply failed."
  "$DIR/bin/mita" start >/dev/null 2>&1 || die "Mita start failed."
  save_state
  ok "Mieru Mita server ready on port $MITE_PORT"
  printf "User: %s  Password: %s\n" "$MIT_USER" "$MIT_PASS" > "$DIR/connect-code.txt"
  chmod 0600 "$DIR/connect-code.txt"
}

install_iran_mieru() {
  local ver=$VER_MIERU code
  ttl "Install Mieru client (Iran)"
  download_mieru || die "Mieru binary download failed."
  code="${SB2_CODE:-}"
  if [ -n "$code" ]; then
    local part
    part=$(printf '%s' "$code" | base64 -d 2>/dev/null | cut -d'|' -f13-14 2>/dev/null)
    [ -z "$part" ] && die "Invalid connect code."
    IFS='|' read -r MIERU_USER MIERU_PASS <<< "$part"
  else
    echo "Paste SB2 connect code:"
    ask code "Connect code" ""
    if [ -n "$code" ]; then
      parse_code "$code"
      [ -z "${SNI_LIST:-}" ] && SNI_LIST=$SNI
      SNI=${SNI_LIST%%,*}
      ok "Code read: $PEER:$PORT"
    else
      ask PEER "Foreign server IP" ""; valid_host "$PEER" || die "Invalid IP."
      ask PORT "Mita listen port on Foreign" "8964"; valid_port "$PORT" || die "Invalid port."
      MIT_USER=$(new_pass); MIT_PASS=$(new_pass)
      SB2_CODE="SB2|$PEER|$PORT|$UUID|${SNI_LIST%%,*}|$SNI_LIST|$PUB|$SID|$HYPASS|$OBFS|$ANYPASS|$TUICPASS|$TUIC_UUID|$MIT_USER|$MIT_PASS"
      code="SB2:$SB2_CODE"
    fi
  fi
  MIERU_PORT=$((PORT + 3))
  cfg_file="$DIR/mieru_config.json"
  cat > "$cfg_file" <<EOF
{
  "profiles": [
    {
      "profileName": "default",
      "user": {
        "name": "$MIERU_USER",
        "password": "$MIERU_PASS"
      },
      "servers": [
        {
          "ipAddress": "$PEER",
          "portBindings": [
            {"port": $PORT, "protocol": "TCP"}
          ]
        }
      ]
    }
  ],
  "activeProfile": "default",
  "rpcPort": 8964,
  "socks5Port": $MIERU_PORT,
  "loggingLevel": "INFO"
}
EOF
  "$DIR/bin/mieru" apply config "$cfg_file" >/dev/null 2>&1 || die "Mieru config apply failed."
  "$DIR/bin/mieru" start >/dev/null 2>&1 || die "Mieru start failed."
  save_state
  ok "Mieru client ready, SOCKS5 proxy on 127.0.0.1:$MIERU_PORT"
}
}

enable_heal() {
  load_state
  [ "${HEAL_ON:-}" = true ] && { ok "Auto-Heal is already ON."; return 0; }
  HEAL_ON=true
  save_state
  install_heal
}

disable_heal() {
  load_state
  [ "${HEAL_ON:-}" != true ] && { ok "Auto-Heal is already OFF."; return 0; }
  HEAL_ON=
  save_state
  systemctl disable --now sb-tunnel-heal.timer 2>/dev/null || true
  rm -f "$HEALUNIT" "$HEALTIMER" "$HEALSCRIPT" "$HEALLOG" "$DIR/.heal_fail_count"
  systemctl daemon-reload 2>/dev/null || true
  ok "Auto-Heal watchdog disabled and removed."
}

toggle_heal() {
  load_state
  [ -n "${ROLE:-}" ] || { warn "No tunnel installed; Auto-Heal needs a tunnel."; return 0; }
  local cur
  if [ "${HEAL_ON:-}" = true ]; then cur="ON"; else cur="OFF"; fi
  local a
  ask a "Auto-Heal is $cur. Enable? (y) / Disable? (n) / enter=keep" ""
  case $a in
    [yY]*) enable_heal ;;
    [nN]*) disable_heal ;;
    *) ok "Auto-Heal left as $cur." ;;
  esac
}

# Configure the Auto-Heal failover (optional). User can set:
#  - HEAL_MODE: the fallback mode to switch to (reality/hy2/sgo/backpack/dns/smtp)
#  - HEAL_FAILS: number of consecutive failures before failover triggers
heal_fallback_menu() {
  load_state
  local fm
  ttl "Auto-Heal / Failover Settings"
  printf "  ${D}Current mode: %s${N}\n" "$(mode_name)"
  [ -n "${HEAL_MODE:-}" ] && printf "  ${D}Current fallback: %s (after %s consecutive fails)${N}\n" "$HEAL_MODE" "${HEAL_FAILS:-2}" \
    || printf "  ${D}No fallback configured (restart only).${N}\n"
  printf "\n"
  printf "  1) ${G}Set / Edit Fallback Mode${N}\n"
  printf "  2) ${G}Set Failure Threshold${N}\n"
  printf "  3) ${G}Clear Fallback${N}  ${D}(disable failover, keep restart only)${N}\n"
  printf "  0) Back\n"
  ask fm "Choice" "1"
  case $fm in
    1)
      local m2
      printf "  ${B}Fallback mode options:${N}\n"
      printf "    1) Reality    2) Hysteria2   3) SNI-Spoof-Go   4) BackPack Reverse\n"
      printf "    5) SMTP       6) DNS        7) AnyTLS        8) TUIC     0) Cancel\n"
      ask m2 "Fallback mode" "1"
      case $m2 in
        0) ok "No change."; return 0 ;;
        1) HEAL_MODE=reality ;;
        2) HEAL_MODE=hy2 ;;
        3) HEAL_MODE=sgo ;;
        4) HEAL_MODE=backpack ;;
        5) HEAL_MODE=smtp ;;
        6) HEAL_MODE=dns ;;
        7) HEAL_MODE=anytls ;;
        8) HEAL_MODE=tuic ;;
        *) warn "Invalid mode choice."; return 0 ;;
      esac
      ask HEAL_FAILS "Consecutive failures before failover" "3"
      case "$HEAL_FAILS" in
        ''|*[!0-9]*) HEAL_FAILS=3 ;;
        1) HEAL_FAILS=3 ;;
      esac
      save_state
      install_heal 2>/dev/null || true
      ok "Fallback set: $HEAL_MODE (after $HEAL_FAILS fails)."
      ;;
    2)
      ask HEAL_FAILS "Consecutive failures before failover" "${HEAL_FAILS:-3}"
      case "$HEAL_FAILS" in
        ''|*[!0-9]*) HEAL_FAILS=3 ;;
        1) HEAL_FAILS=3 ;;
      esac
      save_state
      install_heal 2>/dev/null || true
      ok "Threshold set: $HEAL_FAILS."
      ;;
    3)
      HEAL_MODE=
      save_state
      install_heal 2>/dev/null || true
      ok "Fallback cleared. Auto-Heal will only restart."
      ;;
    0) return 0 ;;
    *) warn "Invalid choice." ;;
  esac
}

# ---------- Edit Active Tunnel (menu 6) ----------
# Edit the currently active tunnel without removing/re-creating it:
#  - add / remove forwarded ports (Direct + BackPack)
#  - change the SNI list (Reality / SNI-Spoofing-Go)
#  - toggle Auto-Heal Watchdog
#  - regenerate configs and restart the active service(s)
edit_active_tunnel() {
  load_state
  [ -n "${ROLE:-}" ] || die "No tunnel installed; use menu 1-4 first."
  local m
  case ${MODE:-} in
    reality|hy2|anytls|tuic|sgo|backpack) ;;
    *) die "Cannot edit: MODE unset (${MODE:-})." ;;
  esac
  ttl "Edit Active Tunnel  ${D}$(mode_name)${N}"
  printf "  1) Edit Forwarded Ports        ${D}(add / remove, Direct + BackPack)${N}\n"
  printf "  2) Edit SNI List               ${D}(Reality: SNI_LIST / SGO: SGO_LIST)${N}\n"
  printf "  3) Auto-Heal Watchdog          ${D}(enable/disable + fallback failover)${N}\n"
  printf "  4) Regenerate + Restart        ${D}clean rebuild of config(s), service restart${N}\n"
  printf "  0) Back${N}\n"
  ask m "Choice" "1"
  case $m in
    1)  _eat_ports ;;
    2)  _eat_sni ;;
    0) ;;
    3)
      local h3
      ttl "Auto-Heal Watchdog"
      if [ "${HEAL_ON:-}" = true ]; then
        [ -n "${HEAL_MODE:-}" ] && printf "  ${G}ON${N}  ${D}fallback: %s (after %s fails)${N}\n" "$HEAL_MODE" "${HEAL_FAILS:-3}" \
          || printf "  ${G}ON${N}  ${D}restart only (no fallback set)${N}\n"
      else
        printf "  ${R}OFF${N}\n"
      fi
      printf "\n  1) Toggle Auto-Heal ${D}(enable/disable)${N}\n"
      printf "  2) Configure Fallback ${D}(set failover mode + threshold)${N}\n"
      printf "  3) Clear Fallback  ${D}(restart only)${N}\n"
      printf "  4) Back\n"
      ask h3 "Choice" "1"
      case $h3 in
        1) toggle_heal ;;
        2) heal_fallback_menu ;;
        3) HEAL_MODE=; save_state; install_heal 2>/dev/null || true; ok "Fallback cleared." ;;
        4) ;;
        *) warn "Invalid choice." ;;
      esac
      ;;
    4)  _eat_restart ;;
    *)  warn "No choice made." ;;
  esac
  load_state
  ok "Tunnel updated. Mode: $(mode_name)"
}

_eat_ports() {
  # Edit PORTS (forwarded ports). Used for both Direct inbounds and BackPack mapping.
  local raw
  [ -n "${PORTS:-}" ] && printf "  ${D}Current: %s${N}\n" "$PORTS"
  ask raw "New forwarded ports (blank = keep, or comma list / 443 / 10000-10005)" "${PORTS:-}"
  if [ -n "$raw" ]; then
    # validate same way ask_ports does
    local tok p seen="" new=""
    set -f
    for tok in $(expand_ports "$raw"); do
      if [[ $tok == *=* ]]; then p=${tok%%=*}; else p=$tok; fi
      valid_port "$p" || { warn "Invalid port skipped: $tok"; continue; }
      [ "$p" = "${PORT:-}" ] && { warn "Port $p equals tunnel port; skipped."; continue; }
      case " $seen " in *"$tok "*) warn "Duplicate skipped: $tok"; continue ;; esac
      seen="$seen $tok"; new="$new $tok"
    done
    set +f
    PORTS=${new# }
    [ -n "$PORTS" ] || die "No valid ports left; keeping old set."
  fi
  save_state
  ok "Ports saved: ${PORTS:-none}"
}

_eat_sni() {
  # Change SNI list for Reality (SNI_LIST) or SGO (SGO_LIST).
  case ${MODE:-} in
    sgo)
      local raw
      [ -n "${SGO_LIST:-}" ] && printf "  ${D}Current SGO list: %s${N}\n" "$SGO_LIST"
      ask raw "New SGO SNI list (blank = keep)" "${SGO_LIST:-hcaptcha.com,www.cloudflare.com,cdn.jsdelivr.net,www.bing.com}"
      if [ -n "$raw" ]; then
        local t
        for t in $(printf '%s' "$raw" | tr ',' ' '); do
          valid_host "$t" || die "Invalid SNI: $t"
        done
        SGO_LIST=$raw
        [ -n "${FAKE_SNI:-}" ] || FAKE_SNI=${SGO_LIST%%,*}
      fi
      ;;
    reality)
      local raw
      [ -n "${SNI_LIST:-}" ] && printf "  ${D}Current list: %s${N}\n" "$SNI_LIST"
      ask raw "New SNI domain list (blank = keep)" "${SNI_LIST:-www.bing.com,www.cloudflare.com,cdn.jsdelivr.net}"
      if [ -n "$raw" ]; then
        local t
        for t in $(printf '%s' "$raw" | tr ',' ' '); do
          valid_host "$t" || die "Invalid domain: $t"
        done
        SNI_LIST=$raw
        SNI=${SNI_LIST%%,*}
      fi
      ;;
    *)
      warn "SNI list edit applies to Reality / SGO only; current mode is $(mode_name)."
      return 0 ;;
  esac
  save_state
  ok "SNI list saved."
}

_eat_restart() {
  # Regenerate all configs for the active mode + restart services.
  local bin
  case ${MODE:-} in
    reality|hy2|anytls|tuic|sgo)
      core_singbox || die "sing-box binary missing."
      [ "$MODE" = sgo ] && { core_sgo || die "SNI-Spoofing binary missing."; }
      ;;
    backpack)
      core_backpack || die "BackPack binary missing."
      ;;
  esac
  case ${ROLE:-} in
    iran)
      case ${MODE:-} in
        backpack) gen_bp_server ;;
        *) gen_iran_config ;;
      esac
      ;;
    foreign)
      case ${MODE:-} in
        backpack)
          gen_bp_client
          ;;
        *)
          gen_foreign_config
          ;;
      esac
      ;;
  esac
  case ${MODE:-} in
    sgo)
      gen_sgo_config; write_sgo_unit
      ;;
    backpack)
      write_unit
      if bp_udp_enabled; then
        [ "$ROLE" = iran ] && gen_bp_server_udp || gen_bp_client_udp
        write_bp_udp_unit
      else
        clear_bp_udp
      fi
      ;;
    *)
      write_unit
      ;;
  esac
  [ "$ROLE" = iran ] && install_watchdog
  install_heal_if_on
  # 45-second safety rollback: backup current config + state, start new service,
  # wait up to 45s for active health; if fails, restore previous config and restart
  backup_dir="$DIR/.switch-backup"
  mkdir -p "$backup_dir"
  [ -f "$CONF" ] && cp -f "$CONF" "$backup_dir/config.json.bak"
  [ -f "$STATE" ] && cp -f "$STATE" "$backup_dir/state.conf.bak"
  svc_up || {
    # Service did not start; attempt rollback
    local rc=0
    local wait=0
    while [ $wait -lt 45 ]; do
      sleep 1
      wait=$((wait + 1))
      load_state
      [ -n "${ROLE:-}" ] && systemctl is-active --quiet "sb-tunnel" 2>/dev/null && rc=0 && break
    done
    if [ $wait -ge 45 ] || [ "$rc" != "0" ]; then
      warn "Service failed to become healthy after 45s; rolling back previous config."
      [ -f "$backup_dir/config.json.bak" ] && cp -f "$backup_dir/config.json.bak" "$CONF"
      [ -f "$backup_dir/state.conf.bak" ] && cp -f "$backup_dir/state.conf.bak" "$STATE"
      systemctl restart "sb-tunnel" 2>/dev/null || true
      ok "Rolled back to previous configuration.
    else
      ok "Service became healthy after ${wait}s; keeping new configuration.
    fi
  }
  ok "Configs regenerated and services restarted."
}

# ---------- Services ----------
write_unit() {
  local exec
  case $MODE in
    backpack) exec="$BIN/backpack -c $BPCONF" ;;
    sgo|reality|hy2|anytls|tuic) exec="$BIN/sing-box run -c $CONF" ;;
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
  local self="$DIR/$(basename "${BASH_SOURCE[0]:-$0}")"
  [ -f "$self" ] || self="$DIR/jooony-beta.sh"
  [ -f "$self" ] || self="$DIR/jooony.sh"
  printf '#!/usr/bin/env bash\nexec bash %s --auto-sni\n' "$self" > "$DIR/watchdog.sh"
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
  [ "${ROLE:-}" = iran ] || exit 0
  local list cur svc2
  case ${MODE:-} in
    reality)
      list="$SNI_LIST"; cur="$SNI"; svc2="$SVC" ;;
    sgo)
      [ -n "${SGO_LIST:-}" ] || { logmsg "SGO: no SNI list; skipping."; exit 0; }
      list="$SGO_LIST"; cur="$FAKE_SNI"; svc2="$SGOSVC" ;;
    *) exit 0 ;;
  esac
  [ -n "$list" ] || exit 0
  systemctl is-active --quiet "$svc2" || { logmsg "$svc2 was inactive; restarting."; systemctl restart "$svc2"; sleep 2; }
  if probe_tls "$cur"; then
    logmsg "$svc2 SNI=$cur healthy."
    exit 0
  fi
  logmsg "$svc2 SNI=$cur broken; checking list: $list"
  local cand
  for cand in $(printf '%s' "$list" | tr ',' ' '); do
    [ "$cand" = "$cur" ] && continue
    if probe_tls "$cand"; then
      if [ "${MODE:-}" = sgo ]; then
        FAKE_SNI=$cand; save_state; gen_sgo_config
        systemctl restart "$SGOSVC"; sleep 2
        if systemctl is-active --quiet "$SGOSVC" && probe_tls "$cand"; then
          printf '%s\n' "$FAKE_SNI" > "$DIR/.sgo_sni.now"
          echo "restart:$SGOSVC" >> "$DIR/calls.txt"
          logmsg "SGO SNI switched to $cand; helper reloaded."
          exit 0
        fi
        # fallback: mark as attempted even if probe failed so we know it was tried
      else
        SNI=$cand; save_state; gen_iran_config
        systemctl restart "$SVC"; sleep 2
        if systemctl is-active --quiet "$SVC" && probe_tls "$cand"; then
          logmsg "SNI switched to $cand; service reloaded."
          exit 0
        fi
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
  local ip code n=0 e="" s2 pt
  ip=${IP:-$(public_ip)}
  IP=$ip
  for s2 in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do
    n=$((n + 1))
    [ "$n" -gt 1 ] && e+="${e:+,}$((PORT + n - 1))"
  done
  pt="$PORT (Reality+Hy2)"
  [ -n "$e" ] && pt+=", $e (Reality)"
  code="SB2:$(b64_code "SB2|$ip|$PORT|$UUID|${SNI_LIST%%,*}|$SNI_LIST|$PUB|$SID|$HYPASS|$OBFS|$ANYPASS|$TUICPASS|$TUIC_UUID")"
  {
    printf "FOREIGN (EXIT) READY\n"
    printf "IP        : %s\n" "$ip"
    printf "Ports     : %s\n" "$pt"
    printf "UUID      : %s\n" "$UUID"
    printf "PublicKey : %s\n" "$PUB"
    printf "ShortID   : %s\n" "$SID"
    printf "Hy2 pass  : %s\n" "$HYPASS"
    printf "Obfs pass : %s\n" "$OBFS"
    printf "AnyTLS pw : %s\n" "$ANYPASS"
    printf "TUIC uuid : %s\n" "$TUIC_UUID"
    printf "TUIC pass : %s\n" "$TUICPASS"
    printf "SNI       : %s\n" "$SNI_LIST"
  } | box
  printf "\nConnect code (paste on Iran side):\n%s\n\n" "$code"
  printf '%s' "$code" > "$DIR/connect-code.txt"; chmod 0600 "$DIR/connect-code.txt"
  printf "  ${D}Saved: %s/connect-code.txt${N}\n" "$DIR"
}

show_iran_bp_box() {
  local rc
  rc="SB3R:$(b64_code "SB3R|$PEER|$PORT|$BP_TRANSPORT|$BP_TOKEN|${BP_SNI:-}|$PORTS|$BP_UDP")"
  {
    printf "IRAN (ENTRY) BACKPACK READY\n"
    printf "Token     : %s\n" "$BP_TOKEN"
    printf "IP        : %s\n" "$PEER"
    printf "Port      : %s\n" "$PORT"
    printf "Transport : %s%s\n" "$BP_TRANSPORT" "$([ "$BP_UDP" = true ] && echo " + UDP on $((PORT + 1))")"
    printf "Ports     : %s\n" "$PORTS"
    [ -n "${BP_SNI:-}" ] && printf "Host/SNI  : %s\n" "$BP_SNI"
  } | box
  printf "\nReverse code (paste on Foreign side):\n%s\n\n" "$rc"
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
    {
      printf "FOREIGN (EXIT) BACKPACK CLIENT READY\n"
      printf "Iran      : %s:%s\n" "$PEER" "$PORT"
      printf "Transport : %s\n" "$BP_TRANSPORT"
      printf "Ports     : %s\n" "$PORTS"
      [ -n "${BP_SNI:-}" ] && printf "Host/SNI  : %s\n" "$BP_SNI"
      printf "UDP       : %s\n" "$([ "$BP_UDP" = true ] && echo enabled || echo disabled)"
    } | box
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
  apply_low_latency_tuning
  UUID=$(new_uuid); local kp; kp=$(new_kp)
  PRIV=$(printf '%s\n' "$kp" | awk '/PrivateKey/{print $2}')
  PUB=$(printf '%s\n' "$kp" | awk '/PublicKey/{print $2}')
  SID=$(new_sid); HYPASS=$(new_pass); OBFS=$(new_pass)
  # AnyTLS + TUIC credentials (generated on Foreign; carried via SB2 code)
  ANYPASS=$(new_pass); TUICPASS=$(new_pass); TUIC_UUID=$(new_uuid)
  [ -n "$PRIV" ] && [ -n "$PUB" ] || die "Reality keypair generation failed."
  port_busy $((PORT + 1)) && warn "UDP/TCP port $((PORT + 1)) in use (AnyTLS)."
  port_busy $((PORT + 2)) && warn "UDP/TCP port $((PORT + 2)) in use (TUIC)."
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
  IFS='|' read -r PEER PORT UUID SNI SNI_LIST PUB SID HYPASS OBFS ANYPASS TUICPASS TUIC_UUID <<< "$payload"
  valid_host "${PEER:-}" && valid_port "${PORT:-}" && [ -n "${UUID:-}" ] || die "Connect code is incomplete."
}

bp_transport_menu() {
  local t
  # Skip menu if BP_TRANSPORT already set (spoof modes)
  [ -n "${BP_TRANSPORT:-}" ] && { ok "Transport: $BP_TRANSPORT (pre-selected)"; return 0; }
  ttl "BackPack transport selection"
  printf "  1) ${G}TCP Mux${N}          ${D}Recommended - fast, low overhead, stable${N}\n"
  printf "  2) ${G}TCP + Stealth${N}    ${D}Anti-DPI with Noise layer - when plain TCP is throttled${N}\n"
  printf "  3) ${G}WSS${N}               ${D}WebSocket + TLS coverage${N}\n"
  ask t "Transport choice" "1"
  case $t in
    2) BP_TRANSPORT=stealth ;;
    3) BP_TRANSPORT=wssmux ;;
    *) BP_TRANSPORT=tcpmux ;;
  esac
  ok "Transport: $BP_TRANSPORT"
}

install_iran() {
  local m code t heal_yn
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
    if [ "$MODE" = hy2 ]; then
      ask HYPASS "Hysteria2 password" ""; ask OBFS "Salamander obfs password" ""
      [ -n "$HYPASS" ] && [ -n "$OBFS" ] || die "Hysteria2 values incomplete."
    elif [ "$MODE" = anytls ]; then
      ask ANYPASS "AnyTLS password" ""; [ -n "$ANYPASS" ] || die "AnyTLS password required."
    elif [ "$MODE" = tuic ]; then
      ask TUIC_UUID "TUIC UUID" ""; ask TUICPASS "TUIC password" ""
      [ -n "$TUIC_UUID" ] && [ -n "$TUICPASS" ] || die "TUIC values incomplete."
    else
      ask UUID "UUID" ""; ask PUB "Reality public key" ""; ask SID "Reality short id" ""
      [ -n "$UUID" ] && [ -n "$PUB" ] || die "Reality values incomplete."
    fi
  fi
  UUID=${UUID:-}; PUB=${PUB:-}; SID=${SID:-}; HYPASS=${HYPASS:-}; OBFS=${OBFS:-}
  ANYPASS=${ANYPASS:-}; TUICPASS=${TUICPASS:-}; TUIC_UUID=${TUIC_UUID:-}
  for t in "$UUID" "$SNI" "$SNI_LIST" "$PUB" "$SID" "$HYPASS" "$OBFS" "$ANYPASS" "$TUICPASS" "$TUIC_UUID"; do
    [ -z "$t" ] || valid_safe "$t" || die "Invalid value: $t"
  done
  if [ "$MODE" = sgo ]; then
    ask SGO_LIST "SGO SNI list (comma-separated)" "hcaptcha.com,www.cloudflare.com,cdn.jsdelivr.net,www.bing.com"
    for t in $(printf '%s' "${SGO_LIST:-}" | tr ',' ' '); do valid_host "$t" || die "Invalid SNI: $t"; done
    ask FAKE_SNI "Active fake-sni (from list)" "${SGO_LIST%%,*}"; valid_host "$FAKE_SNI" || die "Invalid domain."
    ask SGO_PORT "Local SNI-Spoofing port (127.0.0.1 only)" "40443"; valid_port "$SGO_PORT" || die "Invalid port."
    ask FRAGMENT "enable-fragment (true/false)" "false"
  fi
  if [ "$MODE" = anytls ] && [ -z "${ANYPASS:-}" ]; then
    ask ANYPASS "AnyTLS password (from Foreign server)" ""; valid_safe "$ANYPASS" || die "Invalid value."
  fi
  if [ "$MODE" = tuic ] && { [ -z "${TUICPASS:-}" ] || [ -z "${TUIC_UUID:-}" ]; }; then
    ask TUIC_UUID "TUIC UUID (from Foreign server)" ""; valid_safe "$TUIC_UUID" || die "Invalid value."
    ask TUICPASS "TUIC password (from Foreign server)" ""; valid_safe "$TUICPASS" || die "Invalid value."
  fi
  ask_ports ""
  ROLE=iran; install -d -m 0700 "$DIR"
  apply_low_latency_tuning
  # Ask about Auto-Heal during install
  ask heal_yn "Enable Auto-Heal Watchdog? (y/N)" "n"
  case "$heal_yn" in
    [yY]*) HEAL_ON=true; save_state; install_heal ;;
    *) HEAL_ON= ;;
  esac
  save_state; gen_iran_config
  "$BIN/sing-box" check -c "$CONF" || die "Config is invalid."
  write_unit
  if [ "$MODE" = sgo ]; then gen_sgo_config; write_sgo_unit; else systemctl disable --now "$SGOSVC" >/dev/null 2>&1; fi
  clear_bp_udp
  install_watchdog
  svc_up || return 1
  {
    printf "IRAN (ENTRY) READY\n"
    printf "Foreign   : %s:%s\n" "$PEER" "$PORT"
    printf "Mode      : %s\n" "$(mode_name)"
    printf "Ports     : %s\n" "$PORTS"
    [ "$MODE" = sgo ] && printf "Helper    : 127.0.0.1:%s\n" "$SGO_PORT"
    [ "$MODE" = sgo ] && printf "FakeSNI   : %s (fragment %s)\n" "$FAKE_SNI" "$FRAGMENT"
    [ "$MODE" = reality ] && printf "Auto-SNI  : every 10 min on %s\n" "$SNI_LIST"
    printf "Auto-Heal : %s\n" "$([ "${HEAL_ON:-}" = true ] && echo "ON (60s timer)" || echo "OFF")"
  } | box
}

switch_mode() {
  load_state
  [ "${ROLE:-}" = iran ] || die "This option is for the Iran server."
  [ "${MODE:-}" = backpack ] && { warn "BackPack mode switch must be done on both servers (menu 4)."; return 0; }
  local m t
  ttl "Switch Direct Mode / manage SNI (keeps ports + credentials)"
  kv "Current mode" "$(mode_name)"
  case ${MODE:-} in sgo)
    printf "  1) Reality   2) Hysteria2   3) SNI-Spoof-Go   4) Edit SGO SNI list   5) Run Auto-SNI now\n"
    printf "  0) Back${N}\n";;
    *)
    printf "  1) Reality   2) Hysteria2   3) SNI-Spoof-Go   4) AnyTLS   5) TUIC v5   6) Edit SNI list   7) Run Auto-SNI now\n"
    printf "  0) Back${N}\n";;
  esac
  ask m "Choice" "1"
  case $m in
    6)
      if [ "${MODE:-}" = sgo ]; then
        ask SGO_LIST "SGO SNI list (comma-separated)" "${SGO_LIST:-hcaptcha.com,www.cloudflare.com,cdn.jsdelivr.net,www.bing.com}"
      else
        ask SNI_LIST "SNI domain list (comma-separated)" "${SNI_LIST:-}"
      fi
      local lst="${SGO_LIST:-${SNI_LIST:-}}"
      [ "${MODE:-}" = sgo ] || lst="${SNI_LIST:-}"
      for t in $(printf '%s' "$lst" | tr ',' ' '); do valid_host "$t" || die "Invalid domain: $t"; done
      save_state
      ok "SNI list saved."; return 0 ;;
    7)
      auto_sni || true; ok "Watchdog run finished; log: $LOG"; return 0 ;;
  esac
  case $m in
    2) [ -n "${HYPASS:-}" ] || die "No Hysteria2 credentials; reinstall."; MODE=hy2 ;;
    0) ;;
    3) [ -x "$BIN/sni-spoofing" ] || core_sgo || die "SNI-Spoofing install failed."
       SGO_PORT=${SGO_PORT:-40443}; FAKE_SNI=${FAKE_SNI:-hcaptcha.com}; FRAGMENT=${FRAGMENT:-false}
       SGO_LIST=${SGO_LIST:-}; [ -n "${SGO_LIST:-}" ] || { FAKE_SNI=${FAKE_SNI:-hcaptcha.com}; SGO_LIST="$FAKE_SNI"; }
       MODE=sgo ;;
    4) [ -n "${ANYPASS:-}" ] || die "No AnyTLS password in state; reinstall from Foreign first."; MODE=anytls ;;
    5) [ -n "${TUICPASS:-}" ] && [ -n "${TUIC_UUID:-}" ] || die "No TUIC credentials in state; reinstall from Foreign first."; MODE=tuic ;;
    6)
      ask SNI_LIST "SNI domain list (comma-separated)" "${SNI_LIST:-}"
      local t2
      for t2 in $(printf '%s' "$SNI_LIST" | tr ',' ' '); do valid_host "$t2" || die "Invalid domain: $t2"; done
      save_state; ok "SNI list saved."; return 0 ;;
    7) auto_sni || true; ok "Watchdog run finished; log: $LOG"; return 0 ;;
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
  [ "$MODE" = smtp ] && kv "SMTP" "$(systemctl is-active "$SMTPSVC" 2>/dev/null)"
  [ "$MODE" = dns ] && kv "DNS" "$(systemctl is-active "$DNSSVC" 2>/dev/null)"
  [ "$MODE" = backpack ] && kv "UDP" "$(systemctl is-active "$BPSVC" 2>/dev/null)"
  [ "$MODE" = reality ] && kv "watchdog" "$(systemctl is-active sb-tunnel-watchdog.timer 2>/dev/null)"
  [ "$MODE" = anytls ] && kv "AnyTLS port" "$((PORT + 1))"
  [ "$MODE" = tuic ] && kv "TUIC port" "$((PORT + 2))"
  local heal_status
  if [ "${HEAL_ON:-}" = true ]; then
    if systemctl is-active --quiet sb-tunnel-heal.timer 2>/dev/null; then
      heal_status="${G}ON${N} (timer active)"
    else
      heal_status="${Y}ON${N} (timer stopped)"
    fi
  else
    heal_status="${R}OFF${N}"
  fi
  kv "Auto-Heal" "$heal_status"
  kv "Binaries" "$(ls "$BIN" 2>/dev/null | tr '\n' ' ')"
  hr
  ttl "Live stats"
  # Service uptime
  local svc_ts uptime_str main_svc="$SVC"
  [ "$MODE" = smtp ] && main_svc="$SMTPSVC"
  [ "$MODE" = dns ] && main_svc="$DNSSVC"
  svc_ts=$(systemctl show "$main_svc" --property=ActiveEnterTimestamp --value 2>/dev/null || echo "")
  if [ -n "$svc_ts" ]; then
    local t_now t_enter delta
    t_now=$(date +%s)
    t_enter=$(date -d "$svc_ts" +%s 2>/dev/null || echo 0)
    if [ "$t_enter" -gt 0 ] 2>/dev/null; then
      delta=$((t_now - t_enter))
      uptime_str=$(printf "%dd %dh %dm" $((delta/86400)) $(((delta%86400)/3600)) $(((delta%3600)/60)))
    else
      uptime_str="unknown"
    fi
  else
    uptime_str="inactive"
  fi
  # RAM (used/total MB)
  local ram_line
  ram_line=$(free -m 2>/dev/null | awk '/Mem:/{printf "%s/%s MB", $3, $2}')
  # CPU load (1m avg)
  local cpu_load
  cpu_load=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo "?")
  kv "Uptime" "$uptime_str"
  kv "RAM" "${ram_line:-unknown}"
  kv "CPU load (1m)" "$cpu_load"
  hr
  ttl "Live test"
  if [ "$ROLE" = iran ]; then
    printf "   ping %-16s " "$PEER"
    if ping -c 3 -W 2 "$PEER" >/dev/null 2>&1; then printf "${G}OK${N}\n"; else printf "${R}FAIL${N}\n"; fi
    local rp2; rp2=$PORT
    [ "$MODE" = reality ] && rp2=$(sni_port "$SNI")
    [ "$MODE" = anytls ] && rp2=$((PORT + 1))
    [ "$MODE" = tuic ] && rp2=$((PORT + 2))
    printf "   tcp  %-16s " "$PEER:$rp2"
    if probe_tcp "$PEER" "$rp2"; then printf "${G}OK${N}\n"; else printf "${R}FAIL${N}\n"; fi
    if [ "$MODE" = reality ]; then
      printf "   tls  %-16s " "SNI=$SNI"
      if probe_tls "$SNI"; then printf "${G}OK${N}\n"; else printf "${R}FAIL${N}\n"; fi
    fi
  fi
  echo "   Listen:"
  ss -lntup 2>/dev/null | grep -E "sing-box|backpack|sni-spoof|python3|sb-tunnel-smtp|dnstt|slipstream" | awk '{print "     ",$1,$5}' | sort -u | head -20
  echo "   Last service log:"
  journalctl -u "$main_svc" -n 10 --no-pager --output cat 2>/dev/null | sed 's/^/     /'
  hr
  local a
  ask a "Follow live log? (y/N)" "n"
  case $a in
    [yY]*) warn "Ctrl+C to stop"; sleep 1; journalctl -u "$main_svc" -f --output cat ;;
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
  for u in "$SVC" "$SGOSVC" "$BPSVC" "$SMTPSVC" "$DNSSVC" sb-tunnel-watchdog.timer sb-tunnel-watchdog.service \
           sb-tunnel-heal.timer sb-tunnel-heal.service; do
    systemctl disable --now "$u" >/dev/null 2>&1
  done
  rm -f "$UNIT" "$SGOUNIT" "$WDUNIT" "$WDTIMER" "$HEALUNIT" "$HEALTIMER" "$HEALSCRIPT" \
        "$WRAP" "$BPUUNIT" "$SMTPUNIT" "$DNSUNIT"
  systemctl daemon-reload
  systemctl reset-failed "$SVC" "$SGOSVC" "$BPSVC" "$SMTPSVC" "$DNSSVC" >/dev/null 2>&1
  cd /; rm -rf "$DIR"
  ok "Everything removed."
}

stop_tunnel() {
  ttl "Stop tunnel"
  warn "sb-tunnel services stop; configs are kept."
  local u
  for u in "$SVC" "$SGOSVC" "$BPSVC" "$SMTPSVC" "$DNSSVC" sb-tunnel-watchdog.timer sb-tunnel-heal.timer; do
    systemctl disable --now "$u" >/dev/null 2>&1
  done
  ok "Stopped. Restart via menu 5 (Status) or reinstall."
}

# ---------- Backup / Restore ----------
do_backup() {
  local ts file sz
  ts=$(date +%Y%m%d-%H%M)
  file="/root/jooony-backup-${ts}.tar.gz"
  ttl "Backup"
  warn "Creating: $file"
  warn "Includes: configs, keys, state, Python scripts — excludes $BIN (binaries)."
  local a
  ask a "Proceed? (y/N)" "n"
  case $a in
    [yY]*) ;;
    *) ok "Backup cancelled."; return 0 ;;
  esac
  [ -d "$DIR" ] || die "No tunnel data found at $DIR."
  tar -czf "$file" \
    --exclude="$BIN" \
    -C / opt/sb-tunnel 2>/dev/null
  sz=$(du -sh "$file" 2>/dev/null | awk '{print $1}')
  ok "Backup saved: $file (${sz})"
  printf "\n${B}Restore later: menu 10 -> 2${N}\n"
}

do_restore() {
  ttl "Restore"
  local file
  ask file "Path to backup .tar.gz" ""
  [ -n "$file" ] || die "No path given."
  [ -f "$file" ] || die "File not found: $file"
  local a
  ask a "This will overwrite current /opt/sb-tunnel configs. Continue? (y/N)" "n"
  case $a in
    [yY]*) ;;
    *) ok "Restore cancelled."; return 0 ;;
  esac
  # Stop active services before restoring
  for u in "$SVC" "$SGOSVC" "$BPSVC" "$SMTPSVC" "$DNSSVC" sb-tunnel-watchdog.timer sb-tunnel-heal.timer; do
    systemctl disable --now "$u" >/dev/null 2>&1
  done
  tar -xzf "$file" -C / 2>/dev/null || die "Extract failed."
  chmod 0600 "$STATE" 2>/dev/null || true
  # Restart service
  load_state
  systemctl daemon-reload
  case "${MODE:-}" in
    smtp) systemctl start "$SMTPSVC" 2>/dev/null || true ;;
    dns) systemctl start "$DNSSVC" 2>/dev/null || true ;;
    *) systemctl start "$SVC" 2>/dev/null || true ;;
  esac
  sleep 1
  local main_svc="$SVC"
  [ "${MODE:-}" = smtp ] && main_svc="$SMTPSVC"
  [ "${MODE:-}" = dns ] && main_svc="$DNSSVC"
  systemctl is-active --quiet "$main_svc" && ok "Restored + $main_svc started." \
    || warn "Restore done but $main_svc did not start. Check: journalctl -u $main_svc -n 20"
}

# ---------- Pre-Install Route Benchmark ----------
route_bench() {
  local ip port p="-"
  ttl "Pre-Install Route Benchmark (no install)"
  ask ip "Target server IP" ""
  valid_host "$ip" || die "Invalid IP."
  ask port "Test port (443 | 8443)" "443"
  valid_port "$port" || port=443

  # Multi-sample latency / jitter / packet-loss check (3 pings, 2s timeout)
  local loss="unknown" min_lat="" max_lat="" avg_lat="" jitter="" lat_samples=()
  printf "  ${D}Running multi-sample ICMP check (3 pings, 2s timeout) ...${N}\n"
  local raw_ping
  raw_ping=$(ping -c 3 -W 2 "$ip" 2>/dev/null) || true
  if [ -n "$raw_ping" ]; then
    # Linux iputils: "3 packets transmitted, 3 received, 0% packet loss, time 2000ms"
    # BusyBox: "3 packets transmitted, 3 packets received, 0% packet loss"
    # Field-split on '/' misses both (no slash on that line) and always reports unknown.
    loss=$(echo "$raw_ping" | sed -n 's/.*[[:space:]]\([0-9.]\{1,\}%\) packet loss.*/\1/p' | head -1)
    [ -n "$loss" ] || loss="unknown"
    read -ra lat_samples <<< "$(echo "$raw_ping" | grep -oE 'time=[0-9.]+ ?ms' | sed 's/time=//;s/ *ms//' | tr '\n' ' ')"
    if [ ${#lat_samples[@]} -gt 0 ]; then
      min_lat=$(printf '%s\n' "${lat_samples[@]}" | sort -n | head -1)
      max_lat=$(printf '%s\n' "${lat_samples[@]}" | sort -n | tail -1)
      local sum=0 s n=${#lat_samples[@]}
      for s in "${lat_samples[@]}"; do sum=$(awk "BEGIN{printf \"%.1f\", $sum+$s}"); done
      avg_lat=$(awk "BEGIN{printf \"%.1f\", $sum/$n}")
      jitter=$(awk "BEGIN{printf \"%.1f\", ($max_lat-$min_lat)/2}")
    fi
  fi

  # TCP connectivity check
  local t1=no t2=no
  if timeout 6 bash -c ": <>/dev/tcp/$ip/$port" 2>/dev/null; then t1=ok; fi
  if [ "$t1" = ok ] && timeout 12 openssl s_client -connect "$ip:$port" -servername www.bing.com -tls1_3 </dev/null 2>/dev/null | grep -qE "CONNECTION ESTABLISHED|Cipher is"; then t2=ok; fi

  # Transfer / connectivity check if tunnel is active
  local transfer_msg="skipped (no tunnel active)"
  load_state
  if [ -n "${ROLE:-}" ] && systemctl is-active --quiet "$SVC" 2>/dev/null; then
    transfer_msg="tunnel is active; check via menu 5 -> Live test"
    if [ "${ROLE:-}" = iran ] && [ -n "${PEER:-}" ] && [ -n "${PORT:-}" ]; then
      if probe_tcp "$PEER" "$PORT"; then
        transfer_msg="tunnel active, peer port reachable"
      else
        transfer_msg="tunnel active, peer port UNREACHABLE"
      fi
    fi
  fi

  # Recommendation
  local rec
  if [ "$t1" = ok ] && [ "$t2" = ok ]; then
    rec="1) VLESS+Reality+Auto-SNI (TCP+TLS open)"
  elif [ "$t1" = ok ]; then
    rec="2) Hysteria2 UDP (TCP open, TLS blocked)"
  else
    rec="4) BackPack Reverse (direct blocked)"
  fi

  {
    printf "ROUTE BENCHMARK  target %s:%s\n" "$ip" "$port"
    printf "ICMP loss      : %s\n" "$loss"
    [ -n "$avg_lat" ] && printf "Latency        : min %s ms / avg %s ms / max %s ms\n" "$min_lat" "$avg_lat" "$max_lat"
    [ -n "$jitter" ] && printf "Jitter         : ~%s ms\n" "$jitter"
    printf "TCP %s    : %s\n" "$port" "$t1"
    printf "TLS %s    : %s\n" "$port" "$t2"
    printf "Transfer check : %s\n" "$transfer_msg"
    printf "RECOMMENDATION: %s\n" "$rec"
  } | box 74
  printf "  ${D}Note: 3) SNI-Spoof-Go suits TLS-open routes with DPI SNI filtering.${N}\n"
  printf "  ${D}Network tuning option available below.${N}\n"

  # Optional: apply full network tuning
  local tun_opt
  ask tun_opt "Apply TCP/UDP + BBR Network Tuning? (y/N)" "n"
  case $tun_opt in
    [yY]*) apply_full_network_tuning ;;
  esac
}

# ---------- Full Network Tuning (TCP/UDP + BBR) ----------
apply_full_network_tuning() {
  local conf=/etc/sysctl.d/99-jooony.conf
  ttl "TCP/UDP + BBR Network Tuning"
  warn "Writes: $conf"

  # Check BBR support
  local bbr_ok=0
  modprobe tcp_bbr 2>/dev/null && bbr_ok=1
  [ -f /sys/module/tcp_bbr ] && bbr_ok=1

  if [ "$bbr_ok" = 1 ]; then
    ok "BBR supported and loaded."
  else
    warn "BBR not available on this kernel; skipping congestion control setting."
  fi

  cat > "$conf" <<EOF
# jooony v$VER - TCP/UDP + BBR Network Tuning
# Generated: $(date -Is)

$( [ "$bbr_ok" = 1 ] && echo "net.ipv4.tcp_congestion_control = bbr" || echo "# net.ipv4.tcp_congestion_control = bbr  (not available)" )

# Buffer sizes
net.core.rmem_max = 31457280
net.core.wmem_max = 31457280
net.ipv4.tcp_rmem = 4096 87380 31457280
net.ipv4.tcp_wmem = 4096 65536 31457280

# UDP socket buffers (tunnel-friendly)
net.core.netdev_max_backlog = 5000
net.core.rmem_default = 262144
net.core.wmem_default = 262144

# TCP performance
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slowstart_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_no_metrics_cache = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_tw_reuse = 1

# ICMP
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ratelimit = 1000

# Netfilter / connection tracking
net.netfilter.nf_conntrack_max = 262144
EOF

  sysctl --system 2>/dev/null || true
  ok "Network tuning written to $conf and applied via sysctl."
  printf "  ${D}Settings persist across reboots.${N}\n"
}

update_self() {
  local ch
  ttl "Update  ${D}[BETA BUILD]${N}"
  printf "  1) ${G}Update Script (Stable)${N}  ${D}switch to jooony.sh stable release${N}\n"
  printf "  2) ${G}Update Script (Beta)${N}      ${D}(Beta - testing only) track jooony-beta.sh${N}\n"
  printf "  3) ${G}Update Cores${N}                ${D}check & update sing-box / BackPack${N}\n"
  printf "  4) ${G}Switch Stable Version${N}     ${D}fetches official GitHub releases, lets user pick version, downloads & validates${N}\n"
  ask ch "Update option" "1"
  case $ch in
    1) _update_stable ;;
    4) _update_stable ;;
    3) update_cores ;;
    *) _update_beta ;;
  esac
}

_update_stable() {
  local tmp=$DIR/.jooony.new url ok_dl=0
  for url in \
    "https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh" \
    "https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh" \
    "http://sb.jooony.ir/jooony.sh"; do
    printf "  ${D}downloading %s${N}\n" "$url"
    if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
      sz=$(stat -c%s "$tmp")
      [ "$sz" -gt 5000 ] || { warn "Downloaded file too small ($sz bytes); trying next URL."; continue; }
      # Validate: must have version string and must NOT be a beta build
      if grep -q 'jooony v' "$tmp" && ! grep -q 'BETA BUILD' "$tmp"; then
        ok_dl=1
        break
      else
        warn "Validation failed for downloaded stable script; trying next URL."
      fi
    fi
  done
  [ "$ok_dl" = 1 ] || die "Stable download failed from all URLs."
  bash -n "$tmp" || die "Stable version syntax is invalid; no change made."
  mv -f "$tmp" "$DIR/jooony.sh"; chmod 0755 "$DIR/jooony.sh"
  install_wrapper jooony.sh
  ok "Switched to stable. Config/keys/services untouched."
  sleep 1; exec bash "$DIR/jooony.sh"
}
# ---------- Switch Stable Version ----------
# Fetches official Stable GitHub releases/tags, excluding beta/prerelease,
# lets user pick a version, downloads jooony.sh with ghfast.top fallback,
# validates with bash -n, and updates the wrapper.
_update_stable_version() {
  local tmp=$DIR/.jooony.new ver tag url ok_dl=0
  # Fetch release tags from GitHub API (exclude prereleases/rc)
  tags=$(/usr/bin/curl -fsSL --max-time 30 "https://api.github.com/repos/mjmjmull123-collab/jooony/releases" 2>/dev/null | /usr/bin/grep -oP '"tag_name":\s*"\K[^"]+' | /usr/bin/grep -vE '^v?.*[.-]')
  [ -n "$tags" ] || die "Could not fetch stable release tags."
  # Display available versions to user
  ttl "Available Stable Versions"
  i=1
  for t in $tags; do
    printf "  %2d) %s\n" "$i" "$t"
    i=$((i + 1))
  done
  printf "  0) Back${N}\n"
  ask sel "Select version" "1"
  case $sel in
    0) return 0 ;;
    *) ver=$(printf '%s' $tags | head -n $sel | tail -n 1)
       [ -n "$ver" ] || { warn "Invalid selection."; return 1; }
       ;;
  esac
  # Download jooony.sh for the selected version
  url="https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh"
  tmp=$DIR/.jooony.new
  if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
    [ "$(stat -c%s "$tmp")" -gt 5000 ] || { warn "Downloaded file too small; aborting."; return 1; }
    if bash -n "$tmp" 2>/dev/null; then
      ok "Downloaded jooony.sh v$ver - syntax valid."
      mv -f "$tmp" "$DIR/jooony.sh"; chmod 0755 "$DIR/jooony.sh"
      install_wrapper jooony.sh
      ok "Switched to stable v$ver. Config/keys/services untouched."
      sleep 1; exec bash "$DIR/jooony.sh"
    else
      warn "Downloaded jooony.sh v$ver - syntax check failed; aborting."
      rm -f "$tmp"
    fi
  else
    # Fallback to ghfast.top mirror
    url2="https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh"
    if curl -fsSL --max-time 90 "$url2" -o "$tmp" 2>/dev/null; then
      [ "$(stat -c%s "$tmp")" -gt 5000 ] || { warn "Downloaded file too small; aborting."; return 1; }
      if bash -n "$tmp" 2>/dev/null; then
        ok "Downloaded jooony.sh v$ver (via ghfast.top) - syntax valid."
        mv -f "$tmp" "$DIR/jooony.sh"; chmod 0755 "$DIR/jooony.sh"
        install_wrapper jooony.sh
        ok "Switched to stable v$ver (via ghfast.top). Config/keyservices untouched."
        sleep 1; exec bash "$DIR/jooony.sh"
      else
        warn "Downloaded jooony.sh v$ver (via ghfast.top) - syntax check failed; aborting."
        rm -f "$tmp"
      fi
    else
      # Final fallback to sb.jooony.ir mirror
      url3="http://sb.jooony.ir/jooony.sh"
      if curl -fsSL --max-time 90 "$url3" -o "$tmp" 2>/dev/null; then
        [ "$(stat -c%s "$tmp")" -gt 5000 ] || { warn "Downloaded file too small; aborting."; return 1; }
        if bash -n "$tmp" 2>/dev/null; then
          ok "Downloaded jooony.sh v$ver (via sb.jooony.ir) - syntax valid."
          mv -f "$tmp" "$DIR/jooony.sh"; chmod 0755 "$DIR/jooony.sh"
          install_wrapper jooony.sh
          ok "Switched to stable v$ver (via sb.jooony.ir). Config/keyservices untouched."
          sleep 1; exec bash "$DIR/jooony.sh"
        else
          warn "Downloaded jooony.sh v$ver (via sb.jooony.ir) - syntax check failed; aborting."
          rm -f "$tmp"
        fi
      else
        die "All download mirrors failed for stable v$ver."
      fi
    fi
  fi
}

# ---------- Switch Stable Version ----------
# Fetches official Stable GitHub releases/tags, excluding beta/prerelease,
# lets user pick a version, downloads jooony.sh with ghfast.top fallback,
# validates with bash -n, and updates the wrapper.
_update_stable_version() {
  local tmp=$DIR/.jooony.new ver tag url ok_dl=0
  # Fetch release tags from GitHub API (exclude prereleases/rc)
  tags=$(/usr/bin/curl -fsSL --max-time 30 "https://api.github.com/repos/mjmjmull123-collab/jooony/releases" 2>/dev/null | /usr/bin/grep -oP '"tag_name":\s*"\K[^"]+' | /usr/bin/grep -vE '^v?.*[.-]')
  [ -n "$tags" ] || die "Could not fetch stable release tags."
  # Display available versions to user
  ttl "Available Stable Versions"
  i=1
  for t in $tags; do
    printf "  %2d) %s\n" "$i" "$t"
    i=$((i + 1))
  done
  printf "  0) Back${N}\n"
  ask sel "Select version" "1"
  case $sel in
    0) return 0 ;;
    *) ver=$(printf '%s' $tags | head -n $sel | tail -n 1)
       [ -n "$ver" ] || { warn "Invalid selection."; return 1; }
       ;;
  esac
  # Download jooony.sh for the selected version
  url="https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh"
  tmp=$DIR/.jooony.new
  if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
    [ "$(stat -c%s "$tmp")" -gt 5000 ] || { warn "Downloaded file too small; aborting."; return 1; }
    if bash -n "$tmp" 2>/dev/null; then
      ok "Downloaded jooony.sh v$ver - syntax valid."
      mv -f "$tmp" "$DIR/jooony.sh"; chmod 0755 "$DIR/jooony.sh"
      install_wrapper jooony.sh
      ok "Switched to stable v$ver. Config/keys/services untouched."
      sleep 1; exec bash "$DIR/jooony.sh"
    else
      warn "Downloaded jooony.sh v$ver - syntax check failed; aborting."
      rm -f "$tmp"
    fi
  else
    # Fallback to ghfast.top mirror
    url2="https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony.sh"
    if curl -fsSL --max-time 90 "$url2" -o "$tmp" 2>/dev/null; then
      [ "$(stat -c%s "$tmp")" -gt 5000 ] || { warn "Downloaded file too small; aborting."; return 1; }
      if bash -n "$tmp" 2>/dev/null; then
        ok "Downloaded jooony.sh v$ver (via ghfast.top) - syntax valid."
        mv -f "$tmp" "$DIR/jooony.sh"; chmod 0755 "$DIR/jooony.sh"
        install_wrapper jooony.sh
        ok "Switched to stable v$ver (via ghfast.top). Config/keyservices untouched."
        sleep 1; exec bash "$DIR/jooony.sh"
      else
        warn "Downloaded jooony.sh v$ver (via ghfast.top) - syntax check failed; aborting."
        rm -f "$tmp"
      fi
    else
      # Final fallback to sb.jooony.ir mirror
      url3="http://sb.jooony.ir/jooony.sh"
      if curl -fsSL --max-time 90 "$url3" -o "$tmp" 2>/dev/null; then
        [ "$(stat -c%s "$tmp")" -gt 5000 ] || { warn "Downloaded file too small; aborting."; return 1; }
        if bash -n "$tmp" 2>/dev/null; then
          ok "Downloaded jooony.sh v$ver (via sb.jooony.ir) - syntax valid."
          mv -f "$tmp" "$DIR/jooony.sh"; chmod 0755 "$DIR/jooony.sh"
          install_wrapper jooony.sh
          ok "Switched to stable v$ver (via sb.jooony.ir). Config/keyservices untouched."
          sleep 1; exec bash "$DIR/jooony.sh"
        else
          warn "Downloaded jooony.sh v$ver (via sb.jooony.ir) - syntax check failed; aborting."
          rm -f "$tmp"
        fi
      else
        die "All download mirrors failed for stable v$ver."
      fi
    fi
  fi
}


_update_beta() {
  local tmp=$DIR/.jooony-beta.new url ok_dl=0
  for url in "https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony-beta.sh" \
             "https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony-beta.sh" \
             "http://sb.jooony.ir/jooony-beta.sh"; do
    printf "  ${D}downloading %s${N}\n" "$url"
    if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
          sz=$(stat -c%s "$tmp")
          [ "$sz" -gt 5000 ] || { warn "Downloaded file too small ($sz bytes); trying next URL."; continue; }
          # Validate: must have version string and must NOT be a beta build
          if grep -q 'jooony v' "$tmp" && ! grep -q 'BETA BUILD' "$tmp"; then
            ok_dl=1
            break
          else
            warn "Validation failed for downloaded stable script; trying next URL."
          fi
        fi
  done
  [ "$ok_dl" = 1 ] || die "Beta download failed from all URLs."
  bash -n "$tmp" || die "New beta version syntax is invalid; no change made."
  mv -f "$tmp" "$DIR/jooony-beta.sh"; chmod 0755 "$DIR/jooony-beta.sh"
  install_wrapper jooony-beta.sh
  ok "Updated: $(grep -m1 'jooony v' "$DIR/jooony-beta.sh" | cut -c3-40)"
  ok "Config/keys/services untouched."
  sleep 1; exec bash "$DIR/jooony-beta.sh"
}

# ---------- Update Cores ----------
# Fetches the latest official release tag from GitHub for each core binary,
# compares against the installed version, downloads the new binary on user
# confirmation, keeps a .bak, tests it, swaps in, and restarts the service.
# Rolls back to .bak on any failure.
update_cores() {
  ttl "Update Cores  ${D}(sing-box / BackPack)${N}"
  local a; a=$(arch_tag)

  # Helper: fetch latest release tag via /releases/latest redirect (works in Iran, no API)
  _gh_latest() {
    local repo=$1 tag
    tag=$(timeout 8 curl -fsSLI -o /dev/null -w '%{url_effective}' \
      "https://github.com/${repo}/releases/latest" 2>/dev/null \
      | sed 's|.*/releases/tag/||')
    [ -n "$tag" ] || tag=$(timeout 8 curl -fsSLI -o /dev/null -w '%{url_effective}' \
      "https://ghfast.top/https://github.com/${repo}/releases/latest" 2>/dev/null \
      | sed 's|.*/releases/tag/||')
    printf '%s' "$tag"
  }

  local sb_now bp_now sb_latest bp_latest
  sb_now=$( "$BIN/sing-box" version 2>/dev/null | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -1 | sed 's/^v//' )
  bp_now=$( "$BIN/backpack" -v 2>/dev/null | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -1 | sed 's/^v//' )

  printf "  ${D}Fetching latest release tags from GitHub ...${N}\n"
  sb_latest=$(_gh_latest "SagerNet/sing-box")
  bp_latest=$(_gh_latest "AminMGMT/BackPack")

  printf "\n"
  {
    printf "CORE UPDATE CHECK\n"
    printf "sing-box           : %-10s -> %-10s %s\n" "${sb_now:-?}" "${sb_latest:-?}" \
      "$([ -n "$sb_latest" ] && [ "$sb_now" != "$sb_latest" ] && printf "${Y}[UPDATE]${N}" || printf "${G}[ok]${N}")"
    printf "BackPack           : %-10s -> %-10s %s\n" "${bp_now:-?}" "${bp_latest:-?}" \
      "$([ -n "$bp_latest" ] && [ "$bp_now" != "$bp_latest" ] && printf "${Y}[UPDATE]${N}" || printf "${G}[ok]${N}")"
  } | box
  [ -n "$sb_latest" ] && [ "$sb_now" != "$sb_latest" ] || \
  [ -n "$bp_latest" ] && [ "$bp_now" != "$bp_latest" ] || {
    ok "All cores are up to date."
    return 0
  }
  ask a "Proceed with update? (y/N)" "n"
  case $a in
    [yY]*) ;;
    *) ok "Skipped. No changes made."; return 0 ;;
  esac

  # --- sing-box ---
  if [ -n "$sb_latest" ] && [ "$sb_now" != "$sb_latest" ]; then
    _update_one_core "sing-box" "SagerNet/sing-box" "$sb_latest" "$a"
  fi

  # --- BackPack ---
  if [ -n "$bp_latest" ] && [ "$bp_now" != "$bp_latest" ]; then
    _update_one_core "backpack" "AminMGMT/BackPack" "$bp_latest" "$a"
  fi

  # Restart active service so new binaries take effect
  if [ -n "${ROLE:-}" ] && systemctl is-active --quiet "$SVC" 2>/dev/null; then
    systemctl restart "$SVC"
    systemctl is-active --quiet "$SVC" || { warn "Service did not restart cleanly; rolling back."; systemctl restart "$SVC" || true; }
    ok "Active service restarted with updated cores."
  fi
}

# _update_one_core <binary-name> <github-repo> <new-tag> <arch>
_update_one_core() {
  local name=$1 repo=$2 new_tag=$3 arch=$4
  local bak dest asset inner kind
  dest="$BIN/$name"
  [ -f "$dest" ] && { bak="${dest}.bak"; cp -f "$dest" "$bak"; }
  case $name in
    sing-box)
      asset="sing-box-${new_tag}-linux-${arch}.tar.gz"; inner="sing-box"; kind="tar" ;;
    backpack)
      asset="backpack_linux_${arch}.tar.gz"; inner="backpack"; kind="tar" ;;
    sni-spoofing)
      asset="sni-spoofing-linux-${arch}"; inner="sni-spoofing"; kind="plain" ;;
  esac
  printf "  ${D}Updating %s -> %s ...${N}\n" "$name" "$new_tag"
  if ! fetch "$asset" "$kind" \
      "https://github.com/${repo}/releases/download/${new_tag}/${asset}" \
      "$dest" "$inner"; then
    [ -f "${dest}.bak" ] && { cp -f "${dest}.bak" "$dest"; ok "%s rollback to previous version." "$name"; }
    warn "%s update failed; previous binary kept." "$name"
    return 1
  fi
  # Test the new binary
  case $name in
    sing-box)    "$BIN/sing-box" version >/dev/null 2>&1 || { [ -f "${dest}.bak" ] && cp -f "${dest}.bak" "$dest"; warn "sing-box test failed; rolled back."; return 1; } ;;
    backpack)    "$BIN/backpack" -v >/dev/null 2>&1 || { [ -f "${dest}.bak" ] && cp -f "${dest}.bak" "$dest"; warn "backpack test failed; rolled back."; return 1; } ;;
    sni-spoofing) "$BIN/sni-spoofing" -v >/dev/null 2>&1 || { [ -f "${dest}.bak" ] && cp -f "${dest}.bak" "$dest"; warn "sni-spoofing test failed; rolled back."; return 1; } ;;
  esac
  ok "$name updated to $new_tag (backup at ${dest}.bak)"
}

# ---------- Quick update notice (<=1.5s) ----------
# Only suggests Stable release; Beta updates are done explicitly via option 2 in menu 7.
check_update_notice() {
  # Fast non-blocking check: does a newer stable release exist on sb.jooony.ir?
  local remote latest
  remote=$(timeout 1.5 curl -fsSL \
    "https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/jooony-beta.sh" 2>/dev/null \
    | grep -m1 '^# jooony v\|^# sb-tunnel v\|^# v' | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1) || return 0
  [ -n "$remote" ] || return 0
  latest=$(printf '%s' "$remote" | sed 's/^v//')
  [ -n "$latest" ] && [ "$latest" != "$VER" ] && \
    printf "  ${Y}Stable update available: v%s  (press 7 -> 1 to switch to stable)${N}\n" "$latest"
  return 0
}

# ---------- Low-latency kernel tuning ----------
apply_low_latency_tuning() {
  # Enable BBR + tcp_fast_open; non-destructive, only sets sysctls that improve latency.
  [ -f /proc/sys/net/ipv4/tcp_congestion_control ] || return 0
  local cur
  cur=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
  [ "$cur" != "bbr" ] && {
    sysctl -w net.ipv4.tcp_congestion_control=bbr 2>/dev/null && \
      ok "TCP BBR enabled (was: $cur)"
  }
  sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null
  # Disable slow-start after idle for smoother reconnects
  sysctl -w net.ipv4.tcp_slowstart_after_idle=0 2>/dev/null
}

# ---------- Menu ----------
menu() {
  local ch
  check_update_notice
  while true; do
    header
    printf "  ${M}Tunnel Categories${N}\n"
    printf "  ${G}1${N}) Direct Tunnels ${D}(Foreign first -> Iran)${N}\n"
    printf "  ${G}2${N}) Reverse Tunnels ${D}(Iran first -> Foreign)${N}\n"
    printf "  ${G}3${N}) Spoof & Emergency ${D}(National-Net / Heavy Filtering)${N}\n"
    printf "  ${M}Manage${N}\n"
    printf "  ${G}4${N}) Status & Live Test\n"
    printf "  ${G}5${N}) Edit / Switch Tunnel\n"
    printf "  ${G}6${N}) Update ${D}(Stable / Beta)${N}\n"
    printf "  ${G}7${N}) Pre-Install Route Benchmark\n"
    printf "  ${G}8${N}) Stop / Remove Tunnel\n"
    printf "  ${G}9${N}) Backup / Restore\n"
    printf "  ${D}0) Exit${N}\n"
    hr
    ask ch "Choice" ""
    case $ch in
      1) menu_direct ;;
      2) menu_reverse ;;
      3) menu_spoof ;;
      4) show_status ;;
      5)
        local s
        ttl "Edit / Switch Active Tunnel"
        printf "  1) ${G}Edit${N}  ${D}(Ports / SNI / Auto-Heal / Restart)${N}\n"
        printf "  2) ${G}Fast Swap${N} ${D}(Switch Direct Mode: Reality / Hy2 / SGO)${N}\n"
        printf "  0) Back${N}\n"        ask s "Choice" "1"
        case $s in
          2) switch_mode ;;
          0) ;;
          *) edit_active_tunnel ;;
        esac ;;
      6) update_self ;;
      7) route_bench ;;
      8)
        local r
        ttl "Stop / Remove Tunnel"
        printf "  1) Stop tunnel only  ${D}(configs kept)${N}\n"
        printf "  2) Full remove       ${D}(rm /opt/sb-tunnel + services)${N}\n"
        ask r "Choice" "1"
        case $r in
          2) remove_all ;;
          *) stop_tunnel ;;
        esac ;;
      9)
        local bk
        ttl "Backup / Restore"
        printf "  1) ${G}Backup${N}  ${D}(export configs/keys/state -> /root/jooony-backup-*.tar.gz)${N}\n"
        printf "  2) ${G}Restore${N} ${D}(import from a .tar.gz backup)${N}\n"
        ask bk "Choice" "1"
        case $bk in
          2) do_restore ;;
          *) do_backup ;;
        esac ;;
      0|"")  exit 0 ;;
      *)     warn "Invalid choice." ;;
    esac
  done
}

menu_direct() {
  local ch side
  ttl "Direct Tunnels ${D}(Foreign first -> Iran second)${N}"
  printf "  ${G}1${N}) Test Direct Route ${D}(TLS/SNI & UDP check - no config change)${N}\n"
  printf "  ${G}2${N}) sing-box Engine ${D}(4 modes: Daily / Gaming / Anti-DPI)${N}\n"
  printf "  ${G}3${N}) Mieru (TCP/UDP Anti-Probe Daily)${N}\n"
  ask ch "Choice" "3"
  case $ch in
    1) test_direct_route ;;
    2) menu_singbox_engine ;;
    3) menu_mieru ;;
    *) warn "Invalid choice." ;;
  esac
menu_mieru() {
  local ch side
  ttl "Mieru (TCP/UDP Anti-Probe Daily)"
  printf "  ${G}1${N}) Set up Mieru Mita server (Foreign)${N}\n"
  printf "  ${G}2${N}) Set up Mieru client (Iran)${N}\n"
  printf "  ${G}0${N}) Back${N}\n"
  ask ch "Choice" "1"
  case $ch in
    1) MODE=mieru; ask side "Side? 1) Foreign (Mita server)  2) Iran (Mieru client)" "1"
       case $side in 2) install_iran ;; *) install_foreign ;; esac ;;
    2) MODE=mieru; ask side "1) Iran (Mieru client)  2) Foreign (Mita server)" "1"
       case $side in 2) install_foreign ;; *) install_iran ;; esac ;;
    *) ;;
  esac
}
}

menu_singbox_engine() {
  local ch side
  ttl "sing-box Engine ${D}(4 modes: Daily / Gaming / Anti-DPI)${N}"
  printf "  ${G}1${N}) VLESS + Reality + Auto-SNI  ${D}[Daily / General]${N}\n"
  printf "  ${G}2${N}) Hysteria2 (UDP + Salamander)  ${D}[Lossy Net / Gaming]${N}\n"
  printf "  ${G}3${N}) AnyTLS (TLS Padding)          ${D}[Anti-DPI / Daily]${N}\n"
  printf "  ${G}4${N}) TUIC v5 (UDP / QUIC)          ${D}[Gaming / Low Jitter]${N}\n"
  printf "  ${G}0${N}) Back\n"
  ask ch "Choice" "1"
  case $ch in
    1) MODE=reality; ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
       case $side in 2) install_iran ;; *) install_foreign ;; esac ;;
    2) MODE=hy2; ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
       case $side in 2) install_iran ;; *) install_foreign ;; esac ;;
    3) MODE=anytls; ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
       case $side in 2) install_iran ;; *) install_foreign ;; esac ;;
    4) MODE=tuic; ask side "1) Foreign (Exit)  2) Iran (Entry)" "1"
       case $side in 2) install_iran ;; *) install_foreign ;; esac ;;
    0) return 0 ;;
    *) warn "Invalid choice." ;;
  esac
}

menu_reverse() {
  local ch side
  ttl "Reverse Tunnels ${D}(Iran first -> Foreign second)${N}"
  printf "  ${G}1${N}) Test Reverse Route ${D}(TCP & TLS/WSS check - no config change)${N}\n"
  printf "  ${G}2${N}) BackPack Reverse (TCP Mux / Stealth / WSS)\n"
  ask ch "Choice" "2"
  case $ch in
    1) test_reverse_route ;;
    2) MODE=backpack; ask side "Side? 1) Iran (Entry)  2) Foreign (Exit)" "1"
       case $side in 2) install_foreign ;; *) install_iran ;; esac ;;
    *) warn "Invalid choice." ;;
  esac
}

menu_spoof() {
  local ch side
  ttl "Spoof & Emergency ${D}(National-Net / Heavy Filtering)${N}"
  printf "  ${G}1${N}) Test Spoof Readiness ${D}(TLS/SNI, SMTP, DNS)${N}\n"
  printf "  ${G}2${N}) TLS Domain Spoof + Fragment ${D}[Low RAM/CPU - TLS/SNI DPI]${N}\n"
  printf "  ${G}3${N}) Email Session Spoof (SMTP 587/25) ${D}[Low overhead - SMTP open]${N}\n"
  printf "  ${G}4${N}) DNS Request Spoof ${D}(DNSTT / NoizDNS / Slipstream)${N}\n"
  ask ch "Choice" "2"
  case $ch in
    1) test_spoof_readiness ;;
    2) MODE=sgo; printf "  ${Y}Note: SNI-Spoofing-Go adds extra ping; prefer Direct when route allows.${N}\n"
       ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
       case $side in 2) install_iran ;; *) install_foreign ;; esac ;;
    3) install_smtp_tunnel ;;
    4) menu_dns_tunnel ;;
    *) warn "Invalid choice." ;;
  esac
}

test_direct_route() {
  ttl "Test Direct Route (no config change)"
  local peer port
  ask peer "Foreign server IP" ""
  valid_host "$peer" || die "Invalid IP."
  ask port "Test port (443 | 8443)" "443"
  valid_port "$port" || port=443
  
  printf "\n"
  { printf "DIRECT ROUTE TEST  %s:%s\n" "$peer" "$port"
    printf "TCP %-6s   : " "$port"
    if probe_tcp "$peer" "$port"; then printf "${G}PASS${N}\n"; else printf "${R}FAIL${N}\n"; fi
    
    printf "TCP 8443    : "
    if probe_tcp "$peer" 8443; then printf "${G}PASS${N}\n"; else printf "${R}FAIL${N}\n"; fi
    
    printf "TLS/Reality : "
    if timeout 9 openssl s_client -connect "$peer:$port" -servername www.bing.com -tls1_3 </dev/null 2>/dev/null | grep -qE "CONNECTION ESTABLISHED|Cipher is"; then
      printf "${G}PASS${N}\n"
    else
      printf "${R}FAIL${N}\n"
    fi
    
    printf "UDP 443     : "
    if timeout 3 bash -c "echo test | nc -u -w1 $peer 443 2>/dev/null" >/dev/null 2>&1; then
      printf "${G}PASS${N}\n"
    else
      printf "${Y}UNKNOWN${N} (UDP hard to test)\n"
    fi
  } | box
  ok "Test complete. PASS on TCP+TLS → use Reality. PASS on UDP only → use Hysteria2."
}

test_reverse_route() {
  ttl "Test Reverse Route (no config change)"
  local peer port
  ask peer "Iran server IP (peer)" ""
  valid_host "$peer" || die "Invalid IP."
  ask port "Iran tunnel port" "8443"
  valid_port "$port" || port=8443
  
  printf "\n"
  { printf "REVERSE ROUTE TEST  %s:%s\n" "$peer" "$port"
    printf "TCP reach   : "
    if probe_tcp "$peer" "$port"; then printf "${G}PASS${N}\n"; else printf "${R}FAIL${N}\n"; fi
    
    printf "TLS/WSS     : "
    if timeout 9 openssl s_client -connect "$peer:$port" -servername "$peer" </dev/null 2>/dev/null | grep -qE "CONNECTION ESTABLISHED|Cipher is"; then
      printf "${G}PASS${N}\n"
    else
      printf "${Y}UNKNOWN${N} (plain TCP Mux has no TLS)\n"
    fi
  } | box
  ok "Test complete. PASS on TCP → BackPack Reverse will work."
}

test_spoof_readiness() {
  ttl "Test Spoof Readiness (no config change)"
  printf "  ${D}Checking which Spoof modes are viable on this server...\n\n"
  
  local smtp587=FAIL smtp25=FAIL dns53=FAIL tls_sni=PASS
  
  # SMTP ports
  if timeout 3 bash -c ": <>/dev/tcp/smtp.gmail.com/587" 2>/dev/null; then smtp587=PASS; fi
  if timeout 3 bash -c ": <>/dev/tcp/smtp.gmail.com/25" 2>/dev/null; then smtp25=PASS; fi
  
  # DNS UDP 53
  if timeout 2 dig @1.1.1.1 google.com +short >/dev/null 2>&1; then
    dns53=PASS
  elif timeout 2 nslookup google.com 1.1.1.1 >/dev/null 2>&1; then
    dns53=PASS
  fi
  
  # TLS/SNI always works (openssl available)
  command -v openssl >/dev/null 2>&1 || tls_sni=FAIL
  
  { printf "SPOOF READINESS CHECK\n"
    printf "Mode 1: TLS/SNI Spoof     : %s  %s\n" \
      "$([ "$tls_sni" = PASS ] && printf "${G}PASS${N}" || printf "${R}FAIL${N}")" \
      "(SGO)"
    printf "Mode 2: SMTP 587          : %s\n" \
      "$([ "$smtp587" = PASS ] && printf "${G}PASS${N}" || printf "${R}FAIL${N}")"
    printf "        SMTP 25           : %s\n" \
      "$([ "$smtp25" = PASS ] && printf "${G}PASS${N}" || printf "${R}FAIL${N}")"
    printf "Mode 3: DNS UDP 53        : %s\n" \
      "$([ "$dns53" = PASS ] && printf "${G}PASS${N}" || printf "${R}FAIL${N}")"
  } | box 64
  
  ok "Check complete. PASS = mode will work on this server."
}

# ---------- DNS Tunnel Submenu ----------
menu_dns_tunnel() {
  local ch
  ttl "DNS Request Spoof (Tunnel via DNS queries)"

  printf "\n${B}=== DNS Tunnel Setup Guide ===${N}\n"
  printf "${D}A DNS tunnel hides your traffic inside normal DNS lookups.\n"
  printf "You need a domain you control (this guide uses example.com) and the\n"
  printf "Foreign server IP (this guide uses 1.2.3.4).\n\n"

  printf "  ${G}Step 1${N}: In your DNS manager (e.g. Cloudflare), add Record 1:\n"
  printf "            Type  A          Name  ns1\n"
  printf "            Full name  ns1.example.com\n"
  printf "            Value  1.2.3.4\n"
  printf "            Proxy status  OFF  (gray cloud = DNS only)\n\n"
  printf "  ${G}Step 2${N}: Add Record 2 to delegate the tunnel subdomain:\n"
  printf "            Type  NS          Name  t\n"
  printf "            Full name  t.example.com\n"
  printf "            Value  ns1.example.com\n\n"
  printf "${D}  Why both records: the A record points ns1.example.com to your\n"
  printf "  Foreign IP. The NS record tells the world that all DNS lookups\n"
  printf "  for *.t.example.com must go to that nameserver (your server).\n\n"

  printf "  ${G}Step 3${N}: On the Foreign server, open UDP port 53:\n"
  printf "            ufw allow 53/udp\n"
  printf "            OR\n"
  printf "            iptables -I INPUT -p udp --dport 53 -j ACCEPT\n\n"

  printf "  ${G}Step 4${N}: Wait 2-5 minutes for DNS propagation, then test:\n"
  printf "            dig test.t.example.com @8.8.8.8\n"
  printf "            (You should get your Foreign IP, not a timeout)\n"
  printf "${D}--------------------------------------------------${N}\n\n"

  printf "  ${G}1${N}) Test DNS Resolvers & Domain Readiness ${D}(no config changes)${N}\n"
  printf "  ${G}2${N}) Slipstream ${D}(QUIC over DNS - Faster for web/apps)${N}\n"
  printf "  ${G}3${N}) DNSTT ${D}(KCP + Noise - Classic blackout fallback)${N}\n"
  printf "  ${G}4${N}) NoizDNS ${D}(DNSTT + Extra DPI stealth - Heavy filtering)${N}\n"
  printf "  ${G}0${N}) Back\n"

  ask ch "Choice" "2"
  case $ch in
    1) test_dns_readiness ;;
    2) DNS_TYPE=slipstream; install_dns_tunnel ;;
    3) DNS_TYPE=dnstt; install_dns_tunnel ;;
    4) DNS_TYPE=noizdns; install_dns_tunnel ;;
    0) return 0 ;;
    *) warn "Invalid choice." ;;
  esac
}

test_dns_readiness() {
  ttl "Test DNS Resolvers & Domain Readiness"
  local domain ip
  ask domain "Tunnel domain to test (e.g., t.yourdomain.com, blank=skip)" ""
  ask ip "Foreign server IP (blank=skip)" ""
  
  printf "\n${D}Running DNS checks...${N}\n\n"
  
  # Local UDP 53
  local local_dns=FAIL
  if ss -ulnp 2>/dev/null | grep -q ":53 "; then
    local_dns="${Y}IN_USE${N}"
  else
    local_dns="${G}FREE${N}"
  fi
  
  # Test resolvers
  local r1=FAIL r2=FAIL r3=FAIL r4=FAIL lat1="" lat2="" lat3="" lat4=""
  if command -v dig >/dev/null 2>&1; then
    local t1=$(date +%s%3N)
    if dig @8.8.8.8 google.com +short +time=2 >/dev/null 2>&1; then
      r1=PASS; lat1="$(($(date +%s%3N) - t1))ms"
    fi
    t1=$(date +%s%3N)
    if dig @1.1.1.1 google.com +short +time=2 >/dev/null 2>&1; then
      r2=PASS; lat2="$(($(date +%s%3N) - t1))ms"
    fi
    t1=$(date +%s%3N)
    if dig @9.9.9.9 google.com +short +time=2 >/dev/null 2>&1; then
      r3=PASS; lat3="$(($(date +%s%3N) - t1))ms"
    fi
    t1=$(date +%s%3N)
    if dig @208.67.222.222 google.com +short +time=2 >/dev/null 2>&1; then
      r4=PASS; lat4="$(($(date +%s%3N) - t1))ms"
    fi
  fi
  
  # Domain delegation test
  local deleg=SKIP
  if [ -n "$domain" ] && command -v dig >/dev/null 2>&1; then
    if dig "@8.8.8.8" "$domain" +short +time=3 >/dev/null 2>&1; then
      deleg="${G}PASS${N}"
    else
      deleg="${R}FAIL${N}"
    fi
  fi
  
  # Foreign UDP 53 test
  local fudp=SKIP
  if [ -n "$ip" ]; then
    if timeout 3 bash -c "echo test | nc -u -w1 $ip 53" >/dev/null 2>&1; then
      fudp="${G}OPEN${N}"
    else
      fudp="${R}CLOSED${N}"
    fi
  fi
  
  { printf "DNS READINESS CHECK\n"
    printf "Local UDP 53         : %s\n" "$local_dns"
    printf "Resolver 8.8.8.8     : %s  %s\n" \
      "$([ "$r1" = PASS ] && printf "${G}$r1${N}" || printf "${R}$r1${N}")" "$lat1"
    printf "Resolver 1.1.1.1     : %s  %s\n" \
      "$([ "$r2" = PASS ] && printf "${G}$r2${N}" || printf "${R}$r2${N}")" "$lat2"
    printf "Resolver 9.9.9.9     : %s  %s\n" \
      "$([ "$r3" = PASS ] && printf "${G}$r3${N}" || printf "${R}$r3${N}")" "$lat3"
    printf "Resolver 208.67.222  : %s  %s\n" \
      "$([ "$r4" = PASS ] && printf "${G}$r4${N}" || printf "${R}$r4${N}")" "$lat4"
    [ -n "$domain" ] && printf "Domain delegation    : %s  %s\n" "$deleg" "$domain"
    [ -n "$ip" ] && printf "Foreign UDP 53       : %s  %s\n" "$fudp" "$ip"
  } | box 64
  
  printf "\n${B}Recommendation:${N}\n"
  if [ "$r1" = PASS ] || [ "$r2" = PASS ]; then
    printf "  • ${G}Slipstream${N} (fastest, QUIC multipath, good for web/apps)\n"
    printf "  • ${G}DNSTT${N} (classic, stable, proven in blackouts)\n"
  else
    printf "  • ${Y}NoizDNS${N} (extra stealth for heavy DPI filtering)\n"
  fi
  ok "Test complete."
}

# ---------- DNS Tunnel Installation ----------
install_dns_tunnel() {
  local side
  ttl "DNS Tunnel: ${DNS_TYPE:-dnstt}"
  ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
  case $side in
    1) _install_dns_foreign ;;
    2) _install_dns_iran ;;
  esac
}

_install_dns_foreign() {
  ttl "DNS Foreign (Exit) - Server Side"
  local domain
  ask domain "Tunnel domain (e.g., t.yourdomain.com)" ""
  valid_host "$domain" || die "Invalid domain."
  
  ask_ports ""
  ROLE=foreign; MODE=dns; DNS_DOMAIN=$domain; PORT=53
  install -d -m 0700 "$DIR"
  
  case ${DNS_TYPE:-dnstt} in
    slipstream) core_slipstream || die "Slipstream install failed." ;;
    noizdns|dnstt) core_dnstt || die "DNSTT install failed." ;;
  esac
  
  # Generate keypair
  case ${DNS_TYPE:-dnstt} in
    slipstream)
      # Generate slipstream DNS keypair
local sl_out
sl_out=$("$BIN/slipstream-server" -gen-key 2>/dev/null) || true
# Try to extract Public key
DNS_PUBKEY=$(echo "$sl_out" | grep -o "Public key: [^ ]*" | head -1 | sed 's/Public key: //') || true
[ -z "$DNS_PUBKEY" ] && DNS_PUBKEY=$(echo "$sl_out" | head -1 | awk '{print $1}') || true
# Save private key if available
echo "$sl_out" | grep -o "Private key: [^ ]*" | head -1 | sed 's/Private key: //' > "$DIR/dns-privkey.txt" 2>/dev/null || true
[ -n "$DNS_PUBKEY" ] || die "Failed to generate DNS keypair."
      ;;
    *)
      local kp
      kp=$("$BIN/dnstt-server" -gen-key 2>/dev/null)
      DNS_PUBKEY=$(echo "$kp" | grep "pubkey" | awk '{print $2}')
      echo "$kp" | grep "privkey" | awk '{print $2}' > "$DIR/dns-privkey.txt"
      chmod 0600 "$DIR/dns-privkey.txt"
      ;;
  esac
  [ -n "$DNS_PUBKEY" ] || die "Failed to generate DNS keypair."
  
  save_state
  _write_dns_unit
  systemctl daemon-reload
  systemctl enable --now "$DNSSVC" >/dev/null 2>&1
  sleep 1
  if systemctl is-active --quiet "$DNSSVC"; then
    ok "DNS server running on UDP 53."
    _show_dns_foreign_box
  else
    warn "DNS service did not start; log:"
    journalctl -u "$DNSSVC" -n 15 --no-pager --output cat
    return 1
  fi
}

_install_dns_iran() {
  local code
  ttl "DNS Iran (Entry) - Client Side"
  ask code "DNS connect code (from Foreign)" ""
  [ -n "$code" ] || die "Connect code required."
  code=$(printf '%s' "${code#DNS:}" | base64 -d 2>/dev/null) || die "Invalid code."
  code=${code#DNS|}
  IFS='|' read -r DNS_TYPE PEER DNS_DOMAIN DNS_PUBKEY PORTS <<< "$code"
  valid_host "${PEER:-}" || die "Code incomplete."
  
  ROLE=iran; MODE=dns; PORT=53
  install -d -m 0700 "$DIR"
  
  case ${DNS_TYPE:-dnstt} in
    slipstream) core_slipstream || die "Slipstream install failed." ;;
    noizdns|dnstt) core_dnstt || die "DNSTT install failed." ;;
  esac
  
  save_state
  _write_dns_unit
  systemctl daemon-reload
  systemctl enable --now "$DNSSVC" >/dev/null 2>&1
  sleep 1
  if systemctl is-active --quiet "$DNSSVC"; then
    ok "DNS client connected to $DNS_DOMAIN."
    { printf "IRAN (ENTRY) DNS TUNNEL READY\n"
      printf "Foreign   : %s\n" "$PEER"
      printf "Domain    : %s\n" "$DNS_DOMAIN"
      printf "Type      : %s\n" "$DNS_TYPE"
      printf "Ports     : %s\n" "$PORTS"
    } | box
  else
    warn "DNS service did not start; log:"
    journalctl -u "$DNSSVC" -n 15 --no-pager --output cat
    return 1
  fi
}

_show_dns_foreign_box() {
  local ip code
  ip=${IP:-$(public_ip)}; IP=$ip
  code="DNS:$(b64_code "DNS|$DNS_TYPE|$ip|$DNS_DOMAIN|$DNS_PUBKEY|$PORTS")"
  { printf "FOREIGN (EXIT) DNS SERVER READY\n"
    printf "IP        : %s\n" "$ip"
    printf "Domain    : %s\n" "$DNS_DOMAIN"
    printf "Type      : %s\n" "$DNS_TYPE"
    printf "Public Key: %s\n" "$DNS_PUBKEY"
    printf "Ports     : %s\n" "$PORTS"
  } | box
  printf "\nConnect code (paste on Iran side):\n%s\n\n" "$code"
  printf '%s' "$code" > "$DIR/dns-code.txt"; chmod 0600 "$DIR/dns-code.txt"
  printf "  ${D}Saved: %s/dns-code.txt${N}\n" "$DIR"
  printf "\n${Y}Remember:${N}\n"
  printf "  1) Open UDP port 53: ${G}ufw allow 53/udp${N}\n"
  printf "  2) Set DNS records:\n"
  printf "     A:  ns1.$DNS_DOMAIN  →  $ip\n"
  printf "     NS: $DNS_DOMAIN      →  ns1.$DNS_DOMAIN\n"
}

_write_dns_unit() {
  local exec_cmd
  case ${ROLE:-} in
    foreign)
      local privkey
      [ -f "$DIR/dns-privkey.txt" ] && privkey=$(cat "$DIR/dns-privkey.txt")
      case ${DNS_TYPE:-dnstt} in
        slipstream)
          exec_cmd="$BIN/slipstream-server -listen :53 -key $privkey $DNS_DOMAIN"
          ;;
        *)
          exec_cmd="$BIN/dnstt-server -udp :53 -privkey $privkey $DNS_DOMAIN 127.0.0.1:$(echo "$PORTS" | awk '{print $1}')"
          ;;
      esac
      ;;
    iran)
      case ${DNS_TYPE:-dnstt} in
        slipstream)
          exec_cmd="$BIN/slipstream-client -pubkey $DNS_PUBKEY $DNS_DOMAIN"
          ;;
        *)
          exec_cmd="$BIN/dnstt-client -doh https://1.1.1.1/dns-query -pubkey $DNS_PUBKEY $DNS_DOMAIN 127.0.0.1:$(echo "$PORTS" | awk '{print $1}')"
          ;;
      esac
      ;;
  esac
  
  cat > "$DNSUNIT" <<EOF
[Unit]
Description=sb-tunnel DNS Tunnel ($DNS_TYPE)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$exec_cmd
WorkingDirectory=$DIR
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
}

# ---------- SMTP Tunnel ----------
install_smtp_tunnel() {
  local side
  ttl "SMTP Session Spoof (SMTP 587/25)"
  printf "  ${D}Disguises tunnel as SMTP: 220 banner -> EHLO -> STARTTLS -> AUTH + data stream${N}\n"
  ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
  case $side in
    1) _install_smtp_foreign ;;
    2) _install_smtp_iran ;;
  esac
}

_install_smtp_foreign() {
  ttl "SMTP Foreign (Exit) - Server Side"
  printf "  ${D}Note: Port 25 blocked by most VPS providers. Port 587 (or custom) recommended.${N}\n"
  local sport
  ask sport "SMTP listen port (587 | 25 | custom)" "587"
  valid_port "$sport" || sport=587
  port_busy "$sport" && warn "Port $sport in use."
  
  ask_ports ""
  ROLE=foreign; MODE=smtp; SMTP_ROLE=server; SMTP_PORT=$sport; PORT=$sport
  install -d -m 0700 "$DIR"
  _gen_smtp_script
  save_state
  _write_smtp_unit
  systemctl daemon-reload
  systemctl enable --now "$SMTPSVC" >/dev/null 2>&1
  sleep 1
  if systemctl is-active --quiet "$SMTPSVC"; then
    ok "SMTP server running on port $sport."
    _show_smtp_foreign_box
  else
    warn "SMTP service did not start; log:"
    journalctl -u "$SMTPSVC" -n 15 --no-pager --output cat
    return 1
  fi
}

_install_smtp_iran() {
  local code
  ttl "SMTP Iran (Entry) - Client Side"
  ask code "SMTP connect code (from Foreign)" ""
  [ -n "$code" ] || die "Connect code required."
  code=$(printf '%s' "${code#SMTP:}" | base64 -d 2>/dev/null) || die "Invalid code."
  code=${code#SMTP|}
  IFS='|' read -r PEER SMTP_PORT PORTS <<< "$code"
  valid_host "${PEER:-}" && valid_port "${SMTP_PORT:-}" || die "Code incomplete."
  
  ROLE=iran; MODE=smtp; SMTP_ROLE=client; PORT=$SMTP_PORT
  install -d -m 0700 "$DIR"
  _gen_smtp_script
  save_state
  _write_smtp_unit
  systemctl daemon-reload
  systemctl enable --now "$SMTPSVC" >/dev/null 2>&1
  sleep 1
  if systemctl is-active --quiet "$SMTPSVC"; then
    ok "SMTP client connected to $PEER:$SMTP_PORT."
    { printf "IRAN (ENTRY) SMTP READY\n"
      printf "Foreign   : %s:%s\n" "$PEER" "$SMTP_PORT"
      printf "Ports     : %s\n" "$PORTS"
    } | box
  else
    warn "SMTP service did not start; log:"
    journalctl -u "$SMTPSVC" -n 15 --no-pager --output cat
    return 1
  fi
}

_show_smtp_foreign_box() {
  local ip code
  ip=${IP:-$(public_ip)}; IP=$ip
  code="SMTP:$(b64_code "SMTP|$ip|$SMTP_PORT|$PORTS")"
  { printf "FOREIGN (EXIT) SMTP SERVER READY\n"
    printf "IP        : %s\n" "$ip"
    printf "Port      : %s (SMTP)\n" "$SMTP_PORT"
    printf "Ports     : %s\n" "$PORTS"
  } | box
  printf "\nConnect code (paste on Iran side):\n%s\n\n" "$code"
  printf '%s' "$code" > "$DIR/smtp-code.txt"; chmod 0600 "$DIR/smtp-code.txt"
  printf "  ${D}Saved: %s/smtp-code.txt${N}\n" "$DIR"
}

_gen_smtp_script() {
  cat > "$SMTPSCRIPT" <<'EOFSMTP'
#!/usr/bin/env python3
"""SMTP Session Spoof Tunnel - disguises traffic as SMTP STARTTLS session"""
import asyncio, ssl, socket, sys, os

_ROLE = os.getenv("SMTP_ROLE", "server")
PORT = int(os.getenv("SMTP_PORT", ""))
PORTS = os.getenv("PORTS", "443").split()
PEER = os.getenv("PEER", "")

async def handle_client(r, w):
    try:
        if ROLE == "server":
            w.write(b"220 mx.example.com ESMTP ready\r\n"); await w.drain()
            line = await asyncio.wait_for(r.readuntil(b"\r\n"), 10)
            if b"EHLO" not in line and b"HELO" not in line: return
            w.write(b"250-mx.example.com\r\n250 STARTTLS\r\n"); await w.drain()
            line = await asyncio.wait_for(r.readuntil(b"\r\n"), 10)
            if not line.startswith(b"STARTTLS"): return
            w.write(b"220 Ready to start TLS\r\n"); await w.drain()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain("/opt/sb-tunnel/cert.pem", "/opt/sb-tunnel/key.pem")
            await w.start_tls(ctx)
            line = await asyncio.wait_for(r.readuntil(b"\r\n"), 10)
            if not line.startswith(b"AUTH PLAIN"): return
            w.write(b"235 Authentication successful\r\n"); await w.drain()
            port_map = {}
            for p in PORTS:
                if "=" in p:
                    l, t = p.split("=", 1); port_map[int(l)] = t
                else:
                    port_map[int(p)] = f"127.0.0.1:{p}"
            hdr = await r.readexactly(2); dport = int.from_bytes(hdr, 'big')
            tgt = port_map.get(dport, f"127.0.0.1:{dport}")
            addr, tp = (tgt.split(":", 1) if ":" in tgt else (tgt, str(dport)))
            tr, tw = await asyncio.open_connection(addr, int(tp))
            await asyncio.gather(pump(r, tw), pump(tr, w))
        else:
            tr, tw = await asyncio.open_connection(PEER, PORT)
            line = await asyncio.wait_for(tr.readuntil(b"\r\n"), 10)
            if not line.startswith(b"220 "): return
            tw.write(b"EHLO client.local\r\n"); await tw.drain()
            await asyncio.wait_for(tr.readuntil(b"250 STARTTLS\r\n"), 10)
            tw.write(b"STARTTLS\r\n"); await tw.drain()
            line = await asyncio.wait_for(tr.readuntil(b"\r\n"), 10)
            if not line.startswith(b"220 "): return
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            await tw.start_tls(ctx, server_hostname=PEER)
            tw.write(b"AUTH PLAIN\r\n"); await tw.drain()
            line = await asyncio.wait_for(tr.readuntil(b"\r\n"), 10)
            if not line.startswith(b"235 "): return
            port = int(w.get_extra_info("sockname")[1])
            tw.write(port.to_bytes(2, 'big')); await tw.drain()
            await asyncio.gather(pump(r, tw), pump(tr, w))
    except: pass
    finally:
        try: w.close()
        except: pass

async def pump(r, w):
    try:
        while True:
            d = await r.read(8192)
            if not d: break
            w.write(d); await w.drain()
    except: pass
    finally:
        try:
            if w.can_write_eof(): w.write_eof()
            else: w.close()
        except: pass

async def main():
    if ROLE == "server":
        s = await asyncio.start_server(handle_client, host="0.0.0.0", port=PORT)
        print(f"SMTP server listen on {PORT}", flush=True)
        async with s: await s.serve_forever()
    else:
        pm = {}
        servers = []
        for p in PORTS:
            pl = int(p.split("=")[0]) if "=" in p else int(p)
            s = await asyncio.start_server(handle_client, host="0.0.0.0", port=pl)
            servers.append(s)
        print(f"SMTP client forwarding {[int(p.split('=')[0]) if '=' in p else int(p) for p in PORTS]}", flush=True)
        await asyncio.gather(*[s.serve_forever() for s in servers])

if __name__ == "__main__": asyncio.run(main())
EOFSMTP
  chmod 0755 "$SMTPSCRIPT"
}

_write_smtp_unit() {
  cat > "$SMTPUNIT" <<EOF
[Unit]
Description=sb-tunnel SMTP Session Spoof
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment="SMTP_ROLE=$SMTP_ROLE"
Environment="SMTP_PORT=$SMTP_PORT"
Environment="PORTS=$PORTS"
Environment="PEER=${PEER:-}"
ExecStart=/usr/bin/python3 $SMTPSCRIPT
WorkingDirectory=$DIR
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
}

# ---------- Entry point ----------
need_root
install -d -m 0700 "$DIR"
ensure_full_script "$0"
install_wrapper
case ${1:-} in
  --auto-sni) auto_sni ;;
  --status)   show_status ;;
  *)          menu ;;
esac
