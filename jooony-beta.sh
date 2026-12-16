#!/usr/bin/env bash
# jooony v1.2.0-beta.1 - Powered by sing-box / SNI-Spoofing-Go / BackPack
# Portable, isolated, English-only. GPL-3.0. BETA BUILD.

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
WRAP=/usr/local/bin/jooony
SVC=sb-tunnel
SGOSVC=sb-tunnel-sgo
BPSVC=sb-tunnel-udp

VER=2.0.0-beta.1
VER_SB=v1.14.9
VER_BP=v2.0.0
VER_SGO=v0.7.2

# Update download priority: sb.jooony.ir -> GitHub raw -> ghfast.top mirror.
# Beta build: tracks jooony-beta.sh on GitHub main.
UPDATE_URL="http://sb.jooony.ir/jooony-beta.sh"
UPDATE_URLS=(
  "https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/jooony-beta.sh"
  "https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/jooony-beta.sh"
  "http://sb.jooony.ir/jooony-beta.sh"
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
             BP_TOKEN BP_TRANSPORT BP_SNI BP_UDP SGO_PORT FAKE_SNI FRAGMENT PORTS SGO_LIST; do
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
  printf "  jooony  v${VER}  ${D}(beta)${N}\n"
  printf "  ${D}Powered by sing-box / SNI-Spoofing-Go / BackPack${N}\n"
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
  printf '#!/usr/bin/env bash\nexec bash %s/jooony-beta.sh "$@"\n' "$DIR" > "$WRAP"
  chmod 0755 "$WRAP"
  # Keep sb-tunnel as an alias for old users; point it at the same script.
  printf '#!/usr/bin/env bash\nexec bash %s/jooony-beta.sh "$@"\n' "$DIR" > /usr/local/bin/sb-tunnel
  chmod 0755 /usr/local/bin/sb-tunnel
}


# ---------- Self-install (fix bash <(curl ...) run) ----------
# When the script is launched via process substitution (/dev/fd/63 etc.),
# $0 is not a regular file. Re-pin a full copy at $DIR/sb-tunnel.sh so the
# `sb-tunnel` wrapper always has a real file to exec.
ensure_full_script() {
  case ${1:-} in
    /opt/sb-tunnel/jooony-beta.sh) ;;
    /dev/fd/*|/dev/fd/63|/dev/fd/64)
      if [ -s "$DIR/jooony-beta.sh" ]; then return 0; fi
      local tmp=$DIR/.jooony.self url got=0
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

# ---------- Edit Active Tunnel (menu 10) ----------
# Edit the currently active tunnel without removing/re-creating it:
#  - add / remove forwarded ports (Direct + BackPack)
#  - change the SNI list (Reality / SNI-Spoofing-Go)
#  - regenerate configs and restart the active service(s)
edit_active_tunnel() {
  load_state
  [ -n "${ROLE:-}" ] || die "No tunnel installed; use menu 1-4 first."
  local m
  case ${MODE:-} in
    reality|hy2|sgo|backpack) ;;
    *) die "Cannot edit: MODE unset (${MODE:-})." ;;
  esac
  ttl "Edit Active Tunnel  ${D}$(mode_name)${N}"
  printf "  1) Edit Forwarded Ports        ${D}(add / remove, Direct + BackPack)${N}\n"
  printf "  2) Edit SNI List               ${D}(Reality: SNI_LIST / SGO: SGO_LIST)${N}\n"
  printf "  3) Regenerate + Restart        ${D}clean rebuild of config(s), service restart${N}\n"
  ask m "Choice" "1"
  case $m in
    1)
      _eat_ports ;;
    2)
      _eat_sni ;;
    3)
      _eat_restart ;;
    *)
      warn "No choice made." ;;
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
    reality|hy2|sgo)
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
  svc_up || return 1
  ok "Configs regenerated and services restarted."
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
  printf '#!/usr/bin/env bash\nexec bash %s/jooony-beta.sh --auto-sni\n' "$DIR" > "$DIR/watchdog.sh"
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
  code="SB2:$(b64_code "SB2|$ip|$PORT|$UUID|${SNI_LIST%%,*}|$SNI_LIST|$PUB|$SID|$HYPASS|$OBFS")"
  {
    printf "FOREIGN (EXIT) READY\n"
    printf "IP        : %s\n" "$ip"
    printf "Ports     : %s\n" "$pt"
    printf "UUID      : %s\n" "$UUID"
    printf "PublicKey : %s\n" "$PUB"
    printf "ShortID   : %s\n" "$SID"
    printf "Hy2 pass  : %s\n" "$HYPASS"
    printf "Obfs pass : %s\n" "$OBFS"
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
    else
      ask UUID "UUID" ""; ask PUB "Reality public key" ""; ask SID "Reality short id" ""
      [ -n "$UUID" ] && [ -n "$PUB" ] || die "Reality values incomplete."
    fi
  fi
  UUID=${UUID:-}; PUB=${PUB:-}; SID=${SID:-}; HYPASS=${HYPASS:-}; OBFS=${OBFS:-}
  for t in "$UUID" "$SNI" "$SNI_LIST" "$PUB" "$SID" "$HYPASS" "$OBFS"; do
    [ -z "$t" ] || valid_safe "$t" || die "Invalid value: $t"
  done
  if [ "$MODE" = sgo ]; then
    ask SGO_LIST "SGO SNI list (comma-separated)" "hcaptcha.com,www.cloudflare.com,cdn.jsdelivr.net,www.bing.com"
    for t in $(printf '%s' "${SGO_LIST:-}" | tr ',' ' '); do valid_host "$t" || die "Invalid SNI: $t"; done
    ask FAKE_SNI "Active fake-sni (from list)" "${SGO_LIST%%,*}"; valid_host "$FAKE_SNI" || die "Invalid domain."
    ask SGO_PORT "Local SNI-Spoofing port (127.0.0.1 only)" "40443"; valid_port "$SGO_PORT" || die "Invalid port."
    ask FRAGMENT "enable-fragment (true/false)" "false"
  fi
  ask_ports ""
  ROLE=iran; install -d -m 0700 "$DIR"
  apply_low_latency_tuning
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
    printf "  1) Reality   2) Hysteria2   3) SNI-Spoof-Go   4) Edit SGO SNI list   5) Run Auto-SNI now\n";;
    *)
    printf "  1) Reality   2) Hysteria2   3) SNI-Spoof-Go   4) Edit SNI list   5) Run Auto-SNI now\n";;
  esac
  ask m "Choice" "1"
  case $m in
    4)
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
    5)
      auto_sni || true; ok "Watchdog run finished; log: $LOG"; return 0 ;;
  esac
  case $m in
    2) [ -n "${HYPASS:-}" ] || die "No Hysteria2 credentials; reinstall."; MODE=hy2 ;;
    3) [ -x "$BIN/sni-spoofing" ] || core_sgo || die "SNI-Spoofing install failed."
       SGO_PORT=${SGO_PORT:-40443}; FAKE_SNI=${FAKE_SNI:-hcaptcha.com}; FRAGMENT=${FRAGMENT:-false}
       SGO_LIST=${SGO_LIST:-}; [ -n "${SGO_LIST:-}" ] || { FAKE_SNI=${FAKE_SNI:-hcaptcha.com}; SGO_LIST="$FAKE_SNI"; }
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

# ---------- Pre-Install Route Benchmark ----------
route_bench() {
  local ip port p="-"
  ttl "Pre-Install Route Benchmark (no install)"
  ask ip "Target server IP" ""
  valid_host "$ip" || die "Invalid IP."
  ask port "Test port (443 | 8443)" "443"
  valid_port "$port" || port=443
  local t1=no t2=no rec
  p=$(ping -c 3 -W 2 "$ip" 2>/dev/null | awk -F'/' '/packet loss/ {print $5; exit}')
  [ -n "$p" ] && p="${p}%" || p="unknown"
  if timeout 6 bash -c ": <>/dev/tcp/$ip/$port" 2>/dev/null; then t1=ok; fi
  if [ "$t1" = ok ] && timeout 12 openssl s_client -connect "$ip:$port" -servername www.bing.com -tls1_3 </dev/null 2>/dev/null | grep -qE "CONNECTION ESTABLISHED|Cipher is"; then t2=ok; fi
  if [ "$t1" = ok ] && [ "$t2" = ok ]; then
    rec="1) VLESS + Reality + Auto-SNI  ${D}open TCP+TLS, 443 camouflage${N}"
  elif [ "$t1" = ok ]; then
    rec="2) Hysteria2 (UDP)  ${D}TCP open, TLS blocked, try UDP${N}"
  else
    rec="4) BackPack Reverse  ${D}direct route blocked, Iran-first reverse${N}"
  fi
  {
    printf "ROUTE BENCHMARK  target %s:%s\n" "$ip" "$port"
    printf "ICMP loss  : %s\n" "$p"
    printf "TCP %s   : %s\n" "$port" "$t1"
    printf "TLS %s   : %s\n" "$port" "$t2"
    printf "RECOMMENDATION: %s\n" "$rec"
  } | box 74
  printf "  ${D}Note: 3) SNI-Spoof-Go suits TLS-open routes with DPI SNI filtering.${N}\n"
}

update_self() {
  local ch
  ttl "Update  ${D}[BETA BUILD]${N}"
  printf "  1) ${G}Update Script (Stable)${N}  ${D}switch to sb-tunnel.sh stable release${N}\n"
  printf "  2) ${G}Update Script (Beta)${N}      ${D}(Beta - testing only) track jooony-beta.sh${N}\n"
  printf "  3) ${G}Update Cores${N}                ${D}check & update sing-box / BackPack / SNI-Spoofing-Go${N}\n"
  ask ch "Update option" "1"
  case $ch in
    1) _update_stable ;;
    3) update_cores ;;
    *) _update_beta ;;
  esac
}

_update_stable() {
  local tmp=$DIR/.sb-tunnel.new url ok_dl=0
  for url in \
    "https://ghfast.top/https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/sb-tunnel.sh" \
    "https://raw.githubusercontent.com/mjmjmull123-collab/sb-tunnel/main/sb-tunnel.sh" \
    "http://sb.jooony.ir/sb-tunnel.sh"; do
    printf "  ${D}downloading %s${N}\n" "$url"
    if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
      [ "$(stat -c%s "$tmp")" -gt 5000 ] && ok_dl=1 && break
    fi
  done
  [ "$ok_dl" = 1 ] || die "Stable download failed from all URLs."
  bash -n "$tmp" || die "Stable version syntax is invalid; no change made."
  mv -f "$tmp" "$DIR/sb-tunnel.sh"; chmod 0755 "$DIR/sb-tunnel.sh"
  install_wrapper
  ok "Switched to stable. Config/keys/services untouched."
  sleep 1; exec bash "$DIR/sb-tunnel.sh"
}

_update_beta() {
  local tmp=$DIR/.jooony-beta.new url ok_dl=0
  for url in "${UPDATE_URLS[@]}"; do
    printf "  ${D}downloading %s${N}\n" "$url"
    if curl -fsSL --max-time 90 "$url" -o "$tmp" 2>/dev/null; then
      [ "$(stat -c%s "$tmp")" -gt 5000 ] && grep -q "jooony" "$tmp" && ok_dl=1 && break
    fi
  done
  [ "$ok_dl" = 1 ] || die "Beta download failed from all URLs."
  bash -n "$tmp" || die "New beta version syntax is invalid; no change made."
  mv -f "$tmp" "$DIR/jooony-beta.sh"; chmod 0755 "$DIR/jooony-beta.sh"
  install_wrapper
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
  local arch; arch=$(arch_tag)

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
    printf "sing-box           : %-10s -> %-10s %s\n" "${sb_now#v}" "${sb_latest#v}" \
      "$([ -n "$sb_latest" ] && [ "${sb_now#v}" != "${sb_latest#v}" ] && printf "${Y}[UPDATE]${N}" || printf "${G}[ok]${N}")"
    printf "BackPack           : %-10s -> %-10s %s\n" "${bp_now#v}" "${bp_latest#v}" \
      "$([ -n "$bp_latest" ] && [ "${bp_now#v}" != "${bp_latest#v}" ] && printf "${Y}[UPDATE]${N}" || printf "${G}[ok]${N}")"
  } | box 70
  if { [ -z "$sb_latest" ] || [ "${sb_now#v}" = "${sb_latest#v}" ]; } && \
     { [ -z "$bp_latest" ] || [ "${bp_now#v}" = "${bp_latest#v}" ]; }; then
    ok "All cores are up to date."
    return 0
  fi
  local ans
  ask ans "Proceed with update? (y/N)" "n"
  case $ans in
    [yY]*) ;;
    *) ok "Skipped. No changes made."; return 0 ;;
  esac

  # --- sing-box ---
  if [ -n "$sb_latest" ] && [ "${sb_now#v}" != "${sb_latest#v}" ]; then
    _update_one_core "sing-box" "SagerNet/sing-box" "$sb_latest" "$arch"
  fi

  # --- BackPack ---
  if [ -n "$bp_latest" ] && [ "${bp_now#v}" != "${bp_latest#v}" ]; then
    _update_one_core "backpack" "AminMGMT/BackPack" "$bp_latest" "$arch"
  fi

  # Restart active service so new binaries take effect
  if [ -n "${ROLE:-}" ] && systemctl is-active --quiet "$SVC" 2>/dev/null; then
    systemctl restart "$SVC"
    systemctl is-active --quiet "$SVC" || { warn "Service did not restart cleanly; rolling back."; systemctl restart "$SVC" || true; }
    [ "${MODE:-}" = sgo ] && systemctl is-active --quiet "$SGOSVC" 2>/dev/null && systemctl restart "$SGOSVC"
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
    [ -f "${dest}.bak" ] && { cp -f "${dest}.bak" "$dest"; ok "$name rollback to previous version."; }
    warn "$name update failed; previous binary kept."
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
    "http://sb.jooony.ir/sb-tunnel.sh" 2>/dev/null \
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
    printf "  ${M}Direct${N} ${D}(Foreign first -> Iran second)${N}\n"
    printf "  ${G}1${N}) [sing-box] VLESS + Reality + Auto-SNI\n"
    printf "  ${G}2${N}) [sing-box] Hysteria2 (UDP + Salamander)\n"
    printf "  ${G}3${N}) SNI-Spoofing-Go  ${D}(Filtered SNI only - higher ping; try 1/2 first)${N}\n"
    printf "  ${M}Reverse${N} ${D}(Iran first -> Foreign second)${N}\n"
    printf "  ${G}4${N}) BackPack Reverse  ${D}(TCP Mux / Stealth / WSS / PCK / ICMP)${N}\n"
    printf "  ${M}Manage${N}\n"
    printf "  ${G}5${N}) Status & Live Test\n"
    printf "  ${G}6${N}) Edit / Switch Active Tunnel  ${D}(Ports / SNI / Fast Swap / Restart)${N}\n"
    printf "  ${G}7${N}) Update  ${D}(Stable / Beta)${N}\n"
    printf "  ${G}8${N}) Pre-Install Route Benchmark\n"
    printf "  ${G}9${N}) Stop / Remove Tunnel\n"
    printf "  ${G}10${N}) Web UI (Beta)\n"
    printf "  ${D}0) Exit${N}\n"
    hr
    ask ch "Choice" ""
    case $ch in
      1|2|3|4)
        case $ch in 1) MODE=reality ;; 2) MODE=hy2 ;; 3) MODE=sgo ;; 4) MODE=backpack ;; esac
        [ "$ch" = 3 ] && printf "  ${Y}Note: SNI-Spoofing-Go adds extra ping; prefer options 1/2 when route allows.${N}\n"
        ask side "Side? 1) Foreign (Exit)  2) Iran (Entry)" "1"
        case $side in
          2) install_iran ;;
          *) install_foreign ;;
        esac ;;
      5) show_status ;;
      6)
        local s
        ttl "Edit / Switch Active Tunnel"
        printf "  1) ${G}Edit${N}  ${D}(Ports / SNI lists / Restart)${N}\n"
        printf "  2) ${G}Fast Swap${N} ${D}(Switch Direct Mode: Reality / Hy2 / SGO)${N}\n"
        ask s "Choice" "1"
        case $s in
          2) switch_mode ;;
          *) edit_active_tunnel ;;
        esac ;;
      7) update_self ;;
      10) web_ui_menu ;;
      8) route_bench ;;
      9)
        local r
        ttl "Stop / Remove Tunnel"
        printf "  1) Stop tunnel only  ${D}(configs kept)${N}\n"
        printf "  2) Full remove       ${D}(rm /opt/sb-tunnel + services)${N}\n"
        ask r "Choice" "1"
        case $r in
          2) remove_all ;;
          *) stop_tunnel ;;
        esac ;;
      0|"")  exit 0 ;;
      *)     warn "Invalid choice." ;;
    esac
  done
}

# ---------- Web UI (Beta) ----------
# Non-interactive ops used by the web panel / agent (run_tunnel_op in main.py).
# restart       -> regenerate configs + restart active service
# switch:<mode> -> switch direct mode (reality/hy2/sgo), keep creds
# update-cores  -> check & update sing-box / BackPack cores
# update-script -> update beta script
web_op() {
  local op=$1
  case $op in
    restart)
      load_state; [ -n "${ROLE:-}" ] || { echo "no tunnel installed"; return 0; }
      _eat_restart ;;
    switch:*)
      local m=${op#switch:}
      case $m in
        reality) MODE=reality ;;
        hy2)    MODE=hy2 ;;
        sgo)    MODE=sgo ;;
        *) echo "unknown mode: $m"; return 1 ;;
      esac
      save_state; gen_iran_config
      "$BIN/sing-box" check -c "$CONF" || die "Config is invalid."
      write_unit
      [ "$MODE" = sgo ] && { gen_sgo_config; write_sgo_unit; } || { systemctl disable --now "$SGOSVC" >/dev/null 2>&1; }
      clear_bp_udp
      svc_up || return 1
      ok "Switched to: $(mode_name)" ;;
    update-cores)
      update_cores ;;
    update-script)
      _update_beta ;;
    *)
      echo "unknown web op: $op"; return 1 ;;
  esac
}

web_ui_menu() {
  local w
  ttl "Web UI (Beta)"
  printf "  1) Enable Master Web Panel (Iran)\n"
  printf "  2) Enable Node Agent (Foreign)\n"
  printf "  3) Remove Web UI / Agent\n"
  printf "  0) Back\n"
  ask w "Choice" "0"
  case $w in
    1) _web_setup_master ;;
    2) _web_setup_agent ;;
    3) _web_remove ;;
    *) ;;
  esac
}

_web_setup_master() {
  local port pass
  ask port "Master Panel port" "8899"
  ask pass "Admin password" "$(new_pass)"
  _web_write_py
  cat > /etc/systemd/system/jooony-web.service <<EOF
[Unit]
Description=Jooony Web Panel
After=network-online.target
[Service]
Environment=WEB_MODE=master
Environment=WEB_PORT=$port
Environment=JOOONY_PASS=$pass
ExecStart=/usr/bin/python3 /opt/sb-tunnel/web/main.py
Restart=always
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now jooony-web.service
  ok "Master Web Panel started on port $port."
  printf "URL: http://$(public_ip):$port\nPass: $pass\n"
}

_web_setup_agent() {
  local port token
  ask port "Agent port" "8898"
  ask token "Agent token" "$(new_pass)"
  _web_write_py
  cat > /etc/systemd/system/jooony-agent.service <<EOF
[Unit]
Description=Jooony Node Agent
After=network-online.target
[Service]
Environment=WEB_MODE=agent
Environment=WEB_PORT=$port
Environment=JOOONY_TOKEN=$token
ExecStart=/usr/bin/python3 /opt/sb-tunnel/web/main.py
Restart=always
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now jooony-agent.service
  ok "Agent started on port $port."
  printf "Token: $token\n"
}

_web_write_py() {
  install -d -m 0700 /opt/sb-tunnel/web
  cat > /opt/sb-tunnel/web/main.py <<'EOF'
#!/usr/bin/env python3
# Jooony Web UI (Beta) - Master panel + Node agent. Stdlib only, no pip/apt.
# WEB_MODE=master|agent, WEB_PORT, JOOONY_PASS (master) / JOOONY_TOKEN (agent).
import os, re, json, time, http.server, socketserver, threading, urllib.request, urllib.error
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

MODE   = os.environ.get("WEB_MODE", "master")
PORT   = int(os.environ.get("WEB_PORT", "8899"))
SECRET = (os.environ.get("JOOONY_PASS") or os.environ.get("JOOONY_TOKEN") or "jooony").encode()
DIR    = "/opt/sb-tunnel"
BIN    = os.path.join(DIR, "bin")
STATE  = os.path.join(DIR, "state.conf")
NODES  = os.path.join(DIR, "web", "nodes.json")

def sh(cmd):
    import subprocess
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except Exception as e:
        return 1, "", str(e)

def parse_state():
    d = {}
    if os.path.isfile(STATE):
        with open(STATE) as f:
            for line in f:
                m = re.match(r'^([A-Z_]+)="(.*)"$', line.strip())
                if m: d[m.group(1)] = m.group(2)
    return d

def svc(name):
    return "active" if sh(f"systemctl is-active {name}")[0] == 0 else "inactive"

def load_nodes():
    if os.path.isfile(NODES):
        try: return json.load(open(NODES))
        except Exception: pass
    return []

def save_nodes(nodes):
    os.makedirs(os.path.dirname(NODES), exist_ok=True)
    json.dump(nodes, open(NODES, "w"), indent=2)

def local_status():
    st = parse_state()
    return {
        "role": st.get("ROLE", ""),
        "mode": st.get("MODE", ""),
        "ip": st.get("IP", ""),
        "port": st.get("PORT", ""),
        "ports": st.get("PORTS", ""),
        "sni": st.get("SNI", ""),
        "sb": svc("sb-tunnel"),
        "sgo": svc("sb-tunnel-sgo") if st.get("MODE") == "sgo" else "-",
        "bp": svc("sb-tunnel-udp") if st.get("BP_UDP") == "true" else "-",
    }

def ping_node(n):
    try:
        req = urllib.request.Request(f"http://{n['ip']}:{n['port']}/health",
                                    headers={"X-Jooony-Token": n["token"]})
        urllib.request.urlopen(req, timeout=5)
        return True
    except Exception:
        return False

def agent_status(token, host, port):
    try:
        req = urllib.request.Request(f"http://{host}:{port}/status",
                                     headers={"X-Jooony-Token": token})
        return json.load(urllib.request.urlopen(req, timeout=8))
    except Exception as e:
        return {"error": str(e)}

def node_report():
    out = []
    for n in load_nodes():
        rec = dict(n)
        rec["alive"] = ping_node(n)
        if rec["alive"]:
            rec["status"] = agent_status(n["token"], n["ip"], n["port"])
        out.append(rec)
    return out

def run_tunnel_op(op):
    code, out, err = sh(f"bash {DIR}/jooony-beta.sh --web-op '{op}'")
    return {"code": code, "out": out, "err": err or out}

def run_update(cores, script):
    res = {"local": [], "nodes": []}
    if script:
        res["local"].append(run_tunnel_op("update-script"))
    if cores:
        res["local"].append(run_tunnel_op("update-cores"))
    for n in load_nodes():
        if not ping_node(n): continue
        try:
            payload = json.dumps({"cores": cores, "script": script}).encode()
            req = urllib.request.Request(f"http://{n['ip']}:{n['port']}/update-cores"
                if cores else f"http://{n['ip']}:{n['port']}/update-script",
                data=payload, headers={"X-Jooony-Token": n["token"], "Content-Type": "application/json"})
            res["nodes"].append({"node": f"{n['ip']}:{n['port']}", "out": json.load(urllib.request.urlopen(req, timeout=120))})
        except Exception as e:
            res["nodes"].append({"node": f"{n['ip']}:{n['port']}", "err": str(e)})
    return res

def agent_apply(op):
    return run_tunnel_op(op)

def agent_update(which):
    return run_tunnel_op("update-cores" if which == "cores" else "update-script")

# ---------------- Auth (HMAC cookie) ----------------
import hmac, hashlib
def sign(payload):
    return hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()

def make_cookie(val):
    ts = str(int(time.time()))
    return f"{val}.{ts}.{sign(val + '.' + ts)}"

def verify_cookie(cval):
    try:
        val, ts, s = cval.rsplit(".", 2)
        if int(ts) + 86400 < time.time(): return False
        return hmac.compare_digest(s, sign(val + "." + ts))
    except Exception:
        return False

def authed(headers):
    if MODE == "agent":
        return headers.get("X-Jooony-Token", "") == SECRET.decode()
    c = headers.get("Cookie", "")
    ck = SimpleCookie(); ck.load(c)
    if "joo" in ck and verify_cookie(ck["joo"].value):
        return True
    return False

# ---------------- HTTP handler ----------------
class H(http.server.BaseHTTPRequestHandler):
    server_version = "Jooony/1.0"
    def log_message(self, *a): pass

    def _send(self, code, body, ctype="application/json", extra=None):
        # bytes -> send as-is; str -> utf-8 bytes (HTML); dict/list -> JSON.
        if isinstance(body, bytes):
            data = body
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if extra:
            for k, v in extra.items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _read(self):
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n)) if n else {}

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "agent":
            self._agent_get(p); return
        if p in ("/", "/index.html", "/login"):
            if p == "/login" or not authed(self.headers):
                self._send(200, PAGE, "text/html")
                return
        if not authed(self.headers) and p != "/api/health":
            self._send(401, {"error": "unauthorized"}, extra={"Set-Cookie": "joo=; Path=/; Max-Age=0"})
            return
        if p == "/api/health": self._send(200, local_status()); return
        if p == "/api/status": self._send(200, {"local": local_status(), "nodes": node_report()}); return
        if p == "/api/nodes": self._send(200, load_nodes()); return

    def do_POST(self):
        p = self.path.split("?")[0]
        if MODE == "agent":
            if not self._agent_authed(): self._send(403, {"error": "bad token"}); return
            body = self._read()
            if p == "/apply":
                self._send(200, agent_apply(body.get("op", "restart")))
            elif p == "/update-cores":
                self._send(200, agent_update("cores"))
            elif p == "/update-script":
                self._send(200, agent_update("script"))
            elif p == "/status":
                self._send(200, local_status())
            else:
                self._send(404, {"error": "not found"})
            return

        if p == "/api/login":
            b = self._read()
            if b.get("pass", "") == SECRET.decode():
                cval = make_cookie("jooony")
                self._send(200, {"ok": True}, extra={"Set-Cookie": f"joo={cval}; Path=/; HttpOnly; SameSite=Lax"})
            else:
                self._send(401, {"error": "bad password"})
            return
        if p == "/api/logout":
            self._send(200, {"ok": True}, extra={"Set-Cookie": "joo=; Path=/; Max-Age=0"})
            return
        if p == "/api/nodes/add":
            b = self._read()
            ns = load_nodes()
            ip = re.sub(r'[^0-9a-zA-Z.:_-]', '', b.get("ip", ""))
            port = int(b.get("port", 8898)); token = b.get("token", "")
            if not ip or not token: self._send(400, {"error": "ip+token required"}); return
            ns.append({"ip": ip, "port": port, "token": token})
            save_nodes(ns); self._send(200, {"ok": True})
            return
        if p == "/api/nodes/remove":
            b = self._read()
            key = b.get("key")
            save_nodes([n for n in load_nodes() if not (f"{n['ip']}:{n['port']}" == key)])
            self._send(200, {"ok": True}); return
        if p == "/api/switch":
            b = self._read(); self._send(200, run_tunnel_op(f"switch:{b.get('mode','reality')}"))
            return
        if p == "/api/restart":
            self._send(200, run_tunnel_op("restart"))
            return
        if p == "/api/update":
            b = self._read(); self._send(200, run_update(b.get("cores", True), b.get("script", True)))
            return
        self._send(404, {"error": "not found"})

    def _agent_authed(self):
        return self.headers.get("X-Jooony-Token", "") == SECRET.decode()

    def _agent_get(self, p):
        if p == "/health":
            self._send(200, {"ok": True, "mode": "agent"})
        elif p == "/status":
            if self._agent_authed(): self._send(200, local_status())
            else: self._send(403, {"error": "bad token"})
        else:
            self._send(404, {"error": "not found"})

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Jooony Web Panel</title>
<style>
:root{--bg:#0b0f17;--card:#111827;--border:#1f2937;--fg:#f9fafb;--mut:#9ca3af;--acc:#34d399;--acc2:#10b981;--red:#f87171;--blue:#60a5fa}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--fg);min-height:100vh}
.wrap{max-width:640px;margin:0 auto;padding:16px}
h1{font-size:22px;margin:12px 0 8px;font-weight:700}
h2{font-size:15px;margin:16px 0 8px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.05em}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px;margin:12px 0}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
input{background:#0d1420;border:1px solid var(--border);border-radius:8px;padding:10px 12px;font-size:15px;color:var(--fg);width:100%;outline:none;transition:border-color .2s}
input:focus{border-color:var(--acc)}
button{background:var(--acc2);color:#022e22;border:none;border-radius:8px;padding:9px 14px;font-size:14px;font-weight:600;cursor:pointer;transition:opacity .2s}
button:hover{opacity:.85}
button.sec{background:var(--border);color:var(--fg)}
button.red{background:#7f1d1d;color:var(--red);font-size:13px}
.mut{color:var(--mut);font-size:13px}
.pill{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:600}
.ok{background:#064e3b;color:var(--acc)}.bad{background:#7f1d1d;color:var(--red)}
pre{white-space:pre-wrap;word-break:break-word;background:#0d1420;border:1px solid var(--border);border-radius:8px;padding:10px;font-size:12px;margin-top:8px}
.node{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:10px 0;border-bottom:1px solid var(--border)}
.node:last-child{border-bottom:none}
.hide{display:none}.center{text-align:center}
select{background:#0d1420;border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:14px;color:var(--fg);outline:none}
#out{min-height:4px}
</style>
</head>
<body>
<div class="wrap">

<div id="login" class="hide">
<h1 class="center" style="margin-top:40px">Jooony <span style="color:var(--mut);font-weight:400">Beta</span></h1>
<div class="card center">
<input id="pw" type="password" placeholder="Admin password" autofocus>
<button style="margin-top:10px;width:100%" id="blogin">Sign in</button>
<span id="lerr" style="color:var(--red);font-size:13px;display:block;margin-top:6px"></span>
</div>
</div>

<div id="app" class="hide">
<h1>Jooony <span style="color:var(--mut);font-weight:400">Beta</span></h1>

<div class="card">
<div class="row" style="justify-content:space-between">
<span class="mut">Local node</span>
<span class="pill" id="lstat">…</span>
</div>
<div class="mut" id="ldetail" style="margin-top:8px"></div>
<div class="row" style="margin-top:12px">
<button class="sec" onclick="api('/api/restart')">Restart</button>
<select id="smode"><option>reality</option><option>hy2</option><option>sgo</option></select>
<button class="sec" onclick="switchMode()">Switch</button>
</div>
</div>

<div class="card">
<h2>Nodes</h2>
<div id="nodes"><span class="mut">No foreign nodes yet.</span></div>
<div class="row" style="margin-top:10px">
<input id="nip" placeholder="IP" style="flex:2">
<input id="nport" placeholder="8898" style="width:80px">
<input id="ntok" placeholder="token" style="flex:2">
<button class="sec" onclick="addNode()">Add</button>
</div>
</div>

<div class="card">
<h2>Update</h2>
<div class="row">
<button onclick="api('/api/update',{cores:true,script:true})">Update Script &amp; Cores</button>
</div>
<div id="out" class="mut"></div>
</div>

<button class="sec" style="width:100%;margin:12px 0" onclick="api('/api/logout')">Sign out</button>
</div>
</div>
<script>
let _timer=null;
async function api(u,b){
  let r=await fetch(u,{method:b?'POST':'GET',headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});
  if(r.status===401){showLogin();return null}
  let j=await r.json().catch(()=>({}));
  let el=document.getElementById('out');
  if(el)el.textContent=Object.keys(j).length?JSON.stringify(j,null,1):'';
  return j;
}
function showLogin(){document.getElementById('login').classList.remove('hide');document.getElementById('app').classList.add('hide');if(_timer)clearInterval(_timer)}
async function refresh(){
  let r=await fetch('/api/status');
  if(r.status===401){showLogin();return}
  let d=await r.json();let l=d.local;
  document.getElementById('lstat').textContent=l.sb==='active'?'ACTIVE':'DOWN';
  document.getElementById('lstat').className='pill '+(l.sb==='active'?'ok':'bad');
  document.getElementById('ldetail').textContent='role='+ (l.role||'-')+'  mode='+(l.mode||'-')+'  port='+(l.port||'-')+'  sni='+(l.sni||'-');
  let nn=document.getElementById('nodes');nn.innerHTML='';
  if(!d.nodes||!d.nodes.length){nn.innerHTML='<span class="mut">No foreign nodes yet.</span>'}
  for(const n of d.nodes){
    const el=document.createElement('div');el.className='node';
    el.innerHTML='<div><b>'+n.ip+':'+n.port+'</b> <span class="pill '+(n.alive?'ok':'bad')+'">'+(n.alive?'UP':'DOWN')+'</span></div>';
    const b=document.createElement('button');b.className='red';b.textContent='Remove';
    b.onclick=()=>api('/api/nodes/remove',{key:n.ip+':'+n.port});
    el.appendChild(b);nn.appendChild(el);
  }
}
function addNode(){
  const ip=document.getElementById('nip').value.trim(),port=document.getElementById('nport').value||'8898',tok=document.getElementById('ntok').value.trim();
  if(!ip||!tok)return alert('IP and token required');
  api('/api/nodes/add',{ip,port,token:tok}).then(refresh);
}
function switchMode(){api('/api/switch',{mode:document.getElementById('smode').value})}
document.getElementById('blogin').onclick=async()=>{
  let r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pass:document.getElementById('pw').value})});
  if(r.status===200){showLogin();document.getElementById('login').classList.add('hide');document.getElementById('app').classList.remove('hide');refresh();_timer=setInterval(refresh,10000)}
  else document.getElementById('lerr').textContent='Wrong password';
};
// Boot: try to auto-refresh if we already have a valid cookie
fetch('/api/status').then(r=>{if(r.status===200){document.getElementById('login').classList.add('hide');document.getElementById('app').classList.remove('hide');refresh();_timer=setInterval(refresh,10000)}}).catch(()=>{});
</script>
</body>
</html>"""

Th = type("Th", (socketserver.ThreadingMixIn, socketserver.TCPServer),
          {"allow_reuse_address": True, "daemon_threads": True})

with Th(("0.0.0.0", PORT), H) as httpd:
    print(f"jooony web {MODE} on :{PORT}")
    httpd.serve_forever()
EOF
}

_web_remove() {
  systemctl disable --now jooony-web.service jooony-agent.service 2>/dev/null
  rm -f /etc/systemd/system/jooony-web.service /etc/systemd/system/jooony-agent.service
  rm -rf /opt/sb-tunnel/web
  systemctl daemon-reload
  ok "Web UI / Agent removed."
}


# ---------- Entry point ----------
need_root
install -d -m 0700 "$DIR"
install_wrapper
ensure_full_script "$0"
case ${1:-} in
  --auto-sni) auto_sni ;;
  --status)   show_status ;;
  --web-op)   web_op "${2:-}" ;;
  *)          menu ;;
esac