#!/usr/bin/env bash
#
# jooony uninstall — preview, dry-run, and keep-config options.
#
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash -s -- --dry-run
#   jooony uninstall            (interactive, default: Cancel — nothing changed)
#   jooony uninstall -y        (skip the menu, go straight to full wipe)
#
# Never touches 3x-ui, Marzban, Docker, gre-panel, SSH, nginx, ufw, SSH keys,
# /root/backup-cli/, or the jooony-support-bot — only jooony-owned items.
#
set -uo pipefail

SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
LOG() { printf '[jooony-uninstall] %s\n' "$*" >&2; }

MODE="interactive"   # interactive | dry-run
ANSWER=""
for a in "$@"; do
  case "$a" in
    --dry-run) MODE="dry-run" ;;
    -y|--yes|yes|YES|y|Y) ANSWER="yes" ;;
  esac
done

have() { command -v "${1:-}" >/dev/null 2>&1; }

human_size() {
  local p="$1" s
  [ -e "$p" ] || { echo "0 B"; return; }
  s="$(stat -c %s "$p" 2>/dev/null || echo 0)"
  [ "$s" -ge 1073741824 ] 2>/dev/null && { echo "$((s / 1073741824)) GB"; return; }
  [ "$s" -ge 1048576 ]     2>/dev/null && { echo "$((s / 1048576)) MB"; return; }
  [ "$s" -ge 1024 ]        2>/dev/null && { echo "$((s / 1024)) KB"; return; }
  echo "${s} B"
}

# --- discover jooony-owned items (only existing ones) -----------------------
shopt -s nullglob

UNITS=()
[ -f /etc/systemd/system/jooony-panel.service ]  && UNITS+=("jooony-panel.service")
[ -f /etc/systemd/system/jooony-agent.service ]  && UNITS+=("jooony-agent.service")
[ -f /etc/systemd/system/sb-tunnel-panel.service ] && UNITS+=("sb-tunnel-panel.service (legacy)")
[ -f /etc/systemd/system/sb-tunnel.service ]      && UNITS+=("sb-tunnel.service (legacy)")

TUN_UNITS=()
for f in /etc/systemd/system/jc-tun-*.service /etc/systemd/system/sb-tun-*.service; do
  TUN_UNITS+=("$(basename "$f")")
done

BINS=()
for b in /usr/local/bin/jooony /usr/local/bin/jooony-panel /usr/local/bin/jooony-core \
         "$SB_DIR/bin/jooony-panel" "$SB_DIR/bin/jooony-core"; do
  [ -e "$b" ] && BINS+=("$b")
done

LOGS=()
for l in /var/log/jooony-*.log; do LOGS+=("$l"); done

EXTRAS=()
for e in "$SB_DIR/certs" "$SB_DIR/cache" "$SB_DIR/tmp" "$SB_DIR/backup"; do
  [ -e "$e" ] && EXTRAS+=("$e")
done

shopt -u nullglob

DATA_EXISTS=0
[ -d "$SB_DIR" ] && DATA_EXISTS=1

# --- preview ---------------------------------------------------------------
print_preview() {
  local i
  echo "================================================================"
  echo " jooony uninstall — PREVIEW (nothing removed yet)"
  echo "================================================================"
  echo
  echo "The following jooony-owned items exist on this machine:"
  echo
  if [ ${#UNITS[@]} -gt 0 ] || [ ${#TUN_UNITS[@]} -gt 0 ]; then
    echo "[systemd units]  (will be stopped, disabled, and removed)"
    for i in "${UNITS[@]}"; do echo "  - $i"; done
    for i in "${TUN_UNITS[@]}"; do echo "  - $i"; done
    echo
  fi
  if [ ${#BINS[@]} -gt 0 ]; then
    echo "[binaries]  (will be removed)"
    for i in "${BINS[@]}"; do echo "  - $i  ($(human_size "$i"))"; done
    echo
  fi
  if [ ${#LOGS[@]} -gt 0 ]; then
    echo "[log files]  (will be removed)"
    for i in "${LOGS[@]}"; do echo "  - $i  ($(human_size "$i"))"; done
    echo
  fi
  if [ ${#EXTRAS[@]} -gt 0 ]; then
    echo "[cert / cache / tmp / backup under jooony paths]  (will be removed)"
    for i in "${EXTRAS[@]}"; do echo "  - $i  ($(human_size "$i"))"; done
    echo
  fi
  if [ "$DATA_EXISTS" = "1" ]; then
    echo "[data directory]  (will be removed — configs, nodes, tunnels, keys, panel.conf)"
    echo "  - $SB_DIR  ($(human_size "$SB_DIR"))"
    echo
  fi
  echo "================================================================"
  echo "WILL NOT be touched:"
  echo "  - Other services: 3x-ui, Marzban, Docker, gre-panel, SSH, nginx, ufw"
  echo "  - /root/backup-cli/ (legacy CLI backup)"
  echo "  - jooony-support-bot (/opt/jooony-support-bot)"
  echo "  - SSH keys, firewall rules, and any non-jooony file"
  echo "================================================================"
  echo
}

print_preview

# --- dry-run: print and exit 0 ---------------------------------------------
if [ "$MODE" = "dry-run" ]; then
  LOG "dry-run: preview printed above; nothing was stopped or removed."
  exit 0
fi

# --- legacy -y: skip menu, go to full wipe (still requires second confirm) ---
if [ -n "$ANSWER" ]; then
  choice="1"
else
  echo "Choose an action:"
  echo "  [0] انصراف / Cancel (default, Enter) — nothing will be changed"
  echo "  [1] حذف کامل و بی‌اثر / Full clean remove — stop/disable jooony services, remove binaries, systemd units, configs, data, logs, and /opt/sb-tunnel/ (NO backup)"
  echo "  [2] حذف با نگه‌داشتن تنظیمات / Remove but keep config backup — back up config/data to /root/jooony-config-backup-YYYYMMDD-HHMMSS/ (chmod 600), then remove services, binaries, logs, and /opt/sb-tunnel/"
  echo
  printf "[0/1/2] Choose (default 0): "
  choice=""
  if [ -t 0 ]; then
    read -r choice || true
  elif [ -c /dev/tty ] 2>/dev/null; then
    read -r choice < /dev/tty 2>/dev/null || true
  fi
  choice="${choice:-0}"
fi

case "$choice" in
  0|"")
    echo "aborted (nothing removed)."
    exit 1
    ;;
  1)
    # second confirmation (y/N, default N)
    confirm=""
    printf "Full wipe without backup. Are you sure? [y/N] "
    if [ -t 0 ]; then
      read -r confirm || true
    elif [ -c /dev/tty ] 2>/dev/null; then
      read -r confirm < /dev/tty 2>/dev/null || true
    fi
    case "${confirm:-}" in
      y|Y|yes|YES) ;;
      *) echo "aborted (nothing removed)."; exit 1 ;;
    esac
    ;;
  2)
    # no second confirmation; back up first
    BACKUP_DIR="/root/jooony-config-backup-$(date +%Y%m%d-%H%M%S)"
    if [ "$DATA_EXISTS" = "1" ]; then
      mkdir -p "$BACKUP_DIR" 2>/dev/null || { echo "could not create backup dir" >&2; exit 1; }
      chmod 700 "$BACKUP_DIR"
      cp -a "$SB_DIR/." "$BACKUP_DIR/" 2>/dev/null || true
      find "$BACKUP_DIR" -type f -exec chmod 600 {} + 2>/dev/null || true
      LOG "config/data backed up to $BACKUP_DIR (chmod 600)"
    else
      LOG "no $SB_DIR to back up; nothing to copy"
    fi
    ;;
  *)
    echo "aborted (nothing removed)."
    exit 1
    ;;
esac

# --- stop + disable jooony units --------------------------------------------
if have systemctl; then
  for u in jooony-panel jooony-agent sb-tunnel-panel sb-tunnel "${TUN_UNITS[@]%.service}"; do
    [ -n "$u" ] || continue
    systemctl stop "$u.service" >/dev/null 2>&1 || true
    systemctl disable "$u.service" >/dev/null 2>&1 || true
  done
fi

# --- remove unit files -------------------------------------------------------
rm -f /etc/systemd/system/jooony-panel.service \
      /etc/systemd/system/jooony-agent.service \
      /etc/systemd/system/sb-tunnel-panel.service \
      /etc/systemd/system/sb-tunnel.service 2>/dev/null || true
for g in /etc/systemd/system/jc-tun-*.service /etc/systemd/system/sb-tun-*.service; do
  [ -e "$g" ] && rm -f "$g" 2>/dev/null || true
done

# --- remove binaries ---------------------------------------------------------
rm -f /usr/local/bin/jooony /usr/local/bin/jooony-panel /usr/local/bin/jooony-core 2>/dev/null || true
rm -f "$SB_DIR/bin/jooony-panel" "$SB_DIR/bin/jooony-core" 2>/dev/null || true

# --- remove logs -------------------------------------------------------------
rm -f /var/log/jooony-*.log 2>/dev/null || true

# --- remove data dir ---------------------------------------------------------
rm -rf "$SB_DIR" 2>/dev/null || true

if have systemctl; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed 'jc-tun-*.service' 'sb-tun-*.service' >/dev/null 2>&1 || true
fi

if [ "$choice" = "2" ]; then
  echo "jooony uninstalled: jooony units, binaries, $SB_DIR and jooony logs removed. Config/data backup kept at $BACKUP_DIR."
else
  echo "jooony uninstalled: jooony units, binaries, $SB_DIR and jooony logs removed. Unrelated services untouched."
fi
exit 0