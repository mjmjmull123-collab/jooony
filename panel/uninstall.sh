#!/usr/bin/env bash
#
# jooony uninstall — remove ONLY jooony-owned units, binaries and data.
#
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash
#   jooony uninstall          (asks yes/no, default NO)
#   jooony uninstall -y       (skip prompt)
#
# Never touches 3x-ui, Marzban, Docker, 9router, gre-panel, SSH, nginx, or any
# service that does not belong to jooony.
set -uo pipefail

SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
LOG() { printf '[jooony-uninstall] %s\n' "$*" >&2; }

ANSWER=""
case "${1:-}" in
  -y|--yes|yes|Y) ANSWER="yes" ;;
esac

ITEM_UNITS=(
  /etc/systemd/system/jooony-panel.service
  /etc/systemd/system/jooony-agent.service
  /etc/systemd/system/sb-tunnel-panel.service
  /etc/systemd/system/sb-tunnel.service
)
ITEM_GLOBS=(
  "/etc/systemd/system/jc-tun-*.service"
  "/etc/systemd/system/sb-tun-*.service"
)
ITEM_FILES=(
  /usr/local/bin/jooony
  /usr/local/bin/jooony-panel
  /usr/local/bin/jooony-core
  "$SB_DIR/bin/jooony-panel"
  "$SB_DIR/bin/jooony-core"
  /var/log/jooony-agent.log
  /var/log/jooony-panel.log
)
ITEM_DIRS=("$SB_DIR")

if [ -z "$ANSWER" ]; then
  echo "This will remove ONLY jooony-owned items:"
  echo "  - systemd units: jooony-panel.service, jooony-agent.service, sb-tunnel-panel.service,"
  echo "    sb-tunnel.service (legacy), jc-tun-*.service, sb-tun-*.service"
  echo "  - binaries: /usr/local/bin/jooony, jooony-panel, jooony-core, $SB_DIR/bin/*"
  echo "  - data dir: $SB_DIR (nodes, tunnels, panel.conf, configs, keys)"
  echo "  - jooony log files (/var/log/jooony-*)"
  echo "Other services (3x-ui, Marzban, Docker, gre-panel, SSH, nginx, ...) are NOT touched."
  printf "Are you sure? [y/N] "
  read -r ANSWER || true
fi
case "${ANSWER:-}" in
  -y|--yes|yes|YES|y|Y) ;;
  *) echo "aborted (nothing removed)."; exit 1 ;;
esac

# --- stop + disable jooony units --------------------------------------------
if command -v systemctl >/dev/null 2>&1; then
  for u in jooony-panel jooony-agent sb-tunnel-panel sb-tunnel \
           $(systemctl list-units --all --no-legend --no-pager 'jc-tun-*.service' 2>/dev/null | awk '{print $1}' | sed 's/\.service$//') \
           $(systemctl list-units --all --no-legend --no-pager 'sb-tun-*.service' 2>/dev/null | awk '{print $1}' | sed 's/\.service$//'); do
    [ -n "$u" ] || continue
    systemctl stop "$u.service" >/dev/null 2>&1 || true
    systemctl disable "$u.service" >/dev/null 2>&1 || true
  done
fi

# --- remove unit files -------------------------------------------------------
for f in "${ITEM_UNITS[@]}" "${ITEM_FILES[@]}"; do
  rm -f "$f" 2>/dev/null || true
done
for g in "${ITEM_GLOBS[@]}"; do
  rm -f $g 2>/dev/null || true
done
rm -f /var/log/jooony-*.log 2>/dev/null || true
for d in "${ITEM_DIRS[@]}"; do
  rm -rf "$d" 2>/dev/null || true
done
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed 'jc-tun-*.service' 'sb-tun-*.service' >/dev/null 2>&1 || true
fi
echo "jooony uninstalled: jooony units, binaries, $SB_DIR and jooony logs removed. Unrelated services untouched."
