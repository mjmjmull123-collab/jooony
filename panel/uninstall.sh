#!/usr/bin/env bash
# jooony-panel — clean uninstaller
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash
#   ... | bash -s -- -y   (no prompt)
# Removes ONLY: jooony-panel + sb-tunnel systemd units, /usr/local/bin/jooony,
# and /opt/sb-tunnel. Never touches 3x-ui, Marzban, gre-panel, Docker, etc.
set -euo pipefail

if [ "${1:-}" != "-y" ] && [ -t 0 ]; then
  read -r -p "Remove jooony-panel, sb-tunnel and /opt/sb-tunnel? [y/N] " ans
  case "$ans" in
    y|Y|yes|YES) ;;
    *) echo "aborted"; exit 1 ;;
  esac
fi

systemctl stop jooony-panel sb-tunnel 2>/dev/null || true
systemctl disable jooony-panel sb-tunnel 2>/dev/null || true
rm -f /etc/systemd/system/jooony-panel.service \
      /etc/systemd/system/sb-tunnel.service \
      /usr/local/bin/jooony
systemctl daemon-reload 2>/dev/null || true
rm -rf /opt/sb-tunnel

echo "jooony uninstalled: jooony-panel, sb-tunnel, /opt/sb-tunnel removed. Other services untouched."
