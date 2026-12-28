#!/usr/bin/env bash
#
# jooony update — update ONLY the jooony-panel binary to the latest release.
#
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/update.sh | bash
#   jooony update
#
# Never touches: port, password, NODE_TOKEN, DB, configs, jooony-core, tunnels.
# Backs up the current binary to jooony-panel.bak, swaps atomically, restarts
# only jooony-panel.service.
set -uo pipefail

REPO="mjmjmull123-collab/jooony"
SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
BIN="$SB_DIR/bin/jooony-panel"
LOG() { printf '[jooony-update] %s\n' "$*" >&2; }
have() { command -v "${1:-}" >/dev/null 2>&1; }

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) LOG "unsupported architecture: $ARCH"; exit 1 ;;
esac

[ -x "$BIN" ] || { LOG "jooony-panel binary not found at $BIN (install first)"; exit 1; }

fetch() { # url out
  if have curl; then
    curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 "$1" -o "$2"
  elif have wget; then
    wget -q -O "$2" "$1"
  else
    LOG "curl or wget required"; return 1
  fi
}

fetch_stdout() { # url -> stdout
  if have curl; then curl -fsSL --retry 2 --connect-timeout 15 --max-time 30 "$1"
  elif have wget; then wget -q -O - "$1"
  fi
}

# --- latest release tag ------------------------------------------------------
TAG="$(fetch_stdout "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
  | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | cut -d'"' -f4)"
if [ -z "${TAG:-}" ] && have python3; then
  TAG="$(fetch_stdout "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name",""))' 2>/dev/null || true)"
fi
[ -n "${TAG:-}" ] || { LOG "could not determine latest release tag from GitHub"; exit 1; }
LOG "latest release: $TAG"

URL="https://github.com/$REPO/releases/download/$TAG/jooony-panel-linux-$ARCH"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

LOG "downloading $URL"
if ! fetch "$URL" "$TMP" || [ ! -s "$TMP" ]; then
  LOG "download failed: $URL"; exit 1
fi
SIZE="$(stat -c %s "$TMP" 2>/dev/null || echo 0)"
if [ "$SIZE" -lt 1000000 ]; then
  LOG "downloaded file too small ($SIZE bytes) — aborting"; exit 1
fi
MAGIC="$(od -An -tx1 -N4 "$TMP" 2>/dev/null | tr -d ' \n')"
if [ "$MAGIC" != "7f454c46" ]; then
  LOG "downloaded file is not an ELF binary — aborting"; exit 1
fi

# --- backup + atomic swap ----------------------------------------------------
cp -a "$BIN" "$BIN.bak" || { LOG "backup failed — aborting"; exit 1; }
install -m 0755 "$TMP" "$BIN.new" || { LOG "staging failed — aborting"; exit 1; }
mv -f "$BIN.new" "$BIN" || { LOG "swap failed — original intact"; exit 1; }
LOG "panel binary updated ($SIZE bytes); previous kept as $BIN.bak"

# --- restart only jooony-panel ----------------------------------------------
if have systemctl && systemctl list-unit-files jooony-panel.service >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl restart jooony-panel.service >/dev/null 2>&1 || LOG "warning: restart failed; run: systemctl restart jooony-panel"
  PORT="$(grep -o 'PANEL_PORT=[0-9]*' /etc/systemd/system/jooony-panel.service 2>/dev/null | head -1 | cut -d= -f2)"
  PORT="${PORT:-7788}"
  for i in $(seq 1 15); do
    if have curl && curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
      LOG "panel healthy on port $PORT ($TAG)"; break
    fi
    sleep 1
  done
else
  LOG "systemd unit not found — restart jooony-panel manually to apply $TAG"
fi
echo "jooony-panel updated to $TAG (config, port, password, NODE_TOKEN, jooony-core and tunnels untouched)."
