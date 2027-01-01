#!/usr/bin/env bash
#
# jooony update — atomically update the jooony-panel binary to the latest release.
#
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/update.sh | bash
#   jooony update
#
# Handles BOTH install layouts (v2.1.3):
#   - jooony-panel.service (Mother): default $SB_DIR/bin/jooony-panel
#   - jooony-agent.service (Node v2): default /usr/local/bin/jooony-panel
# For every target it writes a temp file in the SAME directory, chmods 0755,
# keeps a .bak copy, then renames over the target (atomic on Linux — never
# opens the running binary for writing, so "Text file busy" cannot happen)
# and restarts the owning unit.
#
# Never touches: port, password, NODE_TOKEN, DB, configs, jooony-core, tunnels.
set -uo pipefail

REPO="mjmjmull123-collab/jooony"
SB_DIR="${SB_DIR:-/opt/sb-tunnel}"
LOG() { printf '[jooony-update] %s\n' "$*" >&2; }
have() { command -v "${1:-}" >/dev/null 2>&1; }

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) LOG "unsupported architecture: $ARCH"; exit 1 ;;
esac

unit_file() { # UNIT -> path to unit file
  local u="$1" d
  for d in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
    if [ -f "$d/$u" ]; then printf '%s\n' "$d/$u"; return 0; fi
  done
  return 1
}
unit_exists() { # UNIT
  unit_file "$1" >/dev/null 2>&1 && return 0
  have systemctl && systemctl list-unit-files --no-legend 2>/dev/null | grep -q "^$1"
}
unit_bin() { # UNIT DEFAULT
  local u="$1" def="$2" uf b=""
  if uf="$(unit_file "$u")"; then
    b="$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$uf" | head -1)"
  fi
  printf '%s\n' "${b:-$def}"
}

# --- collect targets: "binary|unit" -----------------------------------------
TARGET_LIST=""
add_target() { # BIN UNIT
  local bin="$1" unit="${2:-}" old="$TARGET_LIST" line
  [ -n "$bin" ] || return 0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [ "${line%%|*}" = "$bin" ] && return 0
  done <<EOF
$old
EOF
  TARGET_LIST="${TARGET_LIST}${bin}|${unit}"$'\n'
}

if unit_exists jooony-agent.service; then
  add_target "$(unit_bin jooony-agent.service /usr/local/bin/jooony-panel)" "jooony-agent.service"
elif [ -x /usr/local/bin/jooony-panel ]; then
  add_target "/usr/local/bin/jooony-panel" ""
fi

if unit_exists jooony-panel.service; then
  add_target "$(unit_bin jooony-panel.service "$SB_DIR/bin/jooony-panel")" "jooony-panel.service"
elif [ -x "$SB_DIR/bin/jooony-panel" ]; then
  add_target "$SB_DIR/bin/jooony-panel" ""
fi

if [ -z "$(printf '%s' "$TARGET_LIST" | tr -d '[:space:]')" ]; then
  LOG "jooony-panel binary not found (checked /usr/local/bin/jooony-panel, $SB_DIR/bin/jooony-panel and systemd units) — install first"
  exit 1
fi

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

# Optional SHA256 verification (safe fallback if the asset is absent).
SHA_URL="$URL.sha256"
SHA_TMP="$(mktemp)"
if fetch "$SHA_URL" "$SHA_TMP" >/dev/null 2>&1 && [ -s "$SHA_TMP" ]; then
  EXPECTED="$(awk '{print $1}' "$SHA_TMP" | head -1)"
  ACTUAL="$(sha256sum "$TMP" 2>/dev/null | awk '{print $1}')"
  if [ -n "$EXPECTED" ] && [ "$EXPECTED" != "$ACTUAL" ]; then
    rm -f "$SHA_TMP"; LOG "SHA256 mismatch (expected $EXPECTED, got $ACTUAL) — aborting"; exit 1
  fi
  LOG "SHA256 verified ($ACTUAL)"
else
  LOG "warning: no sha256 asset found for this release — skipping checksum"
fi
rm -f "$SHA_TMP"

# --- atomic swap per target --------------------------------------------------
swap_bin() { # BIN
  local bin="$1" dir base tmp
  dir="$(dirname "$bin")"
  base="$(basename "$bin")"
  mkdir -p "$dir" || return 1
  # Temp file lives in the SAME directory → rename(2) never crosses filesystems.
  tmp="$(mktemp "$dir/.${base}.new.XXXXXX")" || return 1
  if ! install -m 0755 "$TMP" "$tmp"; then
    rm -f "$tmp"; return 1
  fi
  if [ -f "$bin" ]; then
    cp -a "$bin" "$bin.bak" || { rm -f "$tmp"; LOG "backup failed for $bin — aborting"; return 1; }
  fi
  # mv unlinks the old inode from the name (never opens the running binary for
  # writing → no ETXTBSY / "Text file busy"); the running process keeps its
  # old inode until the owning unit restarts.
  if ! mv -f "$tmp" "$bin"; then
    rm -f "$tmp"; LOG "swap failed for $bin — original intact"; return 1
  fi
  LOG "updated $bin ($SIZE bytes); previous kept as $bin.bak"
  return 0
}

restart_unit() { # UNIT
  local unit="$1" port="" i
  [ -n "$unit" ] || return 0
  if ! have systemctl; then
    LOG "systemd not available — restart $unit manually to apply $TAG"
    return 0
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [ "$unit" = "jooony-panel.service" ]; then
    if systemctl restart jooony-panel.service >/dev/null 2>&1; then
      LOG "restarted jooony-panel.service"
    else
      LOG "warning: systemctl restart jooony-panel.service failed"
    fi
    port="$(grep -o 'PANEL_PORT=[0-9]*' "$(unit_file "$unit" 2>/dev/null)" 2>/dev/null | head -1 | cut -d= -f2)"
    port="${port:-$(grep -o 'PANEL_PORT=[0-9]*' "$SB_DIR/panel.conf" 2>/dev/null | head -1 | cut -d= -f2)}"
    port="${port:-7788}"
    HEALTHY=0
    for i in $(seq 1 15); do
      if have curl && curl -fsS --max-time 2 "http://127.0.0.1:${port}/api/health" >/dev/null 2>&1; then
        LOG "panel healthy on port $port ($TAG)"; HEALTHY=1; break
      fi
      sleep 1
    done
    if [ "$HEALTHY" != "1" ]; then
      LOG "panel did not come up healthy on port $port — restoring from .bak"
      if [ -f "$SB_DIR/bin/jooony-panel.bak" ]; then
        mv -f "$SB_DIR/bin/jooony-panel.bak" "$SB_DIR/bin/jooony-panel"
        systemctl restart jooony-panel.service >/dev/null 2>&1 || true
        LOG "restored previous binary; run systemctl status jooony-panel.service"
      fi
    fi
  else
    if systemctl restart "$unit" >/dev/null 2>&1; then
      LOG "restarted $unit"
    else
      LOG "warning: restart $unit failed; run: systemctl restart $unit"
    fi
    for i in $(seq 1 15); do
      if systemctl is-active --quiet "$unit" 2>/dev/null; then
        LOG "$unit active ($TAG)"; break
      fi
      sleep 1
    done
  fi
}

UPDATED=""
while IFS='|' read -r TBIN TUNIT; do
  [ -n "${TBIN:-}" ] || continue
  if swap_bin "$TBIN"; then
    restart_unit "${TUNIT:-}"
    UPDATED="${UPDATED}${TBIN} (${TUNIT:-no unit}) "
  else
    LOG "update failed for $TBIN"
    exit 1
  fi
done <<EOF
$TARGET_LIST
EOF

echo "jooony-panel updated to $TAG (${UPDATED}; config, port, password, NODE_TOKEN, jooony-core and tunnels untouched)."
