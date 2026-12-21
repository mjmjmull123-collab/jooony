#!/usr/bin/env bash
# panel/publish.sh — build jooony-panel release and publish mirror files
# usage: publish.sh <version> '<changelog note>'
# builds /tmp/jooony-panel-v3 (panel/ module root), writes version.json,
# uploads binaries + install.sh + install-node.sh + version.json to $PUBLISH_REMOTE:$PUBLISH_REMOTE_DIR
set -euo pipefail

VERSION="${1:-1.0.0}"
CHANGELOG="${2:-}"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$(mktemp -d -t jooony-panel-v3.XXXXXX)"
BINARY="$BUILD_DIR/jooony-panel-linux-amd64"
trap 'rm -rf "$BUILD_DIR"' EXIT
REMOTE="${PUBLISH_REMOTE:?set PUBLISH_REMOTE=user@mirror-host}"
REMOTE_DIR="${PUBLISH_REMOTE_DIR:-/var/www/jooony}"

ARCH="$(go env GOARCH)"

echo "[publish] version=$VERSION arch=$ARCH"

for a in amd64 arm64; do
  ( cd "$REPO_DIR" && GOOS=linux GOARCH="$a" go build -o "$BUILD_DIR/jooony-panel-linux-$a" . )
done

# version.json served by the mirror at http://sb.jooony.ir/version.json
cat > "$BUILD_DIR/version.json" <<EOF
{
  "version": "$VERSION",
  "changelog": $(printf '%s' "$CHANGELOG" | jq -Rs .),
  "url": "http://sb.jooony.ir/jooony-panel-linux-amd64",
  "url_arm64": "http://sb.jooony.ir/jooony-panel-linux-arm64"
}
EOF

# One command: binaries + installers + manifest to the mirror web root
ssh "$REMOTE" "mkdir -p '$REMOTE_DIR'"
scp "$BUILD_DIR/jooony-panel-linux-amd64" "$BUILD_DIR/jooony-panel-linux-arm64" \
    "$REPO_DIR/install.sh" "$REPO_DIR/install-node.sh" "$BUILD_DIR/version.json" "$REMOTE:$REMOTE_DIR/"

echo "[publish] done: $REMOTE_DIR/ jooony-panel-linux-{amd64,arm64} install.sh install-node.sh version.json"
