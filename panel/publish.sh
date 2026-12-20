#!/usr/bin/env bash
# panel/publish.sh — build jooony-panel release and publish mirror files
# usage: publish.sh <version> '<changelog note>'
# builds /tmp/jooony-panel-v3 (panel/ module root), writes version.json,
# uploads binary + install.sh + version.json to root@185.126.6.181:/var/www/jooony/
set -euo pipefail

VERSION="${1:?usage: $0 <version> '<changelog note>'}"
CHANGELOG="${2:-}"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$(mktemp -d -t jooony-panel-v3.XXXXXX)"
BINARY="$BUILD_DIR/jooony-panel-linux-amd64"
trap 'rm -rf "$BUILD_DIR"' EXIT
REMOTE="root@185.126.6.181"
REMOTE_DIR="/var/www/jooony"

ARCH="$(go env GOARCH)"

echo "[publish] version=$VERSION arch=$ARCH"

(
  cd "$REPO_DIR"
  GOOS=linux GOARCH="$ARCH" go build -o "$BINARY" .
)

# version.json served by the mirror at http://sb.jooony.ir/version.json
cat > "$BUILD_DIR/version.json" <<EOF
{
  "version": "$VERSION",
  "changelog": $(printf '%s' "$CHANGELOG" | jq -Rs .),
  "url": "http://sb.jooony.ir/jooony-panel-linux-$ARCH"
}
EOF

# One command: binary + installer + manifest to the mirror web root
ssh "$REMOTE" "mkdir -p '$REMOTE_DIR'"
scp "$BINARY" "$REPO_DIR/install.sh" "$BUILD_DIR/version.json" "$REMOTE:$REMOTE_DIR/"

echo "[publish] done: $REMOTE_DIR/jooony-panel-linux-$ARCH install.sh version.json"
