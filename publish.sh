#!/usr/bin/env bash
set -euo pipefail

# Usage: ./publish.sh 1.8.5     (version WITHOUT leading 'v')
# Builds jooony-panel for linux/amd64 + linux/arm64, tags v<ver>, pushes,
# and creates a GitHub release with both assets (make_latest: false).
VER="${1:?usage: ./publish.sh <version without leading v>, e.g. ./publish.sh 1.8.5}"
TAG="v${VER}"
REPO="mjmjmull123-collab/jooony"
TOKEN_FILE="/root/.git-creds/github-token"
TOKEN="$(cat "$TOKEN_FILE")"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# Panel changes must be committed before a release.
if ! git diff --quiet -- panel/; then
  echo "error: uncommitted changes in panel/; commit first" >&2
  exit 1
fi

# Refuse to overwrite an existing tag (no -f).
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
  echo "error: tag $TAG already exists; refusing to overwrite" >&2
  exit 1
fi

echo "==> building jooony-panel $VER (amd64 + arm64)"
rm -rf dist && mkdir -p dist
( cd panel && GOOS=linux   GOARCH=amd64   go build -o "../dist/jooony-panel-linux-amd64"   . )
( cd panel && GOOS=linux   GOARCH=arm64  go build -o "../dist/jooony-panel-linux-arm64"  . )
ls -lh dist/

echo "==> tagging $TAG and pushing"
git tag "$TAG"
git push origin "$TAG"

echo "==> creating GitHub release $TAG (make_latest=false)"
PAYLOAD=$(printf '{"tag_name":"%s","name":"jooony-panel %s","body":"jooony-panel v%s — wires core-v0.6.0: always-on TCP+UDP (both) forwarding on every tunnel, protocol selector removed, transports auto/tcp/httpupgrade(+TLS toggle)/kcp (quic removed), 4 profiles (adaptive, balanced, ultra_speed, gaming) + TCPMux Stripe 1..8 or Auto."}' "$TAG" "$VER" "$VER")
RESP=$(curl -sS -X POST "https://api.github.com/repos/$REPO/releases" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/vnd.github+json" \
  -d "$PAYLOAD")
RELEASE_ID=$(printf '%s' "$RESP" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
UPLOAD_URL=$(printf '%s' "$RESP" | python3 -c 'import sys,json; print(json.load(sys.stdin)["upload_url"])')
UPLOAD_URL_BASE="${UPLOAD_URL%%\{*}"

echo "==> uploading assets"
for f in dist/jooony-panel-linux-amd64 dist/jooony-panel-linux-arm64; do
  NAME="$(basename "$f")"
  curl -sS -X POST "$UPLOAD_URL_BASE?name=$NAME" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/octet-stream" \
    --data-binary @"$f" >/dev/null
  echo "uploaded $NAME"
done

echo "RELEASE_ID=$RELEASE_ID"
echo "TAG=$TAG"
echo "URL=https://github.com/$REPO/releases/tag/$TAG"
