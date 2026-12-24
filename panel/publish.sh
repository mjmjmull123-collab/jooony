#!/usr/bin/env bash
# panel/publish.sh — build jooony-panel and publish a GitHub Release (with both
# binaries). No mirror uploads.
# usage: publish.sh <version> '<changelog note>'
# GitHub token: GITHUB_TOKEN env, else the token embedded in git origin.
set -euo pipefail

VERSION="${1:-1.5.4}"
CHANGELOG="${2:-}"
REPO="${GITHUB_REPO:-mjmjmull123-collab/jooony}"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$(mktemp -d -t jooony-panel-v3.XXXXXX)"
trap 'rm -rf "$BUILD_DIR"' EXIT

TOK="${GITHUB_TOKEN:-}"
if [ -z "$TOK" ]; then
  TOK="$(git -C "$REPO_DIR" remote get-url origin 2>/dev/null | sed -E 's#https://x-access-token:([^@]+)@.*#\1#')"
fi
if [ -z "$TOK" ] || [ "$TOK" = "$(git -C "$REPO_DIR" remote get-url origin)" ]; then
  echo "[publish] missing token (set GITHUB_TOKEN)" >&2
  exit 1
fi

echo "[publish] version=$VERSION repo=$REPO"
for a in amd64 arm64; do
  ( cd "$REPO_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$a" go build -o "$BUILD_DIR/jooony-panel-linux-$a" . )
done

REL_JSON="$(curl -s -X POST -H "Authorization: Bearer $TOK" -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/$REPO/releases" \
  -d "$(jq -n --arg tag "v$VERSION" --arg body "$CHANGELOG" '{tag_name:$tag,name:$tag,body:$body,make_latest:"true"}')")"
REL_ID="$(echo "$REL_JSON" | jq -r '.id // empty')"
if [ -z "$REL_ID" ]; then
  REL_ID="$(curl -s -H "Authorization: Bearer $TOK" "https://api.github.com/repos/$REPO/releases/tags/v$VERSION" | jq -r '.id // empty')"
  [ -n "$REL_ID" ] || { echo "[publish] could not create/find release" >&2; exit 1; }
  curl -s -X PATCH -H "Authorization: Bearer $TOK" -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/$REPO/releases/$REL_ID" \
    -d "$(jq -n --arg body "$CHANGELOG" '{body:$body,make_latest:"true"}')" >/dev/null
fi
# Replace any existing assets with the same name.
for a in amd64 arm64; do
  AID="$(curl -s -H "Authorization: Bearer $TOK" "https://api.github.com/repos/$REPO/releases/$REL_ID/assets" \
    | jq -r --arg n "jooony-panel-linux-$a" '.[] | select(.name==$n) | .id' | head -1)"
  [ -z "$AID" ] || curl -s -X DELETE -H "Authorization: Bearer $TOK" "https://api.github.com/repos/$REPO/releases/assets/$AID" >/dev/null
  UPL="https://uploads.github.com/repos/$REPO/releases/$REL_ID/assets?name=jooony-panel-linux-$a"
  curl -s -X POST -H "Authorization: Bearer $TOK" -H "Content-Type: application/octet-stream" \
    --data-binary "@$BUILD_DIR/jooony-panel-linux-$a" "$UPL" | jq -r '"  " + .name + " " + (.state // "error")'
done
echo "[publish] done: release v$VERSION (latest)"
