#!/usr/bin/env bash
# jooony-support-bot — interactive installer (Go stdlib, isolated).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/support-bot/install.sh | bash
#   or: sudo bash support-bot/install.sh
set -euo pipefail

BOT_DIR="${BOT_DIR:-/opt/jooony-support-bot}"
UNIT_NAME="jooony-support-bot.service"
UNIT_DEST="${UNIT_DEST:-/etc/systemd/system/${UNIT_NAME}}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
REPO_URL="${JOOONY_REPO_URL:-https://github.com/mjmjmull123-collab/jooony}"
REPO_REF="${JOOONY_REPO_REF:-main}"

die() { echo "error: $*" >&2; exit 1; }

# Interactive prompts must come from a real TTY, even when this script is
# piped through `curl ... | bash` (stdin is the script itself in that case).
if [ -t 0 ]; then
	exec 3<&0
else
	exec 3<>/dev/tty || die "interactive terminal required (run on a real TTY)"
fi

ask() {
	local prompt="$1" var="$2" answer
	printf '%s' "$prompt" >&2
	read -r answer <&3 || die "input ended"
	printf -v "$var" '%s' "$answer"
}

ask_secret() {
	local prompt="$1" var="$2" answer
	printf '%s' "$prompt" >&2
	read -rsp '' answer <&3 || die "input ended"
	printf '\n' >&2
	printf -v "$var" '%s' "$answer"
}

ask_yn() {
	local prompt="$1" answer
	printf '%s' "$prompt" >&2
	read -r answer <&3 || die "input ended"
	case "${answer:-}" in
		y|Y) return 0 ;;
		*) return 1 ;;
	esac
}

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0)"

# Locate the source tree: either next to this script, under ./support-bot, or
# fetched from GitHub when piped via curl | bash.
SOURCE_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
	SD="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	if [ -f "$SD/main.go" ] && [ -f "$SD/jooony-support-bot.service" ]; then
		SOURCE_DIR="$SD"
	elif [ -f "$SD/support-bot/main.go" ] && [ -f "$SD/support-bot/jooony-support-bot.service" ]; then
		SOURCE_DIR="$SD/support-bot"
	fi
fi
if [ -z "$SOURCE_DIR" ] && [ -f "$PWD/support-bot/main.go" ]; then
	SOURCE_DIR="$PWD/support-bot"
fi
if [ -z "$SOURCE_DIR" ]; then
	command -v curl >/dev/null 2>&1 || die "curl required to fetch source"
	tmp_fetch="$(mktemp -d)"
	trap 'rm -rf "$tmp_fetch"' EXIT
	curl -fsSL "${REPO_URL}/archive/refs/heads/${REPO_REF}.tar.gz" | tar -xz -C "$tmp_fetch" --strip-components=1
	if [ -d "$tmp_fetch/support-bot" ]; then
		SOURCE_DIR="$tmp_fetch/support-bot"
	else
		die "support-bot source not found in fetched archive"
	fi
fi
[ -f "$SOURCE_DIR/main.go" ] || die "main.go not found in $SOURCE_DIR"
[ -f "$SOURCE_DIR/jooony-support-bot.service" ] || die "jooony-support-bot.service not found in $SOURCE_DIR"
[ -f "$SOURCE_DIR/go.mod" ] || die "go.mod not found in $SOURCE_DIR"

command -v go >/dev/null 2>&1 || die "Go toolchain not found. Install Go 1.22+ (https://go.dev/dl/) and re-run."
GO_VER="$(go env GOVERSION 2>/dev/null || true)"
if ! printf '%s' "$GO_VER" | grep -Eq 'go1\.(2[2-9]|[3-9][0-9])'; then
	die "Go 1.22+ required (found ${GO_VER:-unknown})"
fi

install -d -m 755 "$BOT_DIR"

# Build first so we never install a broken binary.
BUILD_TMP="$BOT_DIR/.jooony-support-bot.new.$$"
(
	cd "$SOURCE_DIR"
	GOOS=linux GOARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" \
		CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$BUILD_TMP" .
)
[ -s "$BUILD_TMP" ] || die "build failed"
install -m 0755 "$BUILD_TMP" "$BOT_DIR/jooony-support-bot"
rm -f "$BUILD_TMP"

# Optional env helper.
read_env_value() {
	local key="$1"
	[ -f "$BOT_DIR/.env" ] || return 0
	grep -E "^${key}=" "$BOT_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2- | sed 's/^"//;s/"$//'
}

BOT_TOKEN=""
ADMIN_CHAT_ID=""
CARD_NUMBER=""
CARD_OWNER=""
EXISTING_ENV_VALID=false
if [ -f "$BOT_DIR/.env" ]; then
	EXISTING_TOKEN="$(read_env_value BOT_TOKEN)"
	EXISTING_ADMIN="$(read_env_value ADMIN_CHAT_ID)"
	if [ -n "$EXISTING_TOKEN" ] && [ -n "$EXISTING_ADMIN" ]; then
		EXISTING_ENV_VALID=true
	fi
fi

CREATE_ENV=true
if [ "$EXISTING_ENV_VALID" = "true" ]; then
	if ask_yn "Existing .env with BOT_TOKEN and ADMIN_CHAT_ID found. Keep existing .env? [Y/n]: "; then
		CREATE_ENV=false
		CARD_NUMBER="$(read_env_value CARD_NUMBER)"
		CARD_OWNER="$(read_env_value CARD_OWNER)"
		echo "Keeping existing .env (values not printed)." >&2
	else
		if ! ask_yn "Re-create .env (all values will be re-entered; existing .env will be replaced)? [y/N]: "; then
			echo "Aborted: .env left unchanged." >&2
			exit 0
		fi
	fi
else
	if [ -f "$BOT_DIR/.env" ]; then
		echo "Existing .env is incomplete (missing BOT_TOKEN/ADMIN_CHAT_ID); prompting for all values." >&2
	fi
fi

if [ "$CREATE_ENV" = "true" ]; then
	while :; do
		ask_secret "BOT_TOKEN (input hidden): " BOT_TOKEN
		[ -n "$BOT_TOKEN" ] && break
		echo "BOT_TOKEN cannot be empty." >&2
	done
	while :; do
		ask "ADMIN_CHAT_ID (numeric Telegram user id): " ADMIN_CHAT_ID
		if printf '%s' "$ADMIN_CHAT_ID" | grep -Eq '^[0-9]+$'; then
			break
		fi
		echo "ADMIN_CHAT_ID must be numeric." >&2
	done
	# Optional card fields; empty skips.
	ask_secret "CARD_NUMBER (optional, Enter to skip, input hidden): " CARD_NUMBER
	ask "CARD_OWNER (optional, Enter to skip): " CARD_OWNER
	# If updating and user skipped, keep the previous non-empty values.
	if [ -z "$CARD_NUMBER" ] && [ -n "$EXISTING_ENV_VALID" ] && [ "$EXISTING_ENV_VALID" = "true" ]; then
		OLD_CARD="$(read_env_value CARD_NUMBER)"
		OLD_OWNER="$(read_env_value CARD_OWNER)"
		if [ -n "$OLD_CARD" ]; then
			CARD_NUMBER="$OLD_CARD"
		fi
		if [ -z "$CARD_OWNER" ] && [ -n "$OLD_OWNER" ]; then
			CARD_OWNER="$OLD_OWNER"
		fi
	fi
	# Normalize card number (strip spaces/dashes) for .env cleanliness.
	CARD_NUMBER="$(printf '%s' "$CARD_NUMBER" | tr -d '[:space:]-' | tr -d '–')"
	ENV_TMP="$BOT_DIR/.env.tmp.$$"
	chmod 600 "$ENV_TMP" 2>/dev/null || true
	{
		printf 'BOT_TOKEN=%s\n' "$BOT_TOKEN"
		printf 'ADMIN_CHAT_ID=%s\n' "$ADMIN_CHAT_ID"
		printf 'CARD_NUMBER=%s\n' "$CARD_NUMBER"
		printf 'CARD_OWNER=%s\n' "$CARD_OWNER"
	} > "$ENV_TMP"
	chmod 600 "$ENV_TMP"
	mv -f "$ENV_TMP" "$BOT_DIR/.env"
	chmod 600 "$BOT_DIR/.env"
	echo "BOT_TOKEN saved (hidden); ADMIN_CHAT_ID saved; CARD_NUMBER saved (hidden if provided)." >&2
else
	echo "Keeping existing .env." >&2
fi

# Never overwrite an existing config.json.
if [ -f "$BOT_DIR/config.json" ]; then
	echo "Existing config.json found — left untouched (admin settings preserved)." >&2
else
	if [ -x "$BOT_DIR/jooony-support-bot" ]; then
		"$BOT_DIR/jooony-support-bot" -dir "$BOT_DIR" -init >/dev/null 2>&1 || true
	fi
	if [ ! -f "$BOT_DIR/config.json" ]; then
		echo "warning: config.json was not created; the bot will create it on first start." >&2
	fi
fi

# Install unit + start.
install -m 0644 "$SOURCE_DIR/jooony-support-bot.service" "$UNIT_DEST"
"$SYSTEMCTL" daemon-reload
"$SYSTEMCTL" enable "$UNIT_NAME" >/dev/null 2>&1 || true
"$SYSTEMCTL" restart "$UNIT_NAME" >/dev/null 2>&1 || true
"$SYSTEMCTL" enable --now "$UNIT_NAME" >/dev/null 2>&1 || true
echo "---" >&2
echo "service status: $(systemctl is-active "$UNIT_NAME" 2>/dev/null || true)" >&2
if "$SYSTEMCTL" is-active --quiet "$UNIT_NAME"; then
	echo "jooony-support-bot is ACTIVE. Panel: /admin in Telegram." >&2
else
	echo "service is inactive (likely BOT_TOKEN/ADMIN_CHAT_ID still empty in .env)." >&2
	echo "Fill them, then run: systemctl enable --now $UNIT_NAME" >&2
fi
echo "DONE. Config: $BOT_DIR/config.json | Unit: $UNIT_DEST" >&2
