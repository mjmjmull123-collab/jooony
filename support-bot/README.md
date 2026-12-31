# jooony-support-bot — isolated Telegram support & donate bot

Interactive installer + built-in admin control panel for the public bot
@Ss124support_bot (https://t.me/Ss124support_bot).

- Single ~5 MB static Go binary (stdlib only), systemd unit `jooony-support-bot.service`.
- Config in `/opt/jooony-support-bot/config.json` (atomic, chmod 600); only `BOT_TOKEN` and `ADMIN_CHAT_ID` live in `/opt/jooony-support-bot/.env` (chmod 600).
- User feedback (ideas/bugs with optional photo), donate page with one-tap copyable `<code>` tags, rate limit, ban/unban, broadcast with confirmation, stats, settings backup (`config.json` only — never `.env`).

## Install (one command, interactive)

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/support-bot/install.sh | bash
```

The installer prompts for `BOT_TOKEN`, `ADMIN_CHAT_ID`, optional card fields, builds/installs the static binary, writes the systemd unit, and runs `systemctl enable --now jooony-support-bot.service`. It never prints secrets and never touches `panel/`, `core/`, tunnels, nginx, or SSH.

## Moving to a new server

Run the same installer on the new host. Restore admin settings by sending config.json from the bot's **بکاپ تنظیمات** (Backup settings) button to ADMIN_CHAT_ID and placing it at `/opt/jooony-support-bot/config.json`, then restart the service. Never copy `.env`.
