# ربات پشتیبانی و donation تلگرامی جووونی — نسخه تنهایی

نصب تعاملی و پنل مدیریت ادمینی برای ربات عمومی @Ss124support_bot (https://t.me/Ss124support_bot).

- باینری استاتیک Go ~۵ مگابایت (فقط کتابخانهٔ استاندارد)، یونیت systemd `jooony-support-bot.service`.
- تنظیمات در `/opt/jooony-support-bot/config.json` (نوشتهٔ اتمیک، دسترسی 600); فقط `BOT_TOKEN` و `ADMIN_CHAT_ID` در `/opt/jooony-support-bot/.env` (دسترسی 600).
- بازخورد کاربران (ایده/باگ با عکس اختیاری)، صفحه حمایت مالی با تگ‌های `<code>` کپی یک کلیک، محدودیت نرخ، بن/آنبن، پیام همگانی با تایید، آمار و بکاپ تنظیمات (`config.json` فقط — هرگز `.env`).

## نصب (یک دستور، تعاملی)

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/support-bot/install.sh | bash
```

نصب‌کننده از `BOT_TOKEN`، `ADMIN_CHAT_ID` و فیلدهای کارت سوال می‌گیرد، باینری استاتیک را می‌سازد و نصب می‌کند، یونیت systemd را می‌نویسد و `systemctl enable --now jooony-support-bot.service` اجرا می‌کند. هرگز رمزها را نمایش نمی‌دهد و به `panel/`، `core/`، تانل‌ها، nginx و SSH دست نمی‌زند.

## انتقال به سرور جدید

نصب‌کننده را روی میزبان جدید اجرا کنید. تنظیمات ادمینی را با دکمهٔ **بکاپ تنظیمات** ربات در چت ادمین بگیرید و در `/opt/jooony-support-bot/config.json` قرار دهید، سپس سرویس را ری‌استارت کنید. هرگز `.env` را کپی نکنید.
