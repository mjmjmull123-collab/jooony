# jooony-panel — نسخه 2.1.3 (جووونی‌پنل)

پنل وب تک‌فایلی برای تانل‌های **ایران ⇄ خارج** بر پایهٔ **sing-box** و در صورت نیاز **هسته جووونی** (`core-v0.6.2`، Rust). با یک دستور همه‌چیز نصب می‌شود — بدون Docker و بدون وابستگی اضافه — کنار `3x-ui`، مرزبان یا تانل فعلی بی‌خطر است.

**لینک‌های سریع:** [📖 مستندات](https://mjmjmull123-collab.github.io/jooony/) · [🤖 ربات پشتیبانی و دونیت](https://t.me/Ss124support_bot) · [📝 تاریخچهٔ تغییرات](CHANGELOG.md) · [📦 ریلیزها](https://github.com/mjmjmull123-collab/jooony/releases) · [English](README.md)

> ⚠️ **توصیه مهم (موقت):** برای بهترین پایداری، فعلاً از اضافه کردن نود به روش دستی (کلاسیک) استفاده کنید. بهترین روش در حال حاضر این است که پنل اصلی جووونی را روی سرور ایران نصب کنید، سپس پنل/نود را روی سرورهای خارج نصب کرده و آدرس و توکن آن‌ها را به‌صورت دستی داخل پنل ایران وارد کنید تا سرورهای خارج مختلف را مستقیم به ایران متصل کنید. حالت Node v2 فعلاً آزمایشی و در حال بررسی/رفع اشکال است و به‌صورت موقت توصیه نمی‌شود.

## نصب سریع

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | bash
```

آدرس پنل، رمز عبور و `NODE_TOKEN` چاپ می‌شود. پیش‌فرض: `SB_DIR=/opt/sb-tunnel`، پورت `7788` (اگر پر باشد پورت آزاد بعدی، بدون ۷۷۷۷ و ۸۴۴۳). با `PANEL_PORT=... SB_DIR=... bash -` تغییر می‌دهید.

## به‌روزرسانی و حذف

```bash
# به‌روزرسانی — فقط باینری پنل؛ تانل‌ها، کانفیگ، رمز و ایجنت‌های Node v2 دست نمی‌خورند
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/update.sh | bash
# حذف — پیش‌نمایش موارد را نشان می‌دهد و قبل از پاک‌سازی [y/N] (پیش‌فرض: خیر) می‌پرسد
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/uninstall.sh | bash
```

به‌روزرسانی فقط باینری پنل را می‌سازد (بکاپ در `jooony-panel.bak`) و فقط `jooony-panel.service` را ری‌استارت می‌کند — هرگز جووونی‌کور یا تانل‌ها را نمی‌زند. **هرگز `uninstall.sh` را برای به‌روزرسانی اجرا نکنید**: `/opt/sb-tunnel` را پاک می‌کند. uninstall حالا پیش‌نمایش و `--dry-run` دارد و حذف کامل در برابر بکاپ تنظیمات تعاملی انتخاب می‌شود.

## امکانات کلیدی

- **جووونی‌کور (`core-v0.6.2`، Rust):** تانل‌های جفت ایران ⇄ خارج در `jc-tun-*` — `direct`/`reverse`، همیشه TCP+UDP ("both")، ترنسپورت‌های auto/tcp/httpupgrade+TLS/kcp، پروفایل‌های adaptive/balanced/ultra_speed/gaming.
- **تب sing-box:** VLESS+REALITY، Hysteria2، AnyTLS، SNI-Spoofing-Go با ویزارد ۵ مرحله‌ای و مسیرسنج پورت زنده.
- **Node v2:** ایجنت‌های WebSocket معکوس (یک WS خروجی، HMAC امضا شده، توکن یک‌بارمصرف ۱۵ دقیقه‌ای)، هماهنگ‌کنندهٔ یکپارچه با چرخهٔ شنونده-اول + بازگشت، وضعیت/پینگ هر تانل.
- **مانیتور TX/RX ایران:** داشبورد فقط سرورهای `role=iran` (قدیمی + Node v2) را جمع می‌زند، هرگز eth0 مادر.
- **HTTPS اختیاری Let's Encrypt (autocert):** fail-safe — در صورت شکست HTTP می‌ماند و پنل هرگز قفل نمی‌شود.
- **رابط موبایل‌محور Warm Daylight:** fa/en RTL/LTR، نوار خلاصهٔ داشبورد، نگهبان سه‌حالته، تب گزارش صادقانه.

## پشتیبانی و حمایت

رایگان است و باقی می‌ماند. برای ایده، گزارش باگ یا کمک کارت‌به‌کارت/کریپتو: **https://t.me/Ss124support_bot**.

- **USDT (BEP20 / شبکه BNB Smart Chain):** `0xA4427887465Debc20534641A1F2A035C8141097b` — فقط روی BNB Smart Chain.
- **USDT (TRC20 / شبکه Tron):** `TW12gL7wawPkd41nJUKhyJLLcLQyR3AbS6` — فقط روی Tron.

هر دارایی را فقط روی شبکهٔ مطابق خودش ارسال کنید؛ ارسال شبکهٔ اشتباه قابل بازیابی نیست.

## لایسنس

`core/` (هسته جووونی) تحت **PolyForm Noncommercial 1.0.0** است (به `core/LICENSE`): استفادهٔ فردی/غیرتجاری با ذکر منبع رایگان است؛ استفادهٔ تجاری/فروش نیاز به مجوز کتبی دارد (در صورت درخواست از https://github.com/mjmjmull123-collab/jooony/issues). `panel/` تحت این لایسنس نیست و شرایط جداگانه‌ای دارد.