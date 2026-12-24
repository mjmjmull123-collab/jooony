# jooony-panel — نسخهٔ 1.5.5

پنل وب تک‌فایلی برای تانل‌های **ایران ⇄ خارج** بر پایهٔ **[sing-box](https://github.com/SagerNet/sing-box)** و در صورت نیاز **هستهٔ جونی** (Rust، ضد-DPI).
با یک دستور همه‌چیز نصب می‌شود؛ بدون Docker و بدون وابستگی اضافه — کنار `3x-ui`، مرزبان یا تانل فعلی بی‌خطر است.

English: [README.md](README.md) · تاریخچهٔ نسخه‌ها: [CHANGELOG.md](CHANGELOG.md)

## نصب (یک خطی)

```bash
curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/install.sh | bash
```

در پایان فقط **سه خط** چاپ می‌شود: آدرس پنل، رمز عبور، `NODE_TOKEN`. پیش‌فرض: `SB_DIR=/opt/sb-tunnel`، پورت `7788` (اگر پر باشد پورت آزاد بعدی، بدون ۷۷۷۷ و ۸۴۴۳). با `PANEL_PORT=... SB_DIR=... bash -` تغییر می‌دهید.

## حذف (Uninstall)

```bash
jooony uninstall            # با تأیید y/N؛ برای رد کردن پرسش -y
```

فقط `jooony-panel`، `sb-tunnel`، `/opt/sb-tunnel` و `/usr/local/bin/jooony` حذف می‌شوند — 3x-ui، مرزبان، gre-panel، Docker و بقیه دست نمی‌خورند.

## امکانات

| | |
|---|---|
| **پنل** | ویزارد ۵ مرحله‌ای تانل جفت با مسیرسنج زنده · موتورها: VLESS+Reality، Hysteria2، AnyTLS، SNI-Spoof · فوروارد چندپورت/بازه · اسکنر SNI · نگهبان سه‌حالته · تب گزارش صادقانه · رابط موبایل‌محور فارسی/انگلیسی · بررسی و اعمال به‌روزرسانی |
| **«هسته جونی»** | تانل‌های jooony-core (Rust) در `jc-tun-*` · `direct` / `reverse` · ترنسپورت‌های `tcp`/`tls`/`httpupgrade`/`ws`/`auto` · ۴ پروفایل: عادی (balanced) / گیمینگ (gaming) / پهنای‌باند بالا (throughput) / ضد-DPI سنگین (stealth) · نوار ترافیک زنده (Mbps، اتصال‌ها، وضعیت واقعی) · نصب باینری از GitHub Releases |

## افزودن نود (یک خطی)

زبانهٔ **سرورها** → کپی دستور اتصال → اجرا روی سرور دوم:

```bash
curl -fsSL http://<mother>:7788/install-node.sh | MOTHER_URL=http://<mother>:7788 NODE_TOKEN=<token> ROLE=iran bash -
```

نود ابتدا باینری را **از خود پنل مادر** می‌گیرد، بعد از گیت‌هاب — پس حتی با فیلتر بودن گیت‌هاب هم وصل می‌شود.

## جزئیات

- [تاریخچهٔ نسخه‌ها](CHANGELOG.md) — تغییرات نسخه‌به‌نسخه (v1.3.1 ← v1.7.2)
- [GitHub Releases](https://github.com/mjmjmull123-collab/jooony/releases) — باینری‌ها و جزئیات ریلیزها
- CLI قدیمی: `jooony.sh` (`bash <(curl -fsSL .../main/jooony.sh)`) بدون پنل وب هم کار می‌کند.
- مدیریت: `systemctl status|restart jooony-panel` · فایل‌های محرمانه در گیت نیستند.

## لایسنس

`core/` (هسته جونی) تحت لایسنس PolyForm Noncommercial 1.0.0 است
(راجع به `core/LICENSE`): استفاده فردی / غیرتجاری با ذکر منبع رایگان است؛
استفاده تجاری، فروش یا بسته‌بندی در پنل‌های پولی نیاز به مجوز خطی از نویسنده دارد
(لایسنس تجاری در صورت درخواست در دسترس است).
`panel/` تحت این لایسنس نیست و شرایط جداگانه‌ای دارد.
