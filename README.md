# PIA Gateway Manager · v0.3.0 candidate

[Installation and operations](lab/README.md) · [Agent handoff](AGENTS.md) · [Optimized example](lab/config.direct.example.json) · [Legacy published mode](lab/config.example.json) · [Legacy pilot](docs/legacy-pilot.md)

مدیریت چند تونل مستقل WireGuard برای Private Internet Access روی لینوکس. نسخهٔ جدید در پوشهٔ **lab/** قرار دارد. سرویس‌های نسخهٔ اولیه در ریشهٔ مخزن مستقل مانده‌اند.

**وضعیت نسخه** — آزمایشی، فقط TCP. تست‌های خودکار ساختار تنظیمات و رفتار کنترل‌کننده را بررسی می‌کنند. عملکرد واقعی، پایداری، مصرف CPU و حفظ کشور خروجی باید روی سرور مقصد اندازه‌گیری شوند.

## مسیر ترافیک

    VLESS client → PasarGuard / Xray → direct country or Guardian port
                 → local Shadowsocks → Gluetun → kernel WireGuard → PIA

نصب تازه به‌صورت پیش‌فرض سه تونل مستقل روی یک Bridge خصوصی مشترک می‌سازد. هر پورت مستقیماً به یک خروجی وصل است. پورت‌های کانتینر منتشر نمی‌شوند و nftables ترافیک محلی را به Shadowsocks می‌رساند. برای بررسی سلامت، HTTP خصوصی و Shadowsocks هر دو باید پاسخ بدهند. برای تست دوم ابزار `ss-local` از بستهٔ `shadowsocks-libev` لازم است. بررسی دوره‌ای Xray اجرا نمی‌کند.

| کشور | پورت مستقیم | تست Guardian | Shadowsocks محلی |
|---|---:|---:|---:|
| ایتالیا IT | 2001 | 21002 | 19012 |
| اتریش AT | 2004 | 24001 | 19031 |
| سوئیس CH | 2005 | 25002 | 19022 |

برای حالت ده‌تونلی با بالانسر، [نمونهٔ قبلی](lab/config.kernel.example.json) همچنان در دسترس است.

نگاشت بالا فقط نمونه نصب تازه است؛ فایل محلی موجود و شناسه‌های تونل‌ها را تغییر ندهید. نسخه به‌صورت خودکار نصب فعال را به معماری تازه مهاجرت نمی‌دهد. راهنمای [شبکه بهینه](lab/README.md#kernel-forwarding) را بخوانید.

## شروع کار

۱. مشخصات میزبان، پورت‌ها، ظرفیت شبکه‌های Docker و وضعیت نود را طبق [راهنمای نصب](lab/README.md#preflight) ثبت کنید. اگر نود زیر بار است، اجازهٔ نصب به معنی اجازهٔ تغییر پروفایل نود نیست.

۲. در یک نصب تازه روی میزبان تست، با کاربر root از مسیر زیر استفاده کنید. پیش از نصب از نسخهٔ بازبینی‌شدهٔ کد استفاده کنید.

```bash
git clone https://github.com/h-zare-dev/pia-gateway-manager.git /opt/pia-ss-lab
cd /opt/pia-ss-lab/lab
test -e config.local.json || install -m 600 config.direct.example.json config.local.json
python3 gateway.py countries
python3 gateway.py plan
bash install.sh
bash stage.sh --first
python3 gateway.py status
```

۳. اولین تونل در تنظیمات پیش‌فرض ایتالیا است. کشور خروجی، سلامت نود و منابع را بررسی کنید. اگر آزمون موفق بود، ادامه دهید.

```bash
bash stage.sh
python3 gateway.py status
python3 gateway.py report
```

نصب به‌صورت خودکار پروفایل پاسارگارد را تغییر نمی‌دهد. تا وقتی ترافیک واقعی به این مسیرها هدایت نشود، گزارش ظرفیت فقط بار آزمایش و بررسی سلامت را نشان می‌دهد.

## تغییر کشور و پورت

فقط فایل محلی **lab/config.local.json** را ویرایش کنید. تغییرات نمونهٔ مخزن روی فایل محلی اعمال نمی‌شوند. ابتدا plan را ببینید. apply تنظیمات را ثبت می‌کند. stage فقط تونل‌های ثبت‌نشده را راه می‌اندازد.

```bash
python3 gateway.py plan
python3 gateway.py apply
bash stage.sh
```

اگر plan حذف یا بازسازی نشان داد، قبل از تأیید، بخش [مدیریت تغییرات](lab/README.md#changes) را بخوانید. تغییر تعداد یک کشور به بازسازی همهٔ کانتینرها نیاز ندارد. تغییر سراسری رمزنگاری یا MTU روی همهٔ تونل‌ها اثر می‌گذارد.

## حفاظت از اطلاعات

- نام کاربری و پسورد PIA در lab/.env روی میزبان ذخیره می‌شوند. کلیدها و پسوردهای تولیدی در lab/runtime/ می‌مانند.
- فایل‌های محلی، خروجی JSON، نسخهٔ پشتیبان و محتوای کامل docker inspect را منتشر نکنید. دسترسی root یا Docker امکان مشاهدهٔ اسرار را دارد.
- هیچ پل ارتباطی عمومی بدون احراز هویت برای تست نسازید. ترافیک UDP در این نسخه مسدود است.
- بررسی سلامت، اتصال HTTPS را می‌سنجد. دسترسی به Gemini و وضعیت حساب را باید جداگانه با Guardian آزمایش کرد.

## Development

Run from lab/ with Python 3.10+ and Linux. No PIA credentials are required for offline tests.

```bash
python3 -m unittest -v
for script in *.sh; do bash -n "$script"; done
```

CI also checks generated Compose and standalone Xray configurations. Review [AGENTS.md](AGENTS.md) before deploying. The original root-level compose.yaml and manager.py remain the legacy pilot.
