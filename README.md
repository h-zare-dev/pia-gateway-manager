# PIA Gateway Manager · v0.3.0 candidate

[Architecture reference](docs/architecture.md) · [Installation and operations](lab/README.md) · [Agent handoff](AGENTS.md) · [Optimized example](lab/config.direct.example.json) · [Legacy published mode](lab/config.example.json) · [Legacy pilot](docs/legacy-pilot.md)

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

## ساختار مخزن و ماژول‌ها

مرجع کامل معماری، اسکیمای `config.local.json`، فرمول پورت‌ها و دستورات CLI در [docs/architecture.md](docs/architecture.md) قرار دارد.

| مسیر | نقش |
| :--- | :--- |
| `lab/layout.py` | اعتبارسنجی تنظیمات و تولید Compose و خروجی‌های Xray (`test`، `probe`، `panel`) |
| `lab/kernel_forward.py` | مدیریت Bridge اختصاصی `pia-ss-lab_shared` (`enable_icc=false`) و جدول `nftables` (`pia_gateway_kernel`) |
| `lab/direct_check.py` | بررسی هم‌زمان HTTP خصوصی (`:8888`) و `ss-local` موقت (بدون Xray کمکی) |
| `lab/gateway.py` | کنترلر اصلی (`plan`، `apply`، `start`، `status`، `check`، `refresh`، `report`، `forward` و مدیریت veth) |
| `lab/quality.py` | پایش اختیاری سرعت RX/TX، لتنسی/جیتر نسبی، blacklist و چرخش خودکار endpoint |
| `lab/interface_names.py` | نام‌گذاری آزمایشی و اختیاری `veth-<cc>-<nn>` روی میزبان با بازگردانی امن |
| `lab/panel_profile.py` | تولید فایل آفلاین `runtime/pasarguard.json` از روی تمپلیت رمزنگاری‌شده‌ی `VLESS_TCP_NOTLS_WIRE` |
| `lab/metrics.py` | ثبت ساعتی متریک‌ها تا ۷۲ ساعت در `runtime/metrics/` و خلاصه‌سازی با `report` |
| `lab/preflight.py` / `bootstrap.py` | بررسی تداخل پورت‌ها، محاسبهٔ تفاوت سرویس‌ها و نصب Xray پین‌شده با چک SHA-256 |
| `lab/install.sh` / `stage.sh` / `uninstall.sh` | نصب، فعال‌سازی مرحله‌ای با گارد منابع نود `node` و حذف تمیز سرویس‌ها |
| `lab/pia-ss-lab*.{service,timer}` | بازیابی قوانین `nftables` هنگام بوت و اجرای دوره‌ای بررسی سلامت |
| `compose.yaml` و `manager.py` | پایلوت اولیهٔ مستقل (`v0.1`؛ فقط توابع کمکی PIA/crypto/probe آن در `lab/` ایمپورت می‌شوند) |

## حالت‌های کانفیگ و سازگاری Xray

| قالب نمونه | شبکه و فورواردینگ | مسیریابی Xray | Xray کمکی |
| :--- | :--- | :--- | :--- |
| `lab/config.direct.example.json` *(پیش‌فرض نصب تازه)* | Bridge مشترک + `nftables` (`3` تونل مستقیم) | `direct` (۱ اسلات به‌ازای هر کشور) | ندارد |
| `lab/config.kernel.example.json` *(اختیاری)* | Bridge مشترک + `nftables` (`10` اسلات، `5×2`) | `leastLoad` یا `roundRobin` | فقط در صورت `direct: false` |
| `lab/config.example.json` *(قدیمی)* | Bridge و `docker-proxy` جدا به‌ازای هر اسلات (`15` اسلات، `5×3`) | `leastLoad` | موقت در زمان تست |

- **اسلات‌های غیرمتوالی:** از طریق آرایهٔ اختیاری `countries[].slots` می‌توان اندیس‌های پراکنده (مثل `[2, 3]`) را بدون تغییر نام سرویس یا چرخش کلید حفظ کرد. فرمول پورت هر اسلات: `start + (index - 1)`.
- **سازگاری فرمت Shadowsocks در Xray:** کلید `routing.shadowsocks_format` مقدار `legacy` (`settings.servers` برای `Xray 26.11.9`) یا `flat` (فیلدهای مستقیم زیر `settings` برای `Xray 26.12.22`) را می‌پذیرد.
- **نکته‌ی `observatory` برای ایمپورت در پاسارگاد:** در حالت `roundRobin`، `layout.py` فعلاً کلید `probeUrl` (با `rl` کوچک) تولید می‌کند؛ در صورت نیاز به اعتبارسنج سخت‌گیر در پنل پاسارگاد، کلید را قبل از ایمپورت به `probeURL` بررسی کنید.
- **پورت‌های تست هر اسلات (Guardian):** با `routing.include_test_ports` تعیین می‌شود که پورت‌های مستقیم `test_port` در `panel.json` نیز خروجی داده شوند یا فقط در `test.json` لوپ‌بک بمانند.
- **مرزهای میزبان:** تنظیمات بافرهای TCP کرنل، `tcp_notsent_lowat`، تنظیمات حافظهٔ Go در Xray و ایمپورت دستی پروفایل در پاسارگاد بر عهدهٔ اپراتور/Ansible است و توسط این مخزن تغییر نمی‌کند.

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
