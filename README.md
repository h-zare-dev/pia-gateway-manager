# PIA Gateway Manager

[Architecture reference](docs/architecture.md) · [Installation and operations](lab/README.md) · [Agent handoff](AGENTS.md)

مدیریت چند تونل مستقل WireGuard برای Private Internet Access روی لینوکس. کل پروژه به‌صورت مستقل در پوشهٔ **`lab/`** قرار دارد و روی یک Bridge خصوصی مشترک با فورواردینگ کرنل (`nftables`) و بررسی دوتایی بدون Xray کمکی اجرا می‌شود.

**هیچ کشور، پورت یا ساب‌نتی در مخزن هاردکد نیست.** هنگام راه‌اندازی، ابزار `lab/configure.py` تمام این مقادیر را به‌صورت تعاملی از کاربر می‌پرسد (یا در حالت غیرتعاملی از ایجنت/اسکریپت دریافت می‌کند) و `lab/config.local.json` را با مجوز `0600` می‌سازد.

**وضعیت نسخه** — دو حالت شبکه پشتیبانی می‌شود:
- **`kernel` (پیش‌فرض پایدار):** Bridge خصوصی مشترک + Gluetun + Shadowsocks + `nftables` (`pia_gateway_kernel`).
- **`host_wg` (آزمایشی روی `development`):** اتصال مستقیم به اینترفیس WireGuard کرنل میزبان (`wg-pia-<cc>-<nn>`) بدون Docker، بدون Gluetun، بدون Shadowsocks و با پشتیبانی پیش‌فرض TCP+UDP و DNS رمزنگاری‌شدهٔ DoH (`balancer-pia-dns`).

تست‌های خودکار ساختار تنظیمات و رفتار کنترل‌کننده را بررسی می‌کنند. عملکرد واقعی، پایداری، مصرف CPU، جلوگیری از نشت DNS/IPv6 و حفظ کشور خروجی باید روی سرور آزمایشی اندازه‌گیری شوند.

## مسیر ترافیک

حالت `kernel`:

    VLESS client → PasarGuard / Xray → country port (direct or balanced) or per-slot test port
                 → local Shadowsocks → nftables (pia_gateway_kernel) → Gluetun → kernel WireGuard → PIA

حالت آزمایشی `host_wg` (بدون Docker و Shadowsocks):

    VLESS client → PasarGuard / Xray (freedom + sockopt.mark + DoH pia-dns)
                 → ip rule (fwmark → table + blackhole/prohibit) + nftables (inet pia_host_wg)
                 → host kernel WireGuard (wg-pia-<cc>-<nn>) → PIA

## راه‌اندازی برای انسان (تعاملی)

با کاربر `root` روی میزبان لینوکس:

```bash
git clone https://github.com/h-zare-dev/pia-gateway-manager.git /opt/pia-ss-lab
cd /opt/pia-ss-lab/lab
bash install.sh
```

`install.sh` اگر `config.local.json` وجود نداشته باشد، به‌صورت خودکار ویزارد تعاملی `python3 configure.py` را باز می‌کند که لیست زندهٔ کشورهای PIA را نمایش می‌دهد و به‌ترتیب این موارد را می‌پرسد:
- استراتژی مسیریابی (`direct` / `leastLoad` / `roundRobin`)
- کد دوحرفی کشورها، تعداد اسلات (و در صورت نیاز اندیس‌های غیرمتوالی `slots`)
- پورت تولید هر کشور (`balancer_port`)، پورت تست (`test_port_start`)، پورت شادوساکس محلی (`shadowsocks_port_start`) و پورت checker موقت (`probe_port_start`) — همراه با بررسی تداخل پورت
- ساب‌نت خصوصی RFC1918 و گیت‌وی (با تخصیص خودکار IP اسلات‌ها و چک هم‌پوشانی روت و Docker)
- تنظیمات WireGuard/Shadowsocks (`mtu`، `keepalive`، `cipher`، `shadowsocks_format`)، `include_test_ports`، `interface_names` و `quality`
- نام کاربری و رمز عبور PIA در `lab/.env` (با مجوز `0600`)

پس از نصب، تونل اول را با گارد منابع بالا بیاورید، کشور خروجی و سلامت نود را بررسی کنید و سپس بقیه را فعال کنید:

```bash
bash stage.sh --first
python3 gateway.py status
bash stage.sh
python3 gateway.py report
```

## راه‌اندازی برای ایجنت هوش مصنوعی و اتوماسیون (غیرتعاملی)

هیچ پرامپت TTY یا فایل پیش‌فرض شخصی لازم نیست؛ ایجنت می‌تواند کل پیکربندی را با خروجی ساخت‌یافته (`--json`) انجام دهد:

```bash
cd /opt/pia-ss-lab/lab
python3 configure.py --countries --json          # ۱. دریافت لیست زندهٔ کشورها و تعداد سرورها
python3 configure.py --print-schema [--mode host_wg]    # ۲. دریافت اسکیمای استاندارد JSON (فقط placeholder)
python3 configure.py --spec /path/spec.json --check-only --json   # ۳. اعتبارسنجی بدون نوشتن فایل
bash install.sh --spec /path/spec.json           # ۴. ساخت config.local.json (0600)، نصب Xray و سرویس‌ها
```

یا با فلگ‌های مستقیم (بدون نیاز به فایل جدا):

```bash
# حالت پیش‌فرض kernel (Gluetun + Shadowsocks):
python3 configure.py \
  --strategy <direct|leastLoad|roundRobin> \
  --country <CC>:<REPLICAS>:<BALANCER_PORT>:<TEST_START>:<SS_START>:<PROBE_START> \
  --subnet <RFC1918_CIDR> --gateway <GATEWAY_IP> \
  --ss-format <legacy|flat> --json

# حالت آزمایشی host_wg (بدون Docker و Shadowsocks):
python3 configure.py --mode host_wg \
  --strategy <direct|leastLoad|roundRobin> \
  --country <CC>:<REPLICAS>:<BALANCER_PORT>:<TEST_START>:<MARK_START>:<TABLE_START> \
  --json
```

> اگر `config.local.json` موجود نباشد و `bash install.sh` بدون TTY و بدون `--spec` اجرا شود، با خطای واضح و بدون کپی کردن هیچ پیش‌فرض پنهانی متوقف می‌شود. فایل `lab/.env` (با `PIA_USER` و `PIA_PASS` و دسترسی `0600`) در حالت غیرتعاملی باید از قبل توسط اپراتور قرار داده شود.

## تغییر کشور و پورت

فقط فایل محلی **`lab/config.local.json`** را ویرایش کنید (یا دوباره `python3 configure.py --force` / `--spec` بزنید). ابتدا `plan` را ببینید؛ `apply` تنظیمات را ثبت می‌کند و `stage` فقط تونل‌های ثبت‌نشده را راه می‌اندازد:

```bash
python3 gateway.py plan
python3 gateway.py apply
bash stage.sh
```

اگر `plan` حذف یا بازسازی نشان داد، قبل از تأیید (`--confirm-changes`) بخش [مدیریت تغییرات](lab/README.md#changes) را بخوانید.

## ساختار مخزن و ماژول‌ها

مرجع کامل معماری، اسکیمای `config.local.json`، فرمول پورت‌ها و دستورات CLI در [docs/architecture.md](docs/architecture.md) قرار دارد.

| مسیر | نقش |
| :--- | :--- |
| `lab/configure.py` | پیکربندی دوگانه: ویزارد تعاملی برای انسان و حالت `--spec` / `--country` / `--json` برای ایجنت |
| `lab/pia.py` | توابع مشترک API سرویس PIA، تولید کلید/کانفیگ WireGuard، نوشتن اتمیک و تست مستقیم اینترنت |
| `lab/layout.py` | اعتبارسنجی تنظیمات و تولید Compose و خروجی‌های Xray (`test`، `panel`) |
| `lab/host_wg.py` | حالت آزمایشی مستقیم WireGuard روی کرنل میزبان (`wg-pia-<cc>-<nn>` و `inet pia_host_wg`) |
| `lab/kernel_forward.py` | مدیریت Bridge اختصاصی `pia-ss-lab_shared` (`enable_icc=false`) و جدول `nftables` (`pia_gateway_kernel`) |
| `lab/direct_check.py` | بررسی هم‌زمان HTTP خصوصی (`:8888`) و `ss-local` موقت (بدون Xray کمکی) |
| `lab/gateway.py` | کنترلر اصلی (`plan`، `apply`، `start`، `status`، `check`، `refresh`، `report`، `forward` و مدیریت veth) |
| `lab/quality.py` | پایش اختیاری سرعت RX/TX، لتنسی/جیتر نسبی، blacklist و چرخش خودکار endpoint |
| `lab/interface_names.py` | نام‌گذاری آزمایشی و اختیاری `veth-<cc>-<nn>` روی میزبان با بازگردانی امن |
| `lab/panel_profile.py` | تولید فایل آفلاین `runtime/pasarguard.json` از روی تمپلیت رمزنگاری‌شده‌ی `VLESS_TCP_NOTLS_WIRE` |
| `lab/metrics.py` | ثبت ساعتی متریک‌ها تا ۷۲ ساعت در `runtime/metrics/` و خلاصه‌سازی با `report` |
| `lab/preflight.py` / `bootstrap.py` | بررسی تداخل پورت‌ها، تفاوت سرویس‌ها و نصب Xray پین‌شده با چک SHA-256 |
| `lab/install.sh` / `stage.sh` / `uninstall.sh` | نصب دوگانه، فعال‌سازی مرحله‌ای با گارد منابع نود `node` و حذف تمیز سرویس‌ها |
| `lab/pia-ss-lab*.{service,timer}` | بازیابی قوانین `nftables` هنگام بوت و اجرای دوره‌ای بررسی سلامت |

## حالت‌های مسیریابی و سازگاری Xray

| `routing.strategy` | توضیحات | Xray کمکی |
| :--- | :--- | :--- |
| `direct` *(پیش‌فرض)* | ۱ اسلات به‌ازای هر کشور؛ پورت کشور مستقیم به همان خروجی وصل می‌شود | ندارد |
| `leastLoad` | چند اسلات به‌ازای هر کشور با `burstObservatory` (`1m`) و `fallbackTag: BLOCK` | ندارد |
| `roundRobin` | چند اسلات به‌ازای هر کشور با `observatory` هم‌زمان (`10s`) و `fallbackTag: BLOCK` | ندارد |

- **نام بالانسر:** به‌صورت یکنواخت از کد دوحرفی کشور ساخته می‌شود (`balancer-pia-<cc>`).
- **اسلات‌های غیرمتوالی:** از طریق `countries[].slots` می‌توان اندیس‌های پراکنده را بدون تغییر نام سرویس یا چرخش کلید حفظ کرد. فرمول پورت هر اسلات: `start + (index - 1)`.
- **سازگاری فرمت Shadowsocks در Xray:** کلید `routing.shadowsocks_format` مقدار `legacy` (`settings.servers` برای `Xray 26.11.9`) یا `flat` (فیلدهای مستقیم زیر `settings` برای `Xray 26.12.22`) را می‌پذیرد.
- **آستانهٔ سرعت و کیفیت به‌ازای کشور یا اسلات:** با `quality.countries.<cc>` و `quality.slots.<tag>` می‌توان برای هر لوکیشن یا حتی هر اسلات خاص، `download_mbps`، `upload_mbps`، `latency_floor_ms` و `jitter_ms` متفاوت گذاشت (اولویت: `slot → country → global`). همچنین جیتر نسبی (`25%`) و backoff نمایی پس از rollbackهای متوالی به‌صورت خودکار جلوی چرخش‌های بی‌فایده را می‌گیرند.
- **`observatory` در حالت `roundRobin`:** خروجی `layout.py` اکنون کلید استاندارد `probeURL` تولید می‌کند.
- **پورت‌های تست هر اسلات (Guardian):** با `routing.include_test_ports` تعیین می‌شود که پورت‌های مستقیم `test_port` در `panel.json` نیز خروجی داده شوند یا فقط در `test.json` لوپ‌بک بمانند.
- **مرزهای میزبان:** تنظیمات بافرهای TCP کرنل، `tcp_notsent_lowat`، تنظیمات حافظهٔ Go در Xray و ایمپورت دستی پروفایل در پاسارگاد بر عهدهٔ اپراتور/Ansible است.

## حفاظت از اطلاعات

- نام کاربری و پسورد PIA در `lab/.env` روی میزبان ذخیره می‌شوند. کلیدها و پسوردهای تولیدی در `lab/runtime/` می‌مانند.
- فایل‌های محلی، خروجی JSON، نسخهٔ پشتیبان و محتوای کامل `docker inspect` را منتشر نکنید.
- هیچ پل ارتباطی عمومی بدون احراز هویت برای تست نسازید. ترافیک UDP در این نسخه مسدود است.
- بررسی سلامت، اتصال HTTPS را می‌سنجد. دسترسی به سرویس‌های خاص را باید جداگانه آزمایش کرد.

## Development

Run from `lab/` with Python 3.10+ and Linux. No PIA credentials or personal configs are required for offline tests (synthetic fixtures live in `lab/fixtures.py`).

```bash
python3 -m unittest -v
for script in *.sh; do bash -n "$script"; done
```

CI checks generated Compose, nftables syntax, standalone Xray validation (`legacy` and `flat`), `configure.py`, and host veth naming. Review [AGENTS.md](AGENTS.md) before deploying.
