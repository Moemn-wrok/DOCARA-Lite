# 🚀 DOCARA-Lite (v7.2 Public Release)

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B%20(Zero%20Deps)-00ADD8.svg)](https://go.dev/)
[![Architecture](https://img.shields.io/badge/Arch-ARMv5%20%7C%20ARMv7%20%7C%20ARM64%20%7C%20MIPS-green.svg)](#4-لغات-البرمجة-والمكتبات-المطلوبة-للبناء)
[![RAM Usage](https://img.shields.io/badge/RAM-13.5MB%20Portal%20%7C%209MB%20Vault-orange.svg)](#2-متطلبات-أجهزة-الراوتر-والمواصفات)

**نظام هوتسبوت (Captive Portal) وإدارة باقات وسرعات وتحكم شبكي متكامل يعمل مباشرةً داخل أجهزة الراوتر المنزلية (مثل ZTE H1601P V9 و ZTE F670L) عبر فلاشة USB وبدون الحاجة لسيرفر خارجي أو ميكروتيك.**

> **المؤلف وصاحب المشروع:** **Dr. Ahmed Reda Abdella**  
> **المستودع الرسمي:** `https://github.com/DrAhmedReda/DOCARA-Lite`  
> **الرخصة:** مفتوح المصدر تحت رخصة **GNU GPLv3** (تسمح بالاستخدام والتطوير المجاني مع إلزام حفظ حقوق المؤلف ونشر أي تعديلات مفتوحة المصدر بنفس الرخصة).

---

## ✨ أبرز المميزات (Key Features)

* **بوابة دخول وإدارة باقات دقيقة (`Captive Portal + Exact Byte Accounting`):** حساب استهلاك كل مشترك بالبايت (بنظامي WE العشري و MikroTik الثنائي)، فصل تلقائي فوري عند انتهاء الباقة بدون تسريب (`Zero-Overshoot`)، ومشاركة الحساب بين عدة أجهزة مع كوكيز دخول تلقائي (`MAC + HTTP Cookie`).
* **الصلاحية الزمنية التقويمية (`Calendar Expiry`):** تحديد مدة الاشتراك بالأيام والساعات (أو بدؤها من أول تسجيل دخول)، مع عدّاد تنازلي حي بتوقيت القاهرة (مزامنة `SNTP / HTTP-Date` أوتوماتيكياً).
* **تحديد السرعة وقفل باقات الألعاب (`Go Token-Bucket QoS + VPN SNI Lock`):** تحديد سرعة التحميل والرفع لكل حساب بالميجابيت بدون حاجة لـ `tc`، وقفل حسابات البلايستيشن والألعاب على نطاقات `TLS SNI` محددة لمنع سحب الإنترنت العادي عند فصل الـ VPN.
* **بوت تليجرام متكامل + نسخ احتياطي سحابي:** رسالة مثبتة حيّة تتحدث تلقائياً، إشعارات دخول وخروج فورية بأسماء الأجهزة وقوة إشارة الواي فاي، أوامر تحكم كاملة (`/status`, `/add`, `/extend`, `/speed`, `/kick`, `/ping on|off`)، واستعادة تلقائية للأرصدة بعد انقطاع الكهرباء.
* **وضع الراوتر المزدوج (`Dual-Router Portal + Vault`):** دمج راوتر رئيسي (حتى لو بصلاحية مقيدة `uid=500`) مع راوتر ثانوي بصلاحية `root` لتشغيل:
  * **سيرفر `Auto-Static DHCP`:** يثبّت لكل جهاز عنوان IP دائماً للأبد على الفلاشة تلقائياً.
  * **فحص خمول حقيقي (`Layer-2 ARP Keepalive`):** فصل الأجهزة الغائبة بدقة بدون الاعتماد على كاش الكيرنل.
  * **تحديثات هوائية (`OTA Firmware Upgrade + Auto-Rollback`):** رفع تحديثات `docara_portal` و`docara_vault` و`watchdog.sh` من المتصفح بضغطة زر مع فحص `ELF ARM32` وتراجع تلقائي في حالة فشل الإقلاع.
  * **كلب حراسة وإصلاح تلقائي للفلاشة (`Watchdog + fsck.fat`):** تشغيل أوتوماتيكي بعد عودة الكهرباء مع منع تسريب الإنترنت (`Zero-Leak Boot`).
* **مركز التحكم في الراوترين وخط الفايبر (`PON / Optical / Wi-Fi 6`):** قراءة قياسات الليزر (`SFF-8472` RX/TX/Temp)، بيانات `VoIP` و`TR-069`، التحكم ببورتات الـ LAN (مع حماية ضد قفل كابل الربط والبريدج)، وإعدادات الواي فاي `Wi-Fi 6 / 160MHz`.
* **أداة فك تشفير وتفعيل التلنت المدمجة (`DOCARA ZTE Config Tool`):** أداة رسومية بواجهة سهلة تفك تشفير ملف `config.bin`، وتكشف بيانات الراوتر وكلمات المرور، وتفعّل التلنت وتعيد التشفير بنفس ترويسة الراوتر الأصلية مع اختبار تحقق ذاتي قبل الحفظ.

---

## 📊 الأداء الحقيقي (لماذا لا يرهق الراوتر أو يسخّنه؟)

بخلاف الأنظمة المعتمدة على PHP/MySQL أو خوادم RADIUS الثقيلة، فإن **DOCARA-Lite** مكتوب بالكامل بلغة **Go** كملف تنفيذي أصلي مضبوط بحدود صارمة للذاكرة (`debug.SetMemoryLimit`):

| المقياس | القيمة الفعلية المقاسة (على ZTE H1601P V9 + F670L) |
| :--- | :--- |
| **استهلاك المعالج (CPU)** | **`1%` – `3%`** في الاستخدام اليومي |
| **استهلاك رام `docara_portal`** | **`~13.5 MB`** (الرام المتاح على H1601P يتجاوز `120 MB`) |
| **استهلاك رام `docara_vault`** | **`~9.2 MB`** (يعمل بسلاسة حتى على راوترات `96 MB` RAM) |
| **تأثيره على فلاشة الراوتر الداخلية** | **صفر كتابة على `NAND/SPI`** — جميع الأرصدة والسجلات تُكتب على فلاشة USB خارجية بنظام `Dirty-Flag` ونسخ `A/B` |

---

## 2. متطلبات أجهزة الراوتر والمواصفات

### الشروط الإجبارية في الراوتر
1. نظام تشغيل **Linux** مع وصول **Telnet أو SSH** (صلاحية محدودة `uid=500` تكفي للـ `Portal`؛ صلاحية `root` مطلوبة للـ `Vault` والـ `DHCP`).
2. معالج بمعمارية مدعومة من Go: **`ARMv5` / `ARMv7` / `ARM64` / `MIPS` / `MIPSLE`**.
3. دعم **`iptables`** في نواة الراوتر (جداول `filter` و`nat` مع `REDIRECT` و`-m mac`).
4. منفذ **USB** (فلاشة `FAT32`) لحفظ الأرصدة والملفات.

> 💡 **فحص سريع لأي راوتر قبل التثبيت:** شغّل أداة الفحص الآمنة (قراءة فقط) داخل تلنت راوترك: **`tools/docara_probe.sh`** — ستطبع لك فوراً مدى التوافق وأمر البناء المناسب لمعالج راوترك بالضبط.

### جدول المواصفات (الأقل / الموصى بها / الأفضل)

| المستوى | المعالج (CPU) | الرام (RAM) | التخزين (USB) | الصلاحيات والواي فاي |
| :--- | :--- | :--- | :--- | :--- |
| **أقل مواصفات (Minimum)** | أحادي النواة `600–800 MHz` (`ARM`/`MIPS`) | `128 MB` للوضع الفردي (`64–96 MB` لراوتر `Vault` فقط) | فلاشة `1 GB` (`FAT32`) | Telnet بصلاحية محدودة + `Wi-Fi 2.4GHz` |
| **المواصفات الموصى بها (Recommended)** | ثنائي النواة `900 MHz – 1.2 GHz` (`ARMv7`/`MT7621`) | `128 – 256 MB` | فلاشة `4–16 GB` + بوت تليجرام | `Dual-Band Wi-Fi 5/6` + صلاحية `root` |
| **أفضل مواصفات (Optimal)** | ثنائي النواة `1.3 GHz+` (مثل **`H1601P V9 + F670L`**) | `256 MB+` (رام متاح `> 100 MB`) | فلاشة `USB 3.0` + `fsck.fat` + `OTA` | `Wi-Fi 6 AX3000 (160MHz)` + راوتر فايبر `root` |

---

## 3. هيكل المشروع (Repository Structure)

```text
DOCARA-Lite/
├── portal/                 # كود البورتال الرئيسي (Go 1.22 — Zero External Dependencies)
├── vault/                  # كود الخزنة، Auto-Static DHCP، ARP Probe، ونظام OTA (Go 1.22)
├── configs/
│   ├── config.example.json # قالب إعدادات البورتال النظيف
│   └── docara.env.example  # قالب متغيرات watchdog.sh (للوضع المزدوج)
├── scripts/
│   ├── watchdog.sh         # كلب الحراسة والإقلاع التلقائي (وضع الراوترين)
│   ├── autoboot.sh         # إقلاع ذكي من الرام + إصلاح فلاشة fsck.fat (راوتر واحد)
│   ├── start_single.sh     # سكريبت التشغيل السريع (وضع الراوتر الواحد)
│   ├── docara_ctl.sh       # إدارة الخدمة (start | stop | restart | status)
│   └── stop.sh             # إيقاف البورتال وتنظيف قواعد iptables بالكامل
├── tools/
│   ├── docara_probe.sh     # أداة فحص توافق أي راوتر عبر التلنت (قراءة فقط)
│   ├── build_all.ps1       # بناء تلقائي لكل المعماريات على ويندوز + SHA256SUMS
│   ├── build_all.sh        # بناء تلقائي لكل المعماريات على لينكس/ماك
│   ├── setup_wizard.ps1    # معالج تفاعلي لتوليد config.json و docara.env
│   └── zte_tool/           # أداة DOCARA ZTE Config Tool (فك التشفير + تفعيل التلنت)
└── docs/
    ├── DECRYPT_AND_TELNET.md   # دليل فك التشفير (H1601P V9) و Factory Mode (F670L)
    ├── SINGLE_ROUTER_GUIDE.md  # دليل التشغيل على راوتر واحد فقط
    ├── DUAL_ROUTER_GUIDE.md    # دليل الربط الاحترافي لراوترين (Portal + Vault)
    ├── SUPPORTED_ROUTERS.md    # جدول الراوترات المختبرة وطريقة إضافة راوترك
    └── FAQ_AND_SAFETY.md       # الأسئلة الشائعة وإرشادات الأمان
```

---

## 4. لغات البرمجة والمكتبات المطلوبة للبناء

| المكوّن | اللغة والأداة | المكتبات المطلوبة | ملاحظات |
| :--- | :--- | :--- | :--- |
| **`portal/` و `vault/`** | **Go 1.22+** | **لا توجد مكتبات خارجية (`Zero Dependencies`)** | 100% مكتبات Go القياسية مع `CGO_ENABLED=0` |
| **واجهة الويب والأدمن** | **HTML5 / CSS3 / Vanilla JS** | **لا يوجد Node.js أو npm** | مدمجة بالكامل داخل البايناري |
| **`watchdog.sh` و `probe`** | **POSIX Shell / BusyBox `ash`** | مدمجة في الراوتر | تعمل مباشرة على شيل الراوتر الافتراضي |
| **`tools/zte_tool/`** | **Python 3.8+** (`tkinter`) | `pycryptodomex>=3.19.0` فقط | لفك وتشفير `config.bin` وتفعيل التلنت |

---

## 5. دليل البدء السريع (Quick Start)

### الخطوة 1: فتح التلنت على راوترك
* **لراوتر فودافون `ZTE H1601P V9` (والموديلات المشابهة):** استخدم أداة **`tools/zte_tool/docara_zte_tool.py`** لفك تشفير `config.bin` وتفعيل التلنت وإعادة التشفير بضغطة زر.
* **لراوتر الفايبر `WE ZTE F670L`:** استخدم أداة [`zte-modem-tools-gui`](https://github.com/langit7/zte-modem-tools-gui) على بورت **`32123`** عبر كابل LAN مباشر.
* 📖 راجع الشرح التفصيلي الكامل في: **[`docs/DECRYPT_AND_TELNET.md`](docs/DECRYPT_AND_TELNET.md)**.

### الخطوة 2: فحص توافق الراوتر
افتح Telnet على الراوتر والصق محتوى **[`tools/docara_probe.sh`](tools/docara_probe.sh)** للتأكد من المعمارية والصلاحيات و`iptables`.

### الخطوة 3: البناء (أو تحميل الملفات الجاهزة من Releases)
على ويندوز (PowerShell):
```powershell
.\tools\build_all.ps1
```
أو بناء معمارية `ARMv5` (المناسبة لـ `H1601P V9` و `F670L`) مباشرة:
```powershell
$env:GOOS="linux"; $env:GOARCH="arm"; $env:GOARM="5"; $env:CGO_ENABLED="0"
cd vault; go build -trimpath -ldflags="-s -w" -o ..\docara_vault .
cd ..\portal; go build -trimpath -ldflags="-s -w" -o ..\docara_portal .
```

### الخطوة 4: تجهيز الإعدادات والتشغيل
شغّل المعالج التفاعلي لتوليد `config.json` (و`docara.env` للوضع المزدوج) بدون أي أخطاء JSON:
```powershell
.\tools\setup_wizard.ps1
```
ثم اتبع دليل الوضع المناسب لك:
* 📘 **راوتر واحد فقط:** [`docs/SINGLE_ROUTER_GUIDE.md`](docs/SINGLE_ROUTER_GUIDE.md)
* 📗 **راوترين (Portal + Vault — الوضع الاحترافي):** [`docs/DUAL_ROUTER_GUIDE.md`](docs/DUAL_ROUTER_GUIDE.md)

---

## ⚠️ إخلاء مسؤولية (Disclaimer)
هذا المشروع مخصص للأغراض التعليمية وإدارة الشبكات المنزلية. احتفظ دائماً بنسخة احتياطية أصلية من ملف `config.bin` / `db_user_cfg.xml` قبل أي تعديل، ولا تلمس أبداً بيانات تعريف الفايبر (`GPON SN` / `PLOAM` / `VLAN`).

## 📜 الحقوق والترخيص (License & Copyright)
جميع الحقوق محفوظة © 2026 **Dr. Ahmed Reda Abdella** — مرخّص تحت **[GNU General Public License v3.0](LICENSE)**.  
راجع ملف **[NOTICE](NOTICE)** لتفاصيل حقوق المكتبات المفتوحة المستخدمة.
