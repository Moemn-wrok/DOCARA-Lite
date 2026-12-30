# 📡 جدول الراوترات المتوافقة ودليل الشرائح (`v7.6.0-public`)

يعتمد **DOCARA-Lite `v7.6.0-public`** على **محرك التكيّف الذكي (`Adaptive Engine`)** الذي يفحص الشريحة وموديولات الكيرنل تلقائياً عند الإقلاع. الجدول التالي يوضح بدقة الفارق بين الراوترات **المُختبرة ميدانياً بالكامل** والراوترات **المدعومة عبر محرك التكيّف التلقائي** بدون أي مبالغة.

| الموديل / العائلة | الشريحة (SoC) والمعمارية | الرام المطلوب / المقاس | تسريع الهاردوير المُعطَّل تلقائياً | الملف من `Releases` | الحالة | الدليل المفصّل |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ZTE H1601P V9** (Vodafone / Etisalat Egypt) | ZXIC `ZX279128S` (`ARMv7l` بدون `VFPv3`) | `219 MB` (متاح `~110 MB`) | `zte_ffe` (`/proc/zte/sys/ffe/*`) | **`docara_portal_armv5` حصراً** | ✅ مختبر ومستقر 100% | **[دليل H1601P V9](routers/ZTE_H1601P_V9.md)** |
| **ZTE F670L** (WE Egypt GPON Fiber) | ZXIC `ZX279128S` (`ARMv7l` بدون `VFPv3`) | `96 MB` (`overcommit_memory=1`) | `zte_ffe` (`/proc/zte/sys/ffe/*`) | `docara_vault_armv5` / `docara_portal_armv5` | ✅ مختبر ومستقر 100% | **[دليل WE F670L](routers/ZTE_F670L.md)** |
| **ZTE H188A** (Vodafone / WE VDSL — Broadcom) | Broadcom `BCM63138/63178` (`ARMv7l`) | `128–256 MB` | `broadcom_fc` (`fcctl`/`fc`) + `archerctl` | `docara_portal_armv5` (`_armv7` فقط مع `VFPv3`) | 🧠 مدعوم بمحرك التكيّف | **[دليل ZTE H188A](routers/ZTE_H188A.md)** |
| **ZTE H188A / H168N V3.5** (EcoNet / MediaTek) | EcoNet `EN75xx` / MediaTek (`MIPS` أو `ARM`) | `64–128 MB` | `econet_hwnat` (`/proc/tc3162/hwnat_off`) + `fast_nat` | حسب `docara_probe.sh` (`armv5` أو `mips`/`mipsle`) | 🧠 مدعوم بمحرك التكيّف | **[دليل H168N/H288A/H3600](routers/ZTE_H168N_H288A_H3600.md)** |
| **ZTE H288A / H3601P V9 / H199A / F660 / F680** | Broadcom / ZXIC / MediaTek (`ARM` / `ARM64`) | `128–512 MB` | تلقائي حسب الشريحة المكتشفة | حسب `docara_probe.sh` (`armv5`/`armv7`/`arm64`) | 🧠 مدعوم بمحرك التكيّف | **[دليل H168N/H288A/H3600](routers/ZTE_H168N_H288A_H3600.md)** |
| **راوترات Linux / OpenWrt / TP-Link / Huawei** | `ARM` / `ARM64` / `MIPS` / `MIPSLE` | `>= 64–128 MB` | `fast_nat` / `mtk_hwnat` / `None` | حسب `docara_probe.sh` | 🧠 مدعوم بمحرك التكيّف | **[دليل Linux و OpenWrt](routers/GENERIC_LINUX_OPENWRT.md)** |

---

## 🧠 كيف يتكيّف النظام تلقائياً مع اختلاف كل راوتر؟

1. **تحديد السرعة (`QoS`):**
   * **المستوى 1 (الأدق — الافتراضي):** `Go-Shaper` عبر `iptables -t nat -j REDIRECT` + حظر `QUIC (UDP 443)` بآلية `REJECT -> DROP` + تقييد باقي الـ `UDP` بـ `xt_hashlimit` إن كان مدعوماً في الكيرنل. **لا يحتاج أداة `tc` ولا موديول `sch_htb` نهائياً!**
   * **المستوى 2 (الطوارئ التلقائي):** لو الكيرنل لا يدعم `nat REDIRECT`، يتحول البورتال تلقائياً إلى تحديد السرعة عبر `iptables -m hashlimit` (`kb/sec` أو `pkt/sec`).
2. **أسماء الواجهات (`WAN / LAN`):**
   * يقرأ واجهة الإنترنت الفعلية مباشرة من `/proc/net/route` (يدعم `ppp0`، `ppp0.1`، `ptm0.1`، `nas0_0`، `eth0.2`، `idm1`).
   * يكتشف واجهة الجسر المحلية (`LAN Bridge`) تلقائياً إذا لم تكن `br0` (مثل `br-lan` على OpenWrt).
3. **حساسات الحرارة وسرعة البورتات:**
   * الحرارة: `/proc/tempsensor` ← `/sys/class/thermal/thermal_zone*/temp` ← `/proc/dmu/temperature` ← `hwmon`.
   * البورتات: `switch_mgr` (على ZTE) ← `sysfs` (`/sys/class/net/<if>/speed`, `duplex`).
4. **ميزات `sendcmd` الخاصة بـ ZTE:**
   * البورتال نفسه (صفحة الدخول + الكروت + الباقات + تحديد السرعة + قفل VPN + حظر MAC + تليجرام) يعمل على **أي راوتر Linux** حتى بدون `sendcmd`.
   * لو `sendcmd` غير موجود على راوتر غير ZTE، يتخطى النظام أوامر `switch_mgr` تلقائياً بدون تأخير أو أخطاء.

---

## ⚠️ قيود الهاردوير الواقعية (شفافية كاملة)
* **الرام أقل من `64 MB` (مثل راوترات قديمة جداً `32 MB` كـ `H108N`):** لا يُنصح بالتشغيل عليها لأن برنامج Go يحتاج `~13.5 MB` رام حرة وقد يقتله الكيرنل (`OOM Killer`).
* **راوتر شغّال كـ Access Point / Bridge فقط:** تحديد السرعة وبوابة الدخول تتطلب أن يكون الراوتر هو **البوابة (`Gateway/NAT`)** التي يمر عليها الترافيك.

---

## 🤝 كيف تساهم بإضافة نتيجة راوترك للجدول الرسمي؟
1. شغّل أداة الفحص الآمنة (قراءة فقط) **`tools/docara_probe.sh`** في تلنت راوترك.
2. افتح **Issue** جديدة على GitHub في `https://github.com/DrAhmedReda/DOCARA-Lite/issues` بعنوان:
   `[Router Compatibility] <Brand & Model>`
3. الصق مخرجات `docara_probe.sh` ولقطة من بطاقة **`🧠 محرك التكيّف وقدرات الهاردوير`** (بعد التأكد من عدم وجود أي باسورد أو IP عام).
