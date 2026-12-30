# 📙 الدليل الكامل لراوتر ZTE H188A (Vodafone / WE VDSL) وحل مشكلة تحديد السرعة

> **حالة الدعم:** 🧠 **مدعوم بالكامل عبر محرك التكيّف التلقائي (`Adaptive Engine`) في `v7.6.0-public`**.  
> **الإصدارات المنتشرة من `H188A` في مصر:**  
> * **نسخة Broadcom (`BCM63138` / `BCM63178`):** معمارية `ARMv7l` (ملف التشغيل الأضمن: **`docara_portal_armv5`** — لا تستخدم `_armv7` إلا إذا أكد `docara_probe.sh` وجود `VFPv3`).  
> * **نسخة EcoNet / MediaTek:** قد تكون `ARM` أو `MIPS/MIPSLE` — **شغّل `docara_probe.sh` أولاً** ليحدد لك الملف الدقيق بنسبة 100%.

---

## 💡 لماذا لم يكن تحديد السرعة يعمل على `H188A` قبل `v7.6.0-public`؟ وكيف حُلَّت المشكلة؟

في الإصدارات السابقة، كانت هناك **3 أسباب تقنية** على راوترات `ZTE H188A` تجعل البورتال يفتح لكن تحديد السرعة لا يتقيّد:
1. **تسريع هاردوير Broadcom (`Flow Cache` / `Runner`):** شرائح Broadcom تمرر الترافيك عبر الهاردوير متجاوزةً قواعد `iptables` بالكامل.  
   ✅ **الحل التلقائي في `v7.6.0-public`:** يكتشف المحرك `fcctl` / `fc` / `archerctl` ويعطّلها تلقائياً مع `flush` لمرة واحدة عند الإقلاع فقط (بدون قطع جلسات المستخدمين أثناء التشغيل).
2. **هروب متصفح Chrome ويوتيوب وSpeedtest عبر `QUIC (UDP 443)`:** بعض كيرنلات `H188A` تفتقد موديول `xt_REJECT` لـ UDP، مما كان يجعل حظر UDP 443 يفشل بصمت.  
   ✅ **الحل التلقائي في `v7.6.0-public`:** يختبر المحرك `xt_REJECT` عند الإقلاع ويحوّل قاعدة حظر `UDP 443` تلقائياً إلى **`DROP`** عند غيابه، مع تقييد باقي ترافيك `UDP` بـ `xt_hashlimit` إن كان متوفراً.
3. **اختلاف اسم واجهة الإنترنت (`ppp0.1` أو `ptm0.1` بدل `ppp0`):**  
   ✅ **الحل التلقائي في `v7.6.0-public`:** يقرأ النظام واجهة الـ WAN مباشرة من `/proc/net/route` ويدعم `ppp0.1` و`ptm0.1` بدون أي إعداد يدوي.

> ⚠️ **شرط أساسي لتحديد السرعة على `H188A`:**  
> يجب أن يعمل راوتر `H188A` كـ **راوتر أساسي (`Router / PPPoE / NAT Gateway`)** وليس كـ Access Point / Bridge. إذا كان يعمل كـ AP فقط فإن الترافيك ينتقل على مستوى السويتش (Layer 2) ولا يمر أصلاً على قواعد الفايروول أو `Go-Shaper`.

---

## الخطوة 1: فتح التلنت على `ZTE H188A`

1. افتح صفحة راوتر `H188A` (`http://192.168.1.1`) ← **`Management & Diagnosis`** ← **`System Management`** ← **`User Configuration Management`** ← **`Backup Configuration`** لتحميل `config.bin`.
2. احتفظ بنسخة أصلية باسم `config_ORIGINAL_BACKUP.bin`.
3. ثبّت مكتبة التشفير (مرة واحدة): افتح PowerShell داخل `DOCARA-Lite\tools\zte_tool` ونفّذ `pip install -r requirements.txt`.
4. شغّل **`run_zte_tool.bat`**:
   * تدعم الأداة مفتاح **`ZTE H188A V2.0 (UserCfg)`** تلقائياً.
   * *(لو ظهر أن ملفك مشفر بـ Payload Type 6)*: اكتب **السيريال (`SN`)** و**الماك (`MAC`)** من ظهر الراوتر في خانتي الأداة ثم اختر `config.bin`.
5. من تبويب **`⚡ تفعيل التلنت وتوليد الملف المشفر`** فعّل التلنت على الشبكة المحلية فقط (`Lan_Enable=1`, `Wan_Enable=0`) وعطّل `TR-069`، واضغط توليد وتأكد من ظهور **`Self Round-Trip Verification PASSED`**.
6. ارفع **`config_telnet_ready.bin`** من `Restore Configuration`، انتظر دقيقتين، ثم ادخل عبر **PuTTY** (`Telnet :23`).

---

## الخطوة 2: فحص المعمارية الدقيقة لنسخة `H188A` لديك (`docara_probe.sh`)

بما أن `H188A` صدر بأكثر من عتاد داخلي (Broadcom وEcoNet)، شغّل أداة الفحص أولاً:
1. على الكمبيوتر (PowerShell داخل `DOCARA-Lite\tools`):
   ```powershell
   ipconfig | findstr /i "IPv4"
   python -m http.server 8888
   ```
2. في **PuTTY** على راوتر `H188A` (استبدل `192.168.1.5` بـ IP كمبيوترك):
   ```sh
   (curl -s http://192.168.1.5:8888/docara_probe.sh -o /tmp/probe.sh || wget -qO /tmp/probe.sh http://192.168.1.5:8888/docara_probe.sh) && sh /tmp/probe.sh
   ```
3. اقرأ سطر **`Download File`** وحمّل الملف المطابق من **[Releases (v7.6.0-public)](https://github.com/DrAhmedReda/DOCARA-Lite/releases/latest)** وأعد تسميته إلى **`docara_portal`**.
   * غالباً لنسخ Broadcom: **`docara_portal_armv5`** (يعمل على كل ARMv5/ARMv7).
   * لنسخ EcoNet MIPS: **`docara_portal_mips`** أو **`docara_portal_mipsle`** حسب ما يطبع `docara_probe.sh`.

---

## الخطوة 3: تجهيز الفلاشة والتشغيل

1. ولّد `config.json` بالمعالج (`powershell -ExecutionPolicy Bypass -File .\tools\setup_wizard.ps1` ← الوضع **`1`** ← اكتب IP راوترك مثل `192.168.1.1`).
2. فرمت فلاشة USB بصيغة **`FAT32`** ← أنشئ مجلد **`apps`** ← انسخ داخله الـ **6 ملفات**:
   `docara_portal` + `config.json` + `start_single.sh` + `stop.sh` + `docara_ctl.sh` + `autoboot.sh`.
3. ركّب الفلاشة في منفذ USB براوتر `H188A`، انتظر 15 ثانية، ثم في **PuTTY**:
   ```sh
   # معرفة مسار الفلاشة (قد يكون /mnt/usb1_1 أو /mnt/sda1 أو /tmp/mnt/...)
   grep -E '/mnt/|/media/|/tmp/mnt' /proc/mounts

   # التشغيل (استبدل المسار بالمسار الفعلي الذي ظهر أعلاه)
   sh /mnt/usb1_1/apps/start_single.sh
   sleep 5
   cat /var/apps/docara.log
   ```

---

## الخطوة 4: التحقق من عمل تحديد السرعة على `H188A`

1. افتح **`http://<ROUTER_IP>:8080/admin`** ← تبويب **«الاستثناءات والإعدادات»** ← بطاقة **`🧠 محرك التكيّف وقدرات الهاردوير`**:
   * لنسخة **Broadcom** يجب أن ترى: `Broadcom (arm)` + `broadcom_fc ✓` + `LAN: br0 | WAN: ppp0.1` (أو `ppp0`).
   * لنسخة **EcoNet** يجب أن ترى: `MediaTek/EcoNet` + `econet_hwnat ✓`.
2. أنشئ حساب اختبار بسرعة مثلاً **`3 Mbps`** تحميل و**`1 Mbps`** رفع.
3. تأكد أن الموبايل الاختباري **غير موجود** في قائمة `Bypass MACs`.
4. سجّل الدخول من الموبايل عبر `http://<ROUTER_IP>:8080/login` وشغّل اختبار سرعة (`fast.com` أو `speedtest.net`) — يجب أن تستقر السرعة حول `3 Mbps` بدقة.
5. **ماذا لو بقيت السرعة مفتوحة؟** افتح PuTTY على الراوتر وشغّل:
   ```sh
   grep Adaptive /var/apps/docara.log
   iptables -t nat -L DOCARA_NAT -nv
   iptables -L DOCARA_FWD -nv
   ```
   افتح **[Issue على GitHub](https://github.com/DrAhmedReda/DOCARA-Lite/issues)** والصق الناتج مع مخرجات `docara_probe.sh` وسنضيف الدعم المباشر لأي إصدار فيرموير خاص فوراً.
