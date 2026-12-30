# 📘 الدليل الكامل لراوتر Vodafone / Etisalat ZTE H1601P V9 (من الصفر حتى التشغيل)

> **حالة الدعم:** ✅ **مُختبر ميدانياً ومستقر 100%** (أحد الراوترين الأساسيين اللذين بُني واختُبر عليهما المشروع).  
> **المعمارية والشريحة:** `ZXIC ZX279128S` (`ARMv7l` Cortex-A9 ثنائي النواة بدون وحدة `VFPv3`) • الرام: `219 MB` (المتاح `~110 MB`).  
> **ملف التشغيل من Releases:** **`docara_portal_armv5` حصراً** *(يُعاد تسميته إلى `docara_portal` — لا تستخدم `_armv7` لأن الشريحة بدون `VFPv3` وسيُسبب `Illegal instruction`)*.  
> **صلاحية التلنت:** `uid=500` (مناسب تماماً لتشغيل `docara_portal` في الوضع الفردي أو كـ Portal رئيسي مع راوتر `Vault` ثانوي).

---

## ماذا يفعل محرك التكيّف (`v7.6.0-public`) تلقائياً على H1601P V9؟
عند إقلاع البورتال على `H1601P V9`، يكتشف تلقائياً ويعرض في بطاقة **`🧠 محرك التكيّف وقدرات الهاردوير`**:
* **الشريحة / المعمارية:** `ZXIC (arm)`
* **واجهات الشبكة:** `LAN: br0 | WAN: ppp0`
* **تجاوز تسريع الهاردوير:** `zte_ffe ✓` (تعطيل FFE وNPU عبر `/proc/zte/sys/ffe/*` لضمان دقة العدّاد وتحديد السرعة 100%)
* **محرك تحديد السرعة:** `go-shaper` (`nat REDIRECT ✓`، `xt_mac ✓`، `xt_REJECT ✓`)
* **أدوات الراوتر المدمجة:** `sendcmd ✓`، `Switch: switch_mgr`، `Wi-Fi: wlandiagcli` (مع تزامن فوري للواي فاي والـ Band Steering بدون ريستارت).

---

## المتطلبات قبل البدء
1. كمبيوتر ويندوز متصل بالراوتر + فلاشة USB فاضية متفرمتة **`FAT32`**.
2. برنامج **[PuTTY](https://www.putty.org/)** + **[Python 3](https://www.python.org/downloads/)** *(مع تفعيل `Add python.exe to PATH`)*.
3. تحميل ملف المشروع المضغوط (`Code -> Download ZIP`) وفكّه في مجلد `DOCARA-Lite` على سطح المكتب.
4. تحميل **`docara_portal_armv5`** من **[Releases (v7.6.0-public)](https://github.com/DrAhmedReda/DOCARA-Lite/releases/latest)** وإعادة تسميته إلى **`docara_portal`**.

---

## المرحلة 1: فتح التلنت على `H1601P V9` بأمان (3 دقائق)

1. ثبّت مكتبة التشفير مرة واحدة فقط (افتح PowerShell داخل `DOCARA-Lite\tools\zte_tool`):
   ```powershell
   pip install -r requirements.txt
   ```
2. افتح صفحة راوتر فودافون/اتصالات في المتصفح (`http://192.168.1.1` أو `http://10.0.0.1`) وسجّل الدخول.
3. اذهب إلى: **`Management & Diagnosis`** ← **`System Management`** ← **`User Configuration Management`** ← اضغط **`Backup Configuration`** لتحميل `config.bin`.
4. احفظ نسخة احتياطية باسم `config_ORIGINAL_BACKUP.bin` في مكان آمن.
5. افتح مجلد `DOCARA-Lite\tools\zte_tool\` وشغّل **`run_zte_tool.bat`**.
6. اختر `config.bin` — ستتعرف الأداة تلقائياً على مفتاح **Vodafone Egypt** أو **Etisalat Egypt** وتعرض بياناتك.
7. افتح تبويب **`⚡ تفعيل التلنت وتوليد الملف المشفر`** وتأكد من:
   * ✅ تفعيل Telnet على الشبكة المحلية فقط (`Lan_Enable=1`, `Wan_Enable=0`).
   * ✅ تعطيل `TR-069` لمنع إغلاق التلنت عن بُعد.
   * عيّن اسم مستخدم وباسورد قوي للتلنت (بدون `"` أو `\` أو `$`).
8. اضغط **`🚀 تفعيل التلنت وتوليد ملف الكونفيج المشفّر`** وتأكد من ظهور **`Self Round-Trip Verification PASSED`**.
9. ارفع الملف الجديد **`config_telnet_ready.bin`** في صفحة الراوتر (`Restore Configuration`) وانتظر دقيقتين حتى يعيد الراوتر التشغيل.
10. جرّب الدخول ببرنامج **PuTTY** (`Telnet` على بورت `23`) حتى يظهر لك محث الأوامر **`/ $`**.

---

## المرحلة 2: تجهيز ملف الإعدادات (`config.json`) والفلاشة

1. افتح PowerShell داخل مجلد `DOCARA-Lite` وشغّل معالج الإعدادات:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\tools\setup_wizard.ps1
   ```
   * للراوتر وحده اختر الوضع **`1`** (Single-Router) واكتب IP راوترك الحقيقي.
   * لو هتربطه مع راوتر `WE F670L` اختر الوضع **`2`** واتبع **[دليل الوضع المزدوج](../DUAL_ROUTER_GUIDE.md)**.
2. في الوضع الفردي: فرمت الفلاشة **`FAT32`**، أنشئ مجلداً باسم **`apps`**، وانسخ داخله الـ **6 ملفات**:
   * `docara_portal` (بعد إعادة تسمية `docara_portal_armv5`)
   * `config.json` (من مجلد `generated_configs\`)
   * `start_single.sh` و `stop.sh` و `docara_ctl.sh` و `autoboot.sh` (من مجلد `scripts\`)
3. أخرج الفلاشة بأمان وركّبها في منفذ **USB** الخلفي لراوتر `H1601P V9` وانتظر 15 ثانية.

---

## المرحلة 3: التشغيل والتحقق داخل التلنت (PuTTY)

اتصل بالراوتر عبر **PuTTY** (`Telnet :23`) ونفّذ الأوامر التالية بالترتيب:

```sh
# 1) تأكد إن الراوتر قرأ الفلاشة (عادةً /mnt/usb1_1)
ls /mnt/usb*

# 2) شغّل البورتال
sh /mnt/usb1_1/apps/start_single.sh

# 3) انتظر 5 ثوانٍ ثم تحقق من العملية وسجل الإقلاع
sleep 5
ps | grep docara_portal | grep -v grep
cat /var/apps/docara.log
```

**علامة النجاح:**
* وجود سطر **`Adaptive Platform Probe: vendor=ZXIC arch=arm lan=br0 wan=ppp0 offload=zte_ffe(ok=true) ... qos=go-shaper`**.
* وجود سطر **`DOCARA-Lite v7.6.0-public listening on http://<ROUTER_IP>:8080 ...`**.

---

## المرحلة 4: فتح لوحة التحكم وإضافة المشتركين

1. افتح المتصفح على **`http://<ROUTER_IP>:8080/admin`** وسجّل الدخول.
2. افتح تبويب **«الاستثناءات والإعدادات»** وتحقق من بطاقة **`🧠 محرك التكيّف وقدرات الهاردوير`**.
3. أضف حسابات المشتركين من تبويب **«الحسابات والصلاحية»** أو ولّد كروت جاهزة من تبويب **«🎟️ الكروت (Vouchers)»**.
4. من تبويب **«تحكم الراوترين & PON»** يمكنك التحكم الفوري في شبكتي **2.4GHz** و**5GHz** وتفعيل/إيقاف **Band Steering** بدون ريستارت للراوتر!

---

## الإيقاف والرجوع للوضع الأصلي
```sh
sh /mnt/usb1_1/apps/stop.sh
```
أو افصل الفلاشة واعمل Restart للراوتر — يرجع للوضع الطبيعي 100% فوراً.
