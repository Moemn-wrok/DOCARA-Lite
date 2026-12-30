# 📗 الدليل الكامل لراوتر الفايبر WE Egypt ZTE F670L (كـ Vault أو كـ Portal مستقل)

> **حالة الدعم:** ✅ **مُختبر ميدانياً ومستقر 100%**.  
> **المعمارية والشريحة:** `ZXIC ZX279128S` (`ARMv7l` Cortex-A9 ثنائي النواة بدون وحدة `VFPv3`) • الرام: **`96 MB`** • النواة: `Linux 4.1.25`.  
> **ملف التشغيل من Releases:** **`docara_vault_armv5` حصراً** (للوضع المزدوج) أو **`docara_portal_armv5` حصراً** (للوضع الفردي) — لا تستخدم `_armv7` لعدم وجود `VFPv3`.  
> **صلاحية التلنت:** **`root` (`uid=0`)** كاملة عبر Factory Mode (`32123`).

> ⚠️ **تحذير مهم لراوترات الفايبر (`GPON ONT`):**  
> **لا تلمس أبداً** إعدادات `GPON SN` أو `PLOAM` أو `setmac` أو `VLAN` أو `PortBinding` الخاصة بشركة WE. نظام `DOCARA-Lite` لا يعدّل أياً منها ويعمل من الرام والفلاشة الخارجية فقط.

---

## قاعدة ذهبية خاصة برام `WE F670L` (`96 MB RAM`)
نواة Linux في `F670L` تستخدم افتراضياً `overcommit_memory = 0`، مما يسبب خطأ **`Segmentation fault`** عند تشغيل أي ملف Go إذا لم نسمح بـ virtual memory overcommit.
* **الحل المضمون (سطر واحد، ومضاف تلقائياً داخل `scripts/watchdog.sh`):**
  ```sh
  echo 1 > /proc/sys/vm/overcommit_memory
  ```
* استهلاك الرام الفعلي بعد هذا السطر: **`~9.5 MB`** للخزنة `docara_vault` و**`~13.5 MB`** للبورتال `docara_portal`.

---

## المرحلة 1: فتح تلنت بصلاحية `Root` وتثبيته بشكل دائم

1. وصّل الكمبيوتر بكابل **LAN** مباشر في راوتر `WE F670L`.
2. حمّل وشغّل الأداة المفتوحة **[langit7/zte-modem-tools-gui](https://github.com/langit7/zte-modem-tools-gui)**:
   * اكتب IP راوتر `F670L` (مثلاً `192.168.1.1` أو `10.0.0.2`).
   * اكتب بورت المصنع: **`32123`** + بيانات دخول صفحة الراوتر ← اضغط تفعيل **Factory Mode / Telnet**.
3. افتح **PuTTY** (`Telnet :23`) على IP راوتر `F670L`. سيظهر محث الروت **`/ #`**.
4. ثبّت التلنت محلياً فقط وعطّل `TR-069` (استبدل `YOUR_STRONG_PASS` بباسورد قوي بدون `"` أو `\` أو `$`):
   ```sh
   sendcmd 1 DB set TelnetCfg 0 TS_Enable 1
   sendcmd 1 DB set TelnetCfg 0 Lan_Enable 1
   sendcmd 1 DB set TelnetCfg 0 Wan_Enable 0
   sendcmd 1 DB set TelnetCfg 0 TS_UName admin
   sendcmd 1 DB set TelnetCfg 0 TS_UPwd 'YOUR_STRONG_PASS'
   sendcmd 1 DB set MgtServer 0 Tr069Enable 0
   sendcmd 1 DB set MgtServer 0 PeriodicInformEnable 0
   sendcmd 1 DB save
   ```
5. **التحقق من صلاحية Root:**
   ```sh
   grep '^Uid:' /proc/self/status
   ```
   يجب أن يطبع **`Uid: 0 0 0 0`** *(راوتر F670L لا يحتوي على أمر `id`)*.

---

## المرحلة 2: اختر طريقة تشغيلك على `WE F670L`

### الخيار (أ): الوضع المزدوج الاحترافي (`Vault Root + DHCP + Watchdog + OTA`) — الأفضل ⭐
استخدم هذا الخيار إذا كان لديك راوتر أساسي أقوى للواي فاي (مثل `Vodafone H1601P V9`)، ليتولى `F670L` دور **الخزنة المركزية وكلب الحراسة (`10.0.0.2`)**:
* يستضيف فلاشة USB ويحميها بـ `fsck.fat`.
* يشغّل `docara_vault` (`:9090`) و`Auto-Static DHCP` و`Layer-2 ARP Keepalive`.
* يراقب الراوتر الرئيسي عبر `watchdog.sh` ويعيد تشغيل البورتال تلقائياً بعد انقطاع الكهرباء.
* يعرض قياسات الفايبر الحقيقية (**قوة إشارة الليزر `SFF-8472`، الحرارة، بيانات `VoIP`، وبورتات الشبكة**) داخل لوحة التحكم.
* 👉 **اتبع الخطوات التفصيلية في:** **[`docs/DUAL_ROUTER_GUIDE.md`](../DUAL_ROUTER_GUIDE.md)**.

### الخيار (ب): تشغيل `WE F670L` وحده كـ Portal مستقل (Single-Router)
لو عندك `F670L` فقط بدون راوتر ثانٍ:
1. فرمت فلاشة USB بصيغة **`FAT32`** وأنشئ مجلد **`apps`**.
2. ولّد `config.json` بالمعالج (`setup_wizard.ps1` ← الوضع **`1`**) بـ IP راوترك (`192.168.1.1` أو `10.0.0.1`).
3. ضع داخل `apps\` الملفات الـ 6: `docara_portal` (بعد إعادة تسمية `docara_portal_armv5`) + `config.json` + ملفات `scripts\` (`start_single.sh`, `stop.sh`, `docara_ctl.sh`, `autoboot.sh`).
4. ركّب الفلاشة في منفذ USB براوتر `F670L`، واتصل عبر PuTTY ونفّذ:
   ```sh
   echo 1 > /proc/sys/vm/overcommit_memory
   ls /mnt/usb*
   sh /mnt/usb1_1/apps/start_single.sh
   sleep 5
   cat /var/apps/docara.log
   ```
5. افتح **`http://<ROUTER_IP>:8080/admin`** وتأكد من بطاقة **`🧠 محرك التكيّف وقدرات الهاردوير`** (`ZXIC (arm)` + `zte_ffe ✓`).

---

## ملاحظة مهمة في الوضع المزدوج: مشكلة `MAC Flapping` على واي فاي `F670L`
إذا شغّلت الوضع المزدوج (`H1601P + F670L`) ولاحظت أن أجهزة واي فاي `F670L` تفتح البورتال وتعمل Ping لكن التصفح وDNS يتجمدان:
* أضف سطر ماك فريد داخل `/userconfig/docara.env` على `F670L` (بقلب أول بايت لماك `br0` للراوتر الرئيسي، مثلاً `74:...` ➔ `76:...`):
  ```sh
  OPTIONAL_BR0_MAC="76:XX:XX:XX:XX:XX"
  ```
* ثم أعد تشغيل `watchdog.sh` أو اعمل Restart.
