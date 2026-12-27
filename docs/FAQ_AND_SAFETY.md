# ❓ الأسئلة الشائعة، التجربة الآمنة، وإرشادات الأمان

## 1. إزاي أجرّب البورتال على راوتري بدون ما أفصل الإنترنت عن البيت؟ (`Sandbox Dry-Run`)
تقدر تجرّب `docara_portal` في وضع آمن تماماً (`-dry-run`) على بورت مختلف (`8099`) وبدون ما يلمس `iptables` ولا يقطع النت عن أي جهاز:

1. في نافذة التلنت على الراوتر، أنشئ مجلد مؤقت في الرام وانسخ فيه البايناري:
   ```sh
   mkdir -p /tmp/docara_test
   cp /mnt/usb1_1/apps/docara_portal /tmp/docara_test/docara_portal
   chmod +x /tmp/docara_test/docara_portal
   ```
2. أنشئ ملف إعدادات تجريبي معزول على بورت `8099`:
   ```sh
   cat << 'EOF' > /tmp/docara_test/config.json
   {
     "router_ip": "10.0.0.1",
     "listen_port": 8099,
     "brand_subtitle": "SANDBOX TEST",
     "vpn_proxy_port": 8493,
     "lan_iface": "br0",
     "state_dir": "/tmp/docara_test",
     "mikrotik_dir": "/tmp/docara_test",
     "auto_sync_mikrotik": false,
     "event_log_save_enabled": false,
     "admin_user": "admin",
     "admin_pass": "test123",
     "telegram_token": "",
     "telegram_chat_id": 0,
     "users": [{"username": "demo1", "password": "123", "quota_gb": 10, "shared_users": 2}]
   }
   EOF
   ```
   *(غيّر `"10.0.0.1"` إلى IP راوترك الحقيقي).*
3. شغّله بوضع `-dry-run`:
   ```sh
   /tmp/docara_test/docara_portal -config /tmp/docara_test/config.json -pid /tmp/docara_test/test.pid -dry-run
   ```
4. افتح في المتصفح `http://<ROUTER_IP>:8099/login` و`http://<ROUTER_IP>:8099/admin` (`admin / test123`).
5. لما تخلص تجربة، اضغط **`Ctrl+C`** وامسح المجلد المؤقت: `rm -rf /tmp/docara_test`.

---

## 2. ظهرلي `Segmentation fault` لما شغّلت `docara_vault` على راوتر راماته 96 ميجا (مثل `F670L`)!
دي أشهر نقطة تقنية على راوترات الـ `96 MB RAM` اللي بتشتغل بنواة لينكس قديمة (`4.1.x`) وسياسة ذاكرة `overcommit_memory = 0`:
* لغة Go بتحجز مساحة عنوان افتراضي كبيرة (وهمية) وقت التشغيل، مع إن استهلاكها الفعلي `~9.5 MB` رام فقط، فالنواة بترفض الحجز وتطلع `Segmentation fault`.
* **الحل الفوري (مضاف تلقائياً داخل `scripts/watchdog.sh`):**
  ```sh
  echo 1 > /proc/sys/vm/overcommit_memory
  ```
  بعد السطر ده هيشتغل `docara_vault` فوراً بدون أي مشاكل.

---

## 3. هل النظام بيسخّن الراوتر أو يحرق المعالج أو يستهلك الفلاشة الداخلية؟
* **لأ:** الكود مكتوب بـ **Go** أصلي بدون PHP ولا قواعد بيانات تقيلة.
* الاستهلاك المقاس فعلياً: **`1%` – `3%` CPU** و **`~13.5 MB` RAM** للبورتال و **`~9.5 MB` RAM** للخزنة.
* **صفر كتابة على فلاشة الراوتر الداخلية (`NAND/SPI`)** — كل الحفظ بيتم على فلاشة الـ USB الخارجية + نسخة سحابية على تليجرام.

---

## 4. إيه الفرق بين `DOCARA-Lite` وسيرفر الـ RADIUS أو ميكروتيك؟
سيرفر الـ RADIUS بيحتاج جهاز إضافي وراوتر داعم لبروتوكول RADIUS. أما **DOCARA-Lite** فبيشتغل مباشرةً كنظام هوتسبوت متكامل جوا الراوتر المنزلي نفسه (البوابة + عدّاد البايتات + تحديد السرعة + قفل VPN + DHCP + بوت تليجرام) بدون أي جهاز إضافي.

---

## 5. إزاي أرجّع الراوتر لوضعه الطبيعي لو حصل أي مشكلة؟
* **في الوضع الفردي (Single-Router):** شغّل من التلنت `sh /mnt/usb1_1/apps/stop.sh` — هيمسح كل قواعد `DOCARA_*` من `iptables` ويرجّع النت مفتوح في ثانية.
* **تحذير مهم في الوضع المزدوج (Dual-Router):** تشغيل `stop.sh` وحده على الراوتر الرئيسي **لا يكفي** لأن `watchdog.sh` على الراوتر الثانوي (`Vault`) سيكتشف توقف البورتال ويعيد تشغيله تلقائياً خلال ~15 ثانية! لإيقاف النظام كلياً بدون إعادة تشغيل تلقائية:
  ```sh
  # 1) على الراوتر الثانوي (Vault Root — 10.0.0.2): أوقف watchdog.sh أولاً ثم docara_vault
  for p in $(ps | awk '/watchdog\.sh/ && !/awk/ {print $1}'); do kill "$p"; done
  for p in $(ps | awk '/docara_vault/ && !/awk/ {print $1}'); do kill "$p"; done

  # 2) على الراوتر الرئيسي (Portal — 10.0.0.1): أوقف البورتال ليقوم بمسح قواعد iptables تلقائياً
  for p in $(ps | grep docara_portal | grep -v grep | sed 's/^ *//;s/ .*//'); do kill "$p"; done
  # (أو شغّل sh /path/to/stop.sh إذا كان الملف منسوخاً على الراوتر)
  ```
* **بدون تلنت خالص:** افصل فلاشة الـ USB واعمل Restart للراوتر (في الوضع المزدوج: افصل الفلاشة من الراوتر الثانوي واعمل Restart للراوترين) — كل حاجة بتتشغل في الرام بس، فهيرجع راوترك لوضعه الطبيعي فوراً.

---

## 6. كيف أحمي نفسي أثناء التعديل؟
* لا تفعّل أبداً `Wan_Enable=1` للتلنت.
* لا تلمس أبداً `GPON SN` / `PLOAM` / `VLAN` في راوتر الفايبر.
* لا ترفع أبداً ملف `config.json` أو `docara.env` أو `routers_auth.json` أو `config.bin` على الإنترنت (مجلد `generated_configs/` مستبعَد تلقائياً في `.gitignore`).
* خادم **TFTP** الاحتياطي في `docara_vault` معطّل افتراضياً (`-tftp 0`) لتقليل سطح الهجوم؛ فعّله فقط عند الحاجة عبر `-tftp 69` أو `TFTP_PORT="69"` في `docara.env`.
* يُنصح بتأمين واجهة **Vault API** في الوضع المزدوج بضبط `VAULT_TOKEN` في `/userconfig/docara.env` ومطابقته مع `"vault_token"` في `config.json` (يُلزم هيدر `X-Vault-Token` على كل المسارات عدا رد `/health` المصغّر).
* نظام الـ **OTA** بيفحص كل ملف ليتأكد من مطابقة `ELF` لمعمارية الراوتر الجارية (`arm` / `arm64` / `mips` / `mipsle`) + بصمة البورتال والخزنة + صيغة `watchdog.sh` قبل التطبيق، ويحفظ نسخة `.prev` للتراجع التلقائي (`Auto-Rollback`) لو فشل التحديث.
* **ملاحظة أمنية شفافة حول اتصال تليجرام (TLS `InsecureSkipVerify`):** راوترات ZTE المنزلية لا تحتوي عادةً على حزمة شهادات الجذر (`/etc/ssl/certs`) وتُقلع بساعة نظام قديمة (`1970`) قبل مزامنة `NTP`؛ لذلك يستخدم اتصال بوت التليجرام حالياً `InsecureSkipVerify: true` (ومثلها فحص `curl -k` داخل `watchdog.sh`) كي يعمل البوت فور الإقلاع. هذا يفتح نظرياً احتمال اعتراض الاتصال (`MITM`) على المسار الخارجي، ويُفضّل في إصدارات قادمة تضمين حزمة شهادات CA مصغّرة وتفعيل التحقق الكامل بعد مزامنة الوقت.
