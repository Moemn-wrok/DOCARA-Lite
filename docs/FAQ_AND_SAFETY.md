# ❓ الأسئلة الشائعة، التجربة الآمنة (`-dry-run`)، وإرشادات الأمان

## 1. إزاي أجرّب البورتال بدون ما أفصل الإنترنت عن البيت؟ (`Sandbox Dry-Run`)
يمكنك تجربة `docara_portal` بالكامل على بورت مستقل (`8099`) بوضع `-dry-run` (لا يلمس `iptables` ولا يفصل الإنترنت عن أي جهاز):

1. في نافذة التلنت على الراوتر، أنشئ مجلداً مؤقتاً في الرام وانسخ فيه البايناري (استبدل `/mnt/usb1_1` بمسار فلاشتك إن اختلف):
   ```sh
   mkdir -p /tmp/docara_test
   cp /mnt/usb1_1/apps/docara_portal /tmp/docara_test/docara_portal
   chmod +x /tmp/docara_test/docara_portal
   ```
2. أنشئ ملف إعدادات تجريبي معزول على بورت `8099` (غيّر `"10.0.0.1"` إلى IP راوترك الحقيقي):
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
3. شغّله بوضع `-dry-run`:
   ```sh
   /tmp/docara_test/docara_portal -config /tmp/docara_test/config.json -pid /tmp/docara_test/test.pid -dry-run
   ```
4. افتح في المتصفح `http://<ROUTER_IP>:8099/login` و`http://<ROUTER_IP>:8099/admin` (`admin / test123`).
5. عند الانتهاء اضغط **`Ctrl+C`** وامسح المجلد المؤقت: `rm -rf /tmp/docara_test`.

---

## 2. كيف يعمل تحديد السرعة في `v7.6.0-public` على راوترات مختلفة بدون `tc`؟
يستخدم **DOCARA-Lite** محرك **`Go-Shaper`** (بروكسي TCP شفاف عبر `iptables -t nat -j REDIRECT` + `Token Bucket` داخل Go)؛ لذلك **لا يحتاج وجود `tc` أو موديول `sch_htb` في كيرنل الراوتر**.
ولضمان عدم تسرّب السرعة على أي راوتر ZTE أو Linux، يقوم **محرك التكيّف (`Adaptive Engine`)** تلقائياً بـ:
1. تعطيل مسرّعات الهاردوير (`ZXIC FFE`، `Broadcom fcctl/fc/archerctl`، `EcoNet/MediaTek HWNAT`، `FastNAT`) حتى لا يتجاوز الترافيك قواعد الكيرنل.
2. حظر `QUIC (UDP 443)` بآلية `REJECT -> DROP` لإجبار المتصفحات ويوتيوب على المرور عبر `Go-Shaper`.
3. تقييد باقي ترافيك `UDP` بـ `iptables -m hashlimit` إن كان مدعوماً، والتحوّل تلقائياً إلى `Kernel Hashlimit` لو كان الكيرنل لا يدعم `nat REDIRECT`.
4. منع تسرّب **IPv6** عبر سلسلة `DOCARA_FWD6` تلقائياً إذا كان الخط يدعم IPv6 عالمياً.

---

## 3. ظهرلي `Segmentation fault` على راوتر `96 MB RAM` (مثل `WE F670L`)!
على راوترات الـ `96 MB RAM` ذات نواة Linux القديمة (`4.1.x`) وسياسة `overcommit_memory = 0`، تحجز لغة Go مساحة عناوين افتراضية كبيرة فيرفضها الكيرنل رغم أن الاستهلاك الفعلي `~9.5 MB` فقط.
* **الحل الفوري (مضاف تلقائياً داخل `scripts/watchdog.sh`):**
  ```sh
  echo 1 > /proc/sys/vm/overcommit_memory
  ```

---

## 4. كيف أتحقق من سلامة الملفات المحمّلة قبل وضعها على الراوتر (`SHA256SUMS.txt`)؟
في PowerShell داخل المجلد الذي حمّلت فيه ملفات الإصدار **`v7.6.0-public`**:
```powershell
(Get-FileHash .\docara_portal_armv5 -Algorithm SHA256).Hash.ToLower()
Select-String "docara_portal_armv5" .\SHA256SUMS.txt
```
تطابق السلسلتين يعني أن الملف سليم 100% ولم يتلف أثناء التحميل.

---

## 5. إزاي أوقف النظام وأرجّع الراوتر لوضعه الطبيعي 100%؟
* **في الوضع الفردي (Single-Router):**
  ```sh
  sh /mnt/usb1_1/apps/stop.sh
  ```
  يمسح كل سلاسل `DOCARA_*` من `iptables` و`DOCARA_FWD6` من `ip6tables` ويرجّع الإنترنت مفتوحاً فوراً.
* **في الوضع المزدوج (Dual-Router):** لا يكفي إيقاف البورتال وحده لأن `watchdog.sh` على الراوتر الثانوي سيعيد تشغيله خلال ~15 ثانية. لإيقاف النظام كلياً:
  ```sh
  # 1) على الراوتر الثانوي (Vault Root — 10.0.0.2): أوقف watchdog.sh أولاً ثم docara_vault
  for p in $(ps | awk '/watchdog\.sh/ && !/awk/ {print $1}'); do kill "$p"; done
  for p in $(ps | awk '/docara_vault/ && !/awk/ {print $1}'); do kill "$p"; done

  # 2) على الراوتر الرئيسي (Portal — 10.0.0.1): أوقف البورتال ليقوم بمسح قواعد الفايروول تلقائياً
  for p in $(ps | grep docara_portal | grep -v grep | sed 's/^ *//;s/ .*//'); do kill "$p"; done
  ```
* **بدون تلنت نهائياً:** افصل فلاشة الـ USB واعمل Restart للراوتر (أو للراوترين في الوضع المزدوج) — كل شيء يعمل في الرام فقط فيرجع الراوتر لوضعه الأصلي 100%.

---

## 6. قواعد الأمان الأساسية
* لا تفعّل أبداً `Wan_Enable=1` للتلنت.
* لا تلمس أبداً `GPON SN` / `PLOAM` / `VLAN` في راوتر الفايبر.
* لا ترفع أبداً `config.json` أو `docara.env` أو `routers_auth.json` أو `config.bin` على الإنترنت (`generated_configs/` مستبعَد تلقائياً في `.gitignore`).
* خادم **TFTP** في `docara_vault` معطّل افتراضياً (`-tftp 0`) لتقليل سطح الهجوم؛ فعّله فقط عند الحاجة عبر `-tftp 69` أو `TFTP_PORT="69"`.
* يُنصح بضبط `VAULT_TOKEN` في `/userconfig/docara.env` ومطابقته مع `"vault_token"` في `config.json` لحماية API الخزنة بهيدر `X-Vault-Token` (ويمكن تمرير `-require-token` لمنع التشغيل بدون توكن).
* **ملاحظة شفافة حول TLS لتليجرام:** راوترات ZTE المنزلية لا تحتوي عادةً على حزمة شهادات الجذر (`/etc/ssl/certs`) وتُقلع بساعة قديمة (`1970`) قبل مزامنة `NTP`، لذلك يستخدم اتصال بوت التليجرام `InsecureSkipVerify: true` كي يعمل فور الإقلاع.
