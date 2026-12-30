# 🛠️ الدليل الكامل لراوترات Linux و OpenWrt (TP-Link • Huawei • Xiaomi • أي راوتر Linux)

> **حالة الدعم:** 🧠 **مدعوم عبر محرك التكيّف التلقائي (`Adaptive Engine`) في `v7.6.0-public`**.  
> لا يشترط **DOCARA-Lite** أن يكون راوترك من شركة ZTE! جميع ميزات الهوتسبوت الأساسية (**بوابة الدخول، الكروت، الباقات، تحديد السرعة `Go-Shaper`، قفل VPN SNI، حظر MAC، وبوت التليجرام**) تعمل على أي راوتر Linux يدعم `iptables` (`filter` + `nat`) بذاكرة رام `64–128 MB` فأكثر.

---

## كيف يتكيّف النظام تلقائياً على OpenWrt وراوترات Linux غير ZTE؟

1. **واجهة الجسر المحلية (`br-lan` بدل `br0`):** يكتشف البورتال تلقائياً الواجهة التي تحمل `router_ip` (مثل `br-lan` على OpenWrt) بدون الحاجة لتعديل الكود، ويستخدمها في `iptables` و`ARP` و`DHCP`.
2. **غياب `sendcmd`:** عند عدم وجود أداة `sendcmd` (الخاصة بـ ZTE)، يتخطى البورتال تلقائياً استدعاءات `switch_mgr` بدون أي تأخير، ويقرأ سرعة وحالة البورتات من نواة Linux مباشرة (`/sys/class/net/<if>/speed`, `duplex`).
3. **حساس الحرارة العام:** يقرأ تلقائياً من `/sys/class/thermal/thermal_zone*/temp` أو `/sys/class/hwmon/hwmon*/temp1_input`.
4. **ملاحظة خاصة بـ OpenWrt 22.03+ (`nftables` vs `iptables`):**
   * يعتمد `DOCARA-Lite` على أمر `iptables`. على إصدارات **OpenWrt 22.03 / 23.05 / 24.10** التي تستخدم `fw4` (`nftables`) افتراضياً، ثبّت حزمة التوافق الرسمية في ثانية واحدة:
     ```sh
     opkg update
     opkg install iptables-nft
     ```
   * وتأكد من تفعيل `kmod-ipt-nat` و`kmod-ipt-conntrack` (موجودة افتراضياً في أغلب إصدارات OpenWrt).

---

## الخطوة 1: الاتصال بالراوتر وفحص التوافق (`docara_probe.sh`)

1. على **OpenWrt**: اتصل عبر SSH من PowerShell أو PuTTY:
   ```sh
   ssh root@192.168.1.1
   ```
   *(أو عبر Telnet على راوترات Linux الأخرى).*
2. شغّل أداة الفحص (سيرفر بايثون على الكمبيوتر من مجلد `DOCARA-Lite\tools` عبر `python -m http.server 8888`، ثم على الراوتر مع استبدال `192.168.1.5` بـ IP كمبيوترك):
   ```sh
   (curl -s http://192.168.1.5:8888/docara_probe.sh -o /tmp/probe.sh || wget -qO /tmp/probe.sh http://192.168.1.5:8888/docara_probe.sh) && sh /tmp/probe.sh
   ```
3. تحقق من سطر **`Download File`** (مثل `docara_portal_arm64` أو `_armv7` أو `_mipsle`) ومن ظهور **`VERDICT: COMPATIBLE!`**.

---

## الخطوة 2: تجهيز الإعدادات (`config.json`)

1. شغّل معالج الإعدادات على الكمبيوتر:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\tools\setup_wizard.ps1
   ```
   اختر الوضع **`1`** واكتب IP راوترك (مثلاً `192.168.1.1`).
2. *(موصى به على OpenWrt)* افتح `generated_configs\config.json` وتأكد من:
   * `"lan_iface": "br-lan"` *(حتى لو تركتها `"br0"` فـ `v7.6.0-public` يكتشف `br-lan` تلقائياً، لكن ضبطها يوضح الإعداد).*
   * `"state_dir"` و`"mikrotik_dir"`: المسار الذي ستحفظ عليه البيانات الدائمة (مثل `/mnt/sda1/apps` على فلاشة USB، أو `/overlay/docara` لو مساحة الفلاش الداخلي كافية وتفضل التشغيل بدون USB).

---

## الخطوة 3: نقل الملفات والتشغيل

### الطريقة (أ): باستخدام فلاشة USB (موصى بها لحماية الفلاش الداخلي)
1. فرمت الفلاشة **`FAT32`** وأنشئ مجلد **`apps`** وانسخ فيه: `docara_portal` (بعد إعادة تسمية النسخة المناسبة لمعماريتك) + `config.json` + `start_single.sh` + `stop.sh` + `docara_ctl.sh`.
2. ركّب الفلاشة في الراوتر وتأكد من مسارها عبر `grep -E '/mnt/|/media/' /proc/mounts` (مثلاً `/mnt/sda1`).
3. شغّل البورتال:
   ```sh
   sh /mnt/sda1/apps/start_single.sh
   sleep 5
   cat /var/apps/docara.log
   ```

### الطريقة (ب): التشغيل المباشر من مساحة الراوتر (مثال OpenWrt بدون USB)
```sh
mkdir -p /opt/docara /var/apps
# انقل docara_portal و config.json إلى /opt/docara عبر scp أو python http.server
chmod +x /opt/docara/docara_portal
/opt/docara/docara_portal -version
/opt/docara/docara_portal -config /opt/docara/config.json -daemon -log /var/apps/docara.log -pid /var/apps/docara.pid
sleep 4
cat /var/apps/docara.log
```

**التشغيل التلقائي مع الإقلاع على OpenWrt:** أضف سطر التشغيل قبل `exit 0` داخل ملف `/etc/rc.local`:
```sh
sleep 15 && /opt/docara/docara_portal -config /opt/docara/config.json -daemon -log /var/apps/docara.log -pid /var/apps/docara.pid &
```

---

## الخطوة 4: التحقق والإيقاف
1. افتح **`http://<ROUTER_IP>:8080/admin`** ← تبويب **«الاستثناءات والإعدادات»** ← راجع بطاقة **`🧠 محرك التكيّف وقدرات الهاردوير`** للتأكد من عمل `LAN` (`br-lan`) و`WAN` و`nat REDIRECT ✓` (أو `xt_hashlimit ✓`).
2. **للإيقاف الكامل وتنظيف الفايروول (مرّر اسم واجهة الـ LAN مثل `br-lan`):**
   ```sh
   sh /mnt/sda1/apps/stop.sh br-lan
   ```
