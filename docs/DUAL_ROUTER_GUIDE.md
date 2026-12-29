# 📗 دليل التشغيل المزدوج الاحترافي (راوترين: Portal + Vault)

الوضع ده هو أقوى طريقة لتشغيل **DOCARA-Lite** (زي النظام الفعلي على **`Vodafone H1601P V9` + `WE F670L`**). ليه راوترين؟ لأن راوتر فودافون قوي جداً في الواي فاي (`Wi-Fi 6`) لكنه مقيد الصلاحية (`uid=500`)، فبنخلّي راوتر الفايبر `F670L` (اللي فيه صلاحية **`root`**) يشيل الفلاشة والخزنة والـ **Auto-Static DHCP** وكلب الحراسة (`watchdog.sh`) والتحديث الهوائي **OTA**.

> **قبل ما تبدأ:** تأكد إنك فتحت التلنت على الراوترين (عادي على الرئيسي + **Root** على الثانوي) باتباع **[دليل فتح التلنت](DECRYPT_AND_TELNET.md)**.

---

## الخطوة 1: توصيل الكابلات وتوحيد عناوين الـ IP

عشان الراوترين يكلموا بعض على نفس الشبكة المحلية:

| الراوتر | دوره في النظام | عنوان الـ IP المقترح | القناع (Subnet Mask) |
| :--- | :--- | :--- | :--- |
| **الراوتر الرئيسي (Portal)** — مثال `H1601P V9` | بث الواي فاي + اتصال الإنترنت `PPPoE` + تشغيل البورتال (`:8080`) | **`10.0.0.1`** | `255.255.255.0` |
| **الراوتر الثانوي (Vault Root)** — مثال `WE F670L` | توصيل فلاشة الـ USB + الخزنة (`:9090`) + DHCP + `watchdog.sh` | **`10.0.0.2`** | `255.255.255.0` |

**التوصيل الفعلي:**
1. وصّل **كابل شبكة (LAN)** من أي بورت LAN في الراوتر الرئيسي (`10.0.0.1`) إلى بورت LAN في الراوتر الثانوي (`10.0.0.2`).
2. *(في حالة الفايبر FTTH على F670L كـ Bridge):* وصّل بورت البريدج المعزول (`LAN1` في F670L) ببورت **`WAN`** في الراوتر الرئيسي (`H1601P V9`)، ووصّل كابل تاني من `LAN2` في F670L إلى `LAN1` في H1601P لربط الشبكة الداخلية بين الراوترين.
3. **التحقق:** من الكمبيوتر المتصل بالراوتر الرئيسي، جرّب `ping 10.0.0.1` و`ping 10.0.0.2` — لازم الاتنين يردّوا عليك!

---

## الخطوة 2: توليد ملفات الإعدادات (`config.json` و `docara.env`)

افتح **PowerShell** جوه مجلد `DOCARA-Lite` على الكمبيوتر وشغّل المعالج:
```powershell
powershell -ExecutionPolicy Bypass -File .\tools\setup_wizard.ps1
```
جاوب على الأسئلة كالتالي (مطابقة لترقيم المعالج):
1. Primary Router IP (Portal): اضغط Enter (`10.0.0.1`) أو اكتب IP راوترك الرئيسي.
2. Network Name / Brand Subtitle: اكتب اسم شبكتك (مثال: `HOME WI-FI`).
3. Admin Panel Username: اضغط Enter (`admin`) أو اختار اسم مستخدم للوحة التحكم.
4. Admin Panel Password: اختار كلمة مرور قوية للوحة التحكم (تجنّب إبقاء `admin123`).
5. Deployment Mode: اختار **`2`** (Dual-Router Portal+Vault)، ثم جاوب على الأسئلة الفرعية الثلاثة:
   * Secondary Root Router IP (Vault): اضغط Enter (`10.0.0.2`) أو اكتب IP راوترك الثانوي.
   * Primary Router Telnet Username: اضغط Enter (`admin`) أو اكتب مستخدم تلنت الراوتر الرئيسي.
   * Primary Router Telnet Password: اكتب باسورد تلنت الراوتر الرئيسي (يُحفظ محلياً فقط في `docara.env` ليتمكن `watchdog.sh` من تشغيل البورتال بعد انقطاع الكهرباء).
6. Telegram Bot Token: اختياري (اضغط Enter للتخطي).
7. Telegram Chat ID: اختياري (اضغط Enter للتخطي).

**التحقق:** هيطلعلك ملفين جاهزين جوه `DOCARA-Lite\generated_configs\`: هما **`config.json`** و**`docara.env`**.

---

## الخطوة 3: تجهيز فلاشة الـ USB (توصل في الراوتر الثانوي `10.0.0.2`)

1. فرمت الفلاشة **`FAT32`** واعمل جواها مجلد اسمه **`apps`**.
2. انسخ جوه مجلد **`apps`** الـ **3 ملفات دول فقط**:
   * **`docara_vault`** (حمّل `docara_vault_armv5` من [Releases](https://github.com/DrAhmedReda/DOCARA-Lite/releases/latest) وأعد تسميته إلى `docara_vault`).
   * **`docara_portal`** (حمّل `docara_portal_armv5` من [Releases](https://github.com/DrAhmedReda/DOCARA-Lite/releases/latest) وأعد تسميته إلى `docara_portal`).
   * **`config.json`** (من مجلد `generated_configs\`).
3. اعمل إخراج آمن للفلاشة وركّبها في منفذ الـ **USB** بتاع **الراوتر الثانوي (`10.0.0.2`)** واستنى 15 ثانية.

---

## الخطوة 4: رفع `watchdog.sh` و `docara.env` على الراوتر الثانوي (`10.0.0.2`)

إزاي تنقل الملفين دول من الكمبيوتر لـ `/userconfig/` جوه راوتر WE بسهولة في 30 ثانية؟

1. **على الكمبيوتر (في PowerShell جوه مجلد `DOCARA-Lite`):** انسخ الملفين في مجلد مؤقت وافتح سيرفر نقل محلي:
   ```powershell
   mkdir .\upload_tmp -Force | Out-Null
   copy .\scripts\watchdog.sh .\upload_tmp\
   copy .\generated_configs\docara.env .\upload_tmp\
   (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like "10.0.0.*" }).IPAddress
   cd .\upload_tmp
   python -m http.server 8888
   ```
   *(احفظ رقم IP الكمبيوتر اللي ظهرلك، مثلاً `10.0.0.53`، وسيب النافذة دي مفتوحة).*

2. **على الراوتر الثانوي (`10.0.0.2`) عبر PuTTY (Telnet بصلاحية Root `/ #`):**
   نفّذ الأوامر دي (استبدل `10.0.0.53` بـ IP كمبيوترك):
   ```sh
   curl -fS http://10.0.0.53:8888/watchdog.sh -o /userconfig/watchdog.sh
   curl -fS http://10.0.0.53:8888/docara.env -o /userconfig/docara.env
   chmod +x /userconfig/watchdog.sh
   chmod 600 /userconfig/docara.env
   ls -l /userconfig/watchdog.sh /userconfig/docara.env
   ```
   **التحقق:** لازم يظهر الملفين بحجم أكبر من صفر (`watchdog.sh` حوالي `8.6 KB` و`docara.env` حوالي `250 B`).  
   *(بعد ما ينزلوا، اقفل نافذة `python -m http.server 8888` على الكمبيوتر بـ `Ctrl+C` وامسح مجلد `upload_tmp`).*

3. *(اختياري — موصى به)* لو عندك نسخة `fsck.fat` (معمارية ARM) ضعها في `/userconfig/fsck.fat` مع `chmod +x /userconfig/fsck.fat` عشان النظام يصلّح الفلاشة تلقائياً لو الكهربا قطعت فجأة.

> **كيف يعمل ملف `/userconfig/docara.env`؟**  
> يحتوي `docara.env` على متغيرات البيئة لـ `watchdog.sh` و`OTA`: `VF_IP`, `VF_PORT`, `VF_USER`, `VF_PASS`, `VAULT_IP`, `VAULT_PORT`, `VAULT_TOKEN`, `TFTP_PORT`, `OPTIONAL_BR0_MAC`. يقرأ كلٌ من `watchdog.sh` وسكريبت التحديث الهوائي (`OTA`) ملف `/userconfig/docara.env` أولاً ثم `/userconfig/vf_creds.env` (إن وُجد — وتكتبه لوحة الأدمن تلقائياً عند تحديث بيانات تلنت الراوتر الرئيسي)، لذلك تعمل القيم المخصصة لـ `VF_IP`/`VF_PORT` بسلاسة مع `OTA`.  
> **خيار حماية اختياري (`VAULT_TOKEN`):** يمكنك ضبط رمز سري مشترك في `VAULT_TOKEN` داخل `/userconfig/docara.env` ونفس القيمة في `"vault_token"` داخل `config.json` لإلزام هيدر `X-Vault-Token` على جميع مسارات `docara_vault` (عدا `/health` الذي يعيد رداً مصغّراً `{"ok": true/false}` عند عدم المصادقة). عند تركه فارغاً يعمل النظام بوضع التوافق العكسي الكامل.

---

## الخطوة 5: تشغيل النظام والتحقق منه

في نفس نافذة **PuTTY** على الراوتر الثانوي (`10.0.0.2`) شغّل كلب الحراسة في الخلفية:
```sh
/bin/sh /userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &
```
استنى **20 إلى 40 ثانية**، وبعدين تابع اللي بيحصل:
```sh
cat /tmp/watchdog_vf.log
```
**إيه اللي بيحصل أوتوماتيكياً قدامك؟**
1. `watchdog.sh` بيفعّل `overcommit_memory=1` (مهم جداً لراوترات `96 MB` رام زي `F670L`) ويشغّل **`docara_vault`** في الرام على بورت **`9090`**.
2. بعدها بيدخل عبر Telnet على الراوتر الرئيسي (`10.0.0.1`)، يسحب منه `docara_portal` و`config.json` من الخزنة، ويشغّله في الرام على بورت **`8080`**.

**التحقق النهائي من المتصفح:**
* افتح **`http://10.0.0.2:9090/health`** ← لازم يرجّعلك JSON فيه `"ok": true` *(ويُظهر `"version": "v7.5.0-public"` وتفاصيل الفلاشة عندما يكون `VAULT_TOKEN` فارغاً أو عند إرسال هيدر `X-Vault-Token` الصحيح)*.
* افتح **`http://10.0.0.1:8080/admin`** ← سجّل الدخول بلوحة الأدمن! لازم تلاقي فوق مؤشر الخزنة أخضر **`VAULT OK`**.

---

## الخطوة 6: تفعيل الـ `Auto-Static DHCP` والتحديث الهوائي `OTA`

1. **تثبيت عناوين IP (`Auto-Static DHCP` — اختياري):**
   * لو حابب تشغّل سيرفر الـ DHCP الذكي المدمج في `docara_vault` (اللي بيثبّت لكل جهاز IP للأبد)، ادخل أولاً على صفحة الإعدادات الأصلية لكلٍ من الراوتر الرئيسي والثانوي و**أوقف سيرفر الـ DHCP الأصلي فيهما**، ثم فعّل `Auto-Static DHCP` من لوحة أدمن `DOCARA-Lite` (`http://10.0.0.1:8080/admin`).
2. **التحديثات المستقبلية بضغطة زر (`OTA Upgrade`):**
   * من بعد التشغيل الأول، **مش هتحتاج التلنت تاني عشان تحدّث النظام!** *(يتحقق فحص الـ OTA تلقائياً من مطابقة الملف لمعمارية الراوتر الجارية: `arm`، `arm64`، `mips`، أو `mipsle`).*
   * افتح `http://10.0.0.1:8080/admin` ← تبويب **«تحديثات النظام (OTA)»** ← ارفع ملف `docara_portal` أو `docara_vault` أو `watchdog.sh` الجديد واضغط **«ابدأ التحديث الآن»** — النظام بيفحص المعمارية، يحفظ نسخة احتياطية `.prev`، ويحدّث ويعيد التشغيل مع **Auto-Rollback** لو فشل التحديث لأي سبب.
