# 📗 دليل التشغيل المزدوج الاحترافي (Dual-Router: Portal + Vault — من الصفر)

الوضع المزدوج هو أقوى إعداد لـ **DOCARA-Lite** (مختبر ومستقر 100% على **`Vodafone H1601P V9` + `WE F670L`**، ويعمل بنفس الكفاءة مع أي راوتر أساسي + راوتر ثانوي بصلاحية `Root`).
* **الراوتر الرئيسي (`Portal` — مثل `H1601P V9`):** يدير الإنترنت والواي فاي القوي والبوابة وتحديد السرعة (`:8080`).
* **الراوتر الثانوي (`Vault Root` — مثل `WE F670L`):** يستضيف فلاشة USB والخزنة (`:9090`)، وسيرفر `Auto-Static DHCP`، وفحص الخمول الحقيقي `Layer-2 ARP`، وكلب الحراسة `watchdog.sh`، والتحديث الهوائي **OTA** بضغطة زر.

> **قبل ما تبدأ:** تأكد إنك فتحت التلنت على الراوترين (عادي على الرئيسي + **`Root` (`uid=0`)** على الثانوي) باتباع **[دليل فتح التلنت](DECRYPT_AND_TELNET.md)**.

---

## الخطوة 1: توصيل الكابلات وتوحيد عناوين الـ IP

عشان الراوترين يشوفوا بعض على نفس الشبكة المحلية، اضبط عناوين الـ LAN في صفحة الإعدادات الأصلية لكل راوتر:

| الراوتر | دوره في النظام | عنوان الـ IP المقترح | القناع (`Subnet Mask`) |
| :--- | :--- | :--- | :--- |
| **الراوتر الرئيسي (`Portal`)** — مثال `H1601P V9` | بث الواي فاي + اتصال الإنترنت `PPPoE` + تشغيل البورتال (`:8080`) | **`10.0.0.1`** | `255.255.255.0` |
| **الراوتر الثانوي (`Vault Root`)** — مثال `WE F670L` | توصيل فلاشة USB + الخزنة (`:9090`) + DHCP + `watchdog.sh` | **`10.0.0.2`** | `255.255.255.0` |

**توصيل الكابلات:**
1. وصّل **كابل شبكة (LAN)** من أي بورت LAN في الراوتر الرئيسي (`10.0.0.1`) إلى بورت LAN في الراوتر الثانوي (`10.0.0.2`).
2. *(في حالة الفايبر FTTH على `WE F670L` كـ Bridge):* وصّل بورت البريدج المعزول (`LAN1` في F670L) ببورت **`WAN`** في الراوتر الرئيسي (`H1601P V9`)، ووصّل كابل ثانٍ من `LAN2` في F670L إلى `LAN1` في H1601P لربط الشبكة الداخلية.
3. **التحقق:** من الكمبيوتر المتصل بالراوتر الرئيسي، نفّذ في PowerShell:
   ```powershell
   ping -n 2 10.0.0.1
   ping -n 2 10.0.0.2
   ```
   يجب أن يرد العنوانان (`Reply from ...`).

---

## الخطوة 2: توليد ملفات الإعدادات (`config.json` و `docara.env`)

افتح **PowerShell** داخل مجلد `DOCARA-Lite` وشغّل المعالج:
```powershell
powershell -ExecutionPolicy Bypass -File .\tools\setup_wizard.ps1
```
أجب على الأسئلة بالترتيب:
1. **Primary Router IP (Portal):** اضغط Enter (`10.0.0.1`) أو اكتب IP راوترك الرئيسي.
2. **Network Name / Brand Subtitle:** اكتب اسم شبكتك (مثلاً `HOME WI-FI`).
3. **Admin Panel Username:** اضغط Enter (`admin`) أو اسم مخصص.
4. **Admin Panel Password:** اكتب كلمة مرور قوية (غيّر `admin123`).
5. **Deployment Mode:** اكتب **`2`** (Dual-Router Portal+Vault)، ثم أجب عن الأسئلة الفرعية الثلاثة:
   * **Secondary Root Router IP (Vault):** اضغط Enter (`10.0.0.2`).
   * **Primary Router Telnet Username:** اضغط Enter (`admin`).
   * **Primary Router Telnet Password:** اكتب باسورد تلنت الراوتر الرئيسي (يُحفظ محلياً فقط داخل `docara.env` ليتمكن `watchdog.sh` من تشغيل البورتال تلقائياً بعد قطع الكهرباء).
6. **Telegram Bot Token:** اختياري (Enter للتخطي).
7. **Telegram Chat ID:** اختياري (Enter للتخطي).

*(موصى به أمنياً)* افتح `generated_configs\config.json` و`generated_configs\docara.env` وضع نفس الرمز العشوائي القوي في `"vault_token"` داخل `config.json` وفي `VAULT_TOKEN="..."` داخل `docara.env` لتأمين API الخزنة بهيدر `X-Vault-Token`.

**التحقق:** وجود الملفين **`config.json`** و**`docara.env`** داخل `DOCARA-Lite\generated_configs\`.

---

## الخطوة 3: تجهيز فلاشة USB (تُركّب في الراوتر الثانوي `10.0.0.2`)

1. فرمت الفلاشة **`FAT32`** وأنشئ بداخلها مجلد **`apps`**.
2. انسخ داخل مجلد **`apps`** الـ **3 ملفات دول فقط**:
   * **`docara_vault`** (حمّل النسخة المناسبة لمعمارية الراوتر الثانوي من **[Releases (v7.6.0-public)](https://github.com/DrAhmedReda/DOCARA-Lite/releases/latest)** — مثل `docara_vault_armv5` لـ `F670L` — وأعد تسميتها إلى `docara_vault`).
   * **`docara_portal`** (حمّل النسخة المناسبة لمعمارية الراوتر الرئيسي — مثل `docara_portal_armv5` لـ `H1601P V9` — وأعد تسميتها إلى `docara_portal`).
   * **`config.json`** (من `generated_configs\`).
3. اعمل إخراج آمن للفلاشة وركّبها في منفذ **USB** في **الراوتر الثانوي (`10.0.0.2`)** وانتظر 15 ثانية.

---

## الخطوة 4: رفع `watchdog.sh` و `docara.env` على الراوتر الثانوي (`10.0.0.2`)

1. **على الكمبيوتر (في PowerShell داخل مجلد `DOCARA-Lite`):**
   ```powershell
   mkdir .\upload_tmp -Force | Out-Null
   copy .\scripts\watchdog.sh .\upload_tmp\
   copy .\generated_configs\docara.env .\upload_tmp\
   ipconfig | findstr /i "IPv4"
   cd .\upload_tmp
   python -m http.server 8888
   ```
   *(احفظ رقم IP كمبيوترك الذي ظهرلك، مثلاً `10.0.0.53`، واترك النافذة مفتوحة).*

2. **على الراوتر الثانوي (`10.0.0.2`) عبر PuTTY (Telnet بصلاحية Root `/ #`):**
   استبدل `10.0.0.53` بـ IP كمبيوترك ونفّذ:
   ```sh
   curl -fS http://10.0.0.53:8888/watchdog.sh -o /userconfig/watchdog.sh || wget -O /userconfig/watchdog.sh http://10.0.0.53:8888/watchdog.sh
   curl -fS http://10.0.0.53:8888/docara.env -o /userconfig/docara.env || wget -O /userconfig/docara.env http://10.0.0.53:8888/docara.env
   chmod +x /userconfig/watchdog.sh
   chmod 600 /userconfig/docara.env
   ls -l /userconfig/watchdog.sh /userconfig/docara.env
   ```
   **التحقق:** يجب أن يظهر الملفان بحجم أكبر من صفر. بعدها اقفل سيرفر بايثون على الكمبيوتر بـ `Ctrl+C` واحذف مجلد `upload_tmp`.

3. *(اختياري — موصى به)* لو لديك أداة `fsck.fat` متوافقة مع معمارية الراوتر الثانوي ضعها في `/userconfig/fsck.fat` مع `chmod +x /userconfig/fsck.fat` لإصلاح الفلاشة تلقائياً عند انقطاع الكهرباء.

---

## الخطوة 5: تشغيل النظام والتحقق الكامل

في نافذة **PuTTY** على الراوتر الثانوي (`10.0.0.2`) شغّل كلب الحراسة في الخلفية:
```sh
/bin/sh /userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &
```
انتظر **20 إلى 40 ثانية** ثم راقب السجل:
```sh
cat /tmp/watchdog_vf.log
```
**ما الذي يحدث تلقائياً؟**
1. يفعّل `watchdog.sh` خيار `overcommit_memory=1` ويشغّل **`docara_vault`** في الرام على بورت **`9090`**.
2. يتصل عبر Telnet بالراوتر الرئيسي (`10.0.0.1`)، يسحب منه `docara_portal` و`config.json` من الخزنة، ويشغّله على بورت **`8080`** مع تفعيل محرك التكيّف التلقائي.

**التحقق النهائي من المتصفح:**
* افتح **`http://10.0.0.2:9090/health`** ← يجب أن يرجّع JSON فيه `"ok": true` *(ويعرض `"version": "v7.6.0-public"` وتفاصيل الفلاشة عند ترك `VAULT_TOKEN` فارغاً أو عند إرسال `X-Vault-Token` الصحيح)*.
* افتح **`http://10.0.0.1:8080/admin`** ← سجّل الدخول وتأكد من:
  1. مؤشر الخزنة فوق أخضر **`VAULT OK`**.
  2. في تبويب **«الاستثناءات والإعدادات»** ← بطاقة **`🧠 محرك التكيّف وقدرات الهاردوير`** تعرض الشريحة و`Offload ✓` و`WAN/LAN` بنجاح.

---

## الخطوة 6: تفعيل `Auto-Static DHCP` والتحديث الهوائي `OTA`

1. **تثبيت عناوين IP (`Auto-Static DHCP` — اختياري):**
   * أوقف سيرفر الـ DHCP الأصلي أولاً من صفحة إعدادات كلٍ من الراوتر الرئيسي والثانوي، ثم فعّل **`Auto-Static DHCP`** من تبويب DHCP في لوحة أدمن DOCARA-Lite.
2. **التحديثات المستقبلية بضغطة زر (`OTA Upgrade`):**
   * من بعد التشغيل الأول لن تحتاج التلنت للتحديث: افتح `/admin` ← تبويب **«تحديثات النظام (OTA)»** ← ارفع `docara_portal` أو `docara_vault` أو `watchdog.sh` الجديد واضغط **«ابدأ التحديث الآن»**. يتحقق النظام من مطابقة `ELF` لمعمارية الراوتر ويحتفظ بنسخة `.prev` للتراجع التلقائي (`Auto-Rollback`).
