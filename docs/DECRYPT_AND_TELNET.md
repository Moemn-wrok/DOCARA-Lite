# 🔓 دليل فك تشفير الكونفيج وفتح التلنت (ZTE H1601P V9 & WE F670L)

> ⚠️ **تحذير أمان قبل البدء:**  
> 1. احتفظ دائماً بنسخة أصلية غير معدّلة من ملف الكونفيج (`config_original_backup.bin`) في مكان آمن على جهازك.  
> 2. **ممنوع تماماً** تفعيل `Wan_Enable=1` (فتح التلنت على الإنترنت الخارجي) — التلنت يجب أن يكون على الشبكة المحلية (`Lan_Enable=1`) فقط.  
> 3. لا تعدّل أبداً بيانات تعريف الفايبر (`GPON SN`, `PLOAM`, `setmac`, `VLAN`, `PortBinding`).

---

## أولاً: فتح التلنت على راوتر فودافون (`ZTE H1601P V9`) عبر أداة `DOCARA ZTE Config Tool`

المشروع يضم أداة رسومية جاهزة في مجلد **`tools/zte_tool/`** مبنية على محرك `zte-config-utility` المفتوح مع دعم تلقائي لمفاتيح راوترات مصر (`Vodafone H1601P V9`، `Etisalat H1601P V9`، `H188A`، `H168N`، إلخ) واختبار تحقق ذاتي قبل حفظ الملف المشفّر.

### المتطلبات على الكمبيوتر
* **Python 3.8+** (مفعّل معه `tkinter` الافتراضي في ويندوز).
* تثبيت مكتبة التشفير الوحيدة:
  ```powershell
  cd tools\zte_tool
  pip install -r requirements.txt
  ```

### الخطوات العملية
1. **تنزيل ملف الكونفيج من الراوتر:**
   * افتح صفحة راوتر فودافون الأصلية ← `Management & Diagnosis` ← `System Management` ← `User Configuration Management`.
   * اضغط **Backup Configuration** لتحميل ملف `config.bin`.
   * انسخ نسخة أصلية منه واحفظها كاحتياطي.
2. **تشغيل أداة `DOCARA ZTE Config Tool`:**
   * اضغط مرتين على `tools\zte_tool\run_zte_tool.bat` أو شغّل:
     ```powershell
     python tools\zte_tool\docara_zte_tool.py
     ```
3. **فك التشفير وفحص البيانات:**
   * اضغط **«📂 اختيار ملف الكونفيج»** واختر `config.bin`.
   * ستكتشف الأداة نوع التشفير والمفتاح تلقائياً وتعرض لك:
     * الموديل، إصدار الهاردوير والسوفتوير، البصمة (`Signature`)، وحالة التلنت و`TR-069`.
     * جدول الحسابات (`DevAuthInfo`)، بيانات التلنت (`TelnetCfg`)، شبكات الواي فاي (`WLANCfg` / `WLANPSK`)، و`PPPoE`.
   * يمكنك حفظ نسخة نصية من هذه البيانات محلياً على جهازك بالضغط على **«💾 حفظ كل البيانات والباسوردات في ملف TXT»**.
4. **تفعيل التلنت وتوليد الملف المشفّر:**
   * انتقل لتبويب **«⚡ تفعيل التلنت وتوليد الملف المشفر»**.
   * تأكد من تفعيل:
     * `✅ تفعيل Telnet على الشبكة المحلية فقط` (`TS_Enable=1`, `Lan_Enable=1`, `Wan_Enable=0`).
     * *(اختياري)* ضبط اسم مستخدم وكلمة مرور جديدة للأدمن/التلنت.
     * *(اختياري)* `🛡️ تعطيل TR-069`.
   * اضغط **«🚀 تفعيل التلنت وتوليد ملف الكونفيج المشفّر»**.
   * ستقوم الأداة بفحص سلامة الـ XML، وإعادة التشفير **بنفس ترويسة وبصمة الراوتر الأصلي**، ثم تجري **اختبار فك تشفير ذاتي (`Self Round-Trip Verification`)** قبل حفظ الملف باسم `config_telnet_ready.bin`.
5. **رفع الملف للراوتر والاتصال بالتلنت:**
   * من نفس صفحة الراوتر (`User Configuration Management`) اختر `config_telnet_ready.bin` واضغط **Restore Configuration**.
   * بعد إعادة تشغيل الراوتر، افتح `PuTTY` أو PowerShell واتصل على `telnet 10.0.0.1 23` (أو `192.168.1.1`) ببيانات الأدمن.
   * ستحصل على شيل `BusyBox` (`/ $`) بصلاحية `uid=500` — كافية بالكامل لتشغيل `docara_portal` والتحكم في `iptables` و`sendcmd`.

---

## ثانياً: الوصول لصلاحية `Root` بالتلنت على راوتر الفايبر (`WE ZTE F670L`)

على راوتر الفايبر `F670L` نستخدم وضع المصنع (`Factory Mode`) لفتح التلنت بصلاحية **`root` (`uid=0`)**، وهي الصلاحية المطلوبة لتشغيل `docara_vault` و`Auto-Static DHCP` و`ARP Keepalive` و`watchdog.sh` ونظام الـ `OTA`.

### الأداة المستخدمة
* الأداة المفتوحة: **[`langit7/zte-modem-tools-gui`](https://github.com/langit7/zte-modem-tools-gui)**

### الخطوات العملية
1. **التوصيل المباشر:** وصّل كابل شبكة (`LAN`) من الكمبيوتر **مباشرةً** بأحد بورتات الـ LAN في راوتر `WE F670L`.
2. **تشغيل `zte-modem-tools-gui`:**
   * أدخل عنوان IP راوتر WE (مثلاً `192.168.1.1` أو `10.0.0.2`).
   * اضبط بورت الـ Factory Mode على **`32123`**.
   * أدخل **اسم المستخدم وكلمة المرور الخاصين بصفحة دخول الراوتر الأصلية**.
   * اضغط تفعيل الـ Factory Mode / Telnet.
3. **الدخول على شيل الروت (`/ #`) وتثبيت التلنت بشكل دائم:**
   بمجرد الاتصال بالتلنت والدخول على `/ #`، نفّذ الأوامر التالية لتثبيت التلنت وتعطيل التحديث التلقائي من الشركة (`TR-069`) حتى لا يُغلق التلنت بعد إعادة التشغيل (استبدل `YOUR_STRONG_PASS` بكلمة مرور قوية من اختيارك):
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
4. **التحقق:**
   ```sh
   id
   sendcmd 1 DB p TelnetCfg
   ```
   يجب أن يطبع `uid=0(root)` وتظهر قيم `TS_Enable="1"` و`Lan_Enable="1"` و`Wan_Enable="0"`.

> 💡 **ملاحظة حول فك تشفير كونفيج `F670L` (`Payload Type 6`):**  
> إذا احتجت فك تشفير ملف `config.bin` الخاص بـ `F670L` عبر أداة `DOCARA ZTE Config Tool`، أدخل فقط **السيريال (`Serial`)** و**الماك (`MAC`)** المكتوبين على ملصق الراوتر في خانتي الأداة وستتولى اشتقاق المفتاح تلقائياً.
