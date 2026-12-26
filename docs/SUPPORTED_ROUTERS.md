# 📡 جدول الأجهزة المختبرة والتوافق (Supported Routers)

| الموديل (Model) | المعالج والمعمارية | الرام | الصلاحية | الدور المدعوم | أمر البناء (`Go`) | الحالة |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ZTE H1601P V9** (Vodafone Egypt Wi-Fi 6) | ZTE ZX279128S (`ARMv7` / `ARM32`) | `256 MB` | `uid=500` (عبر فك تشفير `config.bin`) | **Portal الرئيسي** (هوتسبوت + QoS + VPN SNI + Wi-Fi 6) | `GOOS=linux GOARCH=arm GOARM=5` | ✅ مختبر ومستقر 100% |
| **ZTE F670L** (WE Egypt GPON Fiber) | `ARM32` (MediaTek / ZTE) | `96–128 MB` | **`root` (`uid=0`)** عبر Factory Mode (`32123`) | **Vault الثانوي** (الخزنة + DHCP + ARP + OTA + Watchdog + PON) | `GOOS=linux GOARCH=arm GOARM=5` | ✅ مختبر ومستقر 100% |
| أجهزة ZTE / OpenWrt / Linux أخرى | `ARM` / `ARM64` / `MIPS` / `MIPSLE` | `>= 128 MB` | حسب الجهاز | افحص عبر `tools/docara_probe.sh` | حسب ناتج `docara_probe.sh` | 🧪 قيد التوسيع بمساهمة المجتمع |

---

## كيف تساهم بإضافة راوترك للقائمة؟
1. شغّل أداة الفحص الآمنة **`tools/docara_probe.sh`** داخل تلنت راوترك.
2. افتح **Issue** جديدة على GitHub في `https://github.com/DrAhmedReda/DOCARA-Lite/issues` بعنوان:  
   `[Router Compatibility] <Router Brand & Model>`
3. الصق مخرجات `docara_probe.sh` (تأكد من عدم وجود أي باسورد أو IP عام)، وسنضيفه للجدول الرسمي!
