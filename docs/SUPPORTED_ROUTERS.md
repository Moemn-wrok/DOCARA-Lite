# 📡 جدول الراوترات المختبرة والتوافق (Supported Routers)

| الموديل (Model) | المعالج والمعمارية | النواة والرام المقاس | الصلاحية | الدور المدعوم | الملف الجاهز من `Releases` | ملاحظات مهمة |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ZTE H1601P V9** (Vodafone Egypt Wi-Fi 6) | `ARMv7l` (ثنائي النواة) | Linux 4.x • **`219 MB`** (متاح `~110 MB`) | `uid=500` (عبر `DOCARA ZTE Config Tool`) | **Portal الرئيسي** (هوتسبوت + QoS + VPN SNI + Wi-Fi 6) | `docara_portal_armv5` (أو `_armv7`) | ✅ مختبر ومستقر 100% — يدعم الوضع الفردي أو المزدوج |
| **ZTE F670L** (WE Egypt GPON Fiber) | ZTE ZX279128S `ARMv7l` (ثنائي النواة) | Linux `4.1.25` • **`96 MB`** | **`root` (`uid=0`)** عبر Factory Mode (`32123`) | **Vault الثانوي** (الخزنة + DHCP + ARP + OTA + Watchdog + PON) | `docara_vault_armv5` | ✅ مختبر ومستقر 100% — يتطلب `overcommit_memory=1` (مضاف تلقائياً في `watchdog.sh`) |
| أجهزة ZTE / OpenWrt / Linux أخرى | `ARM` / `ARM64` / `MIPS` / `MIPSLE` | `>= 96–128 MB` | حسب الجهاز | افحص عبر `tools/docara_probe.sh` | حسب سطر `Download File` في `docara_probe.sh` | 🧪 قيد التوسيع بمساهمة المجتمع |

---

## كيف تساهم بإضافة راوترك للقائمة؟
1. شغّل أداة الفحص الآمنة (قراءة فقط) **`tools/docara_probe.sh`** داخل تلنت راوترك.
2. افتح **Issue** جديدة على GitHub في `https://github.com/DrAhmedReda/DOCARA-Lite/issues` بعنوان:  
   `[Router Compatibility] <Router Brand & Model>`
3. الصق مخرجات `docara_probe.sh` (تأكد من عدم وجود أي باسورد أو IP عام)، وسنضيفه للجدول الرسمي!
