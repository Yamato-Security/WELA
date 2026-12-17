# استخدام الأوامر
## audit-settings
يتحقق الأمر `audit-settings` من إعدادات سياسة تدقيق سجل أحداث Windows ويقارنها بالإعدادات الموصى بها من [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings) و[Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) و[Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
يشير `RuleCount` إلى عدد [قواعد Sigma](https://github.com/SigmaHQ/sigma) التي يمكنها اكتشاف الأحداث ضمن تلك الفئة.

### أمثلة على أمر `audit-settings`
التحقق باستخدام إعدادات Yamato Security الموصى بها الافتراضية وحفظ النتائج إلى CSV:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

التحقق باستخدام إعدادات Australian Signals Directorate الموصى بها وحفظ النتائج إلى CSV:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

التحقق باستخدام إعدادات Microsoft الموصى بها لنظام تشغيل الخادم وعرض النتائج في واجهة رسومية:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

التحقق باستخدام إعدادات Microsoft الموصى بها لنظام تشغيل العميل وعرض النتائج في صيغة جدول:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
يتحقق الأمر `audit-filesize` من حجم ملفات سجلات أحداث Windows ويقارنها بالإعدادات الموصى بها من توصيات Yamato Security.

### أمثلة على أمر `audit-filesize`
التحقق من حجم ملف سجل أحداث Windows باستخدام توصيات Yamato Security وحفظ النتائج إلى CSV:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

يفحص تسجيل IIS بتنسيق W3C وتدقيق Windows دون تغيير الإعدادات. ويعرض أيضًا التسجيل الموصى به للتحقيقات: حقول W3C إضافية، وX-Forwarded-For، ونسخة ETW من سجل الطلبات، وسجل إعدادات IIS.

`.\WELA.ps1 audit-iis`

## audit-sacl

يفحص تدقيق الملفات ومفاتيح السجل دون تغيير الإعدادات.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
يضبط الأمر `configure` سياسة تدقيق سجل أحداث Windows الموصى بها وحجم الملف.

#### أمثلة على أمر `configure`
تطبيق إعدادات Yamato Security الموصى بها (مع مطالبة تأكيد قبل تغيير الإعدادات):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

يحفظ WELA الإعدادات تلقائيًا قبل تغييرها. لإنشاء نسخة احتياطية يدوية وعرض المعرّفات، شغّل الأمرين التاليين بصلاحيات المسؤول. لا تشمل النسخة سجلات الأحداث.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

استعد الإعدادات على الجهاز نفسه بعد مراجعة التغييرات. قد تؤدي استعادة نسخة يدوية إلى استبدال تعديلات لاحقة.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

يضبط تسجيل IIS وتدقيق Windows المرتبط به. تضيف المجموعة `DfirLogging` حقول W3C الموصى بها والحقل المخصص X-Forwarded-For، وتكتب الطلبات إلى ETW أيضًا، وتفعّل سجلي الأحداث `Microsoft-IIS-Logging/Logs` و`Microsoft-IIS-Configuration/Operational`.

`.\WELA.ps1 configure-iis`

## configure-sacl

يضبط نهج التدقيق وإدخالات SACL للعناصر المحددة.

`.\WELA.ps1 configure-sacl`

### النسخ الاحتياطي والاستعادة

شغّل الأوامر بصلاحيات المسؤول. يحفظ كل أمر من أمري التكوين نسخة احتياطية محلية من الإعدادات المعنية. استخدم معرّف النسخة الاحتياطية للأمر المناسب على الجهاز نفسه. تستخدم `W3cLogging` و`DfirLogging` نسخة AppCmd احتياطية مشتركة. لا تُستعاد هذه النسخة إلا إذا غيّرت المجموعة المحددة إعدادات IIS. تؤدي استعادتها إلى إيقاف IIS وإرجاع إعدادات الخادم بأكمله. تظل خدمة IIS قيد التشغيل عند استعادة إعدادات سجلات الأحداث فقط.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### أمثلة على أمر `update-rules`
تحديث ملفات إعدادات قواعد Sigma الخاصة بـ WELA:  
```
./WELA.ps1 update-rules
```
