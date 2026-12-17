# Використання команд
## audit-settings
Команда `audit-settings` перевіряє налаштування політики аудиту журналу подій Windows та порівнює їх із рекомендованими налаштуваннями від [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) та [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` вказує кількість [правил Sigma](https://github.com/SigmaHQ/sigma), які можуть виявляти події в межах цієї категорії.

### приклади команди `audit-settings`
Перевірка зі стандартними рекомендованими налаштуваннями Yamato Security та збереження результатів у CSV:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Перевірка з рекомендованими налаштуваннями Australian Signals Directorate та збереження результатів у CSV:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Перевірка з рекомендованими налаштуваннями Microsoft для серверної ОС та відображення результатів у графічному інтерфейсі:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Перевірка з рекомендованими налаштуваннями Microsoft для клієнтської ОС та відображення результатів у форматі таблиці:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
Команда `audit-filesize` перевіряє розмір файлів журналів подій Windows та порівнює їх із рекомендованими налаштуваннями від Yamato Security.

### приклади команди `audit-filesize`
Перевірка розміру файлу журналу подій Windows за рекомендаціями Yamato Security та збереження результатів у CSV:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

Перевіряє журналювання W3C в IIS і аудит Windows без зміни налаштувань. Також показує журналювання, рекомендоване для розслідувань: додаткові поля W3C, X-Forwarded-For, копію журналу запитів в ETW і журнал конфігурації IIS.

`.\WELA.ps1 audit-iis`

## audit-sacl

Перевіряє аудит файлів і розділів реєстру без зміни налаштувань.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
Команда `configure` встановлює рекомендовану політику аудиту журналу подій Windows та розмір файлу.

#### приклади команди `configure`
Застосування рекомендованих налаштувань Yamato Security (з підтвердженням перед зміною налаштувань):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA автоматично зберігає резервну копію налаштувань перед змінами. Виконайте ці команди від імені адміністратора, щоб створити копію вручну й переглянути список ідентифікаторів. Записи подій до копії не входять.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Відновлюйте налаштування на тому самому комп’ютері. Перегляньте запропоновані зміни, адже відновлення з копії, створеної вручну, може перезаписати пізніші зміни.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

Налаштовує журналювання IIS і відповідний аудит Windows. Група `DfirLogging` додає рекомендовані поля W3C і користувацьке поле X-Forwarded-For, також записує запити в ETW і вмикає журнали подій `Microsoft-IIS-Logging/Logs` та `Microsoft-IIS-Configuration/Operational`.

`.\WELA.ps1 configure-iis`

## configure-sacl

Налаштовує політику аудиту та вибрані записи SACL.

`.\WELA.ps1 configure-sacl`

### Резервне копіювання та відновлення

Запускайте команди від імені адміністратора. Обидві команди налаштування локально зберігають резервні копії відповідних параметрів. Використовуйте ідентифікатор потрібної команди на тому самому комп’ютері. `W3cLogging` і `DfirLogging` використовують спільну резервну копію AppCmd. WELA відновлює її лише тоді, коли вибрана група змінила конфігурацію IIS. Це зупиняє IIS і повертає попередню конфігурацію IIS на всьому сервері. Якщо відновлюються лише параметри журналів подій, IIS продовжує працювати.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### приклади команди `update-rules`
Оновлення конфігураційних файлів правил Sigma для WELA:  
```
./WELA.ps1 update-rules
```
