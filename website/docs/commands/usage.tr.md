# Komut Kullanımı
## audit-settings
`audit-settings` komutu, Windows olay günlüğü denetim ilkesi ayarlarını kontrol eder ve bunları [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) ve [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding) tarafından önerilen ayarlarla karşılaştırır.
`RuleCount`, o kategorideki olayları tespit edebilen [Sigma kurallarının](https://github.com/SigmaHQ/sigma) sayısını gösterir.

### `audit-settings` komut örnekleri
Varsayılan Yamato Security'nin önerilen ayarlarıyla kontrol edin ve sonuçları CSV'ye kaydedin:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Australian Signals Directorate'in önerilen ayarlarıyla kontrol edin ve sonuçları CSV'ye kaydedin:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Microsoft'un önerilen Sunucu OS ayarlarıyla kontrol edin ve sonuçları bir GUI'de görüntüleyin:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Microsoft'un önerilen İstemci OS ayarlarıyla kontrol edin ve sonuçları tablo biçiminde görüntüleyin:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
`audit-filesize` komutu, Windows olay günlüklerinin dosya boyutunu kontrol eder ve bunları Yamato Security'nin önerileriyle karşılaştırır.

### `audit-filesize` komut örnekleri
Windows olay günlüğü dosya boyutunu Yamato Security'nin önerileriyle kontrol edin ve sonuçları CSV'ye kaydedin:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

IIS W3C günlük kaydını ve Windows denetimini ayarları değiştirmeden kontrol eder. Ayrıca incelemeler için önerilen günlük kaydını da listeler: ek W3C alanları, X-Forwarded-For, istek günlüğünün ETW kopyası ve IIS yapılandırma günlüğü.

`.\WELA.ps1 audit-iis`

## audit-sacl

Dosya ve kayıt defteri anahtarlarının denetimini ayarları değiştirmeden kontrol eder.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
`configure` komutu, önerilen Windows olay günlüğü denetim ilkesini ve dosya boyutunu ayarlar.

#### `configure` komut örnekleri
Yamato Security'nin önerilen ayarlarını uygulayın (ayarları değiştirmeden önce onay istemiyle):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA, ayarları değiştirmeden önce otomatik olarak yedekler. Elle yedek almak ve yedek kimliklerini listelemek için şu komutları yönetici olarak çalıştırın. Olay kayıtları yedeğe dahil edilmez.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Ayarları aynı bilgisayarda geri yükleyin. Elle alınan yedeği geri yüklemek sonraki değişikliklerin üzerine yazabileceğinden önce önizlemeyi kontrol edin.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

IIS günlük kaydını ve ilgili Windows denetimini yapılandırır. `DfirLogging` grubu önerilen W3C alanlarını ve X-Forwarded-For özel alanını ekler, istekleri ETW'ye de yazar ve `Microsoft-IIS-Logging/Logs` ile `Microsoft-IIS-Configuration/Operational` olay günlüklerini etkinleştirir.

`.\WELA.ps1 configure-iis`

## configure-sacl

Denetim ilkesini ve hedeflenen SACL girdilerini yapılandırır.

`.\WELA.ps1 configure-sacl`

### Yedekleme ve geri yükleme

Komutları yönetici olarak çalıştırın. Her iki yapılandırma komutu da etkilenen ayarları yerel olarak yedekler. Aynı bilgisayarda ilgili komutun yedek kimliğini kullanın. `W3cLogging` ve `DfirLogging` aynı AppCmd yedeğini paylaşır. WELA bu yedeği yalnızca seçilen grup IIS yapılandırmasını değiştirdiyse geri yükler. Bu işlem IIS’yi durdurur ve sunucu genelindeki IIS yapılandırmasını eski haline döndürür. Yalnızca olay günlüğü ayarları geri yüklenirse IIS çalışmaya devam eder.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### `update-rules` komut örnekleri
WELA'nın Sigma kuralları yapılandırma dosyalarını güncelleyin:  
```
./WELA.ps1 update-rules
```
