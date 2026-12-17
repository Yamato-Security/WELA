# Penggunaan Perintah
## audit-settings
Perintah `audit-settings` memeriksa pengaturan kebijakan audit log peristiwa Windows dan membandingkannya dengan pengaturan yang direkomendasikan dari [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), dan [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` menunjukkan jumlah [aturan Sigma](https://github.com/SigmaHQ/sigma) yang dapat mendeteksi peristiwa dalam kategori tersebut.

### Contoh perintah `audit-settings`
Periksa dengan pengaturan rekomendasi default Yamato Security dan simpan hasilnya ke CSV:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Periksa dengan pengaturan rekomendasi Australian Signals Directorate dan simpan hasilnya ke CSV:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Periksa dengan pengaturan rekomendasi Server OS dari Microsoft dan tampilkan hasilnya dalam GUI:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Periksa dengan pengaturan rekomendasi Client OS dari Microsoft dan tampilkan hasilnya dalam format tabel:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
Perintah `audit-filesize` memeriksa ukuran file log peristiwa Windows dan membandingkannya dengan pengaturan yang direkomendasikan dari rekomendasi Yamato Security.

### Contoh perintah `audit-filesize`
Periksa ukuran file log peristiwa Windows dengan rekomendasi Yamato Security dan simpan hasilnya ke CSV:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

Memeriksa log W3C IIS dan audit Windows tanpa mengubah pengaturan. Perintah ini juga menampilkan pencatatan log yang disarankan untuk investigasi: kolom W3C tambahan, X-Forwarded-For, salinan ETW dari log permintaan, dan log konfigurasi IIS.

`.\WELA.ps1 audit-iis`

## audit-sacl

Memeriksa audit berkas dan kunci registri tanpa mengubah pengaturan.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
Perintah `configure` menetapkan kebijakan audit log peristiwa Windows dan ukuran file yang direkomendasikan.

#### Contoh perintah `configure`
Terapkan pengaturan rekomendasi Yamato Security (dengan prompt konfirmasi sebelum mengubah pengaturan):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA mencadangkan pengaturan secara otomatis sebelum mengubahnya. Jalankan perintah ini sebagai administrator untuk membuat cadangan manual dan melihat daftar ID. Cadangan tidak berisi rekaman peristiwa.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Pulihkan pengaturan di komputer yang sama. Periksa pratinjau karena pemulihan cadangan manual dapat menimpa perubahan yang lebih baru.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

Mengatur pencatatan log IIS dan audit Windows terkait. Grup `DfirLogging` menambahkan kolom W3C yang disarankan dan kolom kustom X-Forwarded-For, juga menulis permintaan ke ETW, serta mengaktifkan log peristiwa `Microsoft-IIS-Logging/Logs` dan `Microsoft-IIS-Configuration/Operational`.

`.\WELA.ps1 configure-iis`

## configure-sacl

Mengatur kebijakan audit dan entri SACL pada objek yang dipilih.

`.\WELA.ps1 configure-sacl`

### Pencadangan dan pemulihan

Jalankan perintah sebagai administrator. Kedua perintah konfigurasi mencadangkan pengaturan terkait secara lokal. Gunakan ID cadangan dari perintah yang sesuai di komputer yang sama. `W3cLogging` dan `DfirLogging` menggunakan satu cadangan AppCmd. WELA hanya memulihkannya jika grup yang dipilih mengubah konfigurasi IIS. Pemulihan ini menghentikan IIS dan mengembalikan konfigurasi IIS di seluruh server. IIS tetap berjalan jika hanya pengaturan log peristiwa yang dipulihkan.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### Contoh perintah `update-rules`
Perbarui file konfigurasi aturan Sigma WELA:  
```
./WELA.ps1 update-rules
```
