# Başlarken

## Ön Gereksinimler
* Windows PowerShell 5.1 veya PowerShell Core
* PowerShell'in Yönetici ayrıcalıklarıyla çalıştırılması

## İndirmeler

Lütfen WELA'nın en son kararlı sürümünü [Releases](https://github.com/Yamato-Security/wela/releases) sayfasından indirin.

Her sürümde iki indirme seçeneği bulunur:

* **Sürüm zip dosyası** (`wela-<sürüm>.zip`): `WELA.ps1` ve bir `config` klasörü içerir. Yalnızca betiğin kendisi kaydedildiğinden, PowerShell betik bloklarını kaydeden bilgisayarlarda bunu kullanın.
* **Tek dosya** (`WELA.ps1`): Yapılandırma dosyaları dosyaya gömülüdür, bu nedenle yalnızca bir dosya kopyalamanız yeterlidir. Betik bloğu kaydı etkinse her çalıştırmada 1,7 MB'lık dosyanın tamamı kaydedilir. Yanındaki bir `config` klasörü, gömülü kopyalara göre önceliklidir.

## WELA'yı Çalıştırma
1. [release zip dosyasını](https://github.com/Yamato-Security/wela/releases) çıkarın veya tek dosya olan `WELA.ps1`'i kopyalayın.
2. PowerShell'i **Yönetici ayrıcalıklarıyla** açın.
3. WELA'yı çalıştırmak ve yardım kullanımını görmek için `./WELA.ps1 help`.
