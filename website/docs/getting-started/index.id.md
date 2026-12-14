# Memulai

## Prasyarat
* Windows PowerShell 5.1 atau PowerShell Core
* Menjalankan PowerShell dengan hak istimewa Administrator

## Unduhan

Silakan unduh versi stabil terbaru WELA dari halaman [Releases](https://github.com/Yamato-Security/wela/releases).

Setiap rilis menyediakan dua unduhan:

* **Zip rilis** (`wela-<versi>.zip`): `WELA.ps1` dan folder `config`. Gunakan ini pada komputer yang mencatat blok skrip PowerShell, karena hanya skrip itu sendiri yang dicatat.
* **Berkas tunggal** (`WELA.ps1`): berkas konfigurasi sudah disertakan, sehingga hanya ada satu berkas yang perlu disalin. Jika pencatatan blok skrip diaktifkan, setiap eksekusi mencatat seluruh berkas berukuran 1,7 MB. Folder `config` di sebelahnya lebih diutamakan daripada salinan bawaan.

## Menjalankan WELA
1. Ekstrak [berkas zip rilis](https://github.com/Yamato-Security/wela/releases) atau salin berkas tunggal `WELA.ps1`.
2. Buka PowerShell dengan **hak istimewa Administrator**.
3. `./WELA.ps1 help` untuk menjalankan WELA dan melihat petunjuk penggunaan bantuan.
