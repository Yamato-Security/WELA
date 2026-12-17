# การใช้งานคำสั่ง
## audit-settings
คำสั่ง `audit-settings` จะตรวจสอบการตั้งค่านโยบายการตรวจสอบ (audit policy) ของ Windows event log และเปรียบเทียบกับการตั้งค่าที่แนะนำจาก [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), และ [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)
`RuleCount` แสดงจำนวน [Sigma rules](https://github.com/SigmaHQ/sigma) ที่สามารถตรวจจับเหตุการณ์ภายในหมวดหมู่นั้นได้

### ตัวอย่างคำสั่ง `audit-settings`
ตรวจสอบด้วยการตั้งค่าที่แนะนำของ Yamato Security ซึ่งเป็นค่าเริ่มต้นและบันทึกผลลัพธ์เป็น CSV:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

ตรวจสอบด้วยการตั้งค่าที่แนะนำของ Australian Signals Directorate และบันทึกผลลัพธ์เป็น CSV:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

ตรวจสอบด้วยการตั้งค่า Server OS ที่แนะนำของ Microsoft และแสดงผลลัพธ์ใน GUI:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

ตรวจสอบด้วยการตั้งค่า Client OS ที่แนะนำของ Microsoft และแสดงผลลัพธ์ในรูปแบบตาราง:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
คำสั่ง `audit-filesize` จะตรวจสอบขนาดไฟล์ของ Windows event logs และเปรียบเทียบกับการตั้งค่าที่แนะนำจาก Yamato Security

### ตัวอย่างคำสั่ง `audit-filesize`
ตรวจสอบขนาดไฟล์ Windows event log ด้วยคำแนะนำของ Yamato Security และบันทึกผลลัพธ์เป็น CSV:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

ตรวจสอบการบันทึกข้อมูล W3C ของ IIS และการตรวจสอบของ Windows โดยไม่เปลี่ยนการตั้งค่า นอกจากนี้ยังแสดงการบันทึกข้อมูลที่แนะนำสำหรับการสืบสวน ได้แก่ ฟิลด์ W3C เพิ่มเติม X-Forwarded-For สำเนาบันทึกคำขอใน ETW และบันทึกการเปลี่ยนแปลงการกำหนดค่าของ IIS

`.\WELA.ps1 audit-iis`

## audit-sacl

ตรวจสอบการตั้งค่าการตรวจสอบไฟล์และคีย์รีจิสทรีโดยไม่แก้ไข

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
คำสั่ง `configure` จะตั้งค่านโยบายการตรวจสอบ (audit policy) ของ Windows event log และขนาดไฟล์ตามที่แนะนำ

#### ตัวอย่างคำสั่ง `configure`
ใช้การตั้งค่าที่แนะนำของ Yamato Security (พร้อมข้อความยืนยันก่อนการเปลี่ยนแปลงการตั้งค่า):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA สำรองการตั้งค่าโดยอัตโนมัติก่อนแก้ไข เรียกใช้คำสั่งต่อไปนี้ในฐานะผู้ดูแลระบบเพื่อสำรองข้อมูลด้วยตนเองและดูรายการรหัสสำรอง ข้อมูลสำรองไม่รวมบันทึกเหตุการณ์

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

กู้คืนการตั้งค่าในคอมพิวเตอร์เครื่องเดิม ตรวจสอบรายละเอียดก่อนยืนยัน เนื่องจากการกู้คืนข้อมูลที่สำรองด้วยตนเองอาจเขียนทับการเปลี่ยนแปลงที่ทำภายหลัง

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

ตั้งค่าการบันทึกข้อมูลของ IIS และการตรวจสอบของ Windows ที่เกี่ยวข้อง กลุ่ม `DfirLogging` จะเพิ่มฟิลด์ W3C ที่แนะนำและฟิลด์กำหนดเอง X-Forwarded-For เขียนคำขอลง ETW ด้วย และเปิดใช้บันทึกเหตุการณ์ `Microsoft-IIS-Logging/Logs` และ `Microsoft-IIS-Configuration/Operational`

`.\WELA.ps1 configure-iis`

## configure-sacl

ตั้งค่านโยบายการตรวจสอบและรายการ SACL ของวัตถุที่เลือก

`.\WELA.ps1 configure-sacl`

### การสำรองและคืนค่าการตั้งค่า

เรียกใช้คำสั่งในฐานะผู้ดูแลระบบ คำสั่งตั้งค่าทั้งสองจะสำรองการตั้งค่าที่เกี่ยวข้องไว้ในเครื่อง ให้ใช้ ID ของข้อมูลสำรองจากคำสั่งที่ตรงกันบนคอมพิวเตอร์เครื่องเดิม `W3cLogging` และ `DfirLogging` ใช้ข้อมูลสำรอง AppCmd ชุดเดียวกัน WELA จะกู้คืนข้อมูลสำรองนี้เฉพาะเมื่อกลุ่มที่เลือกได้เปลี่ยนการตั้งค่า IIS การกู้คืนนี้จะหยุด IIS และย้อนกลับการตั้งค่า IIS ทั้งเซิร์ฟเวอร์ หากกู้คืนเฉพาะการตั้งค่าบันทึกเหตุการณ์ IIS จะยังทำงานต่อไป

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### ตัวอย่างคำสั่ง `update-rules`
อัปเดตไฟล์ config ของ Sigma rules ของ WELA:  
```
./WELA.ps1 update-rules
```
