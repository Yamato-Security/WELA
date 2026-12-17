# Command အသုံးပြုပုံ
## audit-settings
`audit-settings` command သည် Windows event log audit policy settings များကို စစ်ဆေးပြီး [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings)၊ [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) နှင့် [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding) တို့မှ အကြံပြုထားသော settings များနှင့် နှိုင်းယှဉ်ပေးပါသည်။
`RuleCount` သည် ထို category အတွင်းရှိ events များကို ရှာဖွေတွေ့ရှိနိုင်သော [Sigma rules](https://github.com/SigmaHQ/sigma) အရေအတွက်ကို ဖော်ပြသည်။

### `audit-settings` command နမူနာများ
ပုံသေ Yamato Security ၏ အကြံပြုထားသော settings များဖြင့် စစ်ဆေးပြီး ရလဒ်များကို CSV သို့ သိမ်းဆည်းရန်-  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Australian Signals Directorate ၏ အကြံပြုထားသော settings များဖြင့် စစ်ဆေးပြီး ရလဒ်များကို CSV သို့ သိမ်းဆည်းရန်-  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Microsoft ၏ အကြံပြုထားသော Server OS settings များဖြင့် စစ်ဆေးပြီး ရလဒ်များကို GUI တွင် ပြသရန်-  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Microsoft ၏ အကြံပြုထားသော Client OS settings များဖြင့် စစ်ဆေးပြီး ရလဒ်များကို table format ဖြင့် ပြသရန်-  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
`audit-filesize` command သည် Windows event logs များ၏ file size ကို စစ်ဆေးပြီး Yamato Security ၏ အကြံပြုချက်များမှ အကြံပြုထားသော settings များနှင့် နှိုင်းယှဉ်ပေးပါသည်။

### `audit-filesize` command နမူနာများ
Windows event log file size ကို Yamato Security ၏ အကြံပြုချက်များဖြင့် စစ်ဆေးပြီး ရလဒ်များကို CSV သို့ သိမ်းဆည်းရန်-  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

IIS W3C မှတ်တမ်းတင်မှုနှင့် Windows စစ်ဆေးမှုကို ဆက်တင်များ မပြောင်းလဲဘဲ စစ်ဆေးသည်။ စုံစမ်းစစ်ဆေးမှုအတွက် အကြံပြုထားသော မှတ်တမ်းတင်မှုကိုလည်း ပြသည်။ ၎င်းတွင် နောက်ထပ် W3C အကွက်များ၊ X-Forwarded-For၊ တောင်းဆိုမှုမှတ်တမ်း၏ ETW မိတ္တူနှင့် IIS ဆက်တင်ပြောင်းလဲမှုမှတ်တမ်း ပါဝင်သည်။

`.\WELA.ps1 audit-iis`

## audit-sacl

ဖိုင်များနှင့် Registry ကီးများ၏ စစ်ဆေးမှုဆက်တင်များကို မပြောင်းလဲဘဲ စစ်ဆေးသည်။

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
`configure` command သည် အကြံပြုထားသော Windows event log audit policy နှင့် file size ကို သတ်မှတ်ပေးပါသည်။

#### `configure` command နမူနာများ
Yamato Security ၏ အကြံပြုထားသော settings များကို အသုံးချရန် (settings များ ပြောင်းလဲမည့်အကြိုတွင် အတည်ပြုချက် prompt ဖြင့်)-
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA သည် ဆက်တင်များ မပြောင်းမီ အလိုအလျောက် အရန်သိမ်းသည်။ ကိုယ်တိုင် အရန်သိမ်းပြီး အရန်မိတ္တူ ID များကို ကြည့်ရန် အောက်ပါ command များကို စီမံခန့်ခွဲသူအဖြစ် အသုံးပြုပါ။ အရန်မိတ္တူတွင် ဖြစ်ရပ်မှတ်တမ်းများ မပါဝင်ပါ။

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

မူလကွန်ပျူတာပေါ်တွင် ဆက်တင်များကို ပြန်လည်ရယူပါ။ ကိုယ်တိုင် အရန်သိမ်းထားသည့် မိတ္တူဖြင့် ပြန်လည်ရယူလျှင် နောက်ပိုင်း ပြောင်းလဲမှုများကို အစားထိုးနိုင်သောကြောင့် ကြိုတင်စစ်ဆေးပါ။

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

IIS မှတ်တမ်းတင်မှုနှင့် သက်ဆိုင်ရာ Windows စစ်ဆေးမှုကို သတ်မှတ်သည်။ `DfirLogging` အုပ်စုသည် အကြံပြုထားသော W3C အကွက်များနှင့် X-Forwarded-For စိတ်ကြိုက်အကွက်ကို ထည့်ပေးပြီး တောင်းဆိုမှုများကို ETW သို့လည်း ရေးကာ `Microsoft-IIS-Logging/Logs` နှင့် `Microsoft-IIS-Configuration/Operational` ဖြစ်ရပ်မှတ်တမ်းများကို ဖွင့်ပေးသည်။

`.\WELA.ps1 configure-iis`

## configure-sacl

စစ်ဆေးမှုမူဝါဒနှင့် ရွေးချယ်ထားသော SACL အချက်များကို သတ်မှတ်သည်။

`.\WELA.ps1 configure-sacl`

### အရန်သိမ်းခြင်းနှင့် ပြန်လည်ရယူခြင်း

စီမံခန့်ခွဲသူအဖြစ် လုပ်ဆောင်ပါ။ ဆက်တင်သတ်မှတ်သည့် အမိန့်နှစ်ခုစလုံးက သက်ဆိုင်ရာဆက်တင်များကို စက်တွင်း၌ အရန်သိမ်းသည်။ မူလစက်ပေါ်တွင် သက်ဆိုင်ရာအမိန့်၏ အရန်ဖိုင် ID ကို အသုံးပြုပါ။ `W3cLogging` နှင့် `DfirLogging` တို့သည် AppCmd အရန်ဖိုင်တစ်ခုတည်းကို အသုံးပြုသည်။ ရွေးထားသည့်အုပ်စုက IIS ဆက်တင်များကို ပြောင်းလဲခဲ့မှသာ ထိုအရန်ဖိုင်ကို ပြန်လည်ရယူသည်။ ထိုအခါ IIS ရပ်တန့်ပြီး ဆာဗာတစ်ခုလုံး၏ IIS ဆက်တင်များ မူလအခြေအနေသို့ ပြန်ရောက်မည်။ ဖြစ်ရပ်မှတ်တမ်း ဆက်တင်များကိုသာ ပြန်လည်ရယူပါက IIS ဆက်လက်လည်ပတ်နေမည်။

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### `update-rules` command နမူနာများ
WELA ၏ Sigma rules config files များကို update လုပ်ရန်-  
```
./WELA.ps1 update-rules
```
