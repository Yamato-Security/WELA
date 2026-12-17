# कमांड उपयोग
## audit-settings
`audit-settings` कमांड Windows इवेंट लॉग ऑडिट पॉलिसी सेटिंग्स की जाँच करता है और उनकी तुलना [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), और [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding) की अनुशंसित सेटिंग्स से करता है।
`RuleCount` उस श्रेणी के भीतर की घटनाओं का पता लगाने में सक्षम [Sigma rules](https://github.com/SigmaHQ/sigma) की संख्या को दर्शाता है।

### `audit-settings` कमांड के उदाहरण
डिफ़ॉल्ट Yamato Security की अनुशंसित सेटिंग्स के साथ जाँचें और परिणामों को CSV में सहेजें:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Australian Signals Directorate की अनुशंसित सेटिंग्स के साथ जाँचें और परिणामों को CSV में सहेजें:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Microsoft की अनुशंसित Server OS सेटिंग्स के साथ जाँचें और परिणामों को GUI में प्रदर्शित करें:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Microsoft की अनुशंसित Client OS सेटिंग्स के साथ जाँचें और परिणामों को तालिका प्रारूप में प्रदर्शित करें:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
`audit-filesize` कमांड Windows इवेंट लॉग्स के फ़ाइल आकार की जाँच करता है और उनकी तुलना Yamato Security की अनुशंसाओं से करता है।

### `audit-filesize` कमांड के उदाहरण
Windows इवेंट लॉग फ़ाइल आकार को Yamato Security की अनुशंसाओं के साथ जाँचें और परिणामों को CSV में सहेजें:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

बिना बदलाव किए IIS W3C लॉगिंग और Windows ऑडिट की जाँच करता है। यह जाँच-पड़ताल के लिए सुझाई गई लॉगिंग भी दिखाता है: अतिरिक्त W3C फ़ील्ड, X-Forwarded-For, अनुरोध लॉग की ETW प्रति और IIS कॉन्फ़िगरेशन लॉग।

`.\WELA.ps1 audit-iis`

## audit-sacl

बिना बदलाव किए फ़ाइलों और रजिस्ट्री कुंजियों के ऑडिट की जाँच करता है।

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
`configure` कमांड अनुशंसित Windows इवेंट लॉग ऑडिट पॉलिसी और फ़ाइल आकार सेट करता है।

#### `configure` कमांड के उदाहरण
Yamato Security की अनुशंसित सेटिंग्स लागू करें (सेटिंग्स बदलने से पहले पुष्टिकरण प्रॉम्प्ट के साथ):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA बदलाव करने से पहले सेटिंग्स का बैकअप अपने आप बनाता है। मैन्युअल बैकअप बनाने और बैकअप आईडी की सूची देखने के लिए ये कमांड एडमिनिस्ट्रेटर के रूप में चलाएँ। बैकअप में इवेंट शामिल नहीं हैं।

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

उसी कंप्यूटर पर सेटिंग्स बहाल करें। पहले बदलावों की समीक्षा करें क्योंकि मैन्युअल बैकअप बहाल करने से बाद में किए गए बदलाव मिट सकते हैं।

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

IIS लॉगिंग और संबंधित Windows ऑडिट सेट करता है। `DfirLogging` समूह सुझाए गए W3C फ़ील्ड और X-Forwarded-For कस्टम फ़ील्ड जोड़ता है, अनुरोधों को ETW में भी लिखता है और `Microsoft-IIS-Logging/Logs` तथा `Microsoft-IIS-Configuration/Operational` इवेंट लॉग चालू करता है।

`.\WELA.ps1 configure-iis`

## configure-sacl

ऑडिट नीति और चुनी गई SACL प्रविष्टियाँ सेट करता है।

`.\WELA.ps1 configure-sacl`

### बैकअप और पुनर्स्थापना

कमांड को व्यवस्थापक के रूप में चलाएँ। दोनों कॉन्फ़िगरेशन कमांड संबंधित सेटिंग्स का स्थानीय बैकअप बनाते हैं। उसी कंप्यूटर पर संबंधित कमांड के बैकअप ID का उपयोग करें। `W3cLogging` और `DfirLogging` एक ही AppCmd बैकअप का उपयोग करते हैं। WELA इसे तभी पुनर्स्थापित करता है जब चुने गए समूह ने IIS कॉन्फ़िगरेशन बदला हो। इससे IIS रुक जाता है और पूरे सर्वर का IIS कॉन्फ़िगरेशन पिछली स्थिति में लौट आता है। केवल इवेंट लॉग की सेटिंग वापस लाने पर IIS चलता रहता है।

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### `update-rules` कमांड के उदाहरण
WELA की Sigma rules कॉन्फ़िग फ़ाइलों को अपडेट करें:  
```
./WELA.ps1 update-rules
```
