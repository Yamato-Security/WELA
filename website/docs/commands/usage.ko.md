# 명령어 사용법
## audit-settings
`audit-settings` 명령어는 Windows 이벤트 로그 감사 정책 설정을 확인하고 이를 [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)의 권장 설정과 비교합니다.
`RuleCount`는 해당 카테고리 내의 이벤트를 탐지할 수 있는 [Sigma 규칙](https://github.com/SigmaHQ/sigma)의 개수를 나타냅니다.

### `audit-settings` 명령어 예시
기본 Yamato Security의 권장 설정으로 확인하고 결과를 CSV로 저장:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Australian Signals Directorate의 권장 설정으로 확인하고 결과를 CSV로 저장:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Microsoft의 권장 Server OS 설정으로 확인하고 결과를 GUI로 표시:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Microsoft의 권장 Client OS 설정으로 확인하고 결과를 테이블 형식으로 표시:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
`audit-filesize` 명령어는 Windows 이벤트 로그의 파일 크기를 확인하고 이를 Yamato Security의 권장 설정과 비교합니다.

### `audit-filesize` 명령어 예시
Yamato Security의 권장 설정으로 Windows 이벤트 로그 파일 크기를 확인하고 결과를 CSV로 저장:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

설정을 변경하지 않고 IIS W3C 로깅과 Windows 감사를 확인합니다. 조사에 권장되는 로깅도 함께 표시합니다. 추가 W3C 필드, X-Forwarded-For, 요청 로그의 ETW 사본, IIS 구성 로그가 여기에 해당합니다.

`.\WELA.ps1 audit-iis`

## audit-sacl

설정을 변경하지 않고 파일 및 레지스트리 키의 감사를 확인합니다.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
`configure` 명령어는 권장되는 Windows 이벤트 로그 감사 정책과 파일 크기를 설정합니다.

#### `configure` 명령어 예시
Yamato Security의 권장 설정 적용(설정 변경 전 확인 프롬프트 포함):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA는 설정을 변경하기 전에 자동으로 백업합니다. 관리자 권한으로 다음 명령을 실행하면 수동 백업을 만들고 백업 ID 목록을 볼 수 있습니다. 이벤트 기록은 백업에 포함되지 않습니다.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

같은 컴퓨터에서 설정을 복원하세요. 수동 백업을 복원하면 이후에 변경한 설정을 덮어쓸 수 있으므로 미리 변경 내용을 확인하세요.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

IIS 로깅과 관련 Windows 감사를 설정합니다. `DfirLogging` 그룹은 권장 W3C 필드와 X-Forwarded-For 사용자 지정 필드를 추가하고, 요청을 ETW에도 기록하며, `Microsoft-IIS-Logging/Logs`와 `Microsoft-IIS-Configuration/Operational` 이벤트 로그를 활성화합니다.

`.\WELA.ps1 configure-iis`

## configure-sacl

감사 정책과 대상 개체의 SACL 항목을 설정합니다.

`.\WELA.ps1 configure-sacl`

### 백업 및 복원

관리자 권한으로 실행하세요. 두 설정 명령은 변경할 설정을 각각 로컬에 백업합니다. 같은 컴퓨터에서 해당 명령의 백업 ID를 사용하세요. `W3cLogging`과 `DfirLogging`은 하나의 AppCmd 백업을 공유합니다. 선택한 그룹이 IIS 구성을 변경한 경우에만 이 백업을 복원합니다. 이때 IIS가 중지되고 서버 전체의 IIS 구성이 이전 상태로 돌아갑니다. 이벤트 로그 설정만 복원할 때는 IIS가 계속 실행됩니다.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### `update-rules` 명령어 예시
WELA의 Sigma 규칙 구성 파일 업데이트:  
```
./WELA.ps1 update-rules
```
