# 시작하기

## 사전 요구 사항
* Windows PowerShell 5.1 또는 PowerShell Core
* 관리자 권한으로 PowerShell 실행

## 다운로드

[Releases](https://github.com/Yamato-Security/wela/releases) 페이지에서 최신 안정 버전의 WELA를 다운로드하십시오.

각 릴리스는 두 가지 다운로드를 제공합니다.

* **릴리스 zip** (`wela-<버전>.zip`): `WELA.ps1`과 `config` 폴더가 들어 있습니다. 스크립트 자체만 기록되므로 PowerShell 스크립트 블록을 기록하는 컴퓨터에서는 이것을 사용하십시오.
* **단일 파일** (`WELA.ps1`): 구성 파일이 포함되어 있어 파일 하나만 복사하면 됩니다. 스크립트 블록 로깅이 활성화되어 있으면 실행할 때마다 1.7MB 파일 전체가 기록됩니다. 같은 위치에 `config` 폴더가 있으면 내장된 복사본보다 우선합니다.

## WELA 실행
1. [릴리스 zip 파일](https://github.com/Yamato-Security/wela/releases)의 압축을 해제하거나 단일 파일 `WELA.ps1`을 복사합니다.
2. **관리자 권한**으로 PowerShell을 엽니다.
3. `./WELA.ps1 help`를 실행하여 WELA를 실행하고 도움말 사용법을 확인합니다.
