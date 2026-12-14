# Primeiros Passos

## Pré-requisitos
* Windows PowerShell 5.1 ou PowerShell Core
* Executar o PowerShell com privilégios de Administrador

## Downloads

Faça o download da versão estável mais recente do WELA na página de [Releases](https://github.com/Yamato-Security/wela/releases).

Cada release oferece dois downloads:

* **Zip da release** (`wela-<versão>.zip`): `WELA.ps1` e uma pasta `config`. Use-o em computadores que registram blocos de script do PowerShell, pois apenas o próprio script é registrado.
* **Arquivo único** (`WELA.ps1`): os arquivos de configuração estão incorporados, então há apenas um arquivo para copiar. Com o registro de blocos de script ativado, cada execução registra o arquivo inteiro de 1,7 MB. Uma pasta `config` ao lado dele tem prioridade sobre as cópias incorporadas.

## Executando o WELA
1. Descompacte o [arquivo zip da release](https://github.com/Yamato-Security/wela/releases) ou copie o arquivo único `WELA.ps1`.
2. Abra o PowerShell com **privilégios de Administrador**.
3. `./WELA.ps1 help` para executar o WELA e ver as instruções de uso da ajuda.
