# Getting Started

## Prerequisites
* Windows PowerShell 5.1 or PowerShell Core
* Running PowerShell with Administrator privileges

## Downloads

Please download the latest stable version of WELA from the [Releases](https://github.com/Yamato-Security/wela/releases) page.

Each release has two downloads:

* **Release zip** (`wela-<version>.zip`): `WELA.ps1` and a `config` folder. Use it on computers that log PowerShell script blocks, because only the script itself is logged.
* **Single file** (`WELA.ps1`): the config files are built in, so there is only one file to copy. With script block logging enabled, each run logs the whole 1.7 MB file. A `config` folder next to it takes precedence over the built-in copies.

## Running WELA
1. Unzip the [release zip file](https://github.com/Yamato-Security/wela/releases), or copy the single `WELA.ps1` file.
2. Open PowerShell with **Administrator privileges**.
3. `./WELA.ps1 help` to run WELA and see the help usage.
