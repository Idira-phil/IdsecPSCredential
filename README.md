# CyberArk `idsec` CLI → PowerShell `PSCredential` Helper

A reusable PowerShell function (`Get-IdsecPSCredential`) that authenticates to the **CyberArk Identity Security Platform (ISPSS)** using the `idsec` CLI, retrieves a privileged account's secret from **Privilege Cloud**, and returns a standard `[System.Management.Automation.PSCredential]` object.

Designed to be dot-sourced and wrapped by other PowerShell scripts (e.g., `New-PSSession`, `Invoke-Command`, `New-CimSession`, SQL connections).

> **Note:** This is a community sample script provided as-is for educational and testing purposes. Always follow your organization's security and least-privilege policies before using in production.

---

## Documentation

- **CyberArk `idsec` CLI Documentation:** [Official `idsec` CLI Docs](https://cyberark.github.io/idsec-cli-golang/)
- Run `idsec --help` or `idsec <command> --help` locally to verify flags and subcommands for your installed CLI version.

---

## Prerequisites

- **Windows PowerShell 5.1** or **PowerShell 7+**
- **`idsec` CLI** installed and available in your system `PATH`
- Access to a **CyberArk ISPSS** tenant with **Privilege Cloud** permissions to list/retrieve the target account

---

## Quick Start

1. Clone or download this repository.
2. Dot-source `Get-IdsecPSCredential.ps1` inside your own script or PowerShell session:

```powershell
. .\Get-IdsecPSCredential.ps1

# Retrieve the PSCredential object
$cred = Get-IdsecPSCredential `
    -SafeName    'Windows-Server-Admins' `
    -AccountName 'adm_jdoe' `
    -TargetHost  'app01.contoso.com' `
    -MfaMethod   'pf'

# Use the credential with standard PowerShell cmdlets
Invoke-Command -ComputerName 'app01.contoso.com' -Credential $cred -ScriptBlock {
    hostname
}
