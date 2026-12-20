---
title: Connect to DC01 with PowerShell Direct
description: Connect by VM name from the Hyper-V host. This works on the private switch without a guest IP address or WinRM configuration.
sidebar:
  label: PowerShell Direct
prev: false
next: false
---

## Enter DC01

On the Hyper-V host, open **Windows Terminal as administrator** and run `pwsh.exe` in a WSL2 tab. Use `LAB\Administrator` on the completed domain controller.

```powershell title="Windows host" wrap
Get-VM -Name DC01 | Select-Object Name, State
$cred = Get-Credential -UserName 'LAB\Administrator' -Message 'DC01'
Enter-PSSession -VMName DC01 -Credential $cred
```

Look for `Running` in the VM state. Once connected, the following command should return `DC01`. You can now read the [guest logs](../verification/guest-logs.md).

```powershell title="DC01"
$env:COMPUTERNAME
```

## Return to the host

```powershell title="DC01"
Exit-PSSession
```

## Run a command from the host

```powershell title="Windows host" wrap
$cred = Get-Credential -UserName 'LAB\Administrator' -Message 'DC01'
Invoke-Command -VMName DC01 -Credential $cred -ScriptBlock {
    $env:COMPUTERNAME
    Get-Service NTDS, DNS, CertSvc | Select-Object Name, Status
    Get-WinEvent -ListLog Security | Select-Object IsEnabled, RecordCount
}
```

After setup, look for `DC01`, three `Running` services and `IsEnabled = True` for the Security log. Your prompt stays on the host.

## Troubleshoot a connection

- **Access denied** — Reopen Windows Terminal as administrator. WSL2 `sudo` cannot elevate the Windows session.
- **Credential rejected** — Use `.\Administrator` before domain promotion and `LAB\Administrator` afterward. Both initially use the password set during Windows installation.
- **Recent restart** — Wait for the guest to finish booting and reconnect. [PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct) works on `AD-Internal` even when the host cannot reach `10.10.6.10`.
