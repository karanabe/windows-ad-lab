---
title: Host requirements and WSL2 setup
description: Keep one clone in WSL2 on the Hyper-V host and use the same files from PowerShell for Windows.
sidebar:
  label: Host requirements and WSL2
---

## Host requirements

- Windows 11 Pro, Enterprise, Education or Windows Server with Hyper-V and its management tools enabled. Set up a WSL2 distribution with Git.
- PowerShell 7.2 or later installed **on Windows** (`pwsh.exe`).
- Capacity for a Generation 2 VM with 4 vCPUs, 8 GiB of fixed memory, an 80 GiB expanding VHDX and space for checkpoints.
- A Windows Server 2025 evaluation ISO from the [Microsoft Evaluation Center](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025), saved on a local Windows drive.
- An existing virtual switch with connectivity for installation and Windows Update.

:::caution[Isolated lab only]
The domain controller and certificate authority share one VM. New lab users share an initial password. After updating Windows, keep the VM on a private switch and disconnected from external networks.
:::

## Start PowerShell as administrator

On the Hyper-V host, launch Windows Terminal **as administrator** and open a WSL2 tab. [Windows applications launched from WSL](https://learn.microsoft.com/en-us/windows/wsl/filesystems#run-windows-tools-from-linux) inherit the Windows user's permissions. Linux `sudo` cannot elevate the Windows session.

```bash title="WSL2"
cd ~
git clone https://github.com/karanabe/windows-ad-lab.git
cd windows-ad-lab
```

If you have a clone, change to its root. Run the following command there whenever you start or resume work.

```bash title="WSL2"
pwsh.exe
```

## Check the Windows session

```powershell title="Windows host"
Get-Location
Test-Path -LiteralPath .\scripts\host\New-LabVm.ps1
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Get-VMSwitch | Format-Table Name, SwitchType
```

Check that the location points to the clone, typically under `\\wsl.localhost\<distribution>\home\...`. Both the path and administrator checks should return `True`. If you see a switch with access to Windows Update, continue to [create DC01](./windows-server.md).

## Troubleshoot the host session

- **Missing `pwsh.exe`** — Check that PowerShell 7 is installed on Windows. Run `command -v pwsh.exe` in WSL2.
- **Administrator check returns `False`** — Reopen Windows Terminal as administrator and run `pwsh.exe` again in WSL2.
- **Execution policy blocks scripts** — Review the scripts first. Where permitted, use `Set-ExecutionPolicy -Scope Process Bypass` for this process only.

If **`Test-Path` returns `False`**, use `exit` to return to WSL2. From the root of the clone, set the starting directory explicitly. The command uses `wslpath -w` to convert the directory to a Windows path.

```bash title="WSL2"
pwsh.exe -NoProfile -WorkingDirectory "$(wslpath -w "$PWD")"
```

## Check the files separately (optional)

Setup runs both checks automatically. To run them in advance, use the first command to check the schema and the second to check the shipped values and scripts.

```powershell title="Windows host"
.\scripts\Test-LabConfig.ps1
.\tests\Invoke-StaticValidation.ps1
```

## How to reach DC01

| Where you work | Purpose and connection |
| --- | --- |
| WSL2 | Manage files with Git and start the host's `pwsh.exe`. |
| Windows host | Manage the VM through Hyper-V. Use [PowerShell Direct](./powershell-direct.md) with `-VMName 'DC01'` to work inside the guest. |
| DC01 | Check guest services, DNS and audit logs. |
| Debian VM (optional) | Connect to the same switch and test DNS, Kerberos and LDAP over the lab network. |

The switch named `AD-Internal` has type [Private](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/plan/plan-hyper-v-networking-in-windows-server). After isolation, expect no direct IP connectivity to `10.10.6.10` from the host or WSL2. Leave the gateway unset and keep external NICs off DC01.
