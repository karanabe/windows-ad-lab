---
title: Quick start
description: Create a domain controller named DC01 on Hyper-V.
prev: false
next: false
---

- A [Hyper-V host](./wsl2.md) with PowerShell 7.2+ on Windows and Git in WSL2
- 4 vCPUs, 8 GiB of memory, an 80 GiB expanding disk and room for checkpoints
- A [Windows Server 2025 evaluation ISO](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025) saved on Windows and a virtual switch with access to Windows Update

## 1. Start pwsh.exe in WSL2

On the Hyper-V host, open **Windows Terminal as administrator** and select a WSL2 tab. If you already have a clone, run only `pwsh.exe` from its root.

```bash title="WSL2" wrap
cd ~
git clone https://github.com/karanabe/windows-ad-lab.git
cd windows-ad-lab
pwsh.exe
```

## 2. Create DC01

If `DC01` already exists, [check its state and resume](../verification/recovery.md).

For a new VM, find the `Name` of your update switch in PowerShell for Windows.

```powershell title="Windows host" wrap
Get-VMSwitch | Where-Object SwitchType -ne 'Private'
```

Open Hyper-V Manager, then run this command. Enter the full Windows path to the ISO (for example, `C:\ISO\Server2025.iso`), then the switch name.

```powershell title="Windows host" wrap
.\scripts\host\New-LabVm.ps1 `
    -IsoPath (Read-Host 'Windows ISO path').Trim('"') `
    -ExternalSwitchName (Read-Host 'Update switch name')
```

## 3. Install and update Windows

1. Connect to `DC01` in Hyper-V Manager. Press a key at the DVD boot prompt.
2. Install **Windows Server 2025 Standard Evaluation (Desktop Experience)**. Set and save the local Administrator password.
3. Check the evaluation status, finish Windows Update and restart as needed. Sign in once as Administrator and **leave the VM running**.

## 4. Isolate DC01 and save a checkpoint

Return to the original PowerShell session. Check that the prompt names `AD-Internal` and enter `Y`. Keep DC01 disconnected from external networks from now on.

```powershell title="Windows host" wrap
.\scripts\host\Set-VMNetwork.ps1
.\scripts\host\New-LabBaseCheckpoint.ps1
```

## 5. Build Active Directory

Once you see `01-Updated`, run setup. Enter **the password from step 3**, a Directory Services Restore Mode (DSRM) password and an initial password for new lab users, in that order.

```powershell title="Windows host" wrap
.\scripts\host\Invoke-ValidatedLabSetup.ps1
```

DC01 restarts automatically. When the host shows `Step=Completed` and the final `Status` is `Succeeded`, **checkpoint `06-ADCS-HTTP-CDP` is ready**.

[PowerShell Direct](./powershell-direct.md) · [Host logs](../verification/logs.md) · [Guest logs](../verification/guest-logs.md)

[View users and groups](./baseline.md) · [Install and restore a scenario](../scenarios/usage.md) · [Troubleshoot setup](../verification/recovery.md)
