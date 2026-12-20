---
title: Install Windows Server 2025
description: Create DC01 in Hyper-V and save the updated, isolated OS before creating the forest.
sidebar:
  label: Windows Server 2025
---

## Create DC01

In the [PowerShell session started from WSL2](./wsl2.md), choose a switch with access to Windows Update. Private switches cannot provide this connection.

```powershell title="Windows host"
Get-VMSwitch | Where-Object SwitchType -ne 'Private'
```

When prompted, enter the Windows path to the ISO (for example, `C:\ISO\Server2025.iso`) and the switch `Name` from the list (for example, `Default Switch`). A blank switch name puts the VM on the isolated network immediately, leaving Windows Update unreachable.

```powershell title="Windows host"
.\scripts\host\New-LabVm.ps1 `
    -IsoPath (Read-Host 'Windows ISO path').Trim('"') `
    -ExternalSwitchName (Read-Host 'Update switch name')
```

The script starts a Generation 2 `DC01` from the ISO with one NIC, Secure Boot, `Standard` checkpoints and automatic checkpoints disabled. It stops if the VM or VHDX already exists.

The script also creates the `AD-Internal` private switch if needed. The NIC stays on the update switch during installation.

## Update Windows in the VM console

1. Connect to `DC01` in Hyper-V Manager. Press a key at the DVD boot prompt. If you miss it, restart the empty VM with the console open.
2. Select **Windows Server 2025 Standard Evaluation (Desktop Experience)** and install it on the empty virtual disk.
3. Set and securely store the local Administrator password. The host setup script will ask for it later.
4. Check activation or evaluation status, complete Windows Update and restart as needed. Sign in once as Administrator after the final restart. Leave the VM running.

## Isolate the NIC

Finish all online work before returning to the host. Enter `Y` to confirm the switch change to `AD-Internal`, then inspect the adapter and switch.

```powershell title="Windows host"
.\scripts\host\Set-VMNetwork.ps1
Get-VMNetworkAdapter -VMName 'DC01' | Format-Table Name, SwitchName
Get-VMSwitch -Name 'AD-Internal' | Format-Table Name, SwitchType
```

Check for one NIC with `SwitchName` set to `AD-Internal` and `SwitchType` set to `Private`. From here the host uses [PowerShell Direct](./powershell-direct.md). It works before you configure the guest IP address, WinRM or a default gateway.

## Save the first checkpoint

```powershell title="Windows host"
.\scripts\host\New-LabBaseCheckpoint.ps1
Get-VMCheckpoint -VMName 'DC01' -Name '01-Updated' |
    Format-Table Name, CreationTime
```

Look for exactly one `01-Updated` before [building Active Directory](./active-directory.md). If a checkpoint with this name already exists, the script leaves it unchanged. Verify its creation time and the VM it belongs to.
