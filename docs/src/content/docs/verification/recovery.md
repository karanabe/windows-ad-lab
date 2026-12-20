---
title: Resume setup or restore a checkpoint
description: Diagnose an interrupted run, retry setup or return DC01 to a known state.
sidebar:
  label: Retry and recovery
---

## Choose where to resume

Open Windows Terminal as administrator and [start `pwsh.exe` from WSL2](../setup/wsl2.md). If `DC01` exists, check its state on the host before continuing.

```powershell title="Windows host"
Get-VM -Name DC01 | Select-Object Name, State
Get-VMCheckpoint -VMName DC01 | Select-Object Name, CreationTime
```

- **Before `01-Updated`**, resume at the first unfinished step in [Windows installation and isolation](../setup/windows-server.md).
- **After `01-Updated`**, use the table below to diagnose an interrupted run before retrying.
- **After `06-ADCS-HTTP-CDP`**, [check the logs and validation results](./logs.md).

## Diagnose the failed stage

Use the run time and `FailedPhase` from the [host logs](./logs.md) to find the corresponding [guest log](./guest-logs.md).

| Stage | What to check |
| --- | --- |
| Prerequisites | `DC01` is running with one NIC on `AD-Internal` and exactly one `01-Updated`. |
| `Staging` | Windows can read the WSL2 clone. Check whether the temporary copy retry for `CopyPayload` also failed. |
| `NewForest` | The promotion restart finished and `LAB\Administrator` can sign in. |
| `Validation` | Compare `Expected` with `Actual` for failed checks. If no JSON exists, read the end of `*-Validation.log`. |

Fix the cause and wait for the VM to finish booting. Rerun setup in elevated PowerShell on the host. It reuses the existing forest and leaves same-named checkpoints untouched.

```powershell title="Windows host"
.\scripts\host\Invoke-ValidatedLabSetup.ps1
```

## Choose a restore point

After a scenario, use [Restore 06](../scenarios/usage.md#3-restore-06).

:::danger[Restoring discards guest changes]
Checkpoints cannot replace backups. Save later guest logs and work outside the VM first. Restoring `01-Updated` also removes the forest and CA.
:::

- To return to a **completed build**, select the verified `06-ADCS-HTTP-CDP`.
- To **rebuild the forest and CA**, select the pre-promotion `01-Updated`.

The example targets `01-Updated`. Set `$name` to the intended checkpoint. Verify the name, ID, creation time and `-WhatIf` target.

```powershell title="Windows host"
$name = '01-Updated'
$target = @(Get-VMCheckpoint -VMName 'DC01' -Name $name)
if ($target.Count -ne 1) { throw "Expected one checkpoint named $name" }
$target[0] | Format-List VMName, Name, Id, CreationTime
$target[0] | Restore-VMCheckpoint -WhatIf
```

Only continue in the same session after verifying the target and the changes you are prepared to discard. Check the target again at the confirmation prompt.

```powershell title="Windows host"
$target[0] | Restore-VMCheckpoint -Confirm
if ((Get-VM -Name 'DC01').State -eq 'Off') { Start-VM -Name 'DC01' }
```

After restoring `01-Updated`, [run setup](../setup/active-directory.md). After restoring the completed build, [check services and audit events](./events.md).

## Update the clone

Use `exit` in the host PowerShell session to return to the WSL2 repository root.

```bash title="WSL2"
git pull --ff-only
pwsh.exe
```

Setup copies the guest scripts when it runs again. Pulling code alone leaves the existing forest name unchanged. For a VM built with an older domain, use its matching code or rebuild from `01-Updated`.
