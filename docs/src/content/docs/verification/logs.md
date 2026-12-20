---
title: Host validation and logs
description: You can read previous results even when DC01 is off.
sidebar:
  label: Host validation and logs
---

**Host logs are in `.\logs\`** at the repository root. [Run validation again](#run-validation-again) · [Guest logs](./guest-logs.md)

| What to check | File in `.\logs\` |
| --- | --- |
| Setup or validation transcript | `*-host-bootstrap.log` |
| Successful stage and time | `*-host-summary.json` |
| Failed stage and cause | `*-host-summary-failed.json` |
| [Scenario actions](../scenarios/usage.md) and results | `*-host-scenario-*.log` and `*-host-scenario-*.json` |

## Read the latest result

Run at the repository root in PowerShell on the host.

```powershell title="Windows host" wrap
$file = Get-ChildItem .\logs -File -Filter '*-host-summary*.json' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $file) { throw 'No host summary found.' }
$run = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
$run | Format-List Timestamp, VMName, RequestedPhases, Status,
    LastSuccessfulPhase, FailedPhase, Error, HostLog
Get-Content -LiteralPath $run.HostLog -Tail 20
```

Match `Timestamp` and `VMName` to your run. For `Failed`, read `FailedPhase` and `Error` and check the [guest logs](./guest-logs.md) for the same time. If no summary matches, check the last `ValidatedSetup Step` on screen. Early failures and successful `-WhatIf` previews can leave no new success summary.

## Run validation again

This copies files to DC01 and may reconfigure ADWS or DNS if needed. It creates no checkpoints.

Run in [elevated PowerShell for Windows](../setup/wsl2.md) and enter the `LAB\Administrator` password.

```powershell title="Windows host" wrap
.\bootstrap\Invoke-LabBootstrap.ps1 -Phase Validation
```

Look for `Status = Succeeded` and `LastSuccessfulPhase = Validation`. The `HostLog` and `Summary` fields give the paths for this run.

**Standalone validation omits the HTTP CDP/AIA checks performed during the build at 06.**

## Verify completion through checkpoint 06

Both stage 05 and standalone validation can report a successful `Validation`. The build at 06 lists both `ADCSHttpCdp` and `Validation` in `RequestedPhases`.

```powershell title="Windows host" wrap
Get-ChildItem .\logs -File -Filter '*-host-summary*.json' |
    Sort-Object LastWriteTime -Descending |
    ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json } |
    Where-Object { $_.RequestedPhases -contains 'ADCSHttpCdp' -and
                   $_.RequestedPhases -contains 'Validation' } |
    Select-Object -First 1 Timestamp, VMName, Status, LastSuccessfulPhase
Get-VMCheckpoint -VMName DC01 -Name '06-ADCS-HTTP-CDP' |
    Select-Object Name, CreationTime
```

Look for `Succeeded` and `Validation` for the relevant run and exactly one `06-ADCS-HTTP-CDP`. A fresh build creates the checkpoint after writing the summary.

<details>
<summary>Check files or connectivity separately</summary>

```powershell title="Windows host" wrap
.\scripts\Test-LabConfig.ps1
.\tests\Invoke-StaticValidation.ps1
```

The first checks the schema. The second checks the shipped values and scripts. Both work without a VM.

```powershell title="Windows host" wrap
.\scripts\host\Test-HyperVPrerequisites.ps1
```

This checks the running VM, NIC, switch and PowerShell Direct access. Look for `Running`, `NICCount = 1`, `AD-Internal`, `Private` and `PowerShellDirect = True` in the terminal.

</details>
