---
title: Guest logs and validation JSON
description: Inspect individual checks, setup transcripts and Windows audit events on DC01.
sidebar:
  label: Guest logs and validation JSON
---

**Guest logs are in `C:\ProgramData\ADLabBootstrap\Logs\`**. Open elevated PowerShell on DC01 through [PowerShell Direct](../setup/powershell-direct.md) or the VM console.

| What to check | Where to look on DC01 |
| --- | --- |
| Expected and actual values | `*-validation.json` |
| Failed checks and preceding steps | `*-Validation.log` |
| Individual phases | `*-NewForest.log`, `*-ADBaseline.log`, `*-ADCS.log` and similar files |
| [Process creation and other audits](./events.md) | Event Viewer → Windows Logs → Security |

## Read the latest validation result

```powershell title="DC01" wrap
$logDir = 'C:\ProgramData\ADLabBootstrap\Logs'
$file = Get-ChildItem $logDir -File -Filter '*-validation.json' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $file) { throw 'No validation report found.' }
$report = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
$report.GeneratedAt
$report.Summary
$report.Results | Where-Object Status -ne 'Passed' |
    Format-List Category, Name, Status, Expected, Actual, Message
```

Match `GeneratedAt` to your run. Check that `Summary.Failed` is `0` and review the reason for each `Skipped` item. A DC skips `Test-ComputerSecureChannel` and uses DC discovery and `dcdiag` to assess health.

## Check HTTP publication at 06

Stage 05 and standalone `-Phase Validation` runs omit the HTTP checks. Select the latest report containing `ADCSHttpCdp`.

```powershell title="DC01" wrap
$http = Get-ChildItem 'C:\ProgramData\ADLabBootstrap\Logs' -Filter '*-validation.json' |
    Sort-Object LastWriteTime -Descending |
    ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json } |
    Where-Object { $_.Results.Category -contains 'ADCSHttpCdp' } |
    Select-Object -First 1
if (-not $http) { throw 'No HTTP validation report found.' }
$http.GeneratedAt
$http.Results | Where-Object Category -eq 'ADCSHttpCdp' |
    Format-Table Name, Status
```

Match the time to the [host's build records](./logs.md). Look for `Passed` on both `HTTP CRL download` and `HTTP CA certificate download`.

## If the JSON is missing

```powershell title="DC01" wrap
Get-ChildItem 'C:\ProgramData\ADLabBootstrap\Logs' -File -Filter '*.log' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 8 LastWriteTime, Name
```

Choose the log matching the host's `FailedPhase` and time. In `*-Validation.log`, look for `Action=FailedCheck` or the error following the last `Action=Progress`.

**Restoring checkpoint 06 discards later guest logs.** Save any records you need outside the VM first. Run `Exit-PSSession` to return to the host.
