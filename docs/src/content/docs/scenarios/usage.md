---
title: Install, validate and restore
description: Run these commands at the repository root in elevated PowerShell on the host.
sidebar:
  label: Install, validate and restore
---

<nav class="scenario-steps not-content" aria-label="Scenario actions">
  <a href="#1-install">1. Install</a>
  <a href="#2-validate">2. Validate</a>
  <a href="#3-restore-06">3. Restore 06</a>
</nav>

Try one scenario at a time from [checkpoint 06](../setup/baseline.md). Setup leaves prior changes in place. After other work, [restore 06 first](#3-restore-06).

## 1. Install

Read the target README for prerequisites and enter the `Id` from `scenario.psd1`. The `-WhatIf` command only shows a plan on the host.

```powershell title="Windows host" wrap
$id = Read-Host 'Scenario Id'
.\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Setup -WhatIf
```

<details>
<summary>Check isolation and the checkpoint before starting</summary>

```powershell title="Windows host" wrap
Get-VM -Name DC01 | Select-Object Name, State
Get-VMNetworkAdapter -VMName DC01 | Select-Object Name, SwitchName
Get-VMSwitch -Name AD-Internal | Select-Object Name, SwitchType
Get-VMCheckpoint -VMName DC01 -Name '06-ADCS-HTTP-CDP'
```

Check that `DC01` is `Running`, its only NIC is on `AD-Internal`, the switch type is `Private` and exactly one matching checkpoint exists.

</details>

Check `Scenario` and `Script` and confirm DC01 is isolated before continuing. Use `LAB\Administrator` when prompted.

```powershell title="Windows host" wrap
.\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Setup `
    -AcknowledgeIsolatedLabRisk
```

## 2. Validate

Reuse `$id` in the same terminal.

```powershell title="Windows host" wrap
$result = .\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Validate
$result | Format-List Scenario, Action, Status, HostLog, Summary
```

`Status = Succeeded` indicates the runner completed. Compare the printed checks with the success criteria in the target README as well.

<details>
<summary>Validation logs, arguments and file transfer</summary>

Find these files in [`.\logs\` on the host](../verification/logs.md). For failures before logging starts, check the terminal.

| Contents | File |
| --- | --- |
| Output from the checks | `*-host-scenario-validate.log` |
| Target, time and sync status | `*-host-scenario-validate-summary.json` |
| `LastScenario`, `Error` and `HostLog` on failure | `*-host-scenario-validate-summary-failed.json` |

Use `<category>/<directory>` to disambiguate a name. Pass extra arguments with `-ScriptParameters` and [validation inputs](./adding.md) with `-ValidationInputFiles`.

Each action copies the target over [PowerShell Direct](../setup/powershell-direct.md). If direct transfer from WSL2 fails, the host retries through a temporary local copy.

</details>

## 3. Restore 06

No `$id` is required. Check the VM, checkpoint name, ID and creation time. Expect **`06-ADCS-HTTP-CDP` on DC01**.

```powershell title="Windows host" wrap
.\scenarios\Restore-LabBaseline.ps1 -WhatIf
```

:::danger[Restoring 06 discards later guest changes and logs]
Save any [guest logs](../verification/guest-logs.md) you need outside the VM. Review what will be lost before running the command and approving the confirmation prompt.
:::

```powershell title="Windows host" wrap
.\scenarios\Restore-LabBaseline.ps1 -AcknowledgeDataLoss -StartVM
```

Look for `Status = Restored` and `VMState = Running`. [Check service readiness with PowerShell Direct](../setup/powershell-direct.md) before continuing.

<details>
<summary>Undo only the target changes without restoring the VM</summary>

`Cleanup` reverses the changes covered by the target script. Restore 06 before installing another scenario. If `Audit.ps1` exists, you can run `-Action Audit` before cleanup.

```powershell title="Windows host" wrap
.\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Cleanup
```

</details>
