---
title: Build Active Directory and the CA
description: Promote the updated VM to a domain controller, configure auditing and install Active Directory Certificate Services.
sidebar:
  label: Active Directory and AD CS
---

## Run setup

Leave the [updated DC01 VM](./windows-server.md) running. After you confirm that `01-Updated` exists, run this command on the host. It validates the files, checks Hyper-V and PowerShell Direct, and previews the plan automatically.

```powershell title="Windows host"
.\scripts\host\Invoke-ValidatedLabSetup.ps1
```

Use passwords reserved for the lab. The prompts appear in this order.

1. The local Administrator password you set during Windows installation. After promotion, `LAB\Administrator` retains this password.
2. A Directory Services Restore Mode (DSRM) password.
3. A shared initial password for new lab users.

If direct transfer from a WSL2 share fails, the host retries using a local temporary copy. Promotion restarts the VM. Wait for the host command to finish.

## Check the milestones

```powershell title="Windows host"
Get-VMCheckpoint -VMName 'DC01' |
    Sort-Object CreationTime | Format-Table Name, CreationTime
```

| Checkpoint | Saved state |
| --- | --- |
| `01-Updated` | Windows updated and NIC isolated |
| `02-Baseline` | Computer name, time zone and network configured |
| `03-Forest` | Forest created and DC promoted |
| `04-AD-Baseline` | OUs, users, groups and auditing configured |
| `05-ADCS-Baseline` | CA installed and first validation complete |
| `06-ADCS-HTTP-CDP` | Revocation list and CA certificate published through IIS, HTTP CDP/AIA validated |

After each creation, setup waits 10 seconds and checks Hyper-V for up to 120 seconds. It preserves existing checkpoints with matching names. Look for `Step=Completed`, then `Succeeded` for `Status` and `Validation` for `LastSuccessfulPhase` in the final result.

[Check the logs and validation results](../verification/logs.md) and [compare the configuration at checkpoint 06](./baseline.md).

## Preview the plan separately (optional)

Leave the [updated VM](./windows-server.md) running. To preview the work separately, run this command from the repository root on the host.

```powershell title="Windows host"
.\bootstrap\Invoke-LabBootstrap.ps1 -WhatIf
```

The preview prompts for credentials and checks Hyper-V and PowerShell Direct. It skips file transfer, guest changes and restarts.

## Parameters and unattended setup

The corresponding parameters are `-LocalCredential`, `-DsrmPassword` and `-DefaultUserPassword`. For unattended runs only, follow [LabSecrets.example.psd1](https://github.com/karanabe/windows-ad-lab/blob/master/config/LabSecrets.example.psd1) to create the ignored `config/LabSecrets.psd1` and pass `-SecretsPath .\config\LabSecrets.psd1`.
