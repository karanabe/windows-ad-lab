---
title: Checkpoint 06 directory layout
description: Check the OUs, users, groups and computer accounts under LAB when setup reaches 06-ADCS-HTTP-CDP.
sidebar:
  label: Users and groups at 06
---

A fresh build with the [shipped configuration](https://github.com/karanabe/windows-ad-lab/blob/master/config/LabConfig.psd1) adds **10 users, 7 groups and 3 computer accounts**. Setup creates these objects by `04-AD-Baseline` and keeps them through CA installation. The counts exclude built-in AD objects and DC01 itself.

## Domain and network

Setup reads `(Get-TimeZone).Id` from the Windows host and uses the same ID for guest configuration and validation.

| Setting | Value |
| --- | --- |
| Computer name | `DC01` |
| Forest and domain | `ad.lab.exceeds.test` |
| NetBIOS name / UPN suffix | `LAB` / `exceeds.test` |
| IPv4 / DNS | `10.10.6.10/28` / `10.10.6.10` |
| Switch / default gateway | `AD-Internal` / none |
| Enterprise Root CA | `LAB-ROOT-CA` |

## Organizational units

The `LAB` OU sits directly under `ad.lab.exceeds.test` and contains 12 more OUs. All paths in the tables are relative to `LAB`.

```text
LAB
├── Admin
├── Users
│   ├── IT
│   ├── HR
│   ├── Manufacturing
│   └── Sales
├── Service Accounts
├── Computers
│   ├── Servers
│   └── Workstations
├── Groups
└── Disabled Objects
```

## Users and sign-in names

All ten accounts are enabled. The default user principal name (UPN) is `<sAMAccountName>@ad.lab.exceeds.test`. Only `yagami_adm` uses the additional suffix, giving it the UPN `yagami_adm@exceeds.test`.

| sAMAccountName | Display name | OU |
| --- | --- | --- |
| `yagami` | Yagami | `Users/IT` |
| `yagami_adm` | Yagami Admin | `Admin` |
| `john.smith` | John Smith | `Users/IT` |
| `alice.brown` | Alice Brown | `Users/HR` |
| `bob.taylor` | Bob Taylor | `Users/Manufacturing` |
| `operator01` | Operator 01 | `Users/Manufacturing` |
| `svc_ansible` | Ansible Service | `Service Accounts` |
| `svc_sql` | SQL Service | `Service Accounts` |
| `svc_backup` | Backup Service | `Service Accounts` |
| `svc_web` | Web Service | `Service Accounts` |

The six accounts under `Admin` and `Users` use the `StandardUser` password settings. The four under `Service Accounts` use `ServiceAccount`. Neither setting forces a password change at first sign-in. Only the four service accounts have non-expiring passwords, a lab-only setting.

## Groups and membership

The `Groups` OU contains these global security groups. The table lists the direct members added during setup.

| Group | Members |
| --- | --- |
| `GG_IT` | `yagami`, `john.smith` |
| `GG_HR` | `alice.brown` |
| `GG_Manufacturing` | `bob.taylor`, `operator01` |
| `GG_Sales` | None |
| `GG_Server_Admins` | None |
| `GG_SQL_Admins` | None |
| `GG_Backup_Operators` | None |

Setup checks built-in administrative groups separately. `yagami_adm` belongs to `Domain Admins` and is excluded from `Enterprise Admins`. The four service accounts belong to neither group.

## Computer accounts

| Name | OU |
| --- | --- |
| `CLIENT01` | `Computers/Workstations` |
| `FILE01` | `Computers/Servers` |
| `WEB01` | `Computers/Servers` |

These three entries are enabled computer objects in AD. Setup creates only the `DC01` VM in Hyper-V. `MGMT01` and `EDGE01` appear only in the host definitions.

## Compare the validation results

Use `$report` in the DC01 session where you loaded the [validation JSON](../verification/guest-logs.md).

```powershell title="DC01"
$report.Results |
    Where-Object Category -in 'Objects', 'Membership' |
    Group-Object Category, Status | Select-Object Name, Count
```

`Objects` checks object presence, UPNs and the enabled state of computer accounts. `Membership` checks the required group memberships and exclusions. For any `Failed` group, inspect the individual `Name`, `Expected` and `Actual` fields. The counts represent checks, so one user can contribute several results.

[Install a scenario and return to checkpoint 06](../scenarios/usage.md)
