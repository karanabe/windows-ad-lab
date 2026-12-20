---
title: Verify audit events on DC01
description: Check services and DNS, then confirm that the Security log records a process you start.
sidebar:
  label: Services and audit events
---

## Check services and DNS

Use [PowerShell Direct or the VM console](../setup/powershell-direct.md) to open **an elevated PowerShell session on DC01**. Running the commands on the host would query a different machine.

```powershell title="DC01"
$env:COMPUTERNAME
Get-Service NTDS, DNS, ADWS, CertSvc, W3SVC | Format-Table Name, Status
Resolve-DnsName 'dc01.ad.lab.exceeds.test' -Type A -Server '10.10.6.10'
Get-WinEvent -ListLog Security | Format-List LogName, IsEnabled, RecordCount
```

After setup, expect `DC01`, five `Running` services, an A record of `10.10.6.10` and `IsEnabled` set to `True` for `Security`.

## Match event ID 4688

[Event 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) records process creation. Capture the start time, run `hostname.exe`, then wait a few seconds and query the log in the same session.

```powershell title="DC01"
$start = Get-Date
hostname.exe
```

```powershell title="DC01"
$filter = @{ LogName = 'Security'; Id = 4688; StartTime = $start }
Get-WinEvent -FilterHashtable $filter | ForEach-Object {
    $data = ([xml]$_.ToXml()).Event.EventData.Data
    $image = ($data | Where-Object Name -eq 'NewProcessName').'#text'
    if ($image -like '*\hostname.exe') {
        [pscustomobject]@{
            Time = $_.TimeCreated
            Id = $_.Id
            Process = $image
        }
    }
}
```

`hostname.exe` should print `DC01`. Look for a `4688` event at or after the start time with the path to `hostname.exe`. In Event Viewer, you can also open **Windows Logs → Security**, filter the current log by ID `4688` and compare `NewProcessName` in the event details.

## If the event is missing

- **Access denied** means you should first check that the session is elevated on DC01.
- **No matching events** can mean the entry is still pending. Repeat just the query a few seconds later. Resetting `$start` moves the search window past the event.
- If the result stays empty, check `Events / SecurityLog`, `Audit / Process Creation` and `Audit / ProcessCommandLine` in the [validation JSON](./guest-logs.md). The validator checks log access and individual audit policies separately.

The lab records process arguments. Keep passwords off the command line.
