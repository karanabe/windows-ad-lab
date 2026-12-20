---
title: DC01 の監査イベントを確認する
description: サービスと DNS の状態を確認し、実際に起動したプロセスが Security ログに記録されるかを確かめます。
sidebar:
  label: サービスと監査イベント
---

## サービスと名前解決

[PowerShell Direct または VM コンソール](../setup/powershell-direct.md)で **DC01 の管理者 PowerShell** を開きます。ホスト側で実行すると、別のコンピューターのログを調べることになります。

```powershell title="DC01"
$env:COMPUTERNAME
Get-Service NTDS, DNS, ADWS, CertSvc, W3SVC | Format-Table Name, Status
Resolve-DnsName 'dc01.ad.lab.exceeds.test' -Type A -Server '10.10.6.10'
Get-WinEvent -ListLog Security | Format-List LogName, IsEnabled, RecordCount
```

完成した環境では、コンピューター名は `DC01`、5 つのサービスは `Running`、A レコードは `10.10.6.10` です。`Security` の `IsEnabled` が `True` であることも確認します。

## イベント ID 4688 を照合する

[イベント 4688](https://learn.microsoft.com/ja-jp/windows/security/threat-protection/auditing/event-4688) は新しいプロセスの作成を記録します。開始時刻を控えて `hostname.exe` を実行し、数秒後に同じセッションで検索します。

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

`hostname.exe` の出力は `DC01` です。検索結果に実行時刻以降の `4688` と `hostname.exe` のパスが出れば、プロセス作成の監査を確認できました。イベントビューアーでは **Windows ログ → セキュリティ** で現在のログを ID `4688` に絞り、詳細の `NewProcessName` を照合できます。

## 見つからないとき

- **アクセス拒否**の場合は、DC01 で管理者として実行しているか確認します。
- **一致するイベントがない**場合は、数秒待って検索部分だけを再実行します。`$start` を設定し直すと、直前のイベントが検索期間から外れます。
- それでも表示されないときは、[検証 JSON](./guest-logs.md) の `Events / SecurityLog`、`Audit / Process Creation`、`Audit / ProcessCommandLine` を確認します。ログを読み取れることと、個々の監査ポリシーが有効なことは別々に検証されます。

このラボではプロセスの引数も記録されます。コマンドラインにパスワードを含めないでください。
