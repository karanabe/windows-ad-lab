---
title: シナリオの導入・検証・復元
description: ホストの管理者 PowerShell で、リポジトリ直下から実行します。
sidebar:
  label: 導入・検証・06 への復元
---

<nav class="scenario-steps not-content" aria-label="シナリオの操作">
  <a href="#1-導入">1. 導入</a>
  <a href="#2-検証">2. 検証</a>
  <a href="#3-06-に戻す">3. 06 に戻す</a>
</nav>

[ベースライン 06](../setup/baseline.md) から 1 件ずつ試します。自動復元はないので、前の作業が残っている場合は [06 に戻してから](#3-06-に戻す)始めます。

## 1. 導入

対象の README で前提条件を確認し、`scenario.psd1` の `Id` を入力します。`-WhatIf` はホストで計画を表示するだけです。

```powershell title="Windows ホスト" wrap
$id = Read-Host 'Scenario Id'
.\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Setup -WhatIf
```

<details>
<summary>隔離状態とチェックポイントの確認方法</summary>

```powershell title="Windows ホスト" wrap
Get-VM -Name DC01 | Select-Object Name, State
Get-VMNetworkAdapter -VMName DC01 | Select-Object Name, SwitchName
Get-VMSwitch -Name AD-Internal | Select-Object Name, SwitchType
Get-VMCheckpoint -VMName DC01 -Name '06-ADCS-HTTP-CDP'
```

`DC01` が `Running`、NIC は 1 枚で `AD-Internal` に接続、スイッチの種類は `Private`、対象のチェックポイントは 1 件が条件です。

</details>

`Scenario` と `Script` が正しく、DC01 が隔離されていることを確認します。資格情報には `LAB\Administrator` を使います。

```powershell title="Windows ホスト" wrap
.\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Setup `
    -AcknowledgeIsolatedLabRisk
```

## 2. 検証

同じターミナルで `$id` を引き継ぎます。

```powershell title="Windows ホスト" wrap
$result = .\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Validate
$result | Format-List Scenario, Action, Status, HostLog, Summary
```

`Status = Succeeded` は実行が完了したことを示します。画面の検査結果も対象の README の完了条件と照合してください。

<details>
<summary>検証ログ、追加の引数、ファイル転送</summary>

[ホストの `.\logs\`](../verification/logs.md) に以下のファイルが残ります。ログ開始前のエラーはターミナルで確認します。

| 内容 | ファイル |
| --- | --- |
| 検査中の出力 | `*-host-scenario-validate.log` |
| 対象、時刻、同期の有無 | `*-host-scenario-validate-summary.json` |
| 失敗時の `LastScenario`、`Error`、`HostLog` | `*-host-scenario-validate-summary-failed.json` |

名前が重複するときは `<カテゴリ>/<ディレクトリ名>` を指定します。追加の引数は `-ScriptParameters`、[検証用ファイル](./adding.md)は `-ValidationInputFiles` で渡します。

実行のたびに [PowerShell Direct](../setup/powershell-direct.md) で対象を転送します。WSL2 から直接転送できない場合はホストの一時コピーから再試行します。

</details>

## 3. 06 に戻す

`$id` は不要です。復元先が **DC01 の `06-ADCS-HTTP-CDP`** であることを、名前・ID・作成時刻で確認します。

```powershell title="Windows ホスト" wrap
.\scenarios\Restore-LabBaseline.ps1 -WhatIf
```

:::danger[06 作成後のゲスト内の変更とログは失われます]
必要な[ゲストログ](../verification/guest-logs.md)を VM の外へ退避します。破棄する内容を確認してから次を実行し、確認画面で復元を承認します。
:::

```powershell title="Windows ホスト" wrap
.\scenarios\Restore-LabBaseline.ps1 -AcknowledgeDataLoss -StartVM
```

`Status = Restored` と `VMState = Running` を確認します。[PowerShell Direct でサービスの起動を確認](../setup/powershell-direct.md)できたら、次の作業を始められます。

<details>
<summary>VM 全体を戻さず、対象だけを片付ける場合</summary>

`Cleanup` は対象のスクリプトが扱う変更だけを取り消します。別のシナリオを始める場合は 06 に復元します。`Audit.ps1` がある場合は、片付ける前に `-Action Audit` で監査結果を確認できます。

```powershell title="Windows ホスト" wrap
.\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action Cleanup
```

</details>
