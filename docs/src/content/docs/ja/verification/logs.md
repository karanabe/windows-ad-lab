---
title: ホストでの検証とログ
description: 前回の結果は DC01 を起動せずに確認できます。
sidebar:
  label: ホストの検証とログ
---

保存先は**リポジトリ直下の `.\logs\`** です。[検証を再実行する](#dc01-を再検証する) · [ゲストのログを見る](./guest-logs.md)

| 目的 | `.\logs\` のファイル |
| --- | --- |
| 構築や再検証の実行記録 | `*-host-bootstrap.log` |
| 成功した段階と時刻 | `*-host-summary.json` |
| 失敗した段階と原因 | `*-host-summary-failed.json` |
| [シナリオの操作](../scenarios/usage.md)と結果 | `*-host-scenario-*.log`、`*-host-scenario-*.json` |

## 最新の結果を読む

ホストの PowerShell でリポジトリ直下から実行します。

```powershell title="Windows ホスト" wrap
$file = Get-ChildItem .\logs -File -Filter '*-host-summary*.json' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $file) { throw 'No host summary found.' }
$run = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
$run | Format-List Timestamp, VMName, RequestedPhases, Status,
    LastSuccessfulPhase, FailedPhase, Error, HostLog
Get-Content -LiteralPath $run.HostLog -Tail 20
```

`Timestamp` と `VMName` を照合します。`Failed` なら `FailedPhase` と `Error` を確認し、同じ時刻の[ゲストログ](./guest-logs.md)を調べます。今回の記録がなければ画面の最後の `ValidatedSetup Step` を確認してください。事前確認での停止や `-WhatIf` の成功では、成功サマリーが残らない場合があります。

## DC01 を再検証する

この処理はファイルを DC01 に転送し、必要に応じて ADWS や DNS の設定を修正します。新しいチェックポイントは作りません。

[管理者権限の PowerShell](../setup/wsl2.md) で実行し、`LAB\Administrator` のパスワードを入力します。

```powershell title="Windows ホスト" wrap
.\bootstrap\Invoke-LabBootstrap.ps1 -Phase Validation
```

成功時は `Status = Succeeded`、`LastSuccessfulPhase = Validation` です。`HostLog` と `Summary` に今回のファイルのパスが表示されます。

**06 作成時の HTTP CDP/AIA の検査は含みません。**

## 06 まで完了したか確認する

05 の検証や単独の再検証でも `Validation` は成功します。06 の作成時は `RequestedPhases` に `ADCSHttpCdp` と `Validation` の両方が入ります。

```powershell title="Windows ホスト" wrap
Get-ChildItem .\logs -File -Filter '*-host-summary*.json' |
    Sort-Object LastWriteTime -Descending |
    ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json } |
    Where-Object { $_.RequestedPhases -contains 'ADCSHttpCdp' -and
                   $_.RequestedPhases -contains 'Validation' } |
    Select-Object -First 1 Timestamp, VMName, Status, LastSuccessfulPhase
Get-VMCheckpoint -VMName DC01 -Name '06-ADCS-HTTP-CDP' |
    Select-Object Name, CreationTime
```

対象の構築で `Succeeded` と `Validation` が表示され、`06-ADCS-HTTP-CDP` が 1 件あれば完了です。新規構築時はサマリー保存後にチェックポイントが作られます。

<details>
<summary>ファイルや接続だけを検査する</summary>

```powershell title="Windows ホスト" wrap
.\scripts\Test-LabConfig.ps1
.\tests\Invoke-StaticValidation.ps1
```

上から設定の形式、配布時の値とスクリプトを検証します。どちらも VM は不要です。

```powershell title="Windows ホスト" wrap
.\scripts\host\Test-HyperVPrerequisites.ps1
```

こちらは VM の起動状態、NIC、スイッチ、PowerShell Direct の接続を確認します。`Running`、`NICCount = 1`、`AD-Internal`、`Private`、`PowerShellDirect = True` が目安です。結果はターミナルに表示されます。

</details>
