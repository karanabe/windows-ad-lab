---
title: ゲストのログと検証 JSON
description: DC01 の中で、個々の検査結果、構築時の処理、Windows の監査イベントを確認します。
sidebar:
  label: ゲストのログと検証 JSON
---

**保存先は `C:\ProgramData\ADLabBootstrap\Logs\`** です。[PowerShell Direct](../setup/powershell-direct.md) または VM コンソールで DC01 の管理者 PowerShell を開きます。

| 目的 | DC01 で開くもの |
| --- | --- |
| 検査ごとの期待値と実測値 | `*-validation.json` |
| 失敗した検査と直前の処理 | `*-Validation.log` |
| 各段階の処理 | `*-NewForest.log`、`*-ADBaseline.log`、`*-ADCS.log` など |
| [プロセス作成などの監査イベント](./events.md) | イベント ビューアー → Windows ログ → セキュリティ |

## 最新の検証結果を読む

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

`GeneratedAt` が今回の時刻で、`Summary.Failed` が `0` なら失敗はありません。`Skipped` は理由を確認します。例えば DC では `Test-ComputerSecureChannel` を省略し、DC の検出と `dcdiag` を使います。

## 06 の HTTP 配布を確認する

05 の検証やホストからの `-Phase Validation` では HTTP 配布を検査しません。次のコマンドで `ADCSHttpCdp` を含む最新のレポートを選びます。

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

[ホストの構築記録](./logs.md)と時刻を照合し、`HTTP CRL download` と `HTTP CA certificate download` が両方とも `Passed` であることを確認します。

## JSON が残っていない場合

```powershell title="DC01" wrap
Get-ChildItem 'C:\ProgramData\ADLabBootstrap\Logs' -File -Filter '*.log' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 8 LastWriteTime, Name
```

ホストの `FailedPhase` と時刻に対応するログを開きます。`*-Validation.log` では `Action=FailedCheck` や最後の `Action=Progress` の直後を確認します。

**06 に復元すると、その後のゲストログは失われます。** 必要な記録は先に VM の外へ退避してください。ホストに戻るには `Exit-PSSession` を実行します。
