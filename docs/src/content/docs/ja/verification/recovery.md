---
title: セットアップの再開と復旧
description: 原因を修正して再実行する場合と、保存済みの VM に戻す場合の手順を分けて説明します。
sidebar:
  label: 再実行と復旧
---

## どこから再開するか

Windows Terminal を管理者として開き、[WSL2 から `pwsh.exe` を起動](../setup/wsl2.md)します。既に `DC01` がある場合は作り直さず、ホストで保存済みの状態を確認します。

```powershell title="Windows ホスト"
Get-VM -Name DC01 | Select-Object Name, State
Get-VMCheckpoint -VMName DC01 | Select-Object Name, CreationTime
```

- **`01-Updated` の作成前**なら、[Windows の更新と隔離](../setup/windows-server.md)の未完了の手順から再開します。
- **`01-Updated` 以降で停止**した場合は、次の表で原因を調べてから一括構築を再実行します。
- **`06-ADCS-HTTP-CDP` まで完了**した場合は、[ログと検証結果](../verification/logs.md)を確認します。

## 失敗した段階から原因を探す

[ホストのログ](./logs.md)で今回の実行時刻と `FailedPhase` を特定し、同じ時刻の[ゲストログ](./guest-logs.md)と照合します。

| 停止箇所 | 確認すること |
| --- | --- |
| 事前確認 | `DC01` が起動中で、唯一の NIC が `AD-Internal` に接続され、`01-Updated` が 1 件あるか |
| `Staging` | WSL2 のクローンが Windows から読めるか。`CopyPayload` で一時コピーによる再試行も失敗したか |
| `NewForest` | 昇格後の再起動が完了したか。`LAB\Administrator` でサインインできるか |
| `Validation` | 失敗した項目の `Expected` と `Actual`。JSON がなければ `*-Validation.log` の末尾 |

原因を修正し、VM が起動し終わってから、ホストの管理者 PowerShell で再実行します。既存フォレストを再利用し、同名のチェックポイントは上書きしません。

```powershell title="Windows ホスト"
.\scripts\host\Invoke-ValidatedLabSetup.ps1
```

## 復元先を選ぶ

シナリオの作業後は、[06 に戻す手順](../scenarios/usage.md#3-06-に戻す)へ進めます。

:::danger[復元するとゲスト内の変更が失われます]
チェックポイントはバックアップにはなりません。保存時点より後のゲストログや作業結果は復元前に VM の外へ退避します。`01-Updated` に戻るとフォレストと認証局も失われます。
:::

- **完成時点に戻す**場合は、検証済みの `06-ADCS-HTTP-CDP` を選びます。
- **フォレストと認証局を作り直す**場合は、昇格前の `01-Updated` を選びます。

次の例では `01-Updated` を指定しています。必要な復元先に合わせて `$name` を設定し、名前、ID、作成時刻と `-WhatIf` の対象を確認します。

```powershell title="Windows ホスト"
$name = '01-Updated'
$target = @(Get-VMCheckpoint -VMName 'DC01' -Name $name)
if ($target.Count -ne 1) { throw "Expected one checkpoint named $name" }
$target[0] | Format-List VMName, Name, Id, CreationTime
$target[0] | Restore-VMCheckpoint -WhatIf
```

対象と破棄する変更を確認した場合のみ、同じセッションで次を実行します。確認プロンプトでも対象を照合してください。

```powershell title="Windows ホスト"
$target[0] | Restore-VMCheckpoint -Confirm
if ((Get-VM -Name 'DC01').State -eq 'Off') { Start-VM -Name 'DC01' }
```

`01-Updated` に戻したら[一括構築](../setup/active-directory.md)を実行します。完成時点に戻したら[サービスと監査イベント](./events.md)を再確認します。

## クローンを更新する

ホストの PowerShell で `exit` を実行し、WSL2 のリポジトリ直下に戻ります。

```bash title="WSL2"
git pull --ff-only
pwsh.exe
```

ゲスト用スクリプトは構築を再実行したときに転送されます。Git の更新だけでは既存のフォレスト名は変わりません。旧ドメインの VM は対応する旧版で使うか、`01-Updated` から再構築してください。
