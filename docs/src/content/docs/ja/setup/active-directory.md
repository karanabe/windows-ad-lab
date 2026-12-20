---
title: Active Directory と認証局を構築する
description: 01-Updated からゲストをドメインコントローラーに昇格し、監査と AD CS を設定します。
sidebar:
  label: Active Directory と AD CS
---

## 一括構築する

[更新済みの DC01](./windows-server.md) は起動したままにします。`01-Updated` があることを確認し、ホストから次のコマンドを実行します。設定の検証、Hyper-V と PowerShell Direct の接続確認、計画の確認も自動で行われます。

```powershell title="Windows ホスト"
.\scripts\host\Invoke-ValidatedLabSetup.ps1
```

ラボ専用のパスワードを次の順に入力します。

1. Windows のインストール時に設定したローカル Administrator のパスワード。昇格後の `LAB\Administrator` に引き継がれます。
2. ディレクトリサービス復元モード（DSRM）用のパスワード。
3. 新規ラボユーザー用の共通初期パスワード。

WSL2 の共有パスからゲストへの直接転送に失敗すると、ホスト側の一時コピーを使って再試行します。昇格中は再起動があるため、ホストの処理が終わるまで待ちます。

## チェックポイントを照合する

```powershell title="Windows ホスト"
Get-VMCheckpoint -VMName 'DC01' |
    Sort-Object CreationTime | Format-Table Name, CreationTime
```

| チェックポイント | 保存時点 |
| --- | --- |
| `01-Updated` | Windows 更新と NIC 隔離の完了後 |
| `02-Baseline` | ホスト名、時刻、ネットワークの設定後 |
| `03-Forest` | フォレスト作成と DC 昇格後 |
| `04-AD-Baseline` | OU、ユーザー、グループ、監査の設定後 |
| `05-ADCS-Baseline` | 認証局を導入して初回検証を終えた後 |
| `06-ADCS-HTTP-CDP` | IIS で失効リストと CA 証明書を公開し、HTTP CDP/AIA を検証した後 |

各チェックポイントの作成後に 10 秒待ち、最大 120 秒かけて Hyper-V への反映を確認します。同名のチェックポイントは再作成しません。

最後に `Step=Completed` と表示され、最終結果の `Status` が `Succeeded`、`LastSuccessfulPhase` が `Validation` なら完了です。 [構築ログと検証結果](../verification/logs.md)と [06 時点の構成](./baseline.md)を照合できます。

## 計画だけを見る（任意）

[更新済みの VM](./windows-server.md) を起動しておきます。実行前に計画だけを見る場合は、ホストのリポジトリ直下で次を実行します。

```powershell title="Windows ホスト"
.\bootstrap\Invoke-LabBootstrap.ps1 -WhatIf
```

資格情報の入力と Hyper-V、PowerShell Direct の事前確認は行われます。ゲストへのファイル転送、設定変更、再起動は行いません。

## パラメーターと無人実行

個別に渡す引数は `-LocalCredential`、`-DsrmPassword`、`-DefaultUserPassword` です。無人実行時のみ [LabSecrets.example.psd1](https://github.com/karanabe/windows-ad-lab/blob/master/config/LabSecrets.example.psd1) の説明に従い、Git 管理外の `config/LabSecrets.psd1` を作って `-SecretsPath .\config\LabSecrets.psd1` を指定します。
