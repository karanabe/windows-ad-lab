---
title: 新しいシナリオを追加する
description: リポジトリから更新を取り込む手順と、新しいディレクトリを作って実行対象として認識させる手順です。
sidebar:
  label: 新規追加と更新
---

## 配布されたシナリオを取り込む

ホストの PowerShell を `exit` で終了し、WSL2 の既存クローンのルートで更新します。作業ツリーに変更がある場合は、先に `git status` で内容を確認します。

```bash title="WSL2"
git pull --ff-only
pwsh.exe
```

更新だけでは DC01 は変わりません。新しいディレクトリの README と前提条件を確認し、[導入と検証](./usage.md)へ進みます。実行時に対象がコピーされるため、既定の同期を有効にしておきます。

## 新規作成時のファイル構成

自分で追加する場合は、既存のカテゴリの下に番号なしの短いディレクトリ名を使います。実行スクリプトは指定された操作のファイルを再帰的に探すため、別途登録するコマンドはありません。

```text
scenarios/<category>/<ShortName>/
├── README.md
├── README.ja.md
├── scenario.psd1
├── setup.ps1
├── validate.ps1
└── cleanup.ps1
```

| ファイル | 記載・実装する内容 |
| --- | --- |
| `README.md`、`README.ja.md` | 英語の正本と日本語訳。前提条件、変更範囲、引数、成功判定、復旧方法 |
| `scenario.psd1` | 名前解決用の ID とメタデータ |
| `setup.ps1` | 適用前の状態を確認し、変更内容と再実行時の扱いを記録 |
| `validate.ps1` | 期待値と実測値を比較し、未確認・不一致の場合は理由を出力 |
| `cleanup.ps1` | この処理で変更した範囲を元に戻し、残る変更があれば報告 |

必要に応じて監査の解説を `Detect.md` と `Detect.ja.md` に、共通の実行手順で呼び出す監査処理を `Audit.ps1` に置きます。ゲスト用スクリプトは転送後の `$PSScriptRoot` を基準にし、ホスト側の WSL2 パスには依存させません。

## マニフェストを作る

山括弧の部分をプロジェクト内で一意の ID、表示名、配置先のカテゴリに置き換えます。

```powershell title="scenario.psd1"
@{
    Id                 = '<unique-id>'
    Title              = '<title>'
    Category           = '<category>'
    BaselineCheckpoint = '06-ADCS-HTTP-CDP'
}
```

ディレクトリ名を変えても `Id` は維持します。任意の `Aliases` を加える場合は、番号を付けず、別の ID や別名と重複しないようにします。`BaselineCheckpoint` は開始状態の宣言であり、実行時の復元操作は別途必要です。

## 検証用ファイルを渡す場合

`-ValidationInputFiles` は 1 件の `-Action Validate` に限って使えます。キーには `validate.ps1` が宣言するパス引数の名前、値にはホスト上のファイル名を指定します。同じ引数を `-ScriptParameters` にも指定することはできません。

相対パスの基準は `artifacts/scenario-validation/<category>/<ShortName>/` です。転送時にサイズと SHA-256 が照合され、ゲスト側のパスが検証スクリプトに渡されます。検証ファイルや実行ログ、資格情報はコミットしないでください。

## 登録状態と動作を確認する

次のコマンドはホストで静的検証を行い、3 操作が同じディレクトリに解決されるかを確認します。

```powershell title="Windows ホスト"
.\tests\Invoke-StaticValidation.ps1
$id = Read-Host 'Scenario Id'
foreach ($action in 'Setup', 'Validate', 'Cleanup') {
    .\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action $action -WhatIf
}
```

`Status = Passed` を確認し、各計画の `Scenario` と `Script` を照合します。対象が見つからない場合は、その操作に対応するファイル名と `Id` を確認します。

最後に、隔離した [06 の状態から導入、検証、後片付け](./usage.md)を順に試します。後片付け後は変更前の状態と照合し、次の確認に移る前に 06 に復元します。
