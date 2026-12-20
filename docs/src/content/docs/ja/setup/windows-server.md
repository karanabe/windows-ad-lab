---
title: Windows Server 2025 をインストールする
description: Hyper-V に DC01 を作り、更新済みの OS をフォレスト作成前の状態で保存します。
sidebar:
  label: Windows Server 2025
---

## DC01 を作成する

[WSL2 から起動した PowerShell](./wsl2.md) で、Windows Update に接続できるスイッチを選びます。`Private` のスイッチは使えません。

```powershell title="Windows ホスト"
Get-VMSwitch | Where-Object SwitchType -ne 'Private'
```

次のコマンドで、Windows 側の ISO パス（例 `C:\ISO\Server2025.iso`）と、一覧にあるスイッチの `Name`（例 `Default Switch`）を入力します。スイッチ名を空欄にすると最初から隔離され、Windows Update に接続できません。

```powershell title="Windows ホスト"
.\scripts\host\New-LabVm.ps1 `
    -IsoPath (Read-Host 'Windows ISO path').Trim('"') `
    -ExternalSwitchName (Read-Host 'Update switch name')
```

スクリプトは第 2 世代の `DC01` に NIC を 1 枚割り当て、セキュアブートを有効にして ISO から起動します。チェックポイントは標準（`Standard`）で、自動作成は無効です。既存の同名 VM や VHDX がある場合は上書きせずに停止します。

この段階でプライベートスイッチ `AD-Internal` も作成されます。インストール中の NIC は更新用スイッチに接続したままです。

## VM コンソールで OS を更新する

1. Hyper-V マネージャーから `DC01` に接続し、DVD 起動の案内が出たらキーを押します。押しそびれたら、インストール前の空の VM を再起動してもう一度試します。
2. **Windows Server 2025 Standard Evaluation（デスクトップ エクスペリエンス）** を選び、空の仮想ディスクにインストールします。
3. ローカル Administrator のパスワードを設定し、安全に保管します。後でホスト側のセットアップに入力します。
4. ライセンス認証または評価版の状態を確認し、Windows Update と必要な再起動を済ませます。最後に Administrator で一度サインインし、VM を起動したままにします。

## NIC を隔離する

オンライン作業がすべて終わったら、ホスト側に戻ります。確認画面で `AD-Internal` への変更に `Y` で答え、NIC とスイッチの状態を調べます。

```powershell title="Windows ホスト"
.\scripts\host\Set-VMNetwork.ps1
Get-VMNetworkAdapter -VMName 'DC01' | Format-Table Name, SwitchName
Get-VMSwitch -Name 'AD-Internal' | Format-Table Name, SwitchType
```

NIC が 1 枚で、`SwitchName` が `AD-Internal`、`SwitchType` が `Private` になっていることを確認します。以後の操作には [PowerShell Direct](./powershell-direct.md) を使います。ゲストの IP アドレス、WinRM、デフォルトゲートウェイの設定前でもホストから操作できます。

## 最初のチェックポイントを作る

```powershell title="Windows ホスト"
.\scripts\host\New-LabBaseCheckpoint.ps1
Get-VMCheckpoint -VMName 'DC01' -Name '01-Updated' |
    Format-Table Name, CreationTime
```

`01-Updated` が 1 件だけ表示されれば、[Active Directory の構築](./active-directory.md)に進みます。同名のものが既にある場合は更新されないため、作成時刻と対象の VM を確認してください。
