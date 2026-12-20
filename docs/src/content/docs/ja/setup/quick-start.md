---
title: クイックスタート
description: ドメインコントローラー DC01 を新規作成します。
prev: false
next: false
---

- [Hyper-V ホスト](./wsl2.md)、Windows 版 PowerShell 7.2 以降、Git が使える WSL2
- 4 vCPU、メモリ 8 GiB、可変長ディスク 80 GiB、チェックポイント用の空き領域
- ホストに保存した [Windows Server 2025 評価版 ISO](https://www.microsoft.com/ja-jp/evalcenter/evaluate-windows-server-2025) と更新用の仮想スイッチ

## 1. WSL2 で pwsh.exe を起動

**Windows Terminal を管理者として実行**し、WSL2 タブで次を実行します。クローン済みならリポジトリ直下で `pwsh.exe` だけを実行します。

```bash title="WSL2" wrap
cd ~
git clone https://github.com/karanabe/windows-ad-lab.git
cd windows-ad-lab
pwsh.exe
```

## 2. DC01 を作成

既に `DC01` がある場合は、[現在の状態を確認して再開](../verification/recovery.md)します。

Windows 版 PowerShell で、Windows Update に使うスイッチの `Name` を確認します。

```powershell title="Windows ホスト" wrap
Get-VMSwitch | Where-Object SwitchType -ne 'Private'
```

Hyper-V マネージャーを開いておきます。次のコマンドで、ISO のパス（例 `C:\ISO\Server2025.iso`）とスイッチ名を順に入力します。

```powershell title="Windows ホスト" wrap
.\scripts\host\New-LabVm.ps1 `
    -IsoPath (Read-Host 'Windows ISO path').Trim('"') `
    -ExternalSwitchName (Read-Host 'Update switch name')
```

## 3. Windows をインストール

1. Hyper-V マネージャーで `DC01` に接続し、DVD 起動の案内が出たらキーを押します。
2. **Windows Server 2025 Standard Evaluation（デスクトップ エクスペリエンス）** をインストールします。ローカル Administrator のパスワードを設定して保管します。
3. 評価版の状態を確認し、Windows Update と再起動を済ませ、Administrator で一度サインインします。**VM は起動したまま**にします。

## 4. DC01 を隔離して保存

ホストの PowerShell に戻ります。接続先が `AD-Internal` であることを確認して `Y` を入力します。以後は外部ネットワークに戻さないでください。

```powershell title="Windows ホスト" wrap
.\scripts\host\Set-VMNetwork.ps1
.\scripts\host\New-LabBaseCheckpoint.ps1
```

## 5. Active Directory を構築

`01-Updated` が作成されたら次を実行します。パスワードは **手順 3 で設定したもの**、復元用（DSRM）、新規ラボユーザー用の順に入力します。

```powershell title="Windows ホスト" wrap
.\scripts\host\Invoke-ValidatedLabSetup.ps1
```

DC01 は自動で再起動します。ホストに `Step=Completed` が表示され、最終結果の `Status` が `Succeeded` なら、**チェックポイント `06-ADCS-HTTP-CDP` まで構築完了**です。

[PowerShell Direct で接続](./powershell-direct.md) · [ホストのログ](../verification/logs.md) · [ゲストのログ](../verification/guest-logs.md)

[ユーザーとグループを見る](./baseline.md) · [シナリオの導入と復元](../scenarios/usage.md) · [途中で止まった場合](../verification/recovery.md)
