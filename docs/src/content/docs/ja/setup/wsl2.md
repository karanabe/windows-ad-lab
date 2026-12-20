---
title: ホストの要件と WSL2 の設定
description: Hyper-V ホスト上の WSL2 にリポジトリを置き、同じファイルを Windows 版 PowerShell から操作します。
sidebar:
  label: ホストの要件と WSL2
---

## 用意するもの

- Hyper-V と管理ツールを有効にした Windows 11 Pro、Enterprise、Education または Windows Server。WSL2 と Git を使える Linux ディストリビューションを用意します。
- **Windows 側**にインストールした PowerShell 7.2 以降（`pwsh.exe`）。
- 第 2 世代 VM 用の 4 vCPU、固定メモリ 8 GiB、可変長 VHDX 80 GiB と、チェックポイントの保存領域。
- [Microsoft 評価センター](https://www.microsoft.com/ja-jp/evalcenter/evaluate-windows-server-2025)の Windows Server 2025 評価版 ISO。Windows のローカルドライブに保存します。
- OS のインストールと Windows Update に使える既存の仮想スイッチ。

:::caution[隔離ラボ専用]
ドメインコントローラーと認証局を 1 台に置き、新規ラボユーザーは共通の初期パスワードを使います。更新後は VM をプライベートスイッチに隔離し、外部ネットワークには戻さないでください。
:::

## 管理者権限で PowerShell を起動する

Hyper-V ホストで Windows Terminal を**管理者として実行**し、WSL2 タブを開きます。[WSL から起動する Windows プログラム](https://learn.microsoft.com/ja-jp/windows/wsl/filesystems#run-windows-tools-from-linux)は Windows 側の権限を引き継ぎます。Linux の `sudo` では Windows の管理者権限を取得できません。

```bash title="WSL2"
cd ~
git clone https://github.com/karanabe/windows-ad-lab.git
cd windows-ad-lab
```

既にクローンしている場合は、そのリポジトリのルートへ移動します。再開時も同じ場所から次のコマンドを実行します。

```bash title="WSL2"
pwsh.exe
```

## 作業場所と権限を確認する

```powershell title="Windows ホスト"
Get-Location
Test-Path -LiteralPath .\scripts\host\New-LabVm.ps1
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Get-VMSwitch | Format-Table Name, SwitchType
```

`Get-Location` が `\\wsl.localhost\<ディストリビューション名>\home\...` などのクローン先を示し、パスと管理者権限の判定がどちらも `True` になることを確認します。一覧に Windows Update 用のスイッチがあれば、[DC01 の作成](./windows-server.md)へ進めます。

## 起動や権限の問題を解決する

- **`pwsh.exe` が見つからない**場合は、Windows 側に PowerShell 7 があるか確認し、WSL2 で `command -v pwsh.exe` を実行します。
- **管理者権限が `False`** なら、Windows Terminal を管理者として開き直し、WSL2 で `pwsh.exe` を再実行します。
- **スクリプトの実行が制限される**場合は、内容を確認し、許可された環境でのみ `Set-ExecutionPolicy -Scope Process Bypass` を使います。適用先は現在のプロセスです。

**`Test-Path` が `False`** なら、`exit` で WSL2 に戻り、クローン先のルートで起動先を指定します。`wslpath -w` は現在のディレクトリを Windows 形式に変換します。

```bash title="WSL2"
pwsh.exe -NoProfile -WorkingDirectory "$(wslpath -w "$PWD")"
```

## ファイルだけを検証する（任意）

一括構築時にどちらも自動で実行されます。事前に確認したい場合は、最初のコマンドで設定の形式を、次のコマンドで配布時の値とスクリプトを検証できます。

```powershell title="Windows ホスト"
.\scripts\Test-LabConfig.ps1
.\tests\Invoke-StaticValidation.ps1
```

## DC01 への接続経路

| 実行場所 | 用途と接続方法 |
| --- | --- |
| WSL2 | Git でファイルを管理し、ホストの `pwsh.exe` を起動します。 |
| Windows ホスト | Hyper-V で VM を管理し、[PowerShell Direct](./powershell-direct.md) でゲストを操作します。接続先は `-VMName 'DC01'` で指定します。 |
| DC01 | ゲスト内でサービス、DNS、監査ログを確認します。 |
| Debian VM（任意） | 同じスイッチに接続し、ラボ内の IP 通信で DNS、Kerberos、LDAP を確認します。 |

`AD-Internal` は名前にかかわらず、種類が [Private の仮想スイッチ](https://learn.microsoft.com/ja-jp/windows-server/virtualization/hyper-v/plan/plan-hyper-v-networking-in-windows-server)です。隔離後にホストや WSL2 から `10.10.6.10` に直接通信できないのは想定どおりです。接続確認のためにゲートウェイや外部 NIC を追加する必要はありません。
