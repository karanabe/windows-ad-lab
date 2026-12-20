---
title: PowerShell Direct で DC01 に接続
description: Hyper-V ホストから VM 名で接続します。隔離中も IP アドレスや WinRM の設定は不要です。
sidebar:
  label: PowerShell Direct
prev: false
next: false
---

## DC01 に入る

Hyper-V ホストで **Windows Terminal を管理者として実行**し、WSL2 タブで `pwsh.exe` を起動します。構築済みの DC01 には `LAB\Administrator` で接続します。

```powershell title="Windows ホスト" wrap
Get-VM -Name DC01 | Select-Object Name, State
$cred = Get-Credential -UserName 'LAB\Administrator' -Message 'DC01'
Enter-PSSession -VMName DC01 -Credential $cred
```

`State` が `Running` で、接続後に次のコマンドが `DC01` を返せばゲスト内です。[ゲストのログ](../verification/guest-logs.md)をここで確認できます。

```powershell title="DC01"
$env:COMPUTERNAME
```

## ホストに戻る

```powershell title="DC01"
Exit-PSSession
```

## ホストから一度だけ実行する

```powershell title="Windows ホスト" wrap
$cred = Get-Credential -UserName 'LAB\Administrator' -Message 'DC01'
Invoke-Command -VMName DC01 -Credential $cred -ScriptBlock {
    $env:COMPUTERNAME
    Get-Service NTDS, DNS, CertSvc | Select-Object Name, Status
    Get-WinEvent -ListLog Security | Select-Object IsEnabled, RecordCount
}
```

構築後は `DC01`、3 サービスの `Running`、Security ログの `IsEnabled = True` が目安です。実行後も操作場所はホストのままです。

## 接続できないとき

- **アクセス拒否**なら、Windows Terminal を管理者として開き直します。WSL2 の `sudo` では Windows の権限は変わりません。
- **資格情報が通らない**場合は、DC 昇格前なら `.\Administrator`、昇格後なら `LAB\Administrator` を指定します。初回は Windows インストール時に設定したパスワードを使います。
- **再起動直後**は、ゲストの起動が完了してから接続し直します。`10.10.6.10` への疎通は不要です。`AD-Internal` のまま [PowerShell Direct](https://learn.microsoft.com/ja-jp/windows-server/virtualization/hyper-v/powershell-direct) を使えます。
