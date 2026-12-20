---
title: チェックポイント 06 の構成
description: 06-ADCS-HTTP-CDP の作成直後に LAB 配下にある OU、ユーザー、グループ、コンピューターを確認します。
sidebar:
  label: 06 のユーザーとグループ
---

[配布時の設定](https://github.com/karanabe/windows-ad-lab/blob/master/config/LabConfig.psd1)から新規構築すると、**ユーザー 10 件、グループ 7 件、コンピューターアカウント 3 件** が作成されます。これらは `04-AD-Baseline` で登録され、認証局の構築後も引き継がれます。集計はラボが追加するオブジェクトに限り、AD 標準のアカウントや DC01 自身は含みません。

## ドメインとネットワーク

ゲストのタイムゾーンには、構築時に Windows ホストで取得した `(Get-TimeZone).Id` を使います。

| 項目 | 設定値 |
| --- | --- |
| コンピューター名 | `DC01` |
| フォレストとドメイン | `ad.lab.exceeds.test` |
| NetBIOS 名 / UPN サフィックス | `LAB` / `exceeds.test` |
| IPv4 / DNS | `10.10.6.10/28` / `10.10.6.10` |
| スイッチ / デフォルトゲートウェイ | `AD-Internal` / なし |
| エンタープライズ ルート CA | `LAB-ROOT-CA` |

## OU の配置

ドメイン `ad.lab.exceeds.test` 直下の `LAB` と、その配下の 12 個の OU です。以下の表では `LAB` からの相対パスを使います。

```text
LAB
├── Admin
├── Users
│   ├── IT
│   ├── HR
│   ├── Manufacturing
│   └── Sales
├── Service Accounts
├── Computers
│   ├── Servers
│   └── Workstations
├── Groups
└── Disabled Objects
```

## ユーザーとサインイン名

10 件とも有効です。通常のユーザープリンシパル名（UPN）は `<sAMAccountName>@ad.lab.exceeds.test` です。`yagami_adm` だけは追加サフィックスを使い、`yagami_adm@exceeds.test` になります。

| sAMAccountName | 表示名 | OU |
| --- | --- | --- |
| `yagami` | Yagami | `Users/IT` |
| `yagami_adm` | Yagami Admin | `Admin` |
| `john.smith` | John Smith | `Users/IT` |
| `alice.brown` | Alice Brown | `Users/HR` |
| `bob.taylor` | Bob Taylor | `Users/Manufacturing` |
| `operator01` | Operator 01 | `Users/Manufacturing` |
| `svc_ansible` | Ansible Service | `Service Accounts` |
| `svc_sql` | SQL Service | `Service Accounts` |
| `svc_backup` | Backup Service | `Service Accounts` |
| `svc_web` | Web Service | `Service Accounts` |

`Admin` と `Users` 配下の 6 件には `StandardUser`、`Service Accounts` の 4 件には `ServiceAccount` のパスワード設定が適用されます。どちらも初回サインイン時の変更要求はありません。サービス用の 4 件だけはパスワードを無期限とするラボ専用の設定です。

## グループと所属

`Groups` OU に作られるグローバルセキュリティグループと、初期設定で追加される直接メンバーです。

| グループ | メンバー |
| --- | --- |
| `GG_IT` | `yagami`, `john.smith` |
| `GG_HR` | `alice.brown` |
| `GG_Manufacturing` | `bob.taylor`, `operator01` |
| `GG_Sales` | なし |
| `GG_Server_Admins` | なし |
| `GG_SQL_Admins` | なし |
| `GG_Backup_Operators` | なし |

既存の管理グループへの所属は別に確認します。`yagami_adm` は `Domain Admins` に所属し、`Enterprise Admins` からは除外されます。サービス用の 4 件はいずれにも所属しません。

## コンピューターアカウント

| 名前 | OU |
| --- | --- |
| `CLIENT01` | `Computers/Workstations` |
| `FILE01` | `Computers/Servers` |
| `WEB01` | `Computers/Servers` |

この 3 件は有効な AD オブジェクトとして登録されます。セットアップが Hyper-V に作成する VM は `DC01` のみです。`MGMT01` と `EDGE01` はホスト定義にだけ含まれます。

## 検証結果と照合する

[DC01 の検証 JSON](../verification/guest-logs.md) を読み込んだセッションで `$report` を使います。

```powershell title="DC01"
$report.Results |
    Where-Object Category -in 'Objects', 'Membership' |
    Group-Object Category, Status | Select-Object Name, Count
```

`Objects` では各オブジェクトの存在、UPN、コンピューターの有効状態を、`Membership` では指定されたグループへの所属と除外を確認します。`Failed` の行がある場合は、該当項目の `Name`、`Expected`、`Actual` を照合してください。ここでの件数は検査の数で、ユーザー数とは異なります。

[この構成からシナリオを導入し、06 に戻す](../scenarios/usage.md)
