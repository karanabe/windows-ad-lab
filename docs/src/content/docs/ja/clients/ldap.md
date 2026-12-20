---
title: Kerberos と LDAP の接続を確認する
description: Debian から DC01 に接続し、Kerberos チケットと GSSAPI による LDAP バインドを確認します。
sidebar:
  label: Kerberos と LDAP
---

## 名前解決とパッケージ

このラボでは TCP 389 で LDAP に接続し、Kerberos と SASL を使って認証します。[Debian のネットワーク設定](./debian-client-network.md)を済ませ、`krb5-user`、`ldap-utils`、`libsasl2-modules-gssapi-mit` を導入してください。`dig _kerberos._udp.ad.lab.exceeds.test SRV` で DC01 が返ることを確認します。

## Kerberos のレルムを指定する

次の設定をリポジトリ外の `$HOME/krb5-adlab.conf` に保存します。AD の DNS 名を大文字のレルムに対応付けます。

```text
[libdefaults]
    default_realm = AD.LAB.EXCEEDS.TEST
    dns_lookup_kdc = true
    dns_canonicalize_hostname = false
    rdns = false

[domain_realm]
    .ad.lab.exceeds.test = AD.LAB.EXCEEDS.TEST
    ad.lab.exceeds.test = AD.LAB.EXCEEDS.TEST
```

## LDAP バインドを確認する

同じシェルで `KRB5_CONFIG` を指定し、ラボアカウントのパスワードを `kinit` のプロンプトに入力します。

```bash title="Debian"
export KRB5_CONFIG="$HOME/krb5-adlab.conf"
kinit yagami@AD.LAB.EXCEEDS.TEST
klist
ldapsearch -N -H ldap://dc01.ad.lab.exceeds.test:389 \
    -Y GSSAPI -O minssf=1 \
    -b 'DC=ad,DC=lab,DC=exceeds,DC=test' '(objectClass=domain)' dn
```

`klist` に `AD.LAB.EXCEEDS.TEST` のチケット、検索結果に `dn: DC=ad,DC=lab,DC=exceeds,DC=test` が表示されることを確認します。

バインドに GSSAPI が使われ、`SASL SSF` が 0 より大きいことを確認します。LDAPS 用の DC 証明書は自動構築されません。

## サービス名が一致しないとき

`Server not found in Kerberos database` が出る場合は、上の `ldapsearch` の先頭に `KRB5_TRACE=/dev/stderr` を付けて再実行します。期待するサービス名は `ldap/dc01.ad.lab.exceeds.test` です。古い `.jp` 名を要求していたら、[Debian のネットワーク設定](./debian-client-network.md)に従って `/etc/hosts` を修正します。
