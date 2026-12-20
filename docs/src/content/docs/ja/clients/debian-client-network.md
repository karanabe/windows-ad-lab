---
title: Debian クライアントを接続する
description: 任意の Debian VM にラボ用 NIC を追加し、AD ドメインの問い合わせだけを DC01 に送ります。
sidebar:
  label: Debian のネットワーク
---

## ラボ用の NIC を追加する

同じ Hyper-V ホストの Debian VM に `AD-Internal` 用の NIC を追加します。外部ネットワークには既存の NIC を使い、ラボ用 NIC にはデフォルトゲートウェイを設定しません。以下は DC が `10.10.6.10`、クライアントが `10.10.6.11/28` の例です。`10.10.6.2` は将来のエッジ VM 用に予約されています。

```powershell title="Windows ホスト"
Add-VMNetworkAdapter -VMName 'DEBIAN01' -Name 'AD-Internal' -SwitchName 'AD-Internal'
```

外部 NIC とラボ用 NIC の間でブリッジやルーティングを有効にしないでください。

## 固定アドレスを設定する

Debian 側で `ip -br link` を実行し、NIC 名を確認します。ifupdown を使う場合は `/etc/network/interfaces` に以下を追加し、`eth2` を実際の名前に置き換えます。

```text
allow-hotplug eth2
iface eth2 inet static
  address 10.10.6.11
  netmask 255.255.255.240
```

初回は `sudo ifup eth2` で有効にします。設定を変更した場合は `sudo ifdown eth2`、続いて `sudo ifup eth2` を実行します。DNS の問い合わせ先は、次の手順で Debian のローカルアドレスに設定します。

## Sederial で DNS をドメインごとに振り分ける

[Sederial](https://github.com/karanabe/sederial) を Debian VM で動かします。[Releases](https://github.com/karanabe/sederial/releases/latest) からアーキテクチャに合う `.deb` をダウンロードし、保存先で以下を実行します。ファイル名は amd64 版の例です。

```bash title="Debian"
sudo apt install ./sederial_0.3.1_amd64.deb dnsutils
sudoedit /etc/sederial/sederial.toml
```

`/etc/sederial/sederial.toml` の `listen = "127.0.0.1"` と `[default]` は残し、次のルートを 1 つ追加します。同じドメインが定義済みなら、そのルートを更新してください。

```toml title="/etc/sederial/sederial.toml"
[[route]]
domain = "ad.lab.exceeds.test"
servers = ["10.10.6.10"]
```

このドメインと配下の名前の問い合わせは DC01 へ、それ以外は `[default]` の上流 DNS へ送られます。`[default]` を省くと、一致しない名前には `NXDOMAIN` が返ります。

### 転送を確認してから切り替える

別の DNS サービスが `127.0.0.1:53` を使用していないことを確認します。設定検査に成功したら初回はサービスを有効化して起動します。既に稼働中なら `sudo systemctl restart sederial` で変更を反映します。

```bash title="Debian"
sederial --check && sudo systemctl enable --now sederial
systemctl is-active sederial
dig @127.0.0.1 _kerberos._udp.ad.lab.exceeds.test. SRV +short
dig @127.0.0.1 debian.org. A +short
```

`active` と表示され、SRV レコードに DC01 が、外部の問い合わせに IP アドレスが返ることを確認します。サービスが起動しない場合は `sudo journalctl -u sederial -n 30 --no-pager` を確認します。

### Debian のリゾルバーを設定する

`/etc/resolv.conf` の参照先を Sederial に統一します。DHCP などがこのファイルを管理する場合は、管理元で設定します。

```text title="/etc/resolv.conf"
nameserver 127.0.0.1
search ad.lab.exceeds.test
```

`/etc/hosts` に以前の `.jp` 名が残っている場合は、該当行を次のように修正します。

```text title="/etc/hosts"
10.10.6.10     DC01.ad.lab.exceeds.test ad.lab.exceeds.test DC01
```

## 経路と名前解決を確認する

```bash title="Debian"
ip route get 10.10.6.10
dig _kerberos._udp.ad.lab.exceeds.test. SRV
getent hosts dc01.ad.lab.exceeds.test
getent hosts debian.org
```

DC 宛ての経路がラボ用 NIC を使い、`dig` の `SERVER` が `127.0.0.1` であることを確認します。DC 名が `10.10.6.10` に解決され、外部の `debian.org` も引ければ、[Kerberos と LDAP の確認](./ldap.md)に進めます。
