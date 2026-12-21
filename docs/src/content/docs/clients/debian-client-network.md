---
title: Connect a Debian client
description: Add an optional Debian VM and send only AD domain queries to DC01.
sidebar:
  label: Debian networking
---

## Add the lab NIC

Add an `AD-Internal` NIC to a Debian VM on the same Hyper-V host. Keep the existing NIC for external access and do not set a default gateway on the lab NIC. This example uses `10.10.6.10` for the DC and `10.10.6.11/28` for the client. `10.10.6.2` is reserved for a future edge VM.

```powershell title="Windows host"
Add-VMNetworkAdapter -VMName 'DEBIAN01' -Name 'AD-Internal' -SwitchName 'AD-Internal'
```

Keep bridging and routing disabled between the external and lab NICs.

## Assign a static address

Run `ip -br link` on Debian to check the NIC name. With ifupdown, add this configuration to `/etc/network/interfaces`, replacing `eth2` if necessary:

```text
allow-hotplug eth2
iface eth2 inet static
  address 10.10.6.11
  netmask 255.255.255.240
```

Run `sudo ifup eth2` the first time. For an existing interface, run `sudo ifdown eth2` and then `sudo ifup eth2`. The following steps configure Debian to send DNS queries to its loopback address.

## Route DNS queries by domain with Sidereal

Run [Sidereal](https://github.com/karanabe/sidereal) on the Debian VM. Download the `.deb` for your architecture from [Releases](https://github.com/karanabe/sidereal/releases/latest). Run these commands in the download directory, substituting the filename of your package for the amd64 example.

```bash title="Debian"
sudo apt install ./sidereal_0.3.1_amd64.deb dnsutils
sudoedit /etc/sidereal/sidereal.toml
```

Keep `listen = "127.0.0.1"` and `[default]` in `/etc/sidereal/sidereal.toml`. Add this route once, updating the existing entry if the domain is already configured.

```toml title="/etc/sidereal/sidereal.toml"
[[route]]
domain = "ad.lab.exceeds.test"
servers = ["10.10.6.10"]
```

Queries for the domain and its subdomains go to DC01. Other names use the upstream DNS servers in `[default]`. Omitting `[default]` causes unmatched queries to return `NXDOMAIN`.

### Test forwarding before switching resolvers

Check that no other DNS service uses `127.0.0.1:53`. Validate the configuration and enable the service on first use. If it is already running, use `sudo systemctl restart sidereal` after validation to load the changes.

```bash title="Debian"
sidereal --check && sudo systemctl enable --now sidereal
systemctl is-active sidereal
dig @127.0.0.1 _kerberos._udp.ad.lab.exceeds.test. SRV +short
dig @127.0.0.1 debian.org. A +short
```

Expect `active`, an SRV record pointing to DC01 and an IP address for the external query. If startup fails, check `sudo journalctl -u sidereal -n 30 --no-pager`.

### Set the Debian resolver

Point `/etc/resolv.conf` at Sidereal. If DHCP or another service manages this file, make the change in that service.

```text title="/etc/resolv.conf"
nameserver 127.0.0.1
search ad.lab.exceeds.test
```

If `/etc/hosts` still contains an old `.jp` name for DC01, replace that entry with the following line.

```text title="/etc/hosts"
10.10.6.10     DC01.ad.lab.exceeds.test ad.lab.exceeds.test DC01
```

## Check routing and name resolution

```bash title="Debian"
ip route get 10.10.6.10
dig _kerberos._udp.ad.lab.exceeds.test. SRV
getent hosts dc01.ad.lab.exceeds.test
getent hosts debian.org
```

Look for a route through the lab NIC and `127.0.0.1` as the `SERVER` in the `dig` output. Once the DC name resolves to `10.10.6.10` and `debian.org` also resolves, [verify Kerberos and LDAP](./ldap.md).
