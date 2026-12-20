---
title: Verify Kerberos and LDAP
description: Check a Kerberos ticket and bind to LDAP on DC01 using GSSAPI from Debian.
sidebar:
  label: Kerberos and LDAP
---

## Check DNS and packages

This lab connects to LDAP on TCP 389 with Kerberos SASL. Complete [Debian client connection](./debian-client-network.md) and install `krb5-user`, `ldap-utils`, and `libsasl2-modules-gssapi-mit`. Confirm that `dig _kerberos._udp.ad.lab.exceeds.test SRV` returns the DC.

## Specify the Kerberos realm

Save this configuration outside the repository as `$HOME/krb5-adlab.conf`. It maps the AD DNS name to the uppercase realm.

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

## Verify the LDAP bind

Set `KRB5_CONFIG` in the same shell. Enter the lab account password at the `kinit` prompt.

```bash title="Debian"
export KRB5_CONFIG="$HOME/krb5-adlab.conf"
kinit yagami@AD.LAB.EXCEEDS.TEST
klist
ldapsearch -N -H ldap://dc01.ad.lab.exceeds.test:389 \
    -Y GSSAPI -O minssf=1 \
    -b 'DC=ad,DC=lab,DC=exceeds,DC=test' '(objectClass=domain)' dn
```

Look for an `AD.LAB.EXCEEDS.TEST` ticket in `klist` and `dn: DC=ad,DC=lab,DC=exceeds,DC=test` in the search result.

Check that the bind uses GSSAPI and reports a `SASL SSF` greater than zero. The lab does not automatically configure a DC certificate for LDAPS.

## If the service name differs

If you see `Server not found in Kerberos database`, repeat the same `ldapsearch` command with `KRB5_TRACE=/dev/stderr` in front of it. Expect the service name `ldap/dc01.ad.lab.exceeds.test`. If you see an old `.jp` name, correct `/etc/hosts` as shown in [Debian networking](./debian-client-network.md).
