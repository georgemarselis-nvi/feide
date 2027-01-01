# Installing the certificate by hand

Sikt connects to the proxy over LDAPS, so slapd needs a certificate for the
public DNS entry of the proxy and its private key. This document shows how
to install a certificate issued from your Certificate Authority by hand. We
also cover how to make a test certificate, in case you need to start
initially without a proper CA-issued certificate and/or need to run a debug
session.

When you build the host from the ISO with the three ACME options of
`scripts/build_iso.py`, certbot then requests the certificate at first boot,
installs it and renews it. If you went through the automated procedure,
there is no need to perform any of these steps.

The examples use `feide.example.no` as the public DNS entry of the proxy.
Substitute as needed.

## Where the files go

The container does not hold its own certificates. Instead, it reads them from
the host the container is on[^1]. The location of the certificates is the
standard Red Hat family location:

```
/etc/pki/tls/certs/feide.crt
/etc/pki/tls/private/feide.key
/etc/pki/tls/certs/ad-ca.crt
```

`/etc/pki/tls/certs/feide.crt` holds the certificate of the proxy, followed
by the intermediate certificates of your Certificate Authority.
`/etc/pki/tls/private/feide.key` is the related key. `/usr/sbin/slapd` runs
as `ldap` in the container, so the key needs to be owned by `ldap`:`ldap`.
`/etc/pki/tls/certs/ad-ca.crt` holds the certificates of the Certificate
Authority used in your Active Directory installation. You can either run
`scripts/orchestrator.sh` to fetch it or install it by hand. If the fetch
fails or if you want to place it yourself, follow these steps:

1. Get a Kerberos ticket as any user of the domain:
    `/usr/bin/kinit <your AD user>`

2. Ask the domain controller where Active Directory keeps its configuration:
    `/usr/bin/ldapsearch -LLL -Q -Y GSSAPI -H ldap://dc01.example.no -b "" -s base configurationNamingContext`

   In Active Directory, the location is standard but it never hurts to
   check: The answer should be a line like
    `configurationNamingContext: CN=Configuration,DC=example,DC=no`. We use
   this result as the last part of the base DN in our next ldap search.

3. Read the certificate(s) of the Certificate Authority(ies) from there and
   write them into a file:
    `/usr/bin/ldapsearch -LLL -Q -Y GSSAPI -o ldif-wrap=no -H ldap://dc01.example.no -b "CN=Certification Authorities,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=no" -s one '(objectClass=certificationAuthority)' cACertificate | /usr/bin/awk '/^cACertificate/ {print "-----BEGIN CERTIFICATE-----"; s=$2; while (length(s) > 64) {print substr(s,1,64); s=substr(s,65)}; print s; print "-----END CERTIFICATE-----"}' > ~/ad-ca.crt`

4. Check that the file holds a certificate of a Certificate Authority:
    `/usr/bin/certtool --certificate-info --infile ~/ad-ca.crt | /usr/bin/grep 'Certificate Authority (CA): TRUE'`

    You are looking for this `Certificate Authority (CA): TRUE` to confirm
    that you got the CA certificate. Visual inspection works, as well.

5. Then install the CA certificate:
    `/usr/bin/sudo /usr/bin/install -o root -g root -m 0644 ~/ad-ca.crt /etc/pki/tls/certs/ad-ca.crt`

## Installing the certificate and the key of the proxy

You need two files from your Certificate Authority: the certificate with
its chain and the key. The key must belong to the user `ldap`. In the Red Hat
family the uid of that username is `55` with a home directory location of
`/var/lib/ldap`. If you do not have the user, please create it:

```
/usr/bin/sudo /usr/sbin/groupadd -r -g 55 ldap
```

```
/usr/bin/sudo /usr/sbin/useradd -r -u 55 -g 55 -d /var/lib/ldap -s /sbin/nologin -c "LDAP User" ldap
```

Then, install the certificate. Replace `<certificate>` with your file:

```
/usr/bin/sudo /usr/bin/install -o root -g root -m 0644 <certificate> /etc/pki/tls/certs/feide.crt
```

Install the key. Replace `<key>` with your file:

```
/usr/bin/sudo /usr/bin/install -o ldap -g ldap -m 0400 <key> /etc/pki/tls/private/feide.key
```

`/usr/sbin/slapd` reads the certificate only when it starts, so you will
have to restart the container.

On a host built from the ISO, use:

```
/usr/bin/sudo /usr/bin/systemctl restart feide-start.service
```

If you are using your own Docker host, change your location to where you
cloned the repository and then restart the container:

```
/usr/bin/sudo /usr/bin/docker compose restart
```

Check that slapd serves the new certificate and that the certificate is
valid for the public name. You should run the check inside the container,
because in production port 636 answers only the servers of Sikt:

```
/usr/bin/sudo /usr/bin/docker exec feide-in-a-box /usr/bin/bash -c '/usr/bin/gnutls-cli --port 636 --verify-hostname=feide.example.no localhost < /dev/null' | /usr/bin/grep -e '- Status: The certificate is trusted.' -e '- subject'
```

If `- Status: The certificate is trusted.` shows up, you are good to go!

The line that starts with `- subject` shows the name in the certificate
and the day it expires.

NOTE: A certificate you install by hand is also renewed by hand: repeat
these steps with the new files before that day.

## Installing a test certificate

A test certificate lets you start the proxy and test it before the
certificate from your Certificate Authority has been issued. It is
self-signed, so FEIDE will not accept it. Replace it before you ask Sikt
to connect.

A host built from the ISO without the ACME options creates this certificate
and it is valid for 30 days. Follow the steps below on a host you set up
yourself and on any host whose test certificate has expired.

### Creating the test certificate

Create the key, give ownership to the `ldap` user, make sure only the `ldap`
user can read the key:

```
/usr/bin/sudo /usr/bin/certtool --generate-privkey --outfile /etc/pki/tls/private/feide.key
/usr/bin/sudo /usr/bin/chown ldap:ldap /etc/pki/tls/private/feide.key
/usr/bin/sudo /usr/bin/chmod 0400 /etc/pki/tls/private/feide.key
```

Write a template for the certificate: It answers the questions of
`/usr/bin/certtool` for you. Make sure to adjust the DNS entry.

```
/usr/bin/printf 'country = NO\ncn = "feide.example.no"\ndns_name = "feide.example.no"\nexpiration_days = 30\ntls_www_server\nsigning_key\nencryption_key\n' > feide.template
```

Create the certificate from the key and the template and remove the template:

```
/usr/bin/sudo /usr/bin/certtool --generate-self-signed --load-privkey /etc/pki/tls/private/feide.key --outfile /etc/pki/tls/certs/feide.crt --template feide.template
/usr/bin/rm feide.template
```

Restart the container as shown above. Then check which certificate slapd
serves. A self-signed certificate cannot be verified, so this check only
prints the certificate:

```
/usr/bin/sudo /usr/bin/docker exec feide-in-a-box /usr/bin/bash -c '/usr/bin/gnutls-cli --port 636 --no-ca-verification localhost < /dev/null' | /usr/bin/grep -e '- subject'
```

Again, the line that starts with `- subject` should show
`CN=feide.example.no` and the day the certificate expires. The test
certificate is valid for 30 days.

[^1]: Yes, the proxy could be used as part of a host, using no container.
The container is used as an extra layer of protection and isolation, which
in these times is a necessity.