# Reference: operation and requirements

*feide-in-a-box* is a secure, prêt-à-porter solution for the users of an
organization to access FEIDE. It is made for organizations with Active
Directory on premises or with a proxy to Azure which want to join FEIDE
for the first time or want to leave Feidehotell. It is an OpenLDAP proxy
in a container, running on a host in your own network, next to your domain
controllers, that presents Active Directory to FEIDE with the
[norEdu schema](https://docs.feide.no/reference/schema/noredu/). It is
designed to be installed from an ISO in 30 minutes or less and to have your
users access FEIDE services instantly from the moment you boot it, give or
take the bureaucracy it takes to switch LDAP servers in the FEIDE portal or
Feidehotell. It can most likely work on the cloud but it has not been tested.

It sports a text form (`scripts/register_org_with_sikt.py`) made with
ncurses which runs in your terminal. It helps you both with the pain of
first joining FEIDE and with installing this proxy: it looks up what it
can, asks you for the rest and prints the commands needed for you to run.

The installer (`scripts/build_iso.py`) creates an ISO which you then boot to
run the proxy. You can also run the Docker side independently, with a bit of
manual care. Future feature: Kubernetes.

In this document:
- "host" is the machine that runs the container, in most cases a Virtual
  Machine (VM).
- "Hypervisor" is the machine that runs the host.
- "The proxy" or "proxy" refers to *feide-in-a-box*.

## Prerequisites

- Your Active Directory installation: Must be reachable from the host on
  LDAPS (636) or on LDAP (389) with StartTLS, if the domain controllers
  do not answer on 636. Unencrypted connections are not accepted.
- A join account with the right to add a computer object, used once to join
  the host to the domain. The join leaves a machine keytab on the host,
  which the proxy uses to get its Kerberos tickets.
- DNS, as seen from the host:
  - the domain controllers are published in the SRV record
    `_ldap._tcp.dc._msdcs.<domain>`. The host uses that record to discover
    which domain controllers to talk to.
  - the PTR record of your public gateway is named after your domain, for
    example `gw.example.no`.
    `scripts/discover_domain.sh` looks up that PTR record to work out your
    domain when you do not set it with `--join-domain`.
    Failing that, it takes the domain from the name of the DNS server of
    the host. Multiple egress points are dealt with manually or by setting
    `--join-domain`.
- An Organizational Unit in Active Directory named with the acronym of your
  organization. The proxy publishes that name to FEIDE as `norEduOrgAcronym`.
  Example: for the `example.no` organization with the acronym XYZ, the OU
  should be `OU=XYZ,DC=example,DC=no`.
- The organization registered in Brønnøysundregisteret and its web
  address (hjemmeside) filled in. The proxy queries Brønnøysundregisteret
  to discover the organization number.
- A certificate for the public DNS name of the proxy, issued by a public
  Certificate Authority. It can be renewed automatically through ACME or by
  hand.
- A host to run the container. The host should be running AlmaLinux 9, Docker
  and the Docker Compose plugin. The host should have 4 GB of memory, 2 CPUs
  and a 10 GB disk.
  NOTE: The host can run with 2 GB of RAM but the anaconda installer
  requires 3 GB minimum for an installation over the network.
- Network requirements
    - Reachability to and from the domain controllers of your organization.
    - Outbound HTTPS to
      - data.brreg.no to query registration information.
      - One of `ifconfig.me`, `api.ipify.org` or `icanhazip.com`, which tell
        the proxy installer your public IP address.
    - Inbound LDAPS (port 636) open to the Sikt servers below:
      - 13.49.2.131
      - 13.49.86.217
      - 13.49.194.146
      - 18.192.97.158
      - 18.193.183.248
      - 18.198.58.80
      - 2a05:d016:15b:5a00::/56
      - 2a05:d014:909:ad00::/56
- Someone with the FEIDE administrator role in the FEIDE customer portal
  to point FEIDE at the new catalog.

## What if I have my own Docker host set up?

`scripts/register_org_with_sikt.py` can also serve a host that already runs
Docker, without needing to build the ISO. Fill in the information, set
"Boot from" to `container` and press `Control+D`. The form then prints the
`scripts/prefill_env.sh` command with all the required options and the
`scripts/join_domain.sh` command for the join. The form grays out the
fields which are not needed.

You run both commands as part of the steps below.

### Setting up the host by hand

In this section we describe the steps the ISO does for you. The proxy
requires a Red Hat family host which already runs Docker with the Compose
plugin installed. The steps can also help you in case you need to set up
the host by hand. While the proxy itself does not require root to run,
setting up the host does, which is why most commands below start with
`/usr/bin/sudo`. The same goes for creating the ISO and booting the host,
at least in a default QEMU/KVM setup:

1. On the host, install the packages the scripts need:

```
/usr/bin/sudo /usr/bin/dnf install -y git realmd sssd-ad sssd-tools adcli krb5-workstation gssproxy udica bind-utils jq gnutls-utils
```

2. We need Kerberos for the keytab and Kerberos needs the clock of the host
in sync with your domain controllers. Set your time server in
`/etc/chrony.conf`, restart the service and check that the clock is
synchronized:

```
/usr/bin/sudo /usr/bin/systemctl restart chronyd.service
/usr/bin/timedatectl status
```

3. Set the fully qualified domain name of the host as its hostname:

```
/usr/bin/sudo /usr/bin/hostnamectl hostname --static feide.example.no
/usr/bin/sudo /usr/bin/hostnamectl hostname --pretty feide
```

If you have another naming scheme, substitute accordingly.

4. Make sure the host uses DNS servers that can resolve your Active
Directory domain. The scripts find the domain controllers through DNS SRV
records. Check that the host can resolve them:

```
/usr/bin/dig +short -t SRV _kerberos._tcp.example.no
```

5. On the host, clone the repository into `/opt/feide` and change to that
directory:

```
/usr/bin/sudo /usr/bin/git clone https://github.com/georgemarselis-nvi/feide /opt/feide
cd /opt/feide
```

6. On the host, create the two users the container needs to run. The host
and the container should share the uid and the gid of these accounts. The
accounts are `ldap` (uid=55) for `/usr/sbin/slapd` and `feide-in-a-box`
(uid=636) for the proxy. Also, create the settings directory under `/etc`:

```
/usr/bin/sudo /usr/sbin/groupadd -r -g 55  ldap
/usr/bin/sudo /usr/sbin/useradd  -r -u 55  -g 55 -d /var/lib/ldap -s /sbin/nologin -c "LDAP User" ldap
/usr/bin/sudo /usr/sbin/groupadd -r -g 636 feide-in-a-box
/usr/bin/sudo /usr/sbin/useradd  -r -u 636 -g 636 -d / -s /sbin/nologin -c "FEIDE-in-a-box proxy" feide-in-a-box
/usr/bin/sudo /usr/bin/mkdir -p /etc/feide
```

7. Join the host to your Active Directory with `scripts/join_domain.sh`.
Pass the join account and your domain. It will ask for the password of
the join account:

```
/usr/bin/sudo /opt/feide/scripts/join_domain.sh --join-user <join user> <domain>
```

The join creates the machine keytab at `/etc/krb5.keytab`. Should you
get this error

```
realm: Couldn't authenticate as <join user>@EXAMPLE.NO: KDC has no support for encryption type
```

the join was rejected because the join account does not have AES keys. You
can either ask your Windows system administrator to correct the issue (it
is a checkbox in the account tab) or you can join using the weaker RC4
keys by passing `--add-rc4` to `scripts/join_domain.sh`:

```
/usr/bin/sudo /opt/feide/scripts/join_domain.sh --add-rc4 --join-user <join user> <domain>
```

`scripts/join_domain.sh` will alter the crypto policy temporarily so the
host can join the domain and then restore the policy the host had, without
the need for a reboot.

A warning if you choose to correct the key of the join account: clicking the
checkbox alone is not enough. The password of the join account has to be
reset after the checkbox is set, because Active Directory creates the AES
keys only when the password changes. You can reset it with the same password,
though.

8. Use `scripts/prefill_env.sh` to fill in `/etc/feide/env` with the values
you know. Each option sets one value. What you do not know, like the org
number, you can leave for step 9, where `scripts/orchestrator.sh` will do
its best to look it up or use the default:

```
/usr/bin/sudo /opt/feide/scripts/prefill_env.sh --domain example.no --organization 123456789 --org-name 'Example AS' --ad-ou-dn 'OU=XYZ,DC=example,DC=no' --org-mail feide@example.no --account-pattern 'ab[0-9]{4}' --affiliation 'member employee' --sikt-account feide --public-name feide.example.no --smtp-host smtp.example.no:587 --slapd-idle-timeout 10 --slapd-write-timeout 30 --connection-limit 100 --two-factor on /etc/feide/env
```

If you need more help, run `/opt/feide/scripts/prefill_env.sh --help` or
read the man page. Also, `config/env-template` has a detailed explanation of
every option and value.

Two options you need to be careful of:

- `--allow-weak-dc-key` accepts a domain controller certificate with a key
  under 2048 bits. Some domain controllers may carry an LDAPS certificate
  with a 1024-bit key. The TLS library of a current Red Hat host will
  refuse the certificate, on the basis that it is cryptographically weak.
  In this case, the proxy will not connect to the domain controllers at
  all. This option temporarily drops the level of certificate security
  of the host until those certificates can be replaced. Reroll afterwards.
- `--debug` is there to help you figure out connectivity issues from the
  host to Sikt and the domain controllers. `--debug` disables the built-in
  guard where only Sikt servers get an answer back from the proxy. Be careful
  to not run a `--debug` session in production.

9. Fill in the rest of `/etc/feide/env` by running `scripts/orchestrator.sh`.
It requires the keytab from step 7. It also fetches and installs the
certificate of the CA of your Active Directory installation into
`/etc/pki/tls/certs/ad-ca.crt`. Along with any other missing values, it
will find:
  - the name and the number of your organization in Brønnøysundregisteret
  - the domain controller in DNS
  - the Organizational Unit in Active Directory

```
/usr/bin/sudo /opt/feide/scripts/orchestrator.sh /etc/feide/env
```

If it cannot figure out one or more values, it will exit and print the
settings to add to `/etc/feide/env`. Edit the value for the setting and
run the command again. After a successful run, `scripts/orchestrator.sh`
prints a summary of the values for inspection. If you catch a mistake,
re-edit `/etc/feide/env` and re-run the command.

10. On the host, set up `/usr/sbin/gssproxy`. It will do the Kerberos work
for the container:

```
/usr/bin/sudo /usr/bin/install     -o root -g root -m 0644 config/gssproxy.conf /etc/gssproxy/80-feide.conf
/usr/bin/sudo /usr/bin/mkdir       -p /var/lib/gssproxy/feide
/usr/bin/sudo /usr/sbin/restorecon -R /etc/gssproxy /var/lib/gssproxy
/usr/bin/sudo /usr/bin/systemctl   enable  gssproxy.service
/usr/bin/sudo /usr/bin/systemctl   restart gssproxy.service
```

11. Turn SELinux on in Docker and load the policy of the container. If you
already have an `/etc/docker/daemon.json`, add `"selinux-enabled": true` to it
and skip the first command:

```
/usr/bin/sudo /usr/bin/install   -D -o root -g root -m 0644 config/docker_daemon.json /etc/docker/daemon.json
/usr/bin/sudo /usr/sbin/semodule -i config/feide_container.cil /usr/share/udica/templates/base_container.cil /usr/share/udica/templates/net_container.cil
/usr/bin/sudo /usr/bin/systemctl restart docker.service
```

The proxy will run if SELinux in Docker is not enabled. However, this is
**highly NOT recommended.**

12. On the host, you should record every use of Docker in the audit log,
so shell access to the container is visible:

```
/usr/bin/sudo /usr/bin/install     -o root -g root -m 0600 config/feide_audit.rules /etc/audit/rules.d/feide.rules
/usr/bin/sudo /usr/sbin/restorecon -R /etc/audit/rules.d
/usr/bin/sudo /usr/sbin/augenrules --load
```

13. Generate a certificate for the primary DNS entry of the host and install
it and its key in place. The key is owned by `ldap` and only `ldap` should
read it. For instructions on how to install them by hand, follow
[install_certificates.md](install_certificates.md).

```
/etc/pki/tls/certs/feide.crt
/etc/pki/tls/private/feide.key
```

14. Build the Docker image:

```
cd /opt/feide
/usr/bin/sudo /usr/bin/docker compose build
```

15. Start the container:

```
/usr/bin/sudo /usr/bin/docker compose up --detach
```

The proxy during first startup takes about 10 seconds to start and about 15
to respond to the first LDAP query.

## During the installation

Normally, you should pass the AD join password with `--join-password` to
`scripts/build_iso.py` because the generated ISO will then be fully
automated. Missing information during installation will make the installer
treat the installation as interactive. If you do not want traces of the
join password on the command line, you can either type
```
history 10; history -d <line where you typed the join password>
```

or skip passing the join user and password and type them during the anaconda
installation in module 5, then enter any missing information. The installer
will attempt to join the host to your AD domain. Then press 'b' to exit
module 5 and 's' to start the installation. At the end the installer waits
for ENTER. The host reboots only after that ENTER.

An ISO built with `--join-domain`, `--join-user` and `--join-password` runs
through and reboots on its own. The password is saved in plain text in the
ISO. You should delete the ISO after the host installation.

## After the installation

Be mindful of the ISOs you build. An ISO holds every value given to
`scripts/build_iso.py` in plain text, the join password, join user and the
EAB HMAC key included. While `scripts/build_iso.py` protects the details by
making them root-readable only, it is still not advisable to copy the ISO
to any shared storage. In fact, you should delete it once the host is up.

With QEMU/KVM, `virt-install` empties the CD drive of the host when
the installation ends, so nothing has to be detached. Delete the ISO and
refresh the pool it was in. It is easily regenerated in less than 5 minutes,
anyway, so nothing special is lost:

```
feide_iso=$(/usr/bin/sudo /usr/bin/find /var/lib/libvirt/iso -name 'AlmaLinux-*-feide-x86_64-boot.iso' -print -quit)
feide_pool=$(/usr/bin/sudo /usr/bin/virsh vol-pool "${feide_iso}")
/usr/bin/sudo /usr/bin/find /var/lib/libvirt/iso -name 'AlmaLinux-*-feide-x86_64-boot.iso' -print -delete
/usr/bin/sudo /usr/bin/virsh pool-refresh "${feide_pool}"
unset feide_iso feide_pool
```

If you use the form, it will print both commands you need to remove the ISO
and refresh the pool. On another hypervisor or on a physical machine make
sure to eject the ISO out of the drive and then delete it.

## Memory and disk

The host has no swap. slapd needs about 2 kB of memory per open connection,
so even 500 connections a second will never eat through 4 GB of memory. If
they do, increase the memory. An idle host uses about 700 MB.

slapd closes a connection that has sent nothing for 10 seconds. With the
limit of 100 new connections a second, no more than 1 000 idle connections
are open at once. `--slapd-idle-timeout` of build_iso.py changes the 10
seconds and 0 turns the closing off.

Core dumps are off, on the host and in the container: a process that
crashes leaves no copy of its memory on disk.

### Turning core dumps on

To investigate a crash you can turn them on by hand, on the host:

1. Remove the kernel setting:

```
/usr/bin/sudo /usr/bin/rm /etc/sysctl.d/90-feide-coredump.conf
```

2. Load the settings of AlmaLinux again, which hand a dump to systemd:

```
/usr/bin/sudo /usr/sbin/sysctl --system
```

3. Remove the systemd setting:

```
/usr/bin/sudo /usr/bin/rm /etc/systemd/coredump.conf.d/00-feide.conf
```

4. Lift the limit of the container:

```
/usr/bin/sudo /usr/bin/sed -i 's/core: 0/core: -1/' /opt/feide/compose.yaml
```

5. Start the container again:

```
/usr/bin/sudo /usr/bin/systemctl restart feide-start.service
```

6. After a crash, list the dumps:

```
/usr/bin/sudo /usr/bin/coredumpctl list
```

A dump holds what was in the memory of the process. systemd keeps the
dumps in /var/lib/systemd/coredump: remove them when you are done. A
rerolled host has core dumps off again.

The disk is 10 GB: 512 MB for /boot/efi, 1 GB for /boot and the rest for /.
A new host uses 2.5 GB of /.

## The maintenance account

`alma` is the only account that can log in to the host. It logs in over SSH
with the keys given to `build_iso.py --sshkey` and has no password; sshd
accepts no passwords at all. root is locked and cannot log in.

`alma` administers the host with `sudo` and is in the `docker` group, so it
manages the container.

## Connections from other addresses

Only the addresses of Sikt reach port 636. A connection from any other
address is dropped and does not get a reply. The client is not told
"connection refused": it waits until its own TCP timeout, about two minutes
on Linux, then reports that it cannot contact the LDAP server.

A test from your own machine therefore hangs. That is the rule at work. A
host built with `--debug` answers every address.

At boot the console shows "Deprecated Driver is detected: nft_compat", the
same for ip_set, and "bridge: filtering via arp/ip/ip6tables is no longer
available". They are not faults. Docker writes its own rules through the
iptables compatibility layer, which is what nft_compat is, and ip_set is
loaded for firewalld and fail2ban. The two rule sets of *feide-in-a-box* are
native nftables: the packet filter of AlmaLinux 9, loaded in one step and
with rate limits and address sets built in.

## Operation

### Starting the proxy

On a host built from the ISO the container starts by itself at every boot.
On your own Docker host you start the proxy with `docker compose up` in the
repository.

compose.yaml builds the image and sets the limits of the container. It drops
every capability except NET_ADMIN, SETUID and SETGID, forbids new
privileges, runs the container under the SELinux policy feide_container,
publishes port 636 and sends the log of the container to journald.

### The certificate of the proxy

The certificate and its key are files on the host, mounted into the
container. With the ACME options of build_iso.py, certbot requests the
certificate at first boot and renews it. Without them the host starts with a
self-signed test certificate, which you replace by hand. The form prints the
commands and [install_certificates.md](install_certificates.md) walks you
through them.

### The files the container reads

compose.yaml mounts the files below from the host, read-only. A file that is
missing on the host stops the start.

- `/etc/feide/env` holds the settings: the domain, the organization number,
  the Active Directory server, the addresses of Sikt and the rest.
  `scripts/prefill_env.sh` writes the values you gave and
  `scripts/orchestrator.sh` looks up the ones that are missing. The
  entrypoint refuses to start if any value is missing.
  `config/env-template` lists every setting with a comment: copy it to
  `/etc/feide/env`, fill in what you know and run `scripts/orchestrator.sh`
  for the rest.
- `/var/lib/gssproxy/feide` is the directory with the socket of gssproxy. It
  is used for the Kerberos bind to Active Directory when AD_BIND_METHOD in
  the env file is keytab, the default. gssproxy runs on the host and reads
  the machine keytab there, `/etc/krb5.keytab`, which
  `scripts/join_domain.sh` left behind. The keytab is not mounted:
  `scripts/feide_people.py` asks gssproxy for the Kerberos work through the
  socket and nothing in the container can read the keytab. The kickstart
  installs gssproxy and its configuration and creates the `feide-in-a-box`
  user, with user ID 636 as in the image. To do the same by hand, follow
  steps 6 and 10 of [Setting up the host by hand](#setting-up-the-host-by-hand).
- `/etc/pki/tls/certs/feide.crt` and `/etc/pki/tls/private/feide.key` are
  the public certificate with its chain and the key for the LDAPS name.
  slapd reads the key as the `ldap` user of the container, so on the host
  the key is owned by ldap:ldap with mode 0400. The kickstart sets that.
- `/etc/pki/tls/certs/ad-ca.crt` is the certificate of the Certificate
  Authority that signed the LDAPS certificates of Active Directory.
- `/dev/log` is the syslog socket of the host, which slapd logs to.

### The certificate login to Active Directory

AD_BIND_METHOD='certificate' is not supported yet. The code is there but it
has never run against an Active Directory, so use 'keytab'.

The method is meant for organizations that do not join the host to the
domain. In place of the socket of gssproxy the container then reads
`/etc/pki/tls/certs/ad-client.crt` and `/etc/pki/tls/private/ad-client.key`.
The Certificate Authority of Active Directory issues that certificate, with
the Client Authentication usage, for the account in AD_CLIENT_ACCOUNT. The
key is owned by feide-in-a-box:feide-in-a-box with mode 0400 on the host,
because `scripts/feide_people.py` runs as that user in the container and
reads the key.

The proxy connects with LDAPS on 636 first and checks with WhoAmI that
Active Directory mapped the certificate to AD_CLIENT_ACCOUNT. When that
fails, it logs an ALARM line and connects to 389 with StartTLS and SASL
EXTERNAL, so the firewall must let the host reach the domain controller on
both ports. No password is used in either method.

compose.yaml covers the keytab method. With the certificate method, the
client certificate and its key replace the gssproxy line in compose.yaml.

### SELinux

SELinux confines the container. Its processes run as
feide_container.process and may touch only what the policy in
`config/feide_container.cil` lists: the files of the list above, port 636,
the LDAP ports of Active Directory and the socket of gssproxy. No file on
the host is relabelled.

Docker applies SELinux to containers only when `/etc/docker/daemon.json`
says so. `config/docker_daemon.json` is that file. The kickstart installs
it and loads the policy. To do the same by hand, follow step 11 of
[Setting up the host by hand](#setting-up-the-host-by-hand).

The policy was made with udica and corrected against the audit log. A
change to the code can give the container something new to reach, which
SELinux then refuses. The three commands below list the refusals, the ones
the base policy does not log included. The first switches the full logging
on, the second lists the refusals and the third switches the full logging
off again:

```
/usr/bin/sudo /usr/sbin/semodule -DB
```

```
/usr/bin/sudo /usr/sbin/ausearch -m avc -ts recent | /usr/bin/grep feide_container
```

```
/usr/bin/sudo /usr/sbin/semodule -B
```

### The record of shell access

Shell access to the container is recorded on the host. The audit rules in
`config/feide_audit.rules` record every run of the docker program and every
connection to the socket of Docker, with the user who logged in to the host:

```
/usr/bin/sudo /usr/sbin/ausearch -k feide_docker -i
```

feide-exec-log.service writes one line to the journal for every command
started in the container with docker exec, a shell included:

```
/usr/bin/sudo /usr/bin/journalctl -u feide-exec-log.service
```

The kickstart installs both. To install the audit rules by hand, follow
step 12 of [Setting up the host by hand](#setting-up-the-host-by-hand).

### The ignore file

The ignore file holds rules that leave accounts out of FEIDE. It is built
into the image at `/etc/feide/ignore` from `config/ignore`, which holds the
rules the repository ships with.

The file has one rule per line, written as attribute:pattern. An account is
left out of FEIDE when any value of that Active Directory attribute contains
the pattern. The pattern is a regular expression and case is ignored. A bad
line is skipped and logged as an ALARM. Every search over all people logs
one IGNORED line with the number of accounts each rule left out.

To use your own rules, write your own file with one 'attribute:pattern' per
line and give it to `build_iso.py --ignore-account-file <file>`. An example
of a rule is 'description:external user'. The host then holds the file as
`/etc/feide/ignore`, owned by root. `/opt/feide/compose.override.yaml`
mounts it over the one in the image. To change the rules later, edit the
file there and restart feide-start.service. A host built without the option
gets the same result from a file written by hand and one more mount in
compose.yaml.

The rules are used on top of `--account-pattern`: an account the pattern
allows is still hidden when a rule matches it.

### The logs

Everything the container logs ends up in the journal of the host, with
readable timestamps. For slapd:

```
/usr/bin/sudo /usr/bin/journalctl -t slapd
```

For the rest:

```
/usr/bin/sudo /usr/bin/journalctl CONTAINER_NAME=feide-in-a-box
```

### The check of the Sikt account at start

At start, `scripts/feide_people.py` looks up SIKT_ACCOUNT in Active
Directory, with the credentials and the Certificate Authority certificate
the requests use. It stops when the account is not under AD_BASE_DN, is
disabled or is matched by a rule of the ignore file, since Sikt could not
log in in any of those cases. When Active Directory cannot be reached at
that moment, because of the keytab, the client certificate, the Certificate
Authority certificate or the network, the lookup is one ALARM line and the
proxy keeps running.

### Testing from a machine that is not a Sikt server

Set DISABLE_SIKT_ADDRESS_CHECKING=true in the env file.
`build_iso.py --debug` does that for you. The container then does not load
the rule that drops other addresses on 636. `scripts/feide_people.py` then
answers requests from any address. It logs each request from outside
FEIDE_PEOPLE_SIKT_ADDRESSES as an ALARM line and logs one ALARM line at
start. Only the system user in SIKT_BIND_DN may still search. Set the value
back to false or remove it before production.

### The test tool of Sikt

Once slapd is up, the container can ask the LDAP connection test tool of
Sikt to check it from the outside and log the answer: reachable, TLS
accepted, account found. Sikt has no API for the tool yet. A feature request
was registered with Sikt on 2026-11-10, ticket 560929. Until the API exists
the call runs only when SIKT_TEST_URL is set in the env file. The result is
one log line, with ALARM in front when any answer is false or the call
fails. It never stops the container.

### The scanner

On the machine that runs the scanner, `/etc/feide` is also where it looks
for its exceptions file, scanner-exceptions.tsv.

## Security recommendations

This is a list of what *feide-in-a-box* cannot do for you because they
all happen outside the box:

1. Put the host behind a real firewall and allow port 636 only from the
   addresses of Sikt there. The rules inside the container are the second
   line of defence, not the first. You need a Real Firewall[tm]. I prefer
   the Juniper SRX line because its operating system has half the
   vulnerabilities exploited in real attacks of the next large firewall
   vendor: 7 for Junos OS against 14 for PAN-OS, 15 for FortiOS and 19
   for Cisco ASA and FTD, counted in the CISA catalog of known exploited
   vulnerabilities of 2026-12-23.
2. Run intrusion detection on that firewall, with detection of SYN floods.
3. Allow SSH only from the address or network you manage the host from.
4. Limit who has root on the hypervisor. Root there can read the memory of
   the host. On a hypervisor with an AMD EPYC processor, encrypt the memory
   of the host with SEV: switch on Secure Memory Encryption in the BIOS of
   the hypervisor. The form then adds
   `--launchSecurity sev,policy=0x03 --memtune hard_limit=5242880` to the
   `virt-install` line it prints.
5. Remove the ISO after the installation, see
   [After the installation](#after-the-installation).
6. Ensure you did not build a production host with `--debug`, `--repo` or
   `--branch`.
7. Set `--account-pattern` to the account pattern you use. With the default
   `'.*'` every account in your Active Directory can log in to FEIDE, apart
   from anything you might have set in the ignore file.
8. Give the two Active Directory accounts, the account of
   `--sikt-account` only reads and the account of `--join-user` only joins
   computers, the fewest rights.
9. Configure two-factor: The proxy uses it or does not. The "how" and
   "which" is up to you. Do a risk analysis of which second factor fits
   you: the SMS code FEIDE sends, BankID or your own multi-factor service.
10. Collect the journal of the host on a log server.
11. Keep the host upgraded, see [Upgrading](#upgrading).
12. Check who can write the attributes `info`, `mobile` and
    `telephoneNumber` in your Active Directory. The default of Microsoft
    lets every person change them on their own account and the SMS code goes
    to the number in `mobile`. Make sure you understand who has the ability
    to set those values and redirect SMS messages, should you use SMS 2FA.

## Upgrading

To upgrade, reroll the image or upgrade and reboot the host.

Reroll: build a new ISO with `scripts/build_iso.py` and install the host
again. It gets the current AlmaLinux packages and the current code of the
repository.

Upgrade and reboot:

```
/usr/bin/sudo /usr/bin/dnf upgrade
```

```
/usr/bin/sudo /usr/sbin/reboot
```

The container starts by itself after the reboot. `dnf upgrade` updates the
packages of the host, Docker included. It does not change the code in
`/opt/feide`; a reroll does.

Upgrade and reboot keeps the old slapd. At every boot the host builds the
image again from the cache of Docker. The cache holds the layer in which
slapd was installed when the image was first built. To get the current
slapd and the current packages of the image, build the image without the
cache and start the container again:

```
/usr/bin/sudo /usr/bin/docker compose -f /opt/feide/compose.yaml build --no-cache --pull
```

```
/usr/bin/sudo /usr/bin/systemctl restart feide-start.service
```

## Teardown

Take a host out of service in this order. `<domain>` is the AD domain,
`<join user>` the join account and `<vm>` the name of the host on the
hypervisor.

1. On the host, stop the container:

```
/usr/bin/sudo /usr/bin/systemctl stop feide-start.service
```

2. On the host, remove its computer object from Active Directory:

```
/usr/bin/sudo /usr/sbin/adcli delete-computer --domain=<domain> --login-user=<join user>
```

3. On the hypervisor, stop the host:

```
/usr/bin/sudo /usr/bin/virsh destroy <vm>
```

4. On the hypervisor, remove it with its disk:

```
/usr/bin/sudo /usr/bin/virsh undefine <vm> --nvram --remove-all-storage
```

When step 2, or any other `adcli` call with the join user, fails with "KDC
has no support for encryption type", the join user has only RC4 keys. Allow
RC4 on the host and run the command again:

```
/usr/bin/sudo /usr/bin/update-crypto-policies --set DEFAULT:AD-SUPPORT-LEGACY
```

## Technical requirements details

This part is the design record: the rules of Sikt and of Active Directory
the proxy was built to and how the proxy meets them. You do not need this
part to install or run the proxy but it is a good idea to skim through.

### Sikt constraints

- Sikt reaches the proxy over LDAPS only, with a certificate from a public CA.
- TLS 1.2 must stay enabled alongside TLS 1.3. Sikt prefers TLS 1.3 but some
  of its apps need TLS 1.2. A TLS 1.3-only server fails testing on
  ssltest.feide.no.
- Cipher suites: FEIDE lists twelve acceptable suites and requires support
  for at least one of them. We will use the four strongest and ease towards
  the full list if Sikt fails to connect.

  Starting set:

  - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xc02c)
  - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384   (0xc030)
  - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xc02b)
  - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   (0xc02f)

  The remaining eight, in descending order of strength:

  - TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA    (0xc00a)
  - TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA      (0xc014)
  - TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA    (0xc009)
  - TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA      (0xc013)
  - TLS_RSA_WITH_AES_256_GCM_SHA384         (0x009d)
  - TLS_RSA_WITH_AES_128_GCM_SHA256         (0x009c)
  - TLS_RSA_WITH_AES_256_CBC_SHA            (0x0035)
  - TLS_RSA_WITH_AES_128_CBC_SHA            (0x002f)

- TLSProtocolMin 3.3 (TLS 1.2), per the requirement above.
- The norEdu schema is loaded by `/usr/sbin/slapd` as `schema/noredu.schema`,
  converted from `schema/52-noredu.ldif` of Sikt.
- The directory carries one organization entry (`norEduOrg`) with the
  organization number, the registered legal name, the acronym and the
  schema version. The proxy builds it from the env file at startup.
  It is an explicit design goal that nothing from your directory is stored
  on the host.
- Your organization number must match what Brønnøysundregisteret holds
  exactly. FEIDE takes its list of organizations and of their units[^1]
  from that register. The applications people log in to with their FEIDE
  credentials, such as a learning platform, are activated in the FEIDE
  customer portal for a whole organization or for single units. With a
  number that does not match, the people of that unit do not get access
  to the application.
- Sikt has an LDAP crawler which reads the whole subtree under the base DN
  every 12 hours, with every attribute. It checks every entry against the
  rules of FEIDE and lists the entries that break them in the FEIDE customer
  portal, under "View errors in user directory". It binds as a system
  user which your organization creates and whose credentials you give to
  Sikt; Sikt has no service account of its own. At login, FEIDE also binds as
  the user to check the password. LDAP ACLs must permit both.
- The proxy exposes only a minimal attribute set for each person. These are
  mandatory in FEIDE. Where the Active Directory attribute has another
  name, it follows the slash:
  - `uid` / `sAMAccountName`
  - `cn`
  - `displayName`
  - `givenName`
  - `sn`
  - `norEduPersonLegalName`
  - `eduPersonPrincipalName`
  - `mail`
  - `eduPersonAffiliation`
  - `eduPersonOrgDN`
  - `schacHomeOrganization`

  FEIDE also recommends you make available the following two fields:
  - `mobile`
  - `eduPersonScopedAffiliation`

  If 2FA is turned on on the proxy, it adds
  - `norEduPersonAuthnMethod`, built from `mobile` and
  - `norEduPersonServiceAuthnLevel`, which is the fixed value:

    ```
    urn:mace:feide.no:spid:all urn:mace:feide.no:auth:level:fad08:3
    ```

  Any attributes required beyond the listed ones will be added when a
  specific service requires it.
- Attribute hygiene enforced by the FEIDE validator:
  - `eduPersonPrincipalName` contains no uppercase characters.
  - username must contain no non-ASCII characters (å, ø, æ are not allowed).
  - `schacHomeOrganization` equals the realm part of
    `eduPersonPrincipalName`.
  - No leading, trailing or doubled whitespace in
    - `cn`
    - `displayName`
    - `givenName`
    - `mail`
    - `norEduPersonLegalName`
    - `sn`
    - `postalAddress`
  - mobile holds a valid phone number in international format. A number with
    +47 or with no country code must be a valid Norwegian number (+47 and
    eight digits). For a number with another country code the validator only
    checks that at least three digits follow the code, because it does not
    know the numbering plans of other countries. Please, make sure nobody
    tries to send SMS messages to the Swedish emergency number.
- Browser access: any client network that filters outbound web traffic by
  allowlist must permit
  - idp.feide.no
  - auth.dataporten.no
  - api.dataporten.no
  - groups-api.dataporten.no

  FEIDE login in the browser cannot complete otherwise.

### Active Directory constraints

The FEIDE proxy holds no user data of its own. Every user attribute is read
live from Active Directory, so the rules below are Active Directory rules,
not proxy rules.

- Active Directory on premises is required, or a proxy to Azure which
  answers LDAP and Kerberos. The proxy reads the directory over LDAP and
  binds with Kerberos. A bind with a client certificate exists in the code
  and is not supported yet. Entra ID by itself speaks Graph, OIDC and SAML
  and offers neither. The proxy cannot accept a push from Entra ID: it only
  reads.
- The proxy connects to Active Directory over LDAPS (636), or over StartTLS
  on 389 when AD_TLS in the env file is starttls. orchestrator.sh sets AD_TLS:
  ldaps when the domain controller answers on 636, starttls otherwise. With
  AD_BIND_METHOD=certificate, which is not supported yet, the proxy falls back
  to StartTLS on 389 with SASL EXTERNAL when LDAPS fails, so 389 must also be
  open from the host to the domain controllers.
- Usernames are never reused: a username belongs to one person forever. FEIDE
  identities depend on the username, so a reused username silently grants a new
  person the access of the old person.
- Only people reach FEIDE. An account is a person when its sAMAccountName
  matches FEIDE_PEOPLE_ACCOUNT_PATTERN; shared mailboxes, rooms, instruments,
  admin and service accounts do not. An account that matches the pattern but
  is not a person goes in the ignore file (below) as sAMAccountName:^<name>$.
- These accounts must not appear in FEIDE either, even when they are people.
  Disabled and expired accounts are built into the proxy; the rest are rules
  in the ignore file, config/ignore, which the image carries at
  /etc/feide/ignore:
  - disabled accounts. Otherwise, disabling an account stops the person from
    logging in at your organization but leaves them logging in to FEIDE
    services with the same credentials;
  - accounts whose info (Notes) field contains "skjulmeg" ("hide me"). The
    Active Directory administrator keeps the marker on purpose;
  - accounts whose description contains "Ekstern bruker". External users must
    not log in to FEIDE;
  - accounts whose accountExpires date has passed but which are still enabled;
  - accounts whose mobile or telephoneNumber holds the placeholder
    +4700000000, put on hidden and disabled accounts that have no real
    number.

  The proxy leaves them out of every reply. A bind as one of them is refused
  with invalid credentials, as if the account did not exist. The real reason
  is logged on a FILTERED line.
- The mail attribute in Active Directory is the source of a person's email
  address. With hybrid Exchange the sync only goes one way, from Active
  Directory to Entra ID, so an address added in the cloud never reaches Active
  Directory. FEIDE gets only what Active Directory holds, so a person signs in
  with the address in the mail attribute of Active Directory.
- The mobile and telephoneNumber attributes are both filled in when an account
  is created, in international format with no spaces: +47 and eight digits for
  a Norwegian number, + and the country code for a foreign one. Secondary
  numbers go in otherMobile, in the same format.
- In a stock Active Directory the owner of an account can change its own info,
  mobile and telephoneNumber. The ignore rules and the SMS second factor rest
  on those three attributes, so check who can write them in your directory.
- Data that breaks the validator rules is fixed in Active Directory, never
  worked around in the proxy.
- Active Directory carries no eduPerson or inetOrgPerson classes. Active
  Directory can hold the username in cn and a surname-first displayName
  ("Nordmann, Ola"). FEIDE requires displayName and cn to hold the name as
  first name then last name, e.g. "Ola Nordmann". The rwm overlay of OpenLDAP
  can rename attributes but cannot change their values, so slapd hands every
  request under ou=people to a Python program (scripts/feide_people.py, over
  the back-sock backend of OpenLDAP) which reads Active Directory and builds
  the eduPerson and inetOrgPerson entry.
  The same program lowercases eduPersonPrincipalName and turns "å", "æ", "ø"
  and "ö" in uid and mail into "a", "ae", "o" and "o", since FEIDE takes those
  two in ASCII only.

### Implementation

- The two-factor authentication setting is on by default, even if you have
  not configured it on the FEIDE portal side. Set
  `build_iso.py --two-factor off` or TWO_FACTOR='false' in the env file to
  turn it off. With it off, the proxy sends neither of the two attributes
  below. With the setting on, it sends both for each person:
  - `norEduPersonAuthnMethod` tells FEIDE that the person gets the code by
    SMS, on the number in `mobile`.
  - `norEduPersonServiceAuthnLevel` tells FEIDE to ask the person for a
    second factor on every service.
- FEIDE requires some attributes that the default Active Directory LDAP
  schema does not have. The proxy hardwires these values to avoid altering
  Active Directory. `eduPersonAffiliation` is one: Every person carries the
  same two values, member and employee. If there is a need for different
  values, edit the env file or file an issue on GitHub.
  Roles stack: an employee is "member employee", an office worker
  "member employee staff", a teacher "member employee faculty".
  `build_iso.py --affiliation` sets the list for everybody. Defaults to
  "member employee". Read more:
  https://docs.feide.no/developer_saml/attributes/edupersonaffiliation.html
- `norEduOrgSchemaVersion` is another hardwired value. The norEdu schema
  file states no version of its own. Unfortunately, FEIDE requires a
  version number for the schema. So the proxy sets it to `2.0`
  (`NOREDUORGSCHEMAVERSION` in the env file) and uses it to fix this
  unfortunate contradiction.
- No text from a request reaches Active Directory directly. This is also an
  explicit design decision: no external input is passed on as-is.
  The proxy fetches people with a fixed filter and evaluates the filter Sikt
  sent itself. An account name taken from a request (a uid in a filter, a
  search base or a bind DN) is accepted only when it holds letters, digits,
  ".", "-" and "\_" and matches the account pattern; it is then rebuilt from
  the character list of the program. Only the rebuilt name is sent to Active
  Directory. The bind password is the one value passed on as sent, since
  Active Directory has to check the exact value.

[^1]: A unit is a part of an organization with a Brønnøysundregisteret
number of its own, such as one school of a kommune.