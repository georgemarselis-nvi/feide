# Reference: requirements and operation
An OpenLDAP proxy in a container that presents Active Directory to FEIDE
with the norEdu schema.

## Prerequisites

- Active Directory, reachable from the virtual machine on LDAPS (636), or on
  389 with StartTLS when the domain controllers do not answer on 636. On both
  when AD_BIND_METHOD is certificate.
- A join account with the right to add a computer object, used once for the
  join and stored nowhere on the host. An ISO built with `--join-password`
  holds the password.
- DNS: the domain of the organisation must resolve, the domain
  controllers are published in the _ldap._tcp.dc._msdcs SRV record
  and the egress address of the virtual machine has a PTR record; or
  the resolver has a resolvable name.
- An organisational unit in Active Directory whose name is the
  acronym of the organisation (norEduOrgAcronym).
- The organisation registered in Brønnøysundregisteret with its web
  address (hjemmeside) filled in, so the organisation number can be found.
- A publicly trusted certificate for the LDAPS hostname, renewed
  automatically (ACME) or by hand.
- The CA certificate that issued the LDAPS
  certificates, obtained from the Active Directory administrators, not
  from the domain controllers over the network.
- An AlmaLinux 9 virtual machine with Docker and the Compose plugin to run the container:
  4 GB of memory, 2 CPUs and a 10 GB disk, a
  network address the domain controllers can reach,
  outbound internet to brreg and the egress-IP services, inbound port 636
  open to the Sikt servers below:
  - 13.49.2.131
  - 13.49.86.217
  - 13.49.194.146
  - 18.192.97.158
  - 18.193.183.248
  - 18.198.58.80
  - 2a05:d016:15b:5a00::/56 (IPv6)
  - 2a05:d014:909:ad00::/56 (IPv6)
- Someone with the FEIDE administrator role in the FEIDE customer portal
  to point FEIDE at the new catalog.

## Requirements

### Sikt constraints

- Sikt reaches the proxy over LDAPS only, with a certificate from a public CA.
- TLS 1.2 must stay enabled alongside TLS 1.3. Sikt prefers TLS 1.3, but some of
  its apps need TLS 1.2. A TLS 1.3-only server fails testing on ssltest.feide.no.
- Cipher suites: FEIDE lists twelve acceptable suites and requires support for at
  least one of them. We will use the four strongest and ease towards the full list
  if Sikt fails to connect.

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
- The norEdu schema is loaded as schema/noredu.schema, converted from Sikt's
  schema/52-noredu.ldif.
- The directory carries one organisation entry (norEduOrg) with the organisation
  number, the legal name, the acronym and the schema version. The proxy builds it
  from the env file at startup; nothing is stored.
- The organisation number must match Brønnøysundregisteret exactly. A mismatch
  breaks service activation for individual units. NVI is 970955623.
- Sikt has an LDAP crawler which reads the whole subtree under the base DN every 12
  hours, with every attribute, to find faults. It binds as a system user which NVI
  creates and whose credentials NVI gives to Sikt; Sikt has no service account of
  its own. At login, FEIDE also binds as the user to check the password. LDAP ACLs
  must permit both.
- The NVI FEIDE proxy exposes only the minimal attribute set: the mandatory attributes
  plus displayName, mail, mobile, eduPersonAffiliation and eduPersonScopedAffiliation.
  Anything beyond it is added when a specific service requires it.
- Attribute hygiene enforced by the FEIDE validator:
  - eduPersonPrincipalName contains no uppercase characters.
  - uid contains no non-ASCII characters.
  - schacHomeOrganization equals the realm part of eduPersonPrincipalName.
  - No leading, trailing or doubled whitespace in
    - cn
    - displayName
    - givenName
    - mail
    - norEduPersonLegalName
    - sn
    - postalAddress.
  - mobile holds a valid phone number in international format. A number with
    +47, or with no country code, must be a valid Norwegian number (+47 and
    eight digits); a number with another country code only needs at least
    three digits (Sikt, 15.10.2026).
- Browser access: any client network that filters outbound web traffic by
  allowlist must permit
  - idp.feide.no
  - auth.dataporten.no
  - api.dataporten.no
  - groups-api.dataporten.no
  FEIDE login in the browser cannot complete otherwise.

### Active Directory constraints

The FEIDE proxy holds no user data of its own. Every user attribute is read live from
Active Directory, so the rules below are Active Directory rules, not proxy rules.

- Active Directory on premises is required. The proxy reads it over LDAP and
  binds either with Kerberos or with a client certificate; Entra ID speaks
  Graph, OIDC and SAML and offers neither.
- The proxy connects to Active Directory over LDAPS (636), or over StartTLS
  on 389 when AD_TLS in the env file is starttls. orchestrator.sh sets AD_TLS:
  ldaps when the domain controller answers on 636, starttls otherwise. With
  AD_BIND_METHOD=certificate the proxy falls back to StartTLS on 389 with
  SASL EXTERNAL when LDAPS fails, so 389 must also be open from the virtual
  machine to the domain controllers.
- Usernames are never reused: a VI number belongs to one person forever. FEIDE
  identities depend on the username, so a reused username silently grants a new
  person the old person's access. The four-digit VI pool holds 10000 numbers and
  about 3000 are used; it must be widened before it runs out.
- Only people reach FEIDE. An account is a person when its sAMAccountName
  matches FEIDE_PEOPLE_ACCOUNT_PATTERN; shared mailboxes, rooms, instruments,
  admin and service accounts do not. An account that matches the pattern but
  is not a person goes in the ignore file (below) as sAMAccountName:^<name>$.
- These accounts must not appear in FEIDE either, even when they are people.
  Disabled and expired accounts are built into the proxy; the rest are rules
  in the ignore file, config/ignore, which the image carries at
  /etc/feide/ignore:
  - disabled accounts. Otherwise, disabling an account stops the person from
    logging in at NVI but leaves them logging in to FEIDE services with the
    same credentials;
  - accounts whose info (Notes) field contains "skjulmeg" ("hide me"). The
    Active Directory administrator keeps the marker on purpose;
  - accounts whose description contains "Ekstern bruker". External users must
    not log in to FEIDE;
  - accounts whose accountExpires date has passed but which are still enabled;
  - accounts whose mobile or telephoneNumber holds the placeholder
    +4700000000, which Support puts on hidden and disabled accounts that have
    no real number.

  The proxy leaves them out of every reply. A bind as one of them is refused
  with invalid credentials, as if the account did not exist, and the real
  reason is logged on a FILTERED line.
- The mail attribute in Active Directory is the source of a person's email
  address. NVI runs hybrid Exchange and the sync only goes one way, from Active
  Directory to Entra ID, so an address added in the cloud never reaches Active
  Directory. FEIDE gets only what Active Directory holds, so employees sign in
  with their viXXXX@vetinst.no address. george.marselis@vetinst.no cannot be
  used as a FEIDE sign-in address.
- The mobile and telephoneNumber attributes are both filled in when an account
  is created, in international format with no spaces: +47 and eight digits for
  a Norwegian number, + and the country code for a foreign one. Secondary
  numbers go in otherMobile, in the same format.
- In a stock Active Directory the owner of an account can change its own info,
  mobile and telephoneNumber. The ignore rules and the SMS second factor rest
  on those three attributes, so check who can write them in your directory.
- Data that breaks the validator rules is fixed in Active Directory, never worked
  around in the proxy.
- Active Directory carries no eduPerson or inetOrgPerson classes. In the Active
  Directory of NVI, cn holds the username and displayName is surname-first ("Marselis, George"). FEIDE
  requires displayName and cn to hold the name as first name then last name, e.g.
  "George Marselis". The rwm overlay of OpenLDAP can rename attributes but cannot
  change their values, so slapd hands every request under ou=people to a
  Python program (scripts/feide_people.py, over the back-sock backend of OpenLDAP) which
  reads Active Directory and builds the eduPerson and inetOrgPerson entry.
  The same program lowercases eduPersonPrincipalName and turns "å", "æ", "ø"
  and "ö" in uid and mail into "a", "ae", "o" and "o", since FEIDE takes those
  two in ASCII only.

### Implementation

- The public certificates of NVI come from TrustZone over ACME, issued by GlobalSign.
- Two-factor authentication is on by default. `build_iso.py --two-factor off`, or
  TWO_FACTOR='false' in the env file, turns it off.
- Some attributes have no source in Active Directory. eduPersonAffiliation is one:
  every NVI employee carries the same two values, member and employee, so nothing
  per user needs storing. Values like this are set in the env file and
  written into the configuration template at startup.
  Roles stack: an employee is "member employee", an office worker
  "member employee staff", a teacher "member employee faculty".
  `build_iso.py --affiliation` sets the list for everybody. Defaults to
  "member employee". Read more:
  https://docs.feide.no/developer_saml/attributes/edupersonaffiliation.html
- The norEdu schema file states no version of its own, so norEduOrgSchemaVersion
  is set in the env file (NOREDUORGSCHEMAVERSION, currently 2.0) and used for the
  organisation entry at startup.
- No text from a request reaches Active Directory. The proxy fetches people with
  a fixed filter and evaluates the filter Sikt sent itself. An account name taken from a
  request (a uid in a filter, a search base or a bind DN) is accepted only when it
  holds letters, digits, ".", "-" and "_" and matches the account pattern; it is
  then rebuilt from the character list of the program, and only the rebuilt name
  is sent to Active Directory. The bind password is the one value passed on as
  sent, since Active Directory has to check it.


## What if I have my own docker host set up?

The form also serves a host that already runs Docker, without needing to build
the ISO. Set "Boot from" to `container`. Under step 6 the form then prints the
`scripts/prefill_env.sh` command.

After you set up your host and clone the repo, make sure you are joined to AD,
because we need the Kerberos ticket. The form prints the `scripts/join_domain.sh`
command for the join. Then, run `scripts/prefill_env.sh` to write
your values into `/etc/feide/env`.

The fields the form does not need with `container` are grayed out.

### The steps in order

These are the steps the ISO does for you, for a host of the Red Hat family
that already runs Docker with the Compose plugin. Run them in this order.

1. Install the packages the scripts need:

```
sudo dnf install -y git realmd sssd-ad sssd-tools adcli krb5-workstation gssproxy udica bind-utils jq gnutls-utils
```

2. Clone the repository into `/opt/feide`:

```
sudo git clone https://github.com/georgemarselis-nvi/feide /opt/feide
```

```
cd /opt/feide
```

3. Create the two users the container runs as, with the same numbers on the
host. slapd runs as `ldap` (55) and the proxy as `feide-in-a-box` (636):

```
sudo groupadd -r -g 55 ldap
```

```
sudo useradd -r -u 55 -g 55 -d /var/lib/ldap -s /sbin/nologin -c "LDAP User" ldap
```

```
sudo groupadd -r -g 636 feide-in-a-box
```

```
sudo useradd -r -u 636 -g 636 -d / -s /sbin/nologin -c "FEIDE-in-a-box proxy" feide-in-a-box
```

```
sudo mkdir -p /etc/feide
```

4. Join the host to Active Directory with the `scripts/join_domain.sh` command
the form printed. The join leaves the machine keytab at `/etc/krb5.keytab`.

5. Set up gssproxy, which does the Kerberos work for the container so the
keytab stays on the host:

```
sudo install -o root -g root -m 0644 config/gssproxy.conf /etc/gssproxy/80-feide.conf
```

```
sudo mkdir -p /var/lib/gssproxy/feide
```

```
sudo restorecon -R /etc/gssproxy /var/lib/gssproxy
```

```
sudo systemctl enable gssproxy.service
```

```
sudo systemctl restart gssproxy.service
```

6. Turn SELinux on in Docker and load the policy of the container. If you
already have an `/etc/docker/daemon.json`, add `"selinux-enabled": true` to it
and skip the first command:

```
sudo install -D -o root -g root -m 0644 config/docker_daemon.json /etc/docker/daemon.json
```

```
sudo semodule -i config/feide_container.cil /usr/share/udica/templates/base_container.cil /usr/share/udica/templates/net_container.cil
```

```
sudo systemctl restart docker.service
```

7. Record every use of Docker in the audit log, so shell access to the
container is visible:

```
sudo install -o root -g root -m 0600 config/feide_audit.rules /etc/audit/rules.d/feide.rules
```

```
sudo restorecon -R /etc/audit/rules.d
```

```
sudo augenrules --load
```

8. Write your values into `/etc/feide/env` with the `scripts/prefill_env.sh`
command the form printed.

9. Put the certificate of the public name and its key in place. The key is
owned by `ldap` and only `ldap` reads it. To install them by hand or to
start with a test certificate, follow
[install_certificates.md](install_certificates.md).

```
/etc/pki/tls/certs/feide.crt
/etc/pki/tls/private/feide.key
```

```
sudo chown ldap:ldap /etc/pki/tls/private/feide.key
```

```
sudo chmod 0400 /etc/pki/tls/private/feide.key
```

10. Build the image:

```
sudo docker compose build
```

11. Let `scripts/orchestrator.sh` look up the rest of the values in Active
Directory and fetch the certificate of its certificate authority:

```
sudo scripts/orchestrator.sh /etc/feide/env
```

12. Start the container:

```
sudo docker compose up -d
```

## During the installation

An ISO that asks for anything at install time makes the installer treat the
installation as interactive. That is the case when the AD join password, the
domain or the join user was not given to build_iso.py. The installer then
waits for 'b' to begin and for ENTER at the end, and the host reboots only
after that ENTER.

An ISO built with `--join-domain`, `--join-user` and `--join-password` runs
through and reboots on its own. The password is then in plain text in the ISO.

## After the installation

Be mindful of the ISOs you build. An ISO holds every value given to
build_iso.py in plain text, the join password and the EAB HMAC key included.
build_iso.py writes it readable by root only. Keep it that way, do not copy
it to shared storage and delete it when the host is up.

With KVM/QEMU, `virt-install` empties the CD drive of the virtual machine when
the installation ends, so nothing has to be detached. Delete the ISO and
refresh the pool it was in. The form prints both commands with the name of
the pool; `<release>` is the AlmaLinux release the ISO was built for and
`<pool>` the pool of `/var/lib/libvirt/iso`.

```
sudo /usr/bin/rm /var/lib/libvirt/iso/AlmaLinux-<release>-feide-x86_64-boot.iso
```

```
sudo virsh pool-refresh <pool>
```

On another hypervisor, or on a physical machine, take the ISO out of the
drive yourself before you delete it.


## Memory and disk

The host has no swap. slapd needs about 2 kB of memory per open connection,
so even 500 connections a second will never eat through 4 GB of memory. If
they do, increase the memory. An idle host uses about 700 MB.

slapd closes a connection that has sent nothing for 10 seconds. With the
limit of 100 new connections a second, no more than 1 000 idle connections
are open at once. `--slapd-idle-timeout` of build_iso.py changes the 10
seconds, and 0 turns the closing off.

Core dumps are off, on the host and in the container: a process that
crashes leaves no copy of its memory on disk.

### Turning core dumps on

To investigate a crash you can turn them on by hand, on the host:

1. Remove the kernel setting:

```
sudo rm /etc/sysctl.d/90-feide-coredump.conf
```

2. Load the settings of AlmaLinux again, which hand a dump to systemd:

```
sudo sysctl --system
```

3. Remove the systemd setting:

```
sudo rm /etc/systemd/coredump.conf.d/00-feide.conf
```

4. Lift the limit of the container:

```
sudo sed -i 's/core: 0/core: -1/' /opt/feide/compose.yaml
```

5. Start the container again:

```
sudo systemctl restart feide-start.service
```

6. After a crash, list the dumps:

```
sudo coredumpctl list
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
on Linux, and then reports that it cannot contact the LDAP server.

A test from your own machine therefore hangs. That is the rule at work. A
host built with `--debug` answers every address.

At boot the console shows "Deprecated Driver is detected: nft_compat", the
same for ip_set, and "bridge: filtering via arp/ip/ip6tables is no longer
available". They are not faults. Docker writes its own rules through the
iptables compatibility layer, which is what nft_compat is, and ip_set is
loaded for firewalld and fail2ban. The two rule sets of FEIDE-in-a-box are
native nftables: the packet filter of AlmaLinux 9, loaded in one step and
with rate limits and address sets built in.

## Security recommendations

What FEIDE-in-a-box cannot do for you, because it happens outside the box:

1. Put the host behind a real firewall and allow port 636 only from the
   addresses of Sikt there. The rules inside the container are the second
   line of defence, not the first. I prefer the Juniper SRX line, because
   its operating system has half the vulnerabilities exploited in real
   attacks of the next large firewall vendor: 7 for Junos OS against 14
   for PAN-OS, 15 for FortiOS and 19 for Cisco ASA and FTD, counted in the
   CISA catalog of known exploited vulnerabilities of 2026-12-23.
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
6. Never build a production host with `--debug`, `--repo` or `--branch`.
7. Set `--account-pattern` to the account pattern you use. With the default
   `'.*'` every account in your Active Directory can log in to FEIDE, apart
   from anything you might have set in the ignore file.
8. Give the two Active Directory accounts the fewest rights: the account of
   `--sikt-account` only reads, the account of `--join-user` only joins
   computers.
9. Keep two-factor on. Do a risk analysis of which second factor fits you:
   the SMS code FEIDE sends, BankID or your own multi-factor service.
10. Collect the journal of the host on a log server.
11. Keep the host upgraded, see [Upgrading](#upgrading).
12. Check who can write the attributes `info`, `mobile` and
    `telephoneNumber` in your Active Directory. The default of Microsoft
    lets every person change them on their own account, and the SMS code
    goes to the number in `mobile`.

## Upgrading

To upgrade, reroll the image or upgrade and reboot the host.

Reroll: build a new ISO with `scripts/build_iso.py` and install the host
again. It gets the current AlmaLinux packages and the current code of the
repository.

Upgrade and reboot:

```
sudo dnf upgrade
```

```
sudo reboot
```

The container starts by itself after the reboot. `dnf upgrade` updates the
packages of the host, Docker included. It does not change the code in
`/opt/feide`; a reroll does.

## Teardown

Take a host out of service in this order. `<domain>` is the AD domain,
`<join user>` the join account and `<vm>` the name of the virtual machine.

1. On the host, stop the container:

```
sudo systemctl stop feide-start.service
```

2. On the host, remove its computer object from Active Directory:

```
sudo adcli delete-computer --domain=<domain> --login-user=<join user>
```

3. On the hypervisor, stop the virtual machine:

```
virsh destroy <vm>
```

4. On the hypervisor, remove it with its disk:

```
virsh undefine <vm> --nvram --remove-all-storage
```

When step 2, or any other `adcli` call with the join user, fails with "KDC
has no support for encryption type", the join user has only RC4 keys. Allow
RC4 on the host and run the command again:

```
sudo update-crypto-policies --set DEFAULT:AD-SUPPORT-LEGACY
```

## Operation

The logs stay in the journal of the virtual machine. The certificate and key
are files on the virtual machine, mounted into the container. With the ACME
options of build_iso.py, certbot requests the certificate at first boot and
renews it. Without them the host starts with a self-signed test certificate,
which you replace by hand; the form prints the commands.

Start the proxy with `docker compose up` in the repository. compose.yaml
builds the image, drops every capability except NET_ADMIN, SETUID and
SETGID, forbids new privileges, runs the container under the SELinux
policy feide_container, publishes 636, sets the journald log
driver and mounts these files from the virtual machine, read-only. A file
that is missing on the virtual machine stops the start.

- /etc/feide/env: the settings orchestrator.sh discovered and wrote on the
  virtual machine (domain, organisation number, Active Directory server, Sikt
  addresses and the rest). The entrypoint refuses to start if any value is
  missing. config/env-template lists every setting with a comment: copy it
  to /etc/feide/env, fill in what you know and run
  orchestrator.sh for the rest.
- /var/lib/gssproxy/feide: the directory with the socket of gssproxy,
  used for the Kerberos bind to Active Directory when AD_BIND_METHOD in
  the env file is keytab, the default. gssproxy runs on the virtual
  machine and reads the machine keytab from join_domain.sh
  (/etc/krb5.keytab) there. The keytab is not mounted: feide_people.py
  asks gssproxy for the Kerberos work through the socket, and nothing in
  the container can read the keytab. The kickstart installs gssproxy and
  its configuration and creates the feide-in-a-box user (user ID 636, the
  same as in the image). By hand, in the repository:

  ```
  groupadd -r -g 636 feide-in-a-box
  ```

  ```
  useradd -r -u 636 -g 636 -d / -s /sbin/nologin -c "FEIDE-in-a-box proxy" feide-in-a-box
  ```

  ```
  dnf install -y gssproxy
  ```

  ```
  install -o root -g root -m 0644 config/gssproxy.conf /etc/gssproxy/80-feide.conf
  ```

  ```
  mkdir -p /var/lib/gssproxy/feide
  ```

  ```
  systemctl enable --now gssproxy.service
  ```
- /etc/pki/tls/certs/ad-client.crt and /etc/pki/tls/private/ad-client.key:
  instead of the keytab, when AD_BIND_METHOD is certificate. The Active
  Directory certificate authority issues the certificate, with the Client
  Authentication usage, for the account in AD_CLIENT_ACCOUNT; this is for
  organisations that do not join the virtual machine to the domain. The key
  is feide-in-a-box:feide-in-a-box, mode 0400, on the virtual machine:
  feide_people.py runs as that user in the container and reads the key. The
  proxy connects with
  LDAPS on 636 first and checks with WhoAmI that Active Directory mapped the
  certificate to AD_CLIENT_ACCOUNT. When that fails, it logs an ALARM line
  and connects to 389 with StartTLS and SASL EXTERNAL, so the firewall must
  let the virtual machine reach the domain controller on both ports. No
  password is used in either method.
- /etc/pki/tls/certs/feide.crt and /etc/pki/tls/private/feide.key: the
  public certificate, with its chain, and the key for the LDAPS name. slapd
  reads the key as the ldap user of the container, so on the virtual machine
  the key is ldap:ldap, mode 0400; the kickstart of the virtual machine sets that.
- /etc/pki/tls/certs/ad-ca.crt: the CA that signed the Active Directory
  LDAPS certificate.
- /dev/log: the syslog socket of the virtual machine, which slapd logs to.

SELinux confines the container: its processes run as
feide_container.process and may touch only what the policy in
config/feide_container.cil lists (the mounts above, port 636, the LDAP
ports of Active Directory and the socket of gssproxy). No file on the
virtual machine is relabelled. Docker applies SELinux to containers only
when /etc/docker/daemon.json says so; config/docker_daemon.json is that
file. The kickstart installs it and loads the policy. By hand, in the
repository:

```
dnf install -y udica
```

```
install -D -o root -g root -m 0644 config/docker_daemon.json /etc/docker/daemon.json
```

```
semodule -i config/feide_container.cil /usr/share/udica/templates/base_container.cil /usr/share/udica/templates/net_container.cil
```

```
systemctl restart docker
```

The policy was made with udica and corrected against the audit log. When
a change gives the container something new to reach and SELinux refuses
it, this lists the refusals, including the ones the base policy does not
log:

```
semodule -DB
```

```
ausearch -m avc -ts recent | grep feide_container
```

```
semodule -B
```

Shell access to the container is recorded on the virtual machine. The
audit rules in config/feide_audit.rules record every run of the docker
program and every connection to the socket of Docker, with the user who
logged in to the virtual machine:

```
ausearch -k feide_docker -i
```

feide-exec-log.service writes one line to the journal for every command
started in the container with docker exec, a shell included:

```
journalctl -u feide-exec-log.service
```

The kickstart installs both. By hand, in the repository, for the audit
rules:

```
install -o root -g root -m 0600 config/feide_audit.rules /etc/audit/rules.d/feide.rules
```

```
augenrules --load
```

compose.yaml covers AD_BIND_METHOD=keytab. With certificate, the client
certificate and key replace the gssproxy line in compose.yaml.

The ignore file is built into the image at /etc/feide/ignore from
config/ignore, which holds the rules of NVI. One rule per line,
attribute:pattern: an account is left out of FEIDE when any value of that
Active Directory attribute contains the pattern, a regular expression, with
case ignored. Another organisation writes its own file, one
'attribute:pattern' per line, e.g. 'description:external user', and gives
it to `build_iso.py --ignore-account-file <file>`. The rules are used on
top of `--account-pattern`: an account the pattern allows is still hidden
when a rule matches it. The host then holds the file as /etc/feide/ignore,
owned by root, and /opt/feide/compose.override.yaml mounts it over the one
in the image; change the rules there and restart feide-start.service. A
host built without the option gets the same result from a file written by
hand and one more mount in compose.yaml. A bad
line is skipped and logged as an ALARM. Every search over all people logs
one IGNORED line with the number of accounts each rule left out.

Everything the container logs ends up in the journal of the virtual machine
with readable timestamps:
journalctl -t slapd for slapd, journalctl CONTAINER_NAME=feide-in-a-box for
the rest.

At start, feide_people.py looks up SIKT_ACCOUNT in Active Directory with the
credentials and the CA the requests use. It stops when the account is not
under AD_BASE_DN, is disabled or is matched by a rule of the ignore file, since
Sikt could not log in in any of those cases. When Active Directory is not
reachable (keytab, client certificate, CA, network), the lookup is one ALARM
line and the proxy keeps running.

For testing from a machine that is not a Sikt server, set
DISABLE_SIKT_ADDRESS_CHECKING=true in the env file; `build_iso.py --debug`
does that. The container then does not load the rule that drops other
addresses on 636, and feide_people.py
answers requests from any address, logs each one from outside
FEIDE_PEOPLE_SIKT_ADDRESSES as an ALARM line and logs one ALARM line at start.
Only the system user in SIKT_BIND_DN may still search. Set it back to false,
or remove it, before production.

Once slapd is up, the container can ask the LDAP connection test tool of Sikt to
check it from the outside and log the answer: reachable, TLS accepted,
account found. Sikt has no API for the tool yet (feature request registered
with Sikt on 2026-11-10, ticket 560929), so the call runs only when
SIKT_TEST_URL is set in the env file. The result is one log line, with ALARM
in front when any answer is false or the call fails; it never stops the
container.

On the machine that runs the scanner, /etc/feide is also where it looks for
its exceptions file, scanner-exceptions.tsv.
