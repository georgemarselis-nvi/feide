#!/usr/bin/python3 -B
# scripts/build_iso.py
#
# Builds AlmaLinux-<release>-feide-x86_64-boot.iso: the AlmaLinux boot ISO
# of that release with the AD join addon, its D-Bus files and adcli (with
# --debug nmap too) laid out inside the installer image, and a kickstart on
# the ISO that the boot menu uses. Run it once for every new AlmaLinux
# release, and again when the addon or the kickstart changes.
#
# Copyright (C) 2026 Norwegian Veterinary Institute (Veterinærinstituttet)
# Author: George Marselis <george.marselis@vetinst.no>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# What it does, in order:
#   1. downloads the boot ISO and CHECKSUM of the release, checks the
#      signature of CHECKSUM against the AlmaLinux 9 key (fingerprint
#      pinned below) and the SHA256 of the ISO against CHECKSUM
#   2. downloads adcli, cyrus-sasl-gssapi (the SASL plugin adcli needs to
#      bind to LDAP) and krb5-workstation (klist), with --debug nmap and
#      libpcap too, from BaseOS and AppStream of the same release and
#      checks their signatures, so they fit the libraries of that
#      installer; klist and nmap are there to test from the installer
#      shell (Ctrl+B 2): klist reads a test keytab, nmap shows which ports
#      of the domain controllers answer
#   3. takes images/install.img out of the ISO and unpacks it; the root of
#      the installer is either directly in it or in LiveOS/rootfs.img
#   4. copies in the addon, its D-Bus files and adcli (with --debug nmap
#      too), and refuses to go on when one of them needs a library the
#      installer lacks
#   5. packs install.img again with the compression of the original and
#      puts it back into the ISO
#   6. makes the first boot menu entry ("Install") the default with a 5 s
#      timeout, in place of "Test this media" after 60 s, in grub.cfg,
#      isolinux.cfg and the copy of grub.cfg inside efiboot.img
#   7. fills in the kickstart template when the kickstart has @NAME@
#      values (config/feide.ks.template), so the repository holds no host
#      names, addresses or keys; the values for /etc/feide/env go on the
#      prefill_env.sh line of %post, and the values for certbot
#      (--acme-server, --acme-eab-kid, --acme-eab-hmac-key) go into
#      /etc/feide/acme on the host
#   8. adds the kickstart with mkksiso, which also points the boot menu at
#      it (inst.ks=hd:LABEL=...) and rewrites the MD5 sum of the ISO
#
# The packages of the installed system still come from the mirrors in the
# kickstart, and the kickstart clones the FEIDE repository (--repo) into
# /opt/feide at the end of the installation. The ISO carries no password:
# the addon asks for it at install time.
#
# Needs root to run: unpacking install.img must keep file ownership, the
# ext4 rootfs.img is loop-mounted and mkksiso rebuilds efiboot.img. The
# host must be x86_64.
#
# Requires: python3 (standard library only) and feide_checks.py in the
# same directory; curl, gnupg2, rpm (rpmkeys, rpm2cpio), cpio, dnf, xorriso,
# squashfs-tools, lorax (mkksiso), mtools, util-linux (mount). The script
# checks for the programs first and, when any is missing, prints the dnf
# line that installs them.
#
# Options:
#
#  ISO options:
#   --release <release>        AlmaLinux release to build from, such as 9.8;
#                              the boot ISO and the packages laid out
#                              in it all come from it
#   --kickstart <file>         kickstart or kickstart template to put on the
#                              ISO; it must hold the %addon org_nvi_ad_join
#                              section (no options: domain, user and
#                              password are asked at install time). A
#                              template (values marked @NAME@) needs all of
#                              --hostname, --ip, --netmask, --gateway,
#                              --nameserver and --sshkey; a plain kickstart
#                              takes none of them
#   --cmdline <arguments>      more kernel arguments for the boot menu,
#                              added after the ones the boot menu always
#                              gets: "console=ttyS0,115200n8 inst.text"
#                              (installer in text mode on the serial
#                              console, as on a VM with no screen). Optional
#   --help                     print the options and exit
#
#  Host options:
#   --hostname <name>          full host name, fills @HOSTNAME@
#   --ip <address>             IPv4 address of the host, fills @IP@. With a
#                              prefix, such as 192.0.2.10/23, the prefix
#                              gives the netmask and --netmask is ignored
#   --netmask <mask>           IPv4 netmask, such as 255.255.255.0, fills
#                              @NETMASK@. Needed when --ip has no prefix
#   --gateway <address>        IPv4 gateway, fills @GATEWAY@
#   --nameserver <addresses>   one or more IPv4 DNS servers separated by
#                              commas, fills @NAMESERVERS@
#   --ntp-server <host>        NTP server for the host, such as a domain
#                              controller, filling @NTPSERVER@; give it more
#                              than once for more servers. Without it the
#                              host keeps the public NTP pool, which a
#                              firewall may block. Optional
#   --sshkey <file>            public key file for the alma user; give it
#                              more than once for more files. Every key in
#                              every file gets its own sshkey line
#
#  Active Directory options:
#   --join-domain <domain>     written as --domain on the %addon
#                              org_nvi_ad_join line, so the installer does
#                              not ask for the domain. Optional
#   --join-user <user>         written as --user on that line, so the
#                              installer does not ask for the join user.
#                              Optional
#   --join-password <password> written as --password on that line, so the
#                              installer does not ask for it. The password
#                              then sits in plain text in the ISO, readable
#                              by anyone who has the ISO. Optional
#   --add-rc4                  lets Kerberos use RC4, for a join user that
#                              has no AES keys in Active Directory (the
#                              password check then fails with "KDC has no
#                              support for encryption type"). The installer
#                              gets the crypto policy
#                              DEFAULT:AD-SUPPORT-LEGACY, and --add-rc4 is
#                              written on the %addon org_nvi_ad_join line,
#                              so the installed system gets that policy for
#                              the join only. The lasting fix is on the AD
#                              side: AES for the join user and a new
#                              password. Optional
#   --allow-weak-dc-key        the host gets AD_ALLOW_WEAK_KEY='true': the
#                              proxy accepts a domain controller certificate
#                              with a key under 2048 bits. Without the
#                              option the value is 'false'. Optional
#
#  Organization options:
#   --organization <number>    organization number, nine digits; with
#                              --org-name it skips the Brønnøysund lookup,
#                              whose menu cannot be answered at boot.
#                              Optional
#   --org-name <name>          legal name (NAVN). Optional
#   --ad-ou-dn <dn>            the OU whose name is the acronym. Without it
#                              orchestrator.sh takes the one OU under the
#                              base DN. Optional
#   --org-mail <addresses>     FEIDE contact addresses (ORG_MAIL), comma
#                              separated. Without it orchestrator.sh stops
#                              at boot
#   --contact-email <contact>  the person who registers the organization
#                              with FEIDE, as "Full Name <address@org>";
#                              give it more than once for more people. The
#                              value is checked and then dropped: it goes
#                              nowhere today and is kept for a future Sikt
#                              API. Optional
#   --account-pattern <list>   which account names are people
#                              (FEIDE_PEOPLE_ACCOUNT_PATTERN), a comma
#                              separated list of regular expressions such as
#                              ab[0-9]{4},13jane. Without it orchestrator.sh
#                              stops at boot
#   --ignore-account-file <file>
#                              file of attribute:pattern rules for accounts
#                              to hide from FEIDE on top of
#                              --account-pattern. The host gets it as
#                              /etc/feide/ignore, mounted over the rules
#                              built into the image. Optional
#   --affiliation <list>       affiliations every person gets, space
#                              separated; default "member employee".
#                              Optional
#
#  FEIDE options:
#   --sikt-account <account>   the AD account Sikt logs in with; default
#                              feide. Optional
#   --public-name <name>       the public name of the proxy, the one Sikt
#                              connects to (LDAP_HOSTNAME), such as
#                              feide.example.no. Without it orchestrator.sh
#                              takes feide.<domain>. Optional
#   --two-factor <on|off>      off: Disable FEIDE second factor
#                              authentication (TWO_FACTOR='false' on the
#                              host). Default on. Optional
#
#  Certificate automation options:
#   --acme-server <url>        https URL of the ACME directory of the
#                              certificate authority. Give it with
#                              --acme-eab-kid and --acme-eab-hmac-key, all
#                              three or none. With them the host runs
#                              certbot at first boot
#                              (feide-certificate.service) and requests the
#                              certificate of the public name, puts it in
#                              place for the proxy and renews it. Without
#                              them the host keeps its self-signed test
#                              certificate until one is put in place by
#                              hand. Optional
#   --acme-eab-kid <id>        the External Account Binding key ID from the
#                              certificate authority. Optional
#   --acme-eab-hmac-key <key>  the External Account Binding HMAC key. It
#                              then sits in plain text in the ISO, readable
#                              by anyone who has the ISO; the host removes
#                              its own copy once the certificate is issued.
#                              Optional
#   --acme-eab-hmac-key-file <file>
#                              a file whose first line is the HMAC key, in
#                              place of --acme-eab-hmac-key, so the key is
#                              on no command line. Optional
#
#  Limit options:
#   --slapd-idle-timeout <seconds>
#                              slapd closes a connection that has sent
#                              nothing for this many seconds
#                              (SLAPD_IDLE_TIMEOUT). 0 turns it off. Default
#                              30. Optional
#   --slapd-write-timeout <seconds>
#                              slapd closes a connection whose client has
#                              not read the answer for this many seconds
#                              (SLAPD_WRITE_TIMEOUT). 0 turns it off.
#                              Default 30. Optional
#   --connection-limit <number>
#                              how many new connections a second reach 636,
#                              the rest are dropped (CONNECTION_LIMIT). 1 or
#                              more. Default 100. Optional
#
#  Mail options:
#   --smtp-host <host[:port]>  the mail relay of the organization
#                              (SMTP_HOST), as host or host:port, such as
#                              smtp.example.no:587. The port is 25 when it
#                              is left out. Nothing reads SMTP_HOST yet.
#                              Optional
#
#  Code options:
#   --repo <url>               https URL of the FEIDE repository the
#                              installed host clones into /opt/feide,
#                              filling @REPO@. Without it the host clones
#                              FEIDE_CHECKS_DEFAULT_REPO of
#                              feide_checks.py. Optional
#   --branch <name>            branch of that repository the installed host
#                              clones, filling @BRANCH@. Without it the host
#                              clones the default branch. Optional
#
#  Testing options:
#   --debug                    the host gets
#                              DISABLE_SIKT_ADDRESS_CHECKING='true' (any
#                              address may query the proxy) and a throwaway
#                              self-signed AD CA certificate at
#                              /etc/pki/tls/certs/ad-ca.crt, so the
#                              container starts; its TLS to AD then fails
#                              until the real CA replaces it. Without
#                              --debug the value is 'false' and feide-start
#                              waits for the real CA. Only with --debug
#                              the installer and the host get nmap;
#                              without it the host loses parted, udisks2,
#                              mdadm and gdisk. Optional
#
#   The values of the Organization, FEIDE, Limit, Mail and Testing
#   options, of --allow-weak-dc-key and of --join-domain (as DOMAIN) are
#   written to /etc/feide/env by scripts/prefill_env.sh in %post. The
#   three --acme values go into /etc/feide/acme (root only): the
#   container reads /etc/feide/env and has no use for them
#
# A long option takes its value after a space or after "=".
#
# Runs on the Python of the system (3.9 on AlmaLinux 9). The checks of the
# values come from feide_checks.py, the file the registration form uses.
# Five rules here differ from the form: IPv4 addresses, the netmask, the
# release, the account pattern and the SSH key lines. They are marked
# "own rule" in the code, until the two are made one.
#
# The first line carries -B and no cache directory: the script runs as
# root, and compiled files in a directory others can write to would be
# code that root runs.
#
# Usage:
#   sudo scripts/build_iso.py --release 9.9 --kickstart config/feide.ks.template --ip 192.0.2.10/24 --gateway 192.0.2.1 --nameserver 192.0.2.53 --sshkey ~/.ssh/id_ed25519.pub --join-domain example.no
#   sudo scripts/build_iso.py --release 9.9 --kickstart config/feide.ks.template --hostname feide.example.no --ip 192.0.2.10 --netmask 255.255.255.0 --gateway 192.0.2.1 --nameserver 192.0.2.53,192.0.2.54 --sshkey ~/.ssh/id_ed25519.pub --sshkey /tmp/colleague.pub --join-domain example.no --join-user joinuser
#   sudo scripts/build_iso.py --release 9.9 --kickstart config/feide.ks.template --ip 192.0.2.10/24 --gateway 192.0.2.1 --nameserver 192.0.2.53 --sshkey ~/.ssh/id_ed25519.pub --join-domain example.no --organization 123456789 --org-name 'Example' --org-mail feide@example.no --account-pattern 'ab[0-9]{4}' --debug
#
# The ISO is written to /var/lib/libvirt/iso/AlmaLinux-<release>-feide-x86_64-boot.iso
# with mode 0600 (BUILD_ISO_OUTDIR changes the directory). All work happens
# in anaconda/build, which is removed when the script ends, whether it
# worked or not.
#
# Usable two ways:
#   - executed directly: builds the ISO, exit 1 on failure
#   - imported ("import build_iso"): defines the functions below and does
#     nothing else

import base64
import glob
import hashlib
import os
import re
import signal
import subprocess
import sys
import time
from typing import List, Optional

import feide_checks

# Runs on the build host, unlike the other scripts here. The addon, its
# D-Bus files and the work directory are in anaconda/ of the repository.
BUILD_ISO_DIR             = os.path.realpath( os.path.join( os.path.dirname( os.path.realpath( __file__ ) ), "..", "anaconda" ) )
BUILD_ISO_STAGE           = os.path.join( BUILD_ISO_DIR, "build" )
BUILD_ISO_OUTDIR          = os.environ.get( "BUILD_ISO_OUTDIR" ) or "/var/lib/libvirt/iso"
BUILD_ISO_MIRROR          = os.environ.get( "BUILD_ISO_MIRROR" ) or "https://repo.almalinux.org/almalinux"
BUILD_ISO_KEY_URL         = BUILD_ISO_MIRROR + "/RPM-GPG-KEY-AlmaLinux-9"
# Fingerprint of "AlmaLinux OS 9 <packager@almalinux.org>", as published
# in the AlmaLinux installation guide.
BUILD_ISO_KEY_FINGERPRINT = "BF18AC2876178908D6E71267D36CB86CB86B3716"
BUILD_ISO_ADDON           = "org_nvi_ad_join"
BUILD_ISO_DBUS_NAME       = "org.fedoraproject.Anaconda.Addons.AdJoin"
BUILD_ISO_MOUNTED         = ""
# Packages downloaded for the installer, the files taken from them and the
# programs and plugins whose libraries are checked inside the installer.
# A path may end in a glob; a file the installer already has is kept.
# The DEBUG lists are added to the three lists only with --debug.
BUILD_ISO_PACKAGES        = ["adcli", "cyrus-sasl-gssapi", "krb5-workstation"]
BUILD_ISO_FILES           = ["/usr/sbin/adcli", "/usr/lib64/sasl2/libgssapiv2.so*", "/usr/bin/klist"]
BUILD_ISO_PROGRAMS        = ["/usr/sbin/adcli", "/usr/lib64/sasl2/libgssapiv2.so", "/usr/bin/klist"]
BUILD_ISO_DEBUG_PACKAGES  = ["nmap", "libpcap"]
BUILD_ISO_DEBUG_FILES     = ["/usr/bin/nmap", "/usr/share/nmap", "/usr/lib64/libpcap.so.1*"]
BUILD_ISO_DEBUG_PROGRAMS  = ["/usr/bin/nmap"]
# Crypto policy for --add-rc4: lets Kerberos use RC4. Empty BUILD_ISO_ADD_RC4
# leaves the installer at its own policy.
BUILD_ISO_RC4_POLICY      = "DEFAULT:AD-SUPPORT-LEGACY"
BUILD_ISO_ADD_RC4         = ""
# Kernel arguments the boot menu always gets; --cmdline adds more after them.
BUILD_ISO_CMDLINE         = "console=ttyS0,115200n8 inst.text"
# Repository the installed host clones into /opt/feide when --repo is not
# given.
BUILD_ISO_REPO_DEFAULT    = feide_checks.FEIDE_CHECKS_DEFAULT_REPO
# Branch of the repository the installed host clones, from --branch;
# empty for the default branch.
BUILD_ISO_BRANCH          = ""
# Arguments for scripts/prefill_env.sh in %post, as option, value, option,
# value; --debug sets BUILD_ISO_DEBUG to "yes" and --allow-weak-dc-key
# sets BUILD_ISO_WEAK_KEY to "yes".
BUILD_ISO_PREFILL: List[str] = []
BUILD_ISO_DEBUG           = ""
BUILD_ISO_WEAK_KEY        = ""
# Values for certbot from --acme-server, --acme-eab-kid and
# --acme-eab-hmac-key; all three empty leaves certbot unused.
BUILD_ISO_ACME_SERVER       = ""
BUILD_ISO_ACME_EAB_KID      = ""
BUILD_ISO_ACME_EAB_HMAC_KEY = ""
BUILD_ISO_HMAC_GIVEN        = ""
# The date of the build and the command line as typed, in base64 on one
# line; the host keeps it as /root/feide-build-options.txt.
BUILD_ISO_OPTIONS         = ""
# The file of --ignore-account-file in base64, on one line; empty leaves
# the host with the ignore rules built into the image.
BUILD_ISO_IGNORE_FILE     = ""
# The characters POSIX calls space.
BUILD_ISO_SPACE           = " \t\n\v\f\r"

# The options that take a value, and those among them whose option and
# value go to scripts/prefill_env.sh as they are.
BUILD_ISO_VALUE_OPTIONS   = ["--release", "--kickstart", "--cmdline", "--join-domain", "--join-user", "--join-password", "--hostname", "--ip", "--netmask", "--gateway", "--nameserver", "--ntp-server", "--repo", "--branch", "--sshkey", "--organization", "--org-name", "--ad-ou-dn", "--org-mail", "--account-pattern", "--affiliation", "--sikt-account", "--public-name", "--smtp-host", "--slapd-idle-timeout", "--slapd-write-timeout", "--connection-limit", "--two-factor", "--acme-server", "--acme-eab-kid", "--acme-eab-hmac-key", "--acme-eab-hmac-key-file", "--ignore-account-file", "--contact-email"]
BUILD_ISO_PREFILL_OPTIONS = ["--organization", "--org-name", "--ad-ou-dn", "--org-mail", "--account-pattern", "--affiliation", "--sikt-account", "--public-name", "--smtp-host", "--slapd-idle-timeout", "--slapd-write-timeout", "--connection-limit", "--two-factor"]

# The help screen, one entry per line. $0 stands for the name the script
# was started with and $BUILD_ISO_CMDLINE for the kernel arguments above.
BUILD_ISO_USAGE = [
    "usage: $0 --release <release> --kickstart <file> --ip <address/prefix> --gateway <address> --nameserver <addresses> --sshkey <file> [more options]",
    "",
    "ISO options:",
    "  --release <release>              AlmaLinux release to build from. Picks latest, base is 9.8. Required",
    "  --kickstart <file>               Kickstart template to put in the ISO. Required",
    "  --cmdline <arguments>            Pass any extra kernel arguments you need. Added after \"$BUILD_ISO_CMDLINE\"",
    "  --help                           Print this help and exit",
    "",
    "Host options:",
    "  --hostname <name>                Fully qualified domain name of host. Defaults to feide.<domain>",
    "  --ip <address>                   IPv4 address of the host. Can carry the prefix, e.g. 192.0.2.10/23. Required",
    "  --netmask <mask>                 IPv4 netmask. Required if segment is not set in --ip option",
    "  --gateway <address>              IPv4 gateway. Required",
    "  --nameserver <addresses>         Comma-separated list of DNS servers. Accepts only IPv4 entries, for now. Required",
    "  --ntp-server <host>              NTP servers, as host names or IPv4 addresses. Comma-separated list, can be mixed. If not set, the public NTP pool is used",
    "  --sshkey <file>                  Public key file used with the 'alma' maintenance account. Required. Can be passed more than once, e.g. --sshkey key1.pub --sshkey key2.pub",
    "",
    "Active Directory options:",
    "  --join-domain <domain>           Set the AD domain. If not set, installer stops and asks for domain to join",
    "  --join-user <user>               Set the AD join user. If not set, installer stops and asks for the join user to use",
    "  --join-password <password>       Set the join password. Password is stored in plain text in ISO. If not set, installer stops and asks for the join user password",
    "  --add-rc4                        Allow use of RC4 keys with domain join user, if the account has no AES keys in AD",
    "  --allow-weak-dc-key              Allow use of a domain controller with a key under 2048 bits",
    "",
    "Organization options:",
    "  --organization <number>          Organization number. Must have nine digits, as issued by Brønnøysundregistrene",
    "  --org-name <name>                Legal name of the organization. Must match what was registered with Brønnøysundregistrene",
    "  --ad-ou-dn <dn>                  DN of the OU of the organization, in Active Directory. If not set, the host looks it up in AD at first boot",
    "  --org-mail <addresses>           Comma-separated list of emails Sikt can contact the organization about FEIDE. Defaults to feide@<domain>. Example: feide@example.no,it@example.no",
    "  --contact-email <contact>        Person who registers the organization with FEIDE, as \"Full Name <address@org>\". Can be passed more than once, e.g. --contact-email \"Kari Nordmann <kari@example.no>\" --contact-email \"Thor Nordmann <thor@example.no>\"",
    "  --account-pattern <list>         Comma-separated list of accounts which feide-in-a-box will allow FEIDE to look up. Used to block accounts which should not be presented to FEIDE, such as meeting rooms and printers stored in AD. Accounts can be regular expressions, e.g. 'ab[0-9]{4},13jane'. Defaults to '.*'",
    "  --ignore-account-file <file>     File of rules for accounts to hide from FEIDE, even if --account-pattern allows for it. See docs for details",
    "  --affiliation <list>             Roles of each person at organization, as dictated by the norEdu schema attribute 'eduPersonAffiliation'. Values are space separated. Required by FEIDE but AD does not store it. Set once for all employees. Read more in docs/reference.md",
    "",
    "FEIDE options:",
    "  --sikt-account <account>         The account Sikt uses to scan for FEIDE changes. Defaults to 'feide'",
    "  --public-name <name>             Fully qualified domain name of the proxy, registered with FEIDE. Defaults to the value of --hostname. Used when internal DNS entry value differs from the external DNS one",
    "  --two-factor <on|off>            Enable or disable two factor authentication with FEIDE. Defaults to 'on'",
    "",
    "Certificate automation options:",
    "   Option --acme-server requires --acme-eab-kid and either --acme-eab-hmac-key or --acme-eab-hmac-key-file. If not all three options are set, the host creates a self-signed test certificate",
    "",
    "  --acme-server <url>              HTTPS URL of the ACME service of your certificate authority",
    "  --acme-eab-kid <id>              External Account Binding key ID, given to you by your certificate authority",
    "  --acme-eab-hmac-key <key>        External Account Binding HMAC key, given to you by your certificate authority. Saved as plain text in the ISO",
    "  --acme-eab-hmac-key-file <file>  File holding the External Account Binding HMAC key. Use it in place of --acme-eab-hmac-key, to keep the key off the command line",
    "",
    "Limit options:",
    "  --slapd-idle-timeout <seconds>   Seconds to configure slapd to close an idle connection. Defaults to 30, 0 to disable",
    "  --slapd-write-timeout <seconds>  Seconds to configure slapd to close a client connection with no ACK answer. Defaults to 30, 0 to disable",
    "  --connection-limit <number>      Limit the number of connections per second to reach LDAPS. Excess connections are dropped. Defaults to 100, no way to disable this",
    "",
    "Mail options:",
    "  --smtp-host <host[:port]>        Mail relay of the organization. Optional, if you do not plan to use warnings",
    "",
    "Code options:",
    "   WARNING: if any of these options are set, then debug will turn on",
    "",
    "  --repo <url>                     HTTPS URL of the repository cloned into /opt/feide, other than the default",
    "  --branch <name>                  Branch of repo to use, when experimenting with new features",
    "",
    "Testing options:",
    "  --debug                          For test hosts only. The proxy answers requests from any address, not only from Sikt. Furthermore, the host starts with a throwaway certificate in place of the AD CA. DO NOT ENABLE IN PRODUCTION",
    "",
    "Example:",
    "\t$0 --release 9.8 --kickstart config/feide.ks.template --hostname feide.example.no --ip 192.0.2.10 --netmask 255.255.255.0 --gateway 192.0.2.1 --nameserver 192.0.2.53 --sshkey ~/.ssh/id_ed25519.pub",
    "",
]

# Every command the script runs on the build host, as ( path, package ).
BUILD_ISO_TOOLS = [
    ("/usr/bin/chmod", "coreutils"),
    ("/usr/bin/chown", "coreutils"),
    ("/usr/bin/cp", "coreutils"),
    ("/usr/bin/install", "coreutils"),
    ("/usr/bin/mkdir", "coreutils"),
    ("/usr/bin/mv", "coreutils"),
    ("/usr/bin/rm", "coreutils"),
    ("/usr/sbin/chroot", "coreutils"),
    ("/usr/bin/cpio", "cpio"),
    ("/usr/bin/curl", "curl"),
    ("/usr/bin/dnf", "dnf"),
    ("/usr/bin/find", "findutils"),
    ("/usr/bin/gpg", "gnupg2"),
    ("/usr/bin/mcopy", "mtools"),
    ("/usr/bin/mkksiso", "lorax"),
    ("/usr/bin/mount", "util-linux"),
    ("/usr/bin/umount", "util-linux"),
    ("/usr/bin/rpm2cpio", "rpm"),
    ("/usr/bin/rpmkeys", "rpm"),
    ("/usr/bin/xorriso", "xorriso"),
    ("/usr/sbin/mksquashfs", "squashfs-tools"),
    ("/usr/sbin/unsquashfs", "squashfs-tools"),
]


########################################################################
# BuildIsoStop
########################################################################

class BuildIsoStop( Exception ):
    """
    Raised after a message that ends the build: the script exits with
    that code, after the work directory is removed.
    """

    def __init__( self, code: int = 1 ) -> None:
        Exception.__init__( self, code )
        self.code = code


########################################################################
# build_iso_usage
########################################################################

def build_iso_usage( ) -> None:
    for line in BUILD_ISO_USAGE:
        print( line.replace( "$0", sys.argv[0] ).replace( "$BUILD_ISO_CMDLINE", BUILD_ISO_CMDLINE ), file = sys.stderr )


########################################################################
# build_iso_log
########################################################################

def build_iso_log( text: str ) -> None:
    print( "%s: %s" % ( sys.argv[0], text ), file = sys.stderr )
    sys.stderr.flush( )


########################################################################
# build_iso_run
########################################################################

def build_iso_run( argv: List[str], quiet: bool = False, cwd: Optional[str] = None ) -> None:
    """
    Takes a command; runs it and stops the build when it fails. quiet
    sends its standard output nowhere.
    """
    sys.stdout.flush( )
    sys.stderr.flush( )
    try:
        result = subprocess.run( argv, stdout = subprocess.DEVNULL if quiet else None, cwd = cwd )
    except OSError as error:
        build_iso_log( "could not run %s: %s" % ( argv[0], error ) )
        raise BuildIsoStop( 1 )
    if result.returncode != 0:
        raise BuildIsoStop( result.returncode if 0 < result.returncode < 256 else 1 )


########################################################################
# build_iso_output
########################################################################

def build_iso_output( argv: List[str] ) -> str:
    """
    Takes a command; returns its standard output and stops the build when
    the command fails.
    """
    sys.stderr.flush( )
    try:
        result = subprocess.run( argv, stdout = subprocess.PIPE )
    except OSError as error:
        build_iso_log( "could not run %s: %s" % ( argv[0], error ) )
        raise BuildIsoStop( 1 )
    if result.returncode != 0:
        raise BuildIsoStop( result.returncode if 0 < result.returncode < 256 else 1 )
    return result.stdout.decode( "utf-8", "replace" )


########################################################################
# build_iso_make_dir
########################################################################

def build_iso_make_dir( path: str, mode: int ) -> None:
    """
    Takes a directory and a mode; creates the directory when it is not
    there and gives it that mode, as install -d -m does.
    """
    os.makedirs( path, exist_ok = True )
    os.chmod( path, mode )


########################################################################
# build_iso_read_lines
########################################################################

def build_iso_read_lines( path: str ) -> List[str]:
    """
    Takes a file; returns its lines without the line breaks. A last line
    with no line break counts. Bytes that are not UTF-8 come back as they
    were when the lines are written with build_iso_write_lines.
    """
    with open( path, "rb" ) as handle:
        text = handle.read( ).decode( "utf-8", "surrogateescape" )
    lines = text.split( "\n" )
    if lines and lines[-1] == "":
        lines.pop( )
    return lines


########################################################################
# build_iso_write_lines
########################################################################

def build_iso_write_lines( path: str, lines: List[str], mode: int ) -> None:
    """
    Takes a file, lines and a mode; writes every line with a line break
    and gives the file that mode.
    """
    with open( path, "wb" ) as handle:
        handle.write( "".join( line + "\n" for line in lines ).encode( "utf-8", "surrogateescape" ) )
    os.chmod( path, mode )


########################################################################
# build_iso_cleanup
########################################################################

def build_iso_cleanup( ) -> None:
    """
    Takes nothing. Unmounts rootfs.img if it is mounted and removes the
    work directory.
    """
    global BUILD_ISO_MOUNTED
    if BUILD_ISO_MOUNTED:
        if subprocess.run( ["/usr/bin/umount", BUILD_ISO_MOUNTED] ).returncode != 0:
            build_iso_log( "could not unmount %s" % BUILD_ISO_MOUNTED )
        BUILD_ISO_MOUNTED = ""
    subprocess.run( ["/usr/bin/rm", "-rf", BUILD_ISO_STAGE] )


########################################################################
# build_iso_check_tools
########################################################################

def build_iso_check_tools( ) -> None:
    """
    Takes nothing. Stops when a command in BUILD_ISO_TOOLS is missing,
    after naming each one and printing the dnf line that installs them.
    """
    missing_tools: List[str] = []
    packages: List[str]      = []
    for path, package in BUILD_ISO_TOOLS:
        if not os.access( path, os.X_OK ):
            missing_tools.append( path )
            if package not in packages:
                packages.append( package )
    if not missing_tools:
        return
    build_iso_log( "missing: %s" % " ".join( missing_tools ) )
    build_iso_log( "install them with: sudo dnf install %s" % " ".join( packages ) )
    raise BuildIsoStop( 1 )


########################################################################
# build_iso_require_root
########################################################################

def build_iso_require_root( ) -> None:
    if os.geteuid( ) != 0:
        build_iso_log( "needs root privileges to run." )
        raise BuildIsoStop( 1 )
    machine = os.uname( ).machine
    if machine != "x86_64":
        build_iso_log( "the host must be x86_64, this one is %s" % machine )
        raise BuildIsoStop( 1 )


########################################################################
# build_iso_check_release
########################################################################

def build_iso_check_release( release: str ) -> None:
    """
    Takes a release such as 9.8. Stops unless it is 9 followed by a point
    release. Own rule: the form also asks for 9.8 or later.
    """
    if not re.fullmatch( r"9\.[0-9]+", release ):
        build_iso_log( "release must look like 9.8, got '%s'" % release )
        raise BuildIsoStop( 1 )


########################################################################
# build_iso_check_kickstart
########################################################################

def build_iso_check_kickstart( kickstart: str ) -> None:
    """
    Takes the kickstart path. Stops when it is missing or has no %addon
    section for the AD join: without the section the addon stays off and
    the host is installed without joining the domain.
    """
    if not os.path.isfile( kickstart ) or not os.access( kickstart, os.R_OK ):
        build_iso_log( "cannot read kickstart %s" % kickstart )
        raise BuildIsoStop( 1 )
    for line in build_iso_read_lines( kickstart ):
        if line == "%addon " + BUILD_ISO_ADDON or line.startswith( "%addon " + BUILD_ISO_ADDON + " " ):
            return
    build_iso_log( "%s has no '%%addon %s' section" % ( kickstart, BUILD_ISO_ADDON ) )
    raise BuildIsoStop( 1 )


########################################################################
# build_iso_fetch_iso
########################################################################

def build_iso_fetch_iso( release: str ) -> None:
    """
    Takes the release. Downloads the key, CHECKSUM and the boot ISO into
    the work directory and checks all three; stops on any mismatch.
    """
    iso   = "AlmaLinux-%s-x86_64-boot.iso" % release
    url   = "%s/%s/isos/x86_64" % ( BUILD_ISO_MIRROR, release )
    gnupg = os.path.join( BUILD_ISO_STAGE, "gnupg" )
    key   = os.path.join( BUILD_ISO_STAGE, "key" )
    build_iso_run( ["/usr/bin/curl", "-fsSL", "-o", key, BUILD_ISO_KEY_URL] )
    build_iso_run( ["/usr/bin/gpg", "--homedir", gnupg, "--batch", "--quiet", "--import", key] )
    fingerprint = ""
    for line in build_iso_output( ["/usr/bin/gpg", "--homedir", gnupg, "--batch", "--with-colons", "--fingerprint"] ).split( "\n" ):
        fields = line.split( ":" )
        if fields[0] == "fpr" and len( fields ) >= 10:
            fingerprint = fields[9]
            break
    if fingerprint != BUILD_ISO_KEY_FINGERPRINT:
        build_iso_log( "the AlmaLinux key has fingerprint '%s', expected %s" % ( fingerprint, BUILD_ISO_KEY_FINGERPRINT ) )
        raise BuildIsoStop( 1 )
    checksum = os.path.join( BUILD_ISO_STAGE, "CHECKSUM" )
    signed   = os.path.join( BUILD_ISO_STAGE, "CHECKSUM.signed" )
    build_iso_run( ["/usr/bin/curl", "-fsSL", "-o", checksum, url + "/CHECKSUM"] )
    # --decrypt checks the signature and writes only the signed text, so
    # nothing outside the signature is ever trusted.
    if subprocess.run( ["/usr/bin/gpg", "--homedir", gnupg, "--batch", "--quiet", "--output", signed, "--decrypt", checksum] ).returncode != 0:
        build_iso_log( "the signature of %s/CHECKSUM does not verify" % url )
        raise BuildIsoStop( 1 )
    expected = ""
    for line in build_iso_read_lines( signed ):
        fields = line.split( )
        if len( fields ) >= 4 and fields[0] == "SHA256" and fields[1] == "(%s)" % iso:
            expected = fields[3]
            break
    if not expected:
        build_iso_log( "%s is not listed in the signed CHECKSUM" % iso )
        raise BuildIsoStop( 1 )
    build_iso_log( "downloading %s/%s" % ( url, iso ) )
    build_iso_run( ["/usr/bin/curl", "-fL", "--progress-bar", "-o", os.path.join( BUILD_ISO_STAGE, iso ), url + "/" + iso] )
    digest = hashlib.sha256( )
    with open( os.path.join( BUILD_ISO_STAGE, iso ), "rb" ) as handle:
        for block in iter( lambda: handle.read( 1048576 ), b"" ):
            digest.update( block )
    actual = digest.hexdigest( )
    if actual != expected:
        build_iso_log( "SHA256 of %s is %s, CHECKSUM says %s" % ( iso, actual, expected ) )
        raise BuildIsoStop( 1 )
    build_iso_log( "%s matches the signed CHECKSUM" % iso )


########################################################################
# build_iso_expand
########################################################################

def build_iso_expand( base: str, pattern: str ) -> List[str]:
    """
    Takes a directory and a path that may end in a glob. Returns every
    match under the directory, without the directory in front; the list is
    empty when nothing matches.
    """
    matches = []
    for match in sorted( glob.glob( glob.escape( base ) + pattern ) ):
        if os.path.lexists( match ):
            matches.append( match[len( base ):] )
    return matches


########################################################################
# build_iso_fetch_packages
########################################################################

def build_iso_fetch_packages( release: str ) -> None:
    """
    Takes the release. Downloads the packages in BUILD_ISO_PACKAGES from
    BaseOS and AppStream of that release, checks their signatures and
    extracts them into the work directory.
    """
    rpms    = os.path.join( BUILD_ISO_STAGE, "rpms" )
    rpmdb   = os.path.join( BUILD_ISO_STAGE, "rpmdb" )
    extract = os.path.join( BUILD_ISO_STAGE, "extract" )
    for directory in (rpms, rpmdb, extract):
        os.makedirs( directory, exist_ok = True )
    build_iso_run( ["/usr/bin/dnf", "download", "--repofrompath=almabase,%s/%s/BaseOS/x86_64/os/" % ( BUILD_ISO_MIRROR, release ), "--repofrompath=almaapp,%s/%s/AppStream/x86_64/os/" % ( BUILD_ISO_MIRROR, release ), "--repo=almabase", "--repo=almaapp", "--destdir=" + rpms] + BUILD_ISO_PACKAGES )
    build_iso_run( ["/usr/bin/rpmkeys", "--dbpath=" + rpmdb, "--import", os.path.join( BUILD_ISO_STAGE, "key" )] )
    for rpm in sorted( glob.glob( os.path.join( glob.escape( rpms ), "*.rpm" ) ) ) or [os.path.join( rpms, "*.rpm" )]:
        # rpmkeys ends with 0 for a package that carries no signature at
        # all ("digests OK"), so the word "signatures" must be in its
        # verdict: "digests signatures OK".
        checked = subprocess.run( ["/usr/bin/rpmkeys", "--dbpath=" + rpmdb, "--checksig", rpm], stdout = subprocess.PIPE ).stdout.decode( "utf-8", "replace" ).rstrip( "\n" )
        print( checked )
        sys.stdout.flush( )
        if not re.search( r"\ssignatures OK$", checked ):
            build_iso_log( "signature check failed for %s" % rpm )
            raise BuildIsoStop( 1 )
        # rpm2cpio <rpm> | cpio -idm --quiet, inside the extract directory.
        unpack = subprocess.Popen( ["/usr/bin/rpm2cpio", rpm], stdout = subprocess.PIPE, cwd = extract )
        cpio   = subprocess.run( ["/usr/bin/cpio", "-idm", "--quiet"], stdin = unpack.stdout, cwd = extract )
        unpack.stdout.close( )
        if unpack.wait( ) != 0 or cpio.returncode != 0:
            raise BuildIsoStop( 1 )
    for pattern in BUILD_ISO_FILES:
        if not build_iso_expand( extract, pattern ):
            build_iso_log( "no downloaded package holds %s" % pattern )
            raise BuildIsoStop( 1 )


########################################################################
# build_iso_lay_out
########################################################################

def build_iso_lay_out( root: str ) -> None:
    """
    Takes the root of the unpacked installer. Copies in the addon, its
    D-Bus files and the files in BUILD_ISO_FILES, sets the RC4 crypto policy
    when BUILD_ISO_ADD_RC4 is set, then checks that every program in
    BUILD_ISO_PROGRAMS finds the libraries it links against inside the
    installer.
    """
    addons  = root + "/usr/share/anaconda/addons"
    addon   = addons + "/" + BUILD_ISO_ADDON
    extract = os.path.join( BUILD_ISO_STAGE, "extract" )
    build_iso_run( ["/usr/bin/install", "-d", "-m", "0755", addons, root + "/usr/share/anaconda/dbus/services", root + "/usr/share/anaconda/dbus/confs"] )
    build_iso_run( ["/usr/bin/rm", "-rf", addon] )
    build_iso_run( ["/usr/bin/cp", "-r", os.path.join( BUILD_ISO_DIR, BUILD_ISO_ADDON ), addons + "/"] )
    build_iso_run( ["/usr/bin/find", addon, "-name", "__pycache__", "-prune", "-exec", "/usr/bin/rm", "-rf", "{}", "+"] )
    build_iso_run( ["/usr/bin/chown", "-R", "0:0", addon] )
    build_iso_run( ["/usr/bin/chmod", "-R", "u=rwX,go=rX", addon] )
    build_iso_run( ["/usr/bin/install", "-m", "0644", "-o", "0", "-g", "0", os.path.join( BUILD_ISO_DIR, "data", BUILD_ISO_DBUS_NAME + ".service" ), root + "/usr/share/anaconda/dbus/services/"] )
    build_iso_run( ["/usr/bin/install", "-m", "0644", "-o", "0", "-g", "0", os.path.join( BUILD_ISO_DIR, "data", BUILD_ISO_DBUS_NAME + ".conf" ), root + "/usr/share/anaconda/dbus/confs/"] )
    for pattern in BUILD_ISO_FILES:
        for path in build_iso_expand( extract, pattern ):
            if os.path.lexists( root + path ):
                build_iso_log( "the installer already has %s; keeping it" % path )
                continue
            build_iso_run( ["/usr/bin/mkdir", "-p", root + os.path.dirname( path )] )
            build_iso_run( ["/usr/bin/cp", "-a", extract + path, root + path] )
            build_iso_run( ["/usr/bin/chown", "-h", "-R", "0:0", root + path] )
    if BUILD_ISO_ADD_RC4:
        if subprocess.run( ["/usr/sbin/chroot", root, "/usr/bin/update-crypto-policies", "--set", BUILD_ISO_RC4_POLICY], stdout = subprocess.DEVNULL ).returncode != 0:
            build_iso_log( "could not set the crypto policy %s in the installer" % BUILD_ISO_RC4_POLICY )
            raise BuildIsoStop( 1 )
        shown = subprocess.run( ["/usr/sbin/chroot", root, "/usr/bin/update-crypto-policies", "--show"], stdout = subprocess.PIPE ).stdout.decode( "utf-8", "replace" )
        if shown.rstrip( "\n" ) != BUILD_ISO_RC4_POLICY:
            build_iso_log( "the installer did not take the crypto policy %s" % BUILD_ISO_RC4_POLICY )
            raise BuildIsoStop( 1 )
        build_iso_log( "installer crypto policy set to %s (--add-rc4)" % BUILD_ISO_RC4_POLICY )
    if not os.access( root + "/usr/bin/ldd", os.X_OK ):
        build_iso_log( "the installer has no ldd; the libraries of %s are not checked" % " ".join( BUILD_ISO_PROGRAMS ) )
        return
    for program in BUILD_ISO_PROGRAMS:
        result = subprocess.run( ["/usr/sbin/chroot", root, "/usr/bin/ldd", program], stdout = subprocess.PIPE )
        if result.returncode != 0:
            build_iso_log( "ldd could not read %s inside the installer" % program )
            raise BuildIsoStop( 1 )
        missing = [line for line in result.stdout.decode( "utf-8", "replace" ).split( "\n" ) if "not found" in line]
        if missing:
            build_iso_log( "%s needs libraries the installer lacks:" % program )
            print( "\n".join( missing ), file = sys.stderr )
            raise BuildIsoStop( 1 )


########################################################################
# build_iso_rebuild_install_img
########################################################################

def build_iso_rebuild_install_img( release: str ) -> None:
    """
    Takes the release. Takes install.img out of the ISO, lays the files out
    in it, packs it again and writes an ISO with the new install.img.
    """
    global BUILD_ISO_MOUNTED
    iso     = os.path.join( BUILD_ISO_STAGE, "AlmaLinux-%s-x86_64-boot.iso" % release )
    image   = os.path.join( BUILD_ISO_STAGE, "install.img" )
    squash  = os.path.join( BUILD_ISO_STAGE, "squash" )
    rootfs  = os.path.join( BUILD_ISO_STAGE, "rootfs" )
    packed  = os.path.join( BUILD_ISO_STAGE, "install.new.img" )
    build_iso_run( ["/usr/bin/xorriso", "-report_about", "SORRY", "-osirrox", "on", "-indev", iso, "-extract", "/images/install.img", image] )
    build_iso_run( ["/usr/bin/chmod", "u+w", image] )
    info        = build_iso_output( ["/usr/sbin/unsquashfs", "-s", image] )
    compression = ""
    block       = ""
    for line in info.split( "\n" ):
        fields = line.split( )
        if not compression and len( fields ) >= 2 and fields[0] == "Compression":
            compression = fields[1]
        if not block and len( fields ) >= 3 and fields[0] == "Block" and fields[1] == "size":
            block = fields[2]
    # The AlmaLinux image uses xz with the x86 filter; keep the filter so
    # the new image compresses the same way.
    image_filter: List[str] = []
    if compression == "xz" and "Filters selected: x86" in info:
        image_filter = ["-Xbcj", "x86"]
    if not compression or not block:
        build_iso_log( "cannot read the compression or block size of install.img" )
        raise BuildIsoStop( 1 )
    build_iso_run( ["/usr/sbin/unsquashfs", "-quiet", "-no-progress", "-d", squash, image] )
    if os.path.isfile( squash + "/LiveOS/rootfs.img" ):
        build_iso_log( "install.img holds LiveOS/rootfs.img (ext4)" )
        build_iso_run( ["/usr/bin/mkdir", "-p", rootfs] )
        build_iso_run( ["/usr/bin/mount", "-o", "loop", squash + "/LiveOS/rootfs.img", rootfs] )
        BUILD_ISO_MOUNTED = rootfs
        build_iso_lay_out( rootfs )
        build_iso_run( ["/usr/bin/umount", rootfs] )
        BUILD_ISO_MOUNTED = ""
    elif os.path.isdir( squash + "/usr/share/anaconda" ):
        build_iso_log( "install.img holds the installer root directly" )
        build_iso_lay_out( squash )
    else:
        build_iso_log( "install.img holds neither LiveOS/rootfs.img nor usr/share/anaconda" )
        raise BuildIsoStop( 1 )
    build_iso_run( ["/usr/sbin/mksquashfs", squash, packed, "-comp", compression] + image_filter + ["-b", block, "-noappend", "-quiet", "-no-progress"] )
    build_iso_run( ["/usr/bin/xorriso", "-report_about", "SORRY", "-indev", iso, "-outdev", os.path.join( BUILD_ISO_STAGE, "stage.iso" ), "-boot_image", "any", "replay", "-map", packed, "/images/install.img"] )


########################################################################
# build_iso_edit_lines
########################################################################

def build_iso_edit_lines( path: str ) -> List[str]:
    """
    Takes a boot menu file; returns its text cut into lines, each with
    its line break still on it, so the file is written back as it was
    apart from the lines that change.
    """
    with open( path, "rb" ) as handle:
        parts = handle.read( ).decode( "utf-8", "surrogateescape" ).split( "\n" )
    return [part + "\n" for part in parts[:-1]] + ( [parts[-1]] if parts[-1] else [] )


########################################################################
# build_iso_boot_menu
########################################################################

def build_iso_boot_menu( ) -> None:
    """
    Takes nothing. Makes the first boot menu entry the default with a 5 s
    timeout in stage.iso: in EFI/BOOT/grub.cfg (UEFI), isolinux/isolinux.cfg
    (BIOS) and the copy of grub.cfg inside images/efiboot.img, which UEFI
    boot from CD reads.
    """
    menu     = os.path.join( BUILD_ISO_STAGE, "menu" )
    stage    = os.path.join( BUILD_ISO_STAGE, "stage.iso" )
    grub     = os.path.join( menu, "grub.cfg" )
    isolinux = os.path.join( menu, "isolinux.cfg" )
    efiboot  = os.path.join( menu, "efiboot.img" )
    build_iso_make_dir( menu, 0o700 )
    build_iso_run( ["/usr/bin/xorriso", "-report_about", "SORRY", "-osirrox", "on", "-indev", stage, "-extract", "/EFI/BOOT/grub.cfg", grub, "-extract", "/isolinux/isolinux.cfg", isolinux, "-extract", "/images/efiboot.img", efiboot] )
    build_iso_run( ["/usr/bin/chmod", "u+w", grub, isolinux, efiboot] )

    def end_of( line: str ) -> str:
        return "\n" if line.endswith( "\n" ) else ""

    grub_lines = []
    for line in build_iso_edit_lines( grub ):
        if line.startswith( "set default=" ):
            line = 'set default="0"' + end_of( line )
        elif line.startswith( "set timeout=" ):
            line = "set timeout=5" + end_of( line )
        grub_lines.append( line )
    with open( grub, "wb" ) as handle:
        handle.write( "".join( grub_lines ).encode( "utf-8", "surrogateescape" ) )
    # isolinux counts the timeout in tenths of a second.
    isolinux_lines = []
    marked         = False
    for line in build_iso_edit_lines( isolinux ):
        if line.startswith( "timeout " ):
            line = "timeout 50" + end_of( line )
        if re.fullmatch( r"[ \t\v\f\r]*menu default[ \t\v\f\r]*\n?", line ):
            continue
        isolinux_lines.append( line )
        if not marked and line.rstrip( "\n" ) == "label linux":
            if not line.endswith( "\n" ):
                isolinux_lines[-1] = line + "\n"
            isolinux_lines.append( "  menu default\n" )
            marked = True
    with open( isolinux, "wb" ) as handle:
        handle.write( "".join( isolinux_lines ).encode( "utf-8", "surrogateescape" ) )
    if not any( line.startswith( 'set default="0"' ) for line in grub_lines ) or not any( line.startswith( "set timeout=5" ) for line in grub_lines ):
        build_iso_log( "could not set the default entry and timeout in grub.cfg" )
        raise BuildIsoStop( 1 )
    if not any( line.startswith( "timeout 50" ) for line in isolinux_lines ) or sum( 1 for line in isolinux_lines if "menu default" in line ) != 1:
        build_iso_log( "could not set the default entry and timeout in isolinux.cfg" )
        raise BuildIsoStop( 1 )
    build_iso_run( ["/usr/bin/mcopy", "-o", "-i", efiboot, grub, "::/EFI/BOOT/grub.cfg"] )
    build_iso_run( ["/usr/bin/xorriso", "-report_about", "SORRY", "-indev", stage, "-outdev", os.path.join( BUILD_ISO_STAGE, "stage.menu.iso" ), "-boot_image", "any", "replay", "-map", grub, "/EFI/BOOT/grub.cfg", "-map", isolinux, "/isolinux/isolinux.cfg", "-map", efiboot, "/images/efiboot.img"] )
    build_iso_run( ["/usr/bin/mv", os.path.join( BUILD_ISO_STAGE, "stage.menu.iso" ), stage] )


########################################################################
# build_iso_quote
########################################################################

def build_iso_quote( value: str ) -> str:
    """
    Takes a value. Returns it in single quotes for a kickstart line, which
    pykickstart splits like a shell does.
    """
    return "'" + value.replace( "'", "'\\''" ) + "'"


########################################################################
# build_iso_check_ipv4
########################################################################

def build_iso_check_ipv4( name: str, value: str ) -> None:
    """
    Takes a name for the message and a value. Stops unless the value is
    four numbers from 0 to 255 with dots between them. Own rule: it lets
    010.1.1.1 through and checks a netmask as an address only, where the
    form does neither.
    """
    match = re.fullmatch( r"([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})", value )
    if match is None or any( int( octet ) > 255 for octet in match.groups( ) ):
        build_iso_log( "%s must be an IPv4 address, got '%s'" % ( name, value ) )
        raise BuildIsoStop( 1 )


########################################################################
# build_iso_check_smtp_host
########################################################################

def build_iso_check_smtp_host( value: str ) -> None:
    """
    Takes the value of --smtp-host. Stops when it is not a host name or an
    IPv4 address in lower case, alone or followed by :port with a port
    from 1 to 65535.
    """
    if feide_checks.feide_checks_smtp_host( value ) is not None:
        build_iso_log( "--smtp-host must be host or host:port in lower case with a port from 1 to 65535, such as smtp.example.no:587, got '%s'" % value )
        raise BuildIsoStop( 1 )


########################################################################
# build_iso_check_account_pattern
########################################################################

def build_iso_check_account_pattern( pattern: str ) -> None:
    """
    Takes the value of --account-pattern. Stops when it holds a brace that
    is not a whole repeat count such as {4}, {2,}, {2,4} or {,4}. Own
    rule: the braces of the whole value are checked and nothing else,
    where the form also compiles every entry of the list.
    """
    fault = feide_checks.feide_checks_brace_fault( pattern )
    if fault is None:
        return
    if fault[0] == "open":
        build_iso_log( "--account-pattern has an unfinished { at position %d, got '%s'. Write {4}, {2,}, {2,4} or {,4}. Write \\{ for a literal brace" % ( fault[1], pattern ) )
    else:
        build_iso_log( "--account-pattern has a } at position %d with no opening {, got '%s'. Write \\} for a literal brace" % ( fault[1], pattern ) )
    raise BuildIsoStop( 1 )


########################################################################
# build_iso_is_template
########################################################################

def build_iso_is_template( kickstart: str ) -> bool:
    """
    Takes a kickstart. Returns True when it is a template: a line that is
    not a comment holds a value marked @NAME@.
    """
    try:
        lines = build_iso_read_lines( kickstart )
    except OSError:
        return False
    return any( re.search( r"@[A-Z]+@", line ) for line in lines if not line.lstrip( BUILD_ISO_SPACE ).startswith( "#" ) )


########################################################################
# build_iso_split
########################################################################

def build_iso_split( value: str ) -> List[str]:
    """
    Takes a comma separated list; returns its entries the way bash read
    does: an empty value gives no entry and one comma at the end adds none.
    """
    entries = value.split( "," )
    if entries[-1] == "":
        entries.pop( )
    return entries


########################################################################
# build_iso_fill_kickstart
########################################################################

def build_iso_fill_kickstart( kickstart: str, release: str, hostname: str, ip: str, netmask: str, gateway: str, nameservers: str, ntpservers: str, repo: str, keyfiles: List[str] ) -> str:
    """
    Takes the kickstart, the release, host name, IP, netmask, gateway, DNS
    servers, the NTP servers separated by commas (may be empty), the
    repository URL (may be empty, then BUILD_ISO_REPO_DEFAULT) and the
    public key files. Reads BUILD_ISO_PREFILL and BUILD_ISO_DEBUG for the
    @PREFILL@ and @DEBUG@ values, and BUILD_ISO_ACME_SERVER,
    BUILD_ISO_ACME_EAB_KID and BUILD_ISO_ACME_EAB_HMAC_KEY for @ACMESERVER@,
    @ACMEEABKID@ and @ACMEEABHMACKEY@. Returns the path of the kickstart to
    use: the original when it is not a template, otherwise a filled-in
    copy in the work directory named after the host. Comment lines are
    copied as they are. Stops when a value is missing or malformed, or
    when a value marked @NAME@ is left over.
    """
    if not build_iso_is_template( kickstart ):
        if hostname + ip + netmask + gateway + nameservers + ntpservers + repo + BUILD_ISO_BRANCH + BUILD_ISO_DEBUG + BUILD_ISO_WEAK_KEY + BUILD_ISO_ACME_SERVER + BUILD_ISO_ACME_EAB_KID + BUILD_ISO_ACME_EAB_HMAC_KEY + BUILD_ISO_IGNORE_FILE or keyfiles or BUILD_ISO_PREFILL:
            build_iso_log( "%s is not a template; --hostname, --ip, --netmask, --gateway, --nameserver, --ntp-server, --repo, --branch, --sshkey, --organization, --org-name, --ad-ou-dn, --org-mail, --account-pattern, --ignore-account-file, --affiliation, --sikt-account, --public-name, --smtp-host, --slapd-idle-timeout, --slapd-write-timeout, --connection-limit, --two-factor, --acme-server, --acme-eab-kid, --acme-eab-hmac-key, --acme-eab-hmac-key-file, --allow-weak-dc-key and --debug are for templates only" % kickstart )
            raise BuildIsoStop( 1 )
        return kickstart
    missing = []
    if not hostname:
        missing.append( "--hostname" )
    if not ip:
        missing.append( "--ip" )
    if not netmask:
        missing.append( "--netmask" )
    if not gateway:
        missing.append( "--gateway" )
    if not nameservers:
        missing.append( "--nameserver" )
    if not keyfiles:
        missing.append( "--sshkey" )
    if missing:
        build_iso_log( "%s is a template and needs: %s" % ( kickstart, " ".join( missing ) ) )
        raise BuildIsoStop( 1 )
    if feide_checks.feide_checks_hostname( hostname ) is not None:
        build_iso_log( "--hostname must be a full host name in lower case, such as feide.example.no, got '%s'" % hostname )
        raise BuildIsoStop( 1 )
    build_iso_check_ipv4( "--ip", ip )
    build_iso_check_ipv4( "--netmask", netmask )
    build_iso_check_ipv4( "--gateway", gateway )
    for index in range( 0, len( BUILD_ISO_PREFILL ), 2 ):
        option = BUILD_ISO_PREFILL[index]
        value  = BUILD_ISO_PREFILL[index + 1]
        if option == "--account-pattern":
            build_iso_check_account_pattern( value )
        if option == "--smtp-host":
            build_iso_check_smtp_host( value )
        # The account name ends up inside quotes in slapd.conf, so only
        # the characters an account name is made of are let through. The
        # same rule is in prefill_env.sh, orchestrator.sh and
        # feide_people.py.
        if option == "--sikt-account" and feide_checks.feide_checks_account( value ) is not None:
            build_iso_log( "--sikt-account must be an account name of letters, digits, dot, underscore and hyphen, got '%s'" % value )
            raise BuildIsoStop( 1 )
        if option == "--slapd-idle-timeout" and feide_checks.feide_checks_seconds( value ) is not None:
            build_iso_log( "--slapd-idle-timeout must be an integer of 0 or more seconds, got '%s'" % value )
            raise BuildIsoStop( 1 )
        if option == "--slapd-write-timeout" and feide_checks.feide_checks_seconds( value ) is not None:
            build_iso_log( "--slapd-write-timeout must be an integer of 0 or more seconds, got '%s'" % value )
            raise BuildIsoStop( 1 )
        if option == "--connection-limit" and feide_checks.feide_checks_connection_limit( value ) is not None:
            build_iso_log( "--connection-limit must be an integer of 1 or more, got '%s'" % value )
            raise BuildIsoStop( 1 )
        if option == "--two-factor":
            if feide_checks.feide_checks_on_off( value ) is not None:
                build_iso_log( "--two-factor must be on or off, got '%s'" % value )
                raise BuildIsoStop( 1 )
            if value == "off":
                build_iso_log( "WARNING: FEIDE second factor authentication disabled." )
    for server in build_iso_split( nameservers ):
        build_iso_check_ipv4( "--nameserver", server )
    ntps = build_iso_split( ntpservers )
    for ntp in ntps:
        if not ntp or ntp != ntp.strip( ) or feide_checks.feide_checks_hosts( ntp ) is not None:
            build_iso_log( "--ntp-server must be a host name in lower case or an IPv4 address, got '%s'" % ntp )
            raise BuildIsoStop( 1 )
    repo = repo or BUILD_ISO_REPO_DEFAULT
    if repo != repo.strip( ) or feide_checks.feide_checks_repo( repo ) is not None:
        build_iso_log( "--repo must be an https URL with no spaces or quotes, such as %s, got '%s'" % ( BUILD_ISO_REPO_DEFAULT, repo ) )
        raise BuildIsoStop( 1 )
    # @BRANCH@ becomes "--branch <name>" on the git clone line, or nothing.
    branch = ""
    if BUILD_ISO_BRANCH:
        if feide_checks.feide_checks_branch( BUILD_ISO_BRANCH ) is not None:
            build_iso_log( "--branch must be a branch name of letters, digits, dots, dashes, underscores and slashes, got '%s'" % BUILD_ISO_BRANCH )
            raise BuildIsoStop( 1 )
        branch = "--branch " + BUILD_ISO_BRANCH
    if BUILD_ISO_ACME_SERVER + BUILD_ISO_ACME_EAB_KID + BUILD_ISO_ACME_EAB_HMAC_KEY:
        if not BUILD_ISO_ACME_SERVER or not BUILD_ISO_ACME_EAB_KID or not BUILD_ISO_ACME_EAB_HMAC_KEY:
            build_iso_log( "--acme-server, --acme-eab-kid and --acme-eab-hmac-key (or --acme-eab-hmac-key-file) go together: give all three or none" )
            raise BuildIsoStop( 1 )
        if feide_checks.feide_checks_acme_url( BUILD_ISO_ACME_SERVER ) is not None:
            build_iso_log( "--acme-server must be an https URL, such as https://acme.example.com/directory, got '%s'" % BUILD_ISO_ACME_SERVER )
            raise BuildIsoStop( 1 )
        if feide_checks.feide_checks_eab( BUILD_ISO_ACME_EAB_KID ) is not None:
            build_iso_log( "--acme-eab-kid may hold letters, digits and + / _ = . - only" )
            raise BuildIsoStop( 1 )
        if feide_checks.feide_checks_eab( BUILD_ISO_ACME_EAB_HMAC_KEY ) is not None:
            build_iso_log( "--acme-eab-hmac-key may hold letters, digits and + / _ = . - only" )
            raise BuildIsoStop( 1 )
    # Own rule: every line of every key file is a key, where
    # the form reads the first line of one file.
    key_pattern = r'(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+=*( [^"]*)?'
    keys: List[str] = []
    for keyfile in keyfiles:
        if not os.path.isfile( keyfile ) or not os.access( keyfile, os.R_OK ):
            build_iso_log( "cannot read --sshkey %s" % keyfile )
            raise BuildIsoStop( 1 )
        for key in build_iso_read_lines( keyfile ):
            if not key or key.startswith( "#" ):
                continue
            if not re.fullmatch( key_pattern, key ):
                build_iso_log( "%s holds a line that is not an OpenSSH public key" % keyfile )
                raise BuildIsoStop( 1 )
            keys.append( key )
    if not keys:
        build_iso_log( "the --sshkey files hold no public key" )
        raise BuildIsoStop( 1 )
    # One shell word per value, single quoted: %post runs it with bash.
    prefill = ""
    for argument in BUILD_ISO_PREFILL:
        if "\n" in argument:
            build_iso_log( "a value for /etc/feide/env holds a line break" )
            raise BuildIsoStop( 1 )
        prefill += " " + build_iso_quote( argument )
    if BUILD_ISO_DEBUG:
        prefill += " --debug"
    if BUILD_ISO_WEAK_KEY:
        prefill += " --allow-weak-dc-key"
    if prefill.startswith( " " ):
        prefill = prefill[1:]
    debug  = BUILD_ISO_DEBUG or "no"
    build_iso_make_dir( os.path.join( BUILD_ISO_STAGE, "fill" ), 0o700 )
    filled = os.path.join( BUILD_ISO_STAGE, "fill", hostname + ".ks" )
    values = [
        ("@RELEASE@", release),
        ("@HOSTNAME@", hostname),
        ("@IP@", ip),
        ("@NETMASK@", netmask),
        ("@GATEWAY@", gateway),
        ("@NAMESERVERS@", nameservers),
        ("@REPO@", repo),
        ("@BRANCH@", branch),
        ("@DEBUG@", debug),
        ("@ACMESERVER@", BUILD_ISO_ACME_SERVER),
        ("@ACMEEABKID@", BUILD_ISO_ACME_EAB_KID),
        ("@ACMEEABHMACKEY@", BUILD_ISO_ACME_EAB_HMAC_KEY),
        ("@IGNOREFILE@", BUILD_ISO_IGNORE_FILE),
        ("@BUILDOPTIONS@", BUILD_ISO_OPTIONS),
        ("@PREFILL@", prefill),
    ]
    out: List[str] = []
    for ksline in build_iso_read_lines( kickstart ):
        if ksline.lstrip( BUILD_ISO_SPACE ).startswith( "#" ):
            out.append( ksline )
            continue
        for name, value in values:
            ksline = ksline.replace( name, value )
        if "@NTPSERVER@" in ksline:
            for ntp in ntps:
                out.append( ksline.replace( "@NTPSERVER@", ntp ) )
        elif "@SSHKEY@" in ksline:
            for key in keys:
                out.append( ksline.replace( "@SSHKEY@", '"' + key + '"' ) )
        else:
            out.append( ksline )
    build_iso_write_lines( filled, out, 0o600 )
    if build_iso_is_template( filled ):
        build_iso_log( "%s has values build_iso.py does not know:" % kickstart )
        unknown = set( )
        for line in out:
            if not line.lstrip( BUILD_ISO_SPACE ).startswith( "#" ):
                unknown.update( re.findall( r"@[A-Z]+@", line ) )
        print( "\n".join( sorted( unknown ) ), file = sys.stderr )
        raise BuildIsoStop( 1 )
    return filled


########################################################################
# build_iso_join_kickstart
########################################################################

def build_iso_join_kickstart( kickstart: str, domain: str, user: str, password: str, add_rc4: str ) -> str:
    """
    Takes the kickstart, the join domain, user and password (each may be
    empty) and "yes" or "" for --add-rc4. Returns the path of the kickstart
    to put on the ISO: the original when all four are empty, otherwise a
    copy in the work directory, with the same file name, whose
    %addon org_nvi_ad_join line carries them.
    """
    if not domain and not user and not password and not add_rc4:
        return kickstart
    line = "%addon " + BUILD_ISO_ADDON
    if domain:
        line += " --domain=" + build_iso_quote( domain )
    if user:
        line += " --user=" + build_iso_quote( user )
    if password:
        line += " --password=" + build_iso_quote( password )
    if add_rc4:
        line += " --add-rc4"
    build_iso_make_dir( os.path.join( BUILD_ISO_STAGE, "ks" ), 0o700 )
    copy = os.path.join( BUILD_ISO_STAGE, "ks", os.path.basename( kickstart ) )
    out  = []
    for ksline in build_iso_read_lines( kickstart ):
        if ksline == "%addon " + BUILD_ISO_ADDON or ksline.startswith( "%addon " + BUILD_ISO_ADDON + " " ):
            out.append( line )
        else:
            out.append( ksline )
    build_iso_write_lines( copy, out, 0o600 )
    return copy


########################################################################
# build_iso
########################################################################

def build_iso( release: str, kickstart: str, cmdline: str, join_domain: str, join_user: str, join_password: str, hostname: str, ip: str, netmask: str, gateway: str, nameservers: str, ntpservers: str, repo: str, keyfiles: List[str] ) -> None:
    """
    Takes the release, the kickstart, the extra boot arguments, the join
    domain, user and password, the host name, IP, netmask, gateway, DNS
    servers, NTP servers and repository URL, and the public key files.
    Builds the final ISO into BUILD_ISO_OUTDIR.
    """
    kickstart = os.path.realpath( kickstart )
    out       = os.path.join( BUILD_ISO_OUTDIR, "AlmaLinux-%s-feide-x86_64-boot.iso" % release )
    build_iso_check_release( release )
    build_iso_check_kickstart( kickstart )
    build_iso_cleanup( )
    try:
        build_iso_make_dir( BUILD_ISO_STAGE, 0o700 )
        build_iso_make_dir( os.path.join( BUILD_ISO_STAGE, "gnupg" ), 0o700 )
        # Filled in first, so a missing or bad value stops the build before
        # any download.
        filled_kickstart = build_iso_fill_kickstart( kickstart, release, hostname, ip, netmask, gateway, nameservers, ntpservers, repo, keyfiles )
        build_iso_fetch_iso( release )
        build_iso_fetch_packages( release )
        build_iso_rebuild_install_img( release )
        build_iso_boot_menu( )
        build_iso_make_dir( BUILD_ISO_OUTDIR, 0o755 )
        build_iso_run( ["/usr/bin/rm", "-f", out] )
        iso_kickstart = build_iso_join_kickstart( filled_kickstart, join_domain, join_user, join_password, BUILD_ISO_ADD_RC4 )
        if join_password:
            build_iso_log( "WARNING: the join password is in plain text in the ISO; anyone who has the ISO can read it" )
        if BUILD_ISO_ACME_EAB_HMAC_KEY:
            build_iso_log( "WARNING: the EAB HMAC key is in plain text in the ISO; anyone who has the ISO can read it" )
        if BUILD_ISO_ADD_RC4:
            build_iso_log( "WARNING: --add-rc4: the installer and the join use RC4, a weak Kerberos encryption type; give the join user AES keys in Active Directory and drop --add-rc4" )
        build_iso_run( ["/usr/bin/mkksiso", "--ks", iso_kickstart, "-c", BUILD_ISO_CMDLINE + ( " " + cmdline if cmdline else "" ), "-r", "rd.live.check", os.path.join( BUILD_ISO_STAGE, "stage.iso" ), out] )
        os.chmod( out, 0o600 )
        build_iso_log( "written: %s" % out )
    finally:
        build_iso_cleanup( )


########################################################################
# build_iso_hmac_once
########################################################################

def build_iso_hmac_once( way: str ) -> None:
    """
    Takes the way the HMAC key is given, key or file. Stops when the other
    way was used already: the two options exclude each other, since the
    last one would win without a word.
    """
    global BUILD_ISO_HMAC_GIVEN
    if BUILD_ISO_HMAC_GIVEN and BUILD_ISO_HMAC_GIVEN != way:
        build_iso_log( "--acme-eab-hmac-key and --acme-eab-hmac-key-file cannot be used together" )
        raise BuildIsoStop( 1 )
    BUILD_ISO_HMAC_GIVEN = way


########################################################################
# build_iso_read_hmac
########################################################################

def build_iso_read_hmac( path: str ) -> None:
    """
    Takes a file. Sets BUILD_ISO_ACME_EAB_HMAC_KEY to its first line; stops
    when the file cannot be read or the line is empty.
    """
    global BUILD_ISO_ACME_EAB_HMAC_KEY
    if not os.path.isfile( path ) or not os.access( path, os.R_OK ):
        build_iso_log( "cannot read --acme-eab-hmac-key-file %s" % path )
        raise BuildIsoStop( 1 )
    lines                       = build_iso_read_lines( path )
    BUILD_ISO_ACME_EAB_HMAC_KEY = lines[0] if lines else ""
    if not BUILD_ISO_ACME_EAB_HMAC_KEY:
        build_iso_log( "--acme-eab-hmac-key-file %s holds no key on its first line" % path )
        raise BuildIsoStop( 1 )


########################################################################
# build_iso_check_contact
########################################################################

def build_iso_check_contact( value: str ) -> None:
    """
    Takes a value of --contact-email. Stops when it is not a full name
    followed by one address in angle brackets. The value is not used yet.
    """
    if feide_checks.feide_checks_contact( value ) is not None:
        build_iso_log( "--contact-email must be \"Full Name <address@org>\", got '%s'" % value )
        raise BuildIsoStop( 1 )


########################################################################
# build_iso_read_ignore
########################################################################

def build_iso_read_ignore( path: str ) -> None:
    """
    Takes a file of ignore rules. Sets BUILD_ISO_IGNORE_FILE to its content
    in base64; stops when the file cannot be read, when a line is not
    blank, a comment or attribute:pattern, or when it holds no rule. The
    proxy would only refuse a bad line with an ALARM after the host is
    built.
    """
    global BUILD_ISO_IGNORE_FILE
    if not os.path.isfile( path ) or not os.access( path, os.R_OK ):
        build_iso_log( "cannot read --ignore-account-file %s" % path )
        raise BuildIsoStop( 1 )
    rules = 0
    for number, line in enumerate( build_iso_read_lines( path ), 1 ):
        if feide_checks.feide_checks_ignore_blank( line ):
            continue
        if feide_checks.feide_checks_ignore_rule( line ) is not None:
            build_iso_log( "--ignore-account-file %s line %d is not attribute:pattern" % ( path, number ) )
            raise BuildIsoStop( 1 )
        rules += 1
    if rules == 0:
        build_iso_log( "--ignore-account-file %s holds no rules" % path )
        raise BuildIsoStop( 1 )
    with open( path, "rb" ) as handle:
        BUILD_ISO_IGNORE_FILE = base64.b64encode( handle.read( ) ).decode( "ascii" )


########################################################################
# build_iso_shell_quote
########################################################################

def build_iso_shell_quote( argument: str ) -> str:
    """
    Takes one argument; returns it quoted for a shell the way bash prints
    it: in single quotes, or as $'...' when it holds a character that
    cannot be printed.
    """
    if argument.isprintable( ):
        return "'" + argument.replace( "'", "'\\''" ) + "'"
    names  = {"\a": "\\a", "\b": "\\b", "\x1b": "\\E", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v", "\\": "\\\\", "'": "\\'"}
    quoted = ""
    for character in argument:
        if character in names:
            quoted += names[character]
        elif character.isprintable( ):
            quoted += character
        else:
            quoted += "".join( "\\%03o" % byte for byte in character.encode( "utf-8", "surrogateescape" ) )
    return "$'" + quoted + "'"


########################################################################
# build_iso_record_options
########################################################################

def build_iso_record_options( arguments: List[str] ) -> None:
    """
    Takes the arguments of the script as typed. Sets BUILD_ISO_OPTIONS to
    the date and the command line, quoted so it can be pasted into a shell.
    The values of --join-password and --acme-eab-hmac-key are left out: the
    host keeps this as proof of how it was built, and the kickstart removes
    the files of anaconda for holding the same password.
    """
    global BUILD_ISO_OPTIONS
    record = sys.argv[0]
    hide   = False
    for argument in arguments:
        if hide:
            hide    = False
            record += " '<not recorded>'"
            continue
        if argument in ("--join-password", "--acme-eab-hmac-key"):
            hide = True
        elif argument.startswith( "--join-password=" ) or argument.startswith( "--acme-eab-hmac-key=" ):
            record += " " + argument.split( "=", 1 )[0] + "='<not recorded>'"
            continue
        if re.fullmatch( r"[A-Za-z0-9_./:=@,+-]+", argument ):
            record += " " + argument
        else:
            record += " " + build_iso_shell_quote( argument )
    text              = "Built %s\n%s\n" % ( time.strftime( "%Y-%m-%d %H:%M %Z" ), record )
    BUILD_ISO_OPTIONS = base64.b64encode( text.encode( "utf-8", "surrogateescape" ) ).decode( "ascii" )


########################################################################
# build_iso_lower
########################################################################

def build_iso_lower( value: str ) -> str:
    """
    Takes a value; returns it with the letters A to Z in lower case and
    every other character as it was.
    """
    return "".join( chr( ord( character ) + 32 ) if "A" <= character <= "Z" else character for character in value )


########################################################################
# MAIN
########################################################################

def build_iso_main( arguments: List[str] ) -> None:
    global BUILD_ISO_BRANCH, BUILD_ISO_DEBUG, BUILD_ISO_WEAK_KEY, BUILD_ISO_ADD_RC4, BUILD_ISO_ACME_SERVER, BUILD_ISO_ACME_EAB_KID, BUILD_ISO_ACME_EAB_HMAC_KEY
    build_iso_record_options( arguments )
    release               = ""
    kickstart             = ""
    cmdline               = ""
    join_domain           = ""
    join_user             = ""
    join_password         = ""
    hostname              = ""
    ip                    = ""
    netmask               = ""
    gateway               = ""
    nameservers           = ""
    ntpservers            = ""
    repo                  = ""
    keyfiles: List[str]   = []
    position              = 0
    while position < len( arguments ):
        argument = arguments[position]
        option   = argument.split( "=", 1 )[0]
        if argument in BUILD_ISO_VALUE_OPTIONS:
            # --option value
            if position + 1 >= len( arguments ):
                build_iso_log( "%s needs a value" % argument )
                build_iso_usage( )
                sys.exit( 2 )
            value     = arguments[position + 1]
            position += 2
        elif "=" in argument and option in BUILD_ISO_VALUE_OPTIONS:
            # --option=value
            value     = argument.split( "=", 1 )[1]
            position += 1
        elif argument == "--debug":
            BUILD_ISO_DEBUG = "yes"
            position       += 1
            continue
        elif argument == "--allow-weak-dc-key":
            BUILD_ISO_WEAK_KEY = "yes"
            position          += 1
            continue
        elif argument == "--add-rc4":
            BUILD_ISO_ADD_RC4 = "yes"
            position         += 1
            continue
        elif argument == "--help":
            build_iso_usage( )
            sys.exit( 0 )
        else:
            build_iso_log( "unknown option %s" % argument )
            build_iso_usage( )
            sys.exit( 2 )
        if option == "--release":
            release = value
        elif option == "--kickstart":
            kickstart = value
        elif option == "--cmdline":
            cmdline = value
        elif option == "--join-domain":
            join_domain = value
        elif option == "--join-user":
            join_user = value
        elif option == "--join-password":
            join_password = value
        elif option == "--hostname":
            hostname = value
        elif option == "--ip":
            ip = value
        elif option == "--netmask":
            netmask = value
        elif option == "--gateway":
            gateway = value
        elif option == "--nameserver":
            nameservers = value
        elif option == "--ntp-server":
            ntpservers = ntpservers + "," + value if ntpservers else value
        elif option == "--repo":
            repo = value
        elif option == "--branch":
            BUILD_ISO_BRANCH = value
        elif option == "--sshkey":
            keyfiles.append( value )
        elif option in BUILD_ISO_PREFILL_OPTIONS:
            BUILD_ISO_PREFILL.extend( [option, value] )
        elif option == "--acme-server":
            BUILD_ISO_ACME_SERVER = value
        elif option == "--acme-eab-kid":
            BUILD_ISO_ACME_EAB_KID = value
        elif option == "--acme-eab-hmac-key":
            build_iso_hmac_once( "key" )
            BUILD_ISO_ACME_EAB_HMAC_KEY = value
        elif option == "--acme-eab-hmac-key-file":
            build_iso_hmac_once( "file" )
            build_iso_read_hmac( value )
        elif option == "--ignore-account-file":
            build_iso_read_ignore( value )
        elif option == "--contact-email":
            build_iso_check_contact( value )
    if not release or not kickstart:
        build_iso_usage( )
        sys.exit( 2 )
    template = build_iso_is_template( kickstart )
    # The join domain is the AD domain, and DOMAIN of the env file with it.
    if join_domain and template:
        BUILD_ISO_PREFILL.extend( ["--domain", build_iso_lower( join_domain )] )
    # An --ip with a prefix, such as 192.0.2.10/23, gives the netmask.
    if "/" in ip:
        ip, prefix = ip.split( "/", 1 )
        if feide_checks.feide_checks_prefix( prefix ) is not None:
            build_iso_log( "--ip prefix must be an integer from 1 to 32, got '%s'" % prefix )
            raise BuildIsoStop( 1 )
        if netmask:
            build_iso_log( "warning: prefix is specified, ignoring netmask" )
        netmask = feide_checks.feide_checks_netmask_from_prefix( int( prefix ) )
    # The host name defaults to feide.<join domain>, and the public name of
    # the proxy defaults to the host name.
    if template:
        if not hostname and join_domain:
            hostname = "feide." + build_iso_lower( join_domain )
        if hostname and "--public-name" not in BUILD_ISO_PREFILL[0::2]:
            BUILD_ISO_PREFILL.extend( ["--public-name", hostname] )
    # Code from another repository or branch is code under test, so --repo
    # and --branch turn debug on.
    if not BUILD_ISO_DEBUG and repo + BUILD_ISO_BRANCH:
        build_iso_log( "WARNING: --repo or --branch is set, turning --debug on" )
        BUILD_ISO_DEBUG = "yes"
    if BUILD_ISO_DEBUG:
        build_iso_log( "WARNING: --debug: the host answers FEIDE requests from any address and trusts a throwaway AD CA; never use this ISO in production" )
        # nmap is for a test host only: with --debug it goes into the
        # installer, next to adcli and klist.
        BUILD_ISO_PACKAGES.extend( BUILD_ISO_DEBUG_PACKAGES )
        BUILD_ISO_FILES.extend( BUILD_ISO_DEBUG_FILES )
        BUILD_ISO_PROGRAMS.extend( BUILD_ISO_DEBUG_PROGRAMS )
    if BUILD_ISO_WEAK_KEY:
        build_iso_log( "WARNING: --allow-weak-dc-key: the proxy accepts a domain controller certificate with a key under 2048 bits; set AD_ALLOW_WEAK_KEY to false in /etc/feide/env when the domain controller has a new certificate" )
    build_iso_check_tools( )
    build_iso_require_root( )
    build_iso( release, kickstart, cmdline, join_domain, join_user, join_password, hostname, ip, netmask, gateway, nameservers, ntpservers, repo, keyfiles )


########################################################################
# build_iso_terminated
########################################################################

def build_iso_terminated( number: int, frame: object ) -> None:
    """
    Turns a termination signal into an ordinary exit, so the work
    directory is removed on the way out.
    """
    sys.exit( 128 + number )


# Run main only when executed, not when imported.
if __name__ == "__main__":
    signal.signal( signal.SIGTERM, build_iso_terminated )
    signal.signal( signal.SIGHUP, build_iso_terminated )
    try:
        build_iso_main( sys.argv[1:] )
    except BuildIsoStop as stop:
        sys.exit( stop.code )
    except KeyboardInterrupt:
        sys.exit( 130 )
