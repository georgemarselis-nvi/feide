#!/usr/bin/bash
# scripts/build_iso.sh
#
# Builds AlmaLinux-<release>-feide-x86_64-boot.iso: the AlmaLinux boot ISO
# of that release with the AD join addon, its D-Bus files, adcli and nmap
# laid out inside the installer image, and a kickstart on the ISO that the
# boot menu uses. Run it once for every new AlmaLinux release, and again when
# the addon or the kickstart changes.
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
#      bind to LDAP), krb5-workstation (klist), nmap and libpcap from
#      BaseOS and AppStream of the same release and checks their
#      signatures, so they fit the libraries of that installer; klist and
#      nmap are there to test from the installer shell (Ctrl+B 2): klist
#      reads a test keytab, nmap shows which ports of the domain
#      controllers answer
#   3. takes images/install.img out of the ISO and unpacks it; the root of
#      the installer is either directly in it or in LiveOS/rootfs.img
#   4. copies in the addon, its D-Bus files, adcli and nmap, and refuses to
#      go on when adcli or nmap needs a library the installer lacks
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
# Requires: curl, gnupg2, rpm (rpmkeys, rpm2cpio), cpio, dnf, xorriso,
# squashfs-tools, lorax (mkksiso), mtools, util-linux (mount). The script
# checks for them first and, when any is missing, prints the dnf line that
# installs them.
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
#                              /etc/feide/ignore, mounted over the rules of
#                              NVI in the image. Optional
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
#                              https://github.com/georgemarselis-nvi/feide.
#                              Optional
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
#                              waits for the real CA. Optional
#
#   The values of the Organization, FEIDE, Limit, Mail and Testing
#   options, of --allow-weak-dc-key and of --join-domain (as DOMAIN) are
#   written to /etc/feide/env by scripts/prefill_env.sh in %post. The
#   three --acme values go into /etc/feide/acme (root only): the
#   container reads /etc/feide/env and has no use for them
#
# A long option takes its value after a space or after "=".
#
# Usage:
#   sudo scripts/build_iso.sh --release 9.8 --kickstart config/feide.ks.template --hostname feide.example.no --ip 192.0.2.10 --netmask 255.255.255.0 --gateway 192.0.2.1 --nameserver 192.0.2.53 --sshkey ~/.ssh/id_ed25519.pub
#   sudo scripts/build_iso.sh --release 9.8 --kickstart config/feide.ks.template --hostname feide.example.no --ip 192.0.2.10 --netmask 255.255.255.0 --gateway 192.0.2.1 --nameserver 192.0.2.53,192.0.2.54 --sshkey ~/.ssh/id_ed25519.pub --sshkey /tmp/colleague.pub --join-domain example.no --join-user joinuser
#   sudo scripts/build_iso.sh --release 9.8 --kickstart config/feide.ks.template --hostname feide.example.no --ip 192.0.2.10 --netmask 255.255.255.0 --gateway 192.0.2.1 --nameserver 192.0.2.53 --sshkey ~/.ssh/id_ed25519.pub --join-domain example.no --organization 123456789 --org-name 'Example' --org-mail feide@example.no --account-pattern 'ab[0-9]{4}' --debug
#
# The ISO is written to /var/lib/libvirt/iso/AlmaLinux-<release>-feide-x86_64-boot.iso
# (BUILD_ISO_OUTDIR changes the directory). All work happens in
# anaconda/build, which is removed when the script ends, whether it worked
# or not.
#
# Usable two ways:
#   - executed directly: builds the ISO, exit 1 on failure
#   - sourced ("source build_iso.sh"): defines the functions below and
#     does nothing else

set -euo pipefail

# Runs on the build host, unlike the other scripts here. The addon, its
# D-Bus files and the work directory are in anaconda/ of the repository.
BUILD_ISO_DIR="$(/usr/bin/readlink -f "$(/usr/bin/dirname "$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")")/../anaconda")"
BUILD_ISO_STAGE="$BUILD_ISO_DIR/build"
BUILD_ISO_OUTDIR="${BUILD_ISO_OUTDIR:-/var/lib/libvirt/iso}"
BUILD_ISO_MIRROR="${BUILD_ISO_MIRROR:-https://repo.almalinux.org/almalinux}"
BUILD_ISO_KEY_URL="$BUILD_ISO_MIRROR/RPM-GPG-KEY-AlmaLinux-9"
# Fingerprint of "AlmaLinux OS 9 <packager@almalinux.org>", as published
# in the AlmaLinux installation guide.
BUILD_ISO_KEY_FINGERPRINT="BF18AC2876178908D6E71267D36CB86CB86B3716"
BUILD_ISO_ADDON="org_nvi_ad_join"
BUILD_ISO_DBUS_NAME="org.fedoraproject.Anaconda.Addons.AdJoin"
BUILD_ISO_MOUNTED=""
# Packages downloaded for the installer, the files taken from them and the
# programs and plugins whose libraries are checked inside the installer.
# cyrus-sasl-gssapi holds the SASL plugin adcli binds to LDAP with;
# krb5-workstation gives klist, to read a test keytab in the installer. A path may end
# in a glob; a file the installer already has is kept.
BUILD_ISO_PACKAGES=(adcli cyrus-sasl-gssapi krb5-workstation nmap libpcap)
BUILD_ISO_FILES=(/usr/sbin/adcli "/usr/lib64/sasl2/libgssapiv2.so*" /usr/bin/klist /usr/bin/nmap /usr/share/nmap "/usr/lib64/libpcap.so.1*")
BUILD_ISO_PROGRAMS=(/usr/sbin/adcli /usr/lib64/sasl2/libgssapiv2.so /usr/bin/klist /usr/bin/nmap)
# Crypto policy for --add-rc4: lets Kerberos use RC4. Empty BUILD_ISO_ADD_RC4
# leaves the installer at its own policy.
BUILD_ISO_RC4_POLICY="DEFAULT:AD-SUPPORT-LEGACY"
BUILD_ISO_ADD_RC4=""
# Kernel arguments the boot menu always gets; --cmdline adds more after them.
BUILD_ISO_CMDLINE="console=ttyS0,115200n8 inst.text"
# Repository the installed host clones into /opt/feide when --repo is not
# given.
BUILD_ISO_REPO_DEFAULT="https://github.com/georgemarselis-nvi/feide"
# Branch of the repository the installed host clones, from --branch;
# empty for the default branch.
BUILD_ISO_BRANCH=""
# Arguments for scripts/prefill_env.sh in %post, as "--option value"
# pairs; --debug sets BUILD_ISO_DEBUG to "yes" and --allow-weak-dc-key
# sets BUILD_ISO_WEAK_KEY to "yes".
BUILD_ISO_PREFILL=()
BUILD_ISO_DEBUG=""
BUILD_ISO_WEAK_KEY=""
# Values for certbot from --acme-server, --acme-eab-kid and
# --acme-eab-hmac-key; all three empty leaves certbot unused.
BUILD_ISO_ACME_SERVER=""
BUILD_ISO_ACME_EAB_KID=""
BUILD_ISO_ACME_EAB_HMAC_KEY=""
BUILD_ISO_HMAC_GIVEN=""
# The date of the build and the command line as typed, in base64 on one
# line; the host keeps it as /root/feide-build-options.txt.
BUILD_ISO_OPTIONS=""
# The file of --ignore-account-file in base64, on one line; empty leaves
# the host with the ignore rules built into the image.
BUILD_ISO_IGNORE_FILE=""

build_iso_usage() {
    echo "usage: $0 --release <release> --kickstart <file> --ip <address/prefix> --gateway <address> --nameserver <addresses> --sshkey <file> [more options]" >&2
    echo "" >&2
    echo "ISO options:" >&2
    echo "  --release <release>              AlmaLinux release to build from. Picks latest, base is 9.8. Required" >&2
    echo "  --kickstart <file>               Kickstart template to put in the ISO. Required" >&2
    echo "  --cmdline <arguments>            Pass any extra kernel arguments you need. Added after \"$BUILD_ISO_CMDLINE\"" >&2
    echo "  --help                           Print this help and exit" >&2
    echo "" >&2
    echo "Host options:" >&2
    echo "  --hostname <name>                Fully qualified domain name of host. Defaults to feide.<domain>" >&2
    echo "  --ip <address>                   IPv4 address of the host. Can carry the prefix, e.g. 192.0.2.10/23. Required" >&2
    echo "  --netmask <mask>                 IPv4 netmask. Required if segment is not set in --ip option" >&2
    echo "  --gateway <address>              IPv4 gateway. Required" >&2
    echo "  --nameserver <addresses>         Comma-separated list of DNS servers. Accepts only IPv4 entries, for now. Required" >&2
    echo "  --ntp-server <host>              NTP servers, as host names or IPv4 addresses. Comma-separated list, can be mixed. If not set, the public NTP pool is used" >&2
    echo "  --sshkey <file>                  Public key file used with the 'alma' maintenance account. Required. Can be passed more than once, e.g. --sshkey key1.pub --sshkey key2.pub" >&2
    echo "" >&2
    echo "Active Directory options:" >&2
    echo "  --join-domain <domain>           Set the AD domain. If not set, installer stops and asks for domain to join" >&2
    echo "  --join-user <user>               Set the AD join user. If not set, installer stops and asks for the join user to use" >&2
    echo "  --join-password <password>       Set the join password. Password is stored in plain text in ISO. If not set, installer stops and asks for the join user password" >&2
    echo "  --add-rc4                        Allow use of RC4 keys with domain join user, if the account has no AES keys in AD" >&2
    echo "  --allow-weak-dc-key              Allow use of a domain controller with a key under 2048 bits" >&2
    echo "" >&2
    echo "Organization options:" >&2
    echo "  --organization <number>          Organization number. Must have nine digits, as issued by Brønnøysundregistrene" >&2
    echo "  --org-name <name>                Legal name of the organization. Must match what was registered with Brønnøysundregistrene" >&2
    echo "  --ad-ou-dn <dn>                  DN of the OU of the organization, in Active Directory. If not set, the host looks it up in AD at first boot" >&2
    echo "  --org-mail <addresses>           Comma-separated list of emails Sikt can contact the organization about FEIDE. Defaults to feide@<domain>. Example: feide@example.no,it@example.no" >&2
    echo "  --contact-email <contact>        Person who registers the organization with FEIDE, as \"Full Name <address@org>\". Can be passed more than once, e.g. --contact-email \"Kari Nordmann <kari@example.no>\" --contact-email \"Thor Nordmann <thor@example.no>\"" >&2
    echo "  --account-pattern <list>         Comma-separated list of accounts which feide-in-a-box will allow FEIDE to look up. Used to block accounts which should not be presented to FEIDE, such as meeting rooms and printers stored in AD. Accounts can be regular expressions, e.g. 'ab[0-9]{4},13jane'. Defaults to '.*'" >&2
    echo "  --ignore-account-file <file>     File of rules for accounts to hide from FEIDE, even if --account-pattern allows for it. See docs for details" >&2
    echo "  --affiliation <list>             Roles of each person at organization, as dictated by the norEdu schema attribute 'eduPersonAffiliation'. Values are space separated. Required by FEIDE but AD does not store it. Set once for all employees. Read more in docs/reference.md" >&2
    echo "" >&2
    echo "FEIDE options:" >&2
    echo "  --sikt-account <account>         The account Sikt uses to scan for FEIDE changes. Defaults to 'feide'" >&2
    echo "  --public-name <name>             Fully qualified domain name of the proxy, registered with FEIDE. Defaults to the value of --hostname. Used when internal DNS entry value differs from the external DNS one" >&2
    echo "  --two-factor <on|off>            Enable or disable two factor authentication with FEIDE. Defaults to 'on'" >&2
    echo "" >&2
    echo "Certificate automation options:" >&2
    echo "   Option --acme-server requires --acme-eab-kid and either --acme-eab-hmac-key or --acme-eab-hmac-key-file. If not all three options are set, the host creates a self-signed test certificate" >&2
    echo "" >&2
    echo "  --acme-server <url>              HTTPS URL of the ACME service of your certificate authority" >&2
    echo "  --acme-eab-kid <id>              External Account Binding key ID, given to you by your certificate authority" >&2
    echo "  --acme-eab-hmac-key <key>        External Account Binding HMAC key, given to you by your certificate authority. Saved as plain text in the ISO" >&2
    echo "  --acme-eab-hmac-key-file <file>  File holding the External Account Binding HMAC key. Use it in place of --acme-eab-hmac-key, to keep the key off the command line" >&2
    echo "" >&2
    echo "Limit options:" >&2
    echo "  --slapd-idle-timeout <seconds>   Seconds to configure slapd to close an idle connection. Defaults to 30, 0 to disable" >&2
    echo "  --slapd-write-timeout <seconds>  Seconds to configure slapd to close a client connection with no ACK answer. Defaults to 30, 0 to disable" >&2
    echo "  --connection-limit <number>      Limit the number of connections per second to reach LDAPS. Excess connections are dropped. Defaults to 100, no way to disable this" >&2
    echo "" >&2
    echo "Mail options:" >&2
    echo "  --smtp-host <host[:port]>        Mail relay of the organization. Optional, if you do not plan to use warnings" >&2
    echo "" >&2
    echo "Code options:" >&2
    echo "   WARNING: if any of these options are set, then debug will turn on" >&2
    echo "" >&2
    echo "  --repo <url>                     HTTPS URL of the repository cloned into /opt/feide, other than the default" >&2
    echo "  --branch <name>                  Branch of repo to use, when experimenting with new features" >&2
    echo "" >&2
    echo "Testing options:" >&2
    echo "  --debug                          For test hosts only. The proxy answers requests from any address, not only from Sikt. Furthermore, the host starts with a throwaway certificate in place of the AD CA. DO NOT ENABLE IN PRODUCTION" >&2
    echo "" >&2
    printf 'Example:\n\t%s --release 9.8 --kickstart config/feide.ks.template --hostname feide.example.no --ip 192.0.2.10 --netmask 255.255.255.0 --gateway 192.0.2.1 --nameserver 192.0.2.53 --sshkey ~/.ssh/id_ed25519.pub\n' "$0" >&2
    echo "" >&2
}

build_iso_log() {
    echo "$0: $*" >&2
}

# Takes nothing. Unmounts rootfs.img if it is mounted and removes the
# work directory.
build_iso_cleanup() {
    if [[ -n "$BUILD_ISO_MOUNTED" ]]; then
        /usr/bin/umount "$BUILD_ISO_MOUNTED" || build_iso_log "could not unmount $BUILD_ISO_MOUNTED"
        BUILD_ISO_MOUNTED=""
    fi
    /usr/bin/rm -rf "$BUILD_ISO_STAGE"
}

# Every command the script runs on the build host, as "path package".
BUILD_ISO_TOOLS=(
    "/usr/bin/awk gawk"
    "/usr/bin/basename coreutils"
    "/usr/bin/chmod coreutils"
    "/usr/bin/chown coreutils"
    "/usr/bin/cp coreutils"
    "/usr/bin/dirname coreutils"
    "/usr/bin/id coreutils"
    "/usr/bin/install coreutils"
    "/usr/bin/mkdir coreutils"
    "/usr/bin/mv coreutils"
    "/usr/bin/readlink coreutils"
    "/usr/bin/rm coreutils"
    "/usr/bin/sha256sum coreutils"
    "/usr/bin/uname coreutils"
    "/usr/sbin/chroot coreutils"
    "/usr/bin/cpio cpio"
    "/usr/bin/curl curl"
    "/usr/bin/dnf dnf"
    "/usr/bin/find findutils"
    "/usr/bin/gpg gnupg2"
    "/usr/bin/grep grep"
    "/usr/bin/mcopy mtools"
    "/usr/bin/mkksiso lorax"
    "/usr/bin/mount util-linux"
    "/usr/bin/umount util-linux"
    "/usr/bin/rpm2cpio rpm"
    "/usr/bin/rpmkeys rpm"
    "/usr/bin/sed sed"
    "/usr/bin/sort coreutils"
    "/usr/bin/tr coreutils"
    "/usr/bin/xorriso xorriso"
    "/usr/sbin/mksquashfs squashfs-tools"
    "/usr/sbin/unsquashfs squashfs-tools"
)

# Takes nothing. Returns 1 when a command in BUILD_ISO_TOOLS is missing,
# after naming each one and printing the dnf line that installs them.
build_iso_check_tools() {
    missing_tools=()
    packages=()
    for entry in "${BUILD_ISO_TOOLS[@]}"; do
        path="${entry% *}"
        package="${entry#* }"
        if [[ ! -x "$path" ]]; then
            missing_tools+=("$path")
            if [[ " ${packages[*]} " != *" $package "* ]]; then
                packages+=("$package")
            fi
        fi
    done
    if [[ ${#missing_tools[@]} -eq 0 ]]; then
        return 0
    fi
    build_iso_log "missing: ${missing_tools[*]}"
    build_iso_log "install them with: sudo dnf install ${packages[*]}"
    return 1
}

build_iso_require_root() {
    if [[ "$(/usr/bin/id -u)" -ne 0 ]]; then
        build_iso_log "needs root privileges to run."
        return 1
    fi
    if [[ "$(/usr/bin/uname -m)" != "x86_64" ]]; then
        build_iso_log "the host must be x86_64, this one is $(/usr/bin/uname -m)"
        return 1
    fi
}

# Takes a release such as 9.8. Returns 1 unless it is 9 followed by a
# point release.
build_iso_check_release() {
    if [[ ! "$1" =~ ^9\.[0-9]+$ ]]; then
        build_iso_log "release must look like 9.8, got '$1'"
        return 1
    fi
}

# Takes the kickstart path. Returns 1 when it is missing or has no
# %addon section for the AD join: without the section the addon stays off
# and the host is installed without joining the domain.
build_iso_check_kickstart() {
    if [[ ! -r "$1" ]]; then
        build_iso_log "cannot read kickstart $1"
        return 1
    fi
    if ! /usr/bin/grep -Eq "^%addon $BUILD_ISO_ADDON( |$)" "$1"; then
        build_iso_log "$1 has no '%addon $BUILD_ISO_ADDON' section"
        return 1
    fi
}

# Takes the release. Downloads the key, CHECKSUM and the boot ISO into
# the work directory and checks all three; returns 1 on any mismatch.
build_iso_fetch_iso() {
    release="$1"
    iso="AlmaLinux-$release-x86_64-boot.iso"
    url="$BUILD_ISO_MIRROR/$release/isos/x86_64"
    /usr/bin/curl -fsSL -o "$BUILD_ISO_STAGE/key" "$BUILD_ISO_KEY_URL"
    /usr/bin/gpg --homedir "$BUILD_ISO_STAGE/gnupg" --batch --quiet --import "$BUILD_ISO_STAGE/key"
    fingerprint="$(/usr/bin/gpg --homedir "$BUILD_ISO_STAGE/gnupg" --batch --with-colons --fingerprint | /usr/bin/awk -F: '$1 == "fpr" && !found { print $10; found = 1 }')"
    if [[ "$fingerprint" != "$BUILD_ISO_KEY_FINGERPRINT" ]]; then
        build_iso_log "the AlmaLinux key has fingerprint '$fingerprint', expected $BUILD_ISO_KEY_FINGERPRINT"
        return 1
    fi
    /usr/bin/curl -fsSL -o "$BUILD_ISO_STAGE/CHECKSUM" "$url/CHECKSUM"
    # --decrypt checks the signature and writes only the signed text, so
    # nothing outside the signature is ever trusted.
    if ! /usr/bin/gpg --homedir "$BUILD_ISO_STAGE/gnupg" --batch --quiet --output "$BUILD_ISO_STAGE/CHECKSUM.signed" --decrypt "$BUILD_ISO_STAGE/CHECKSUM"; then
        build_iso_log "the signature of $url/CHECKSUM does not verify"
        return 1
    fi
    expected="$(/usr/bin/awk -v name="($iso)" '$1 == "SHA256" && $2 == name { print $4 }' "$BUILD_ISO_STAGE/CHECKSUM.signed")"
    if [[ -z "$expected" ]]; then
        build_iso_log "$iso is not listed in the signed CHECKSUM"
        return 1
    fi
    build_iso_log "downloading $url/$iso"
    /usr/bin/curl -fL --progress-bar -o "$BUILD_ISO_STAGE/$iso" "$url/$iso"
    actual="$(/usr/bin/sha256sum "$BUILD_ISO_STAGE/$iso" | /usr/bin/awk '{ print $1 }')"
    if [[ "$actual" != "$expected" ]]; then
        build_iso_log "SHA256 of $iso is $actual, CHECKSUM says $expected"
        return 1
    fi
    build_iso_log "$iso matches the signed CHECKSUM"
}

# Takes the release. Downloads the packages in BUILD_ISO_PACKAGES from
# BaseOS and AppStream of that release, checks their signatures and
# extracts them into the work directory.
build_iso_fetch_packages() {
    release="$1"
    /usr/bin/mkdir -p "$BUILD_ISO_STAGE/rpms" "$BUILD_ISO_STAGE/rpmdb" "$BUILD_ISO_STAGE/extract"
    /usr/bin/dnf download --repofrompath="almabase,$BUILD_ISO_MIRROR/$release/BaseOS/x86_64/os/" --repofrompath="almaapp,$BUILD_ISO_MIRROR/$release/AppStream/x86_64/os/" --repo=almabase --repo=almaapp --destdir="$BUILD_ISO_STAGE/rpms" "${BUILD_ISO_PACKAGES[@]}"
    /usr/bin/rpmkeys --dbpath="$BUILD_ISO_STAGE/rpmdb" --import "$BUILD_ISO_STAGE/key"
    for rpm in "$BUILD_ISO_STAGE"/rpms/*.rpm; do
        if ! /usr/bin/rpmkeys --dbpath="$BUILD_ISO_STAGE/rpmdb" --checksig "$rpm"; then
            build_iso_log "signature check failed for $rpm"
            return 1
        fi
        (cd "$BUILD_ISO_STAGE/extract" && /usr/bin/rpm2cpio "$rpm" | /usr/bin/cpio -idm --quiet)
    done
    for pattern in "${BUILD_ISO_FILES[@]}"; do
        if ! build_iso_expand "$BUILD_ISO_STAGE/extract" "$pattern" > /dev/null; then
            build_iso_log "no downloaded package holds $pattern"
            return 1
        fi
    done
}

# Takes a directory and a path that may end in a glob. Prints every match
# under the directory, one per line, without the directory in front;
# returns 1 when nothing matches.
build_iso_expand() {
    base="$1"
    pattern="$2"
    found=1
    for match in "$base"$pattern; do
        if [[ -e "$match" || -L "$match" ]]; then
            echo "${match#"$base"}"
            found=0
        fi
    done
    return "$found"
}

# Takes the root of the unpacked installer. Copies in the addon, its
# D-Bus files and the files in BUILD_ISO_FILES, sets the RC4 crypto policy
# when BUILD_ISO_ADD_RC4 is set, then checks that every
# program in BUILD_ISO_PROGRAMS finds the libraries it links against
# inside the installer.
build_iso_lay_out() {
    root="$1"
    /usr/bin/install -d -m 0755 "$root/usr/share/anaconda/addons" "$root/usr/share/anaconda/dbus/services" "$root/usr/share/anaconda/dbus/confs"
    /usr/bin/rm -rf "$root/usr/share/anaconda/addons/$BUILD_ISO_ADDON"
    /usr/bin/cp -r "$BUILD_ISO_DIR/$BUILD_ISO_ADDON" "$root/usr/share/anaconda/addons/"
    /usr/bin/find "$root/usr/share/anaconda/addons/$BUILD_ISO_ADDON" -name __pycache__ -prune -exec /usr/bin/rm -rf {} +
    /usr/bin/chown -R 0:0 "$root/usr/share/anaconda/addons/$BUILD_ISO_ADDON"
    /usr/bin/chmod -R u=rwX,go=rX "$root/usr/share/anaconda/addons/$BUILD_ISO_ADDON"
    /usr/bin/install -m 0644 -o 0 -g 0 "$BUILD_ISO_DIR/data/$BUILD_ISO_DBUS_NAME.service" "$root/usr/share/anaconda/dbus/services/"
    /usr/bin/install -m 0644 -o 0 -g 0 "$BUILD_ISO_DIR/data/$BUILD_ISO_DBUS_NAME.conf" "$root/usr/share/anaconda/dbus/confs/"
    for pattern in "${BUILD_ISO_FILES[@]}"; do
        while read -r path; do
            if [[ -e "$root$path" || -L "$root$path" ]]; then
                build_iso_log "the installer already has $path; keeping it"
                continue
            fi
            /usr/bin/mkdir -p "$root$(/usr/bin/dirname "$path")"
            /usr/bin/cp -a "$BUILD_ISO_STAGE/extract$path" "$root$path"
            /usr/bin/chown -h -R 0:0 "$root$path"
        done < <(build_iso_expand "$BUILD_ISO_STAGE/extract" "$pattern")
    done
    if [[ -n "$BUILD_ISO_ADD_RC4" ]]; then
        if ! /usr/sbin/chroot "$root" /usr/bin/update-crypto-policies --set "$BUILD_ISO_RC4_POLICY" > /dev/null; then
            build_iso_log "could not set the crypto policy $BUILD_ISO_RC4_POLICY in the installer"
            return 1
        fi
        if [[ "$(/usr/sbin/chroot "$root" /usr/bin/update-crypto-policies --show)" != "$BUILD_ISO_RC4_POLICY" ]]; then
            build_iso_log "the installer did not take the crypto policy $BUILD_ISO_RC4_POLICY"
            return 1
        fi
        build_iso_log "installer crypto policy set to $BUILD_ISO_RC4_POLICY (--add-rc4)"
    fi
    if [[ ! -x "$root/usr/bin/ldd" ]]; then
        build_iso_log "the installer has no ldd; the libraries of ${BUILD_ISO_PROGRAMS[*]} are not checked"
        return 0
    fi
    for program in "${BUILD_ISO_PROGRAMS[@]}"; do
        if ! libraries="$(/usr/sbin/chroot "$root" /usr/bin/ldd "$program")"; then
            build_iso_log "ldd could not read $program inside the installer"
            return 1
        fi
        missing="$(echo "$libraries" | /usr/bin/grep "not found" || true)"
        if [[ -n "$missing" ]]; then
            build_iso_log "$program needs libraries the installer lacks:"
            echo "$missing" >&2
            return 1
        fi
    done
}

# Takes the release. Takes install.img out of the ISO, lays the files out
# in it, packs it again and writes an ISO with the new install.img.
build_iso_rebuild_install_img() {
    release="$1"
    iso="$BUILD_ISO_STAGE/AlmaLinux-$release-x86_64-boot.iso"
    /usr/bin/xorriso -report_about SORRY -osirrox on -indev "$iso" -extract /images/install.img "$BUILD_ISO_STAGE/install.img"
    /usr/bin/chmod u+w "$BUILD_ISO_STAGE/install.img"
    info="$(/usr/sbin/unsquashfs -s "$BUILD_ISO_STAGE/install.img")"
    compression="$(echo "$info" | /usr/bin/awk '$1 == "Compression" && !found { print $2; found = 1 }')"
    block="$(echo "$info" | /usr/bin/awk '$1 == "Block" && $2 == "size" && !found { print $3; found = 1 }')"
    # The AlmaLinux image uses xz with the x86 filter; keep the filter so
    # the new image compresses the same way.
    filter=()
    if [[ "$compression" == "xz" ]] && echo "$info" | /usr/bin/grep -q "Filters selected: x86"; then
        filter=(-Xbcj x86)
    fi
    if [[ -z "$compression" || -z "$block" ]]; then
        build_iso_log "cannot read the compression or block size of install.img"
        return 1
    fi
    /usr/sbin/unsquashfs -quiet -no-progress -d "$BUILD_ISO_STAGE/squash" "$BUILD_ISO_STAGE/install.img"
    if [[ -f "$BUILD_ISO_STAGE/squash/LiveOS/rootfs.img" ]]; then
        build_iso_log "install.img holds LiveOS/rootfs.img (ext4)"
        /usr/bin/mkdir -p "$BUILD_ISO_STAGE/rootfs"
        /usr/bin/mount -o loop "$BUILD_ISO_STAGE/squash/LiveOS/rootfs.img" "$BUILD_ISO_STAGE/rootfs"
        BUILD_ISO_MOUNTED="$BUILD_ISO_STAGE/rootfs"
        build_iso_lay_out "$BUILD_ISO_STAGE/rootfs"
        /usr/bin/umount "$BUILD_ISO_STAGE/rootfs"
        BUILD_ISO_MOUNTED=""
    elif [[ -d "$BUILD_ISO_STAGE/squash/usr/share/anaconda" ]]; then
        build_iso_log "install.img holds the installer root directly"
        build_iso_lay_out "$BUILD_ISO_STAGE/squash"
    else
        build_iso_log "install.img holds neither LiveOS/rootfs.img nor usr/share/anaconda"
        return 1
    fi
    /usr/sbin/mksquashfs "$BUILD_ISO_STAGE/squash" "$BUILD_ISO_STAGE/install.new.img" -comp "$compression" "${filter[@]}" -b "$block" -noappend -quiet -no-progress
    /usr/bin/xorriso -report_about SORRY -indev "$iso" -outdev "$BUILD_ISO_STAGE/stage.iso" -boot_image any replay -map "$BUILD_ISO_STAGE/install.new.img" /images/install.img
}

# Takes nothing. Makes the first boot menu entry the default with a 5 s
# timeout in stage.iso: in EFI/BOOT/grub.cfg (UEFI), isolinux/isolinux.cfg
# (BIOS) and the copy of grub.cfg inside images/efiboot.img, which UEFI
# boot from CD reads.
build_iso_boot_menu() {
    menu="$BUILD_ISO_STAGE/menu"
    /usr/bin/install -d -m 0700 "$menu"
    /usr/bin/xorriso -report_about SORRY -osirrox on -indev "$BUILD_ISO_STAGE/stage.iso" -extract /EFI/BOOT/grub.cfg "$menu/grub.cfg" -extract /isolinux/isolinux.cfg "$menu/isolinux.cfg" -extract /images/efiboot.img "$menu/efiboot.img"
    /usr/bin/chmod u+w "$menu/grub.cfg" "$menu/isolinux.cfg" "$menu/efiboot.img"
    /usr/bin/sed -i 's/^set default=.*/set default="0"/; s/^set timeout=.*/set timeout=5/' "$menu/grub.cfg"
    # isolinux counts the timeout in tenths of a second.
    /usr/bin/sed -i 's/^timeout .*/timeout 50/; /^[[:space:]]*menu default[[:space:]]*$/d' "$menu/isolinux.cfg"
    /usr/bin/sed -i '0,/^label linux$/{/^label linux$/a\  menu default
}' "$menu/isolinux.cfg"
    if ! /usr/bin/grep -q '^set default="0"' "$menu/grub.cfg" || ! /usr/bin/grep -q '^set timeout=5' "$menu/grub.cfg"; then
        build_iso_log "could not set the default entry and timeout in grub.cfg"
        return 1
    fi
    if ! /usr/bin/grep -q '^timeout 50' "$menu/isolinux.cfg" || [[ "$(/usr/bin/grep -c 'menu default' "$menu/isolinux.cfg")" -ne 1 ]]; then
        build_iso_log "could not set the default entry and timeout in isolinux.cfg"
        return 1
    fi
    /usr/bin/mcopy -o -i "$menu/efiboot.img" "$menu/grub.cfg" ::/EFI/BOOT/grub.cfg
    /usr/bin/xorriso -report_about SORRY -indev "$BUILD_ISO_STAGE/stage.iso" -outdev "$BUILD_ISO_STAGE/stage.menu.iso" -boot_image any replay -map "$menu/grub.cfg" /EFI/BOOT/grub.cfg -map "$menu/isolinux.cfg" /isolinux/isolinux.cfg -map "$menu/efiboot.img" /images/efiboot.img
    /usr/bin/mv "$BUILD_ISO_STAGE/stage.menu.iso" "$BUILD_ISO_STAGE/stage.iso"
}

# Takes a value. Prints it in single quotes for a kickstart line, which
# pykickstart splits like a shell does.
build_iso_quote() {
    printf "'%s'" "${1//\'/\'\\\'\'}"
}

# Takes a name for the message and a value. Returns 1 unless the value
# is an IPv4 address.
build_iso_check_ipv4() {
    if [[ ! "$2" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        build_iso_log "$1 must be an IPv4 address, got '$2'"
        return 1
    fi
    for octet in "${BASH_REMATCH[@]:1}"; do
        if (( 10#$octet > 255 )); then
            build_iso_log "$1 must be an IPv4 address, got '$2'"
            return 1
        fi
    done
}

# Takes the value of --smtp-host. Returns 1 when it is not a host name or
# an IPv4 address in lower case, alone or followed by :port with a port
# from 1 to 65535. The same rule is in prefill_env.sh,
# feide_registration.py and feide_scanner.py.
build_iso_check_smtp_host() {
    smtp_host='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:([0-9]{1,5}))?$'
    if [[ ! "$1" =~ $smtp_host ]] || { [[ -n "${BASH_REMATCH[5]}" ]] && (( 10#${BASH_REMATCH[5]} < 1 || 10#${BASH_REMATCH[5]} > 65535 )); }; then
        build_iso_log "--smtp-host must be host or host:port in lower case with a port from 1 to 65535, such as smtp.example.no:587, got '$1'"
        return 1
    fi
}

# Takes the value of --account-pattern. Returns 1 when it holds a brace
# that is not a whole repeat count such as {4}, {2,}, {2,4} or {,4}.
# Python compiles an unclosed { as a literal brace, so "vi[0-9]{" would
# pass feide_people.py and then match no account. A brace written as \{
# or inside [...] is a literal one and is allowed. The same rule is in
# feide_registration.py and in feide_people.py.
build_iso_check_account_pattern() {
    pattern="$1"
    named='^\\N\{[^}]*\}'
    count='^\{([0-9]+(,[0-9]*)?|,[0-9]+)\}'
    position=0
    in_class=0
    while (( position < ${#pattern} )); do
        character="${pattern:position:1}"
        rest="${pattern:position}"
        if [[ "$character" == "\\" ]]; then
            # \N{NAME} carries braces of its own.
            if [[ "$rest" =~ $named ]]; then
                position=$(( position + ${#BASH_REMATCH[0]} ))
            else
                position=$(( position + 2 ))
            fi
            continue
        fi
        if (( in_class )); then
            if [[ "$character" == "]" ]]; then
                in_class=0
            fi
            position=$(( position + 1 ))
            continue
        fi
        if [[ "$character" == "[" ]]; then
            in_class=1
            position=$(( position + 1 ))
            # A ] right after [ or [^ is a literal one.
            if [[ "${pattern:position:1}" == "^" ]]; then
                position=$(( position + 1 ))
            fi
            if [[ "${pattern:position:1}" == "]" ]]; then
                position=$(( position + 1 ))
            fi
            continue
        fi
        if [[ "$character" == "{" ]]; then
            if [[ "$rest" =~ $count ]]; then
                position=$(( position + ${#BASH_REMATCH[0]} ))
                continue
            fi
            build_iso_log "--account-pattern has an unfinished { at position $(( position + 1 )), got '$pattern'. Write {4}, {2,}, {2,4} or {,4}. Write \\{ for a literal brace"
            return 1
        fi
        if [[ "$character" == "}" ]]; then
            build_iso_log "--account-pattern has a } at position $(( position + 1 )) with no opening {, got '$pattern'. Write \\} for a literal brace"
            return 1
        fi
        position=$(( position + 1 ))
    done
    return 0
}

# Takes a kickstart. Returns 0 when it is a template: a line that is not a
# comment holds a value marked @NAME@.
build_iso_is_template() {
    /usr/bin/grep -v '^[[:space:]]*#' "$1" | /usr/bin/grep -Eq '@[A-Z]+@'
}

# Takes the kickstart, the release, host name, IP, netmask, gateway, DNS
# servers, the NTP servers separated by commas (may be empty), the
# repository URL (may be empty, then BUILD_ISO_REPO_DEFAULT) and then the
# public key files. Reads BUILD_ISO_PREFILL and BUILD_ISO_DEBUG for the
# @PREFILL@ and @DEBUG@ values, and BUILD_ISO_ACME_SERVER,
# BUILD_ISO_ACME_EAB_KID and BUILD_ISO_ACME_EAB_HMAC_KEY for @ACMESERVER@,
# @ACMEEABKID@ and @ACMEEABHMACKEY@. Prints the path of the kickstart
# to use: the original when it is not a template, otherwise a filled-in
# copy in the work directory named after the host. Comment lines are
# copied as they are. Returns 1 when a value is missing or malformed, or
# when a value marked @NAME@ is left over.
build_iso_fill_kickstart() {
    kickstart="$1"
    release="$2"
    hostname="$3"
    ip="$4"
    netmask="$5"
    gateway="$6"
    nameservers="$7"
    ntpservers="$8"
    repo="$9"
    shift 9
    keyfiles=("$@")
    if ! build_iso_is_template "$kickstart"; then
        if [[ -n "$hostname$ip$netmask$gateway$nameservers$ntpservers$repo$BUILD_ISO_BRANCH$BUILD_ISO_DEBUG$BUILD_ISO_WEAK_KEY$BUILD_ISO_ACME_SERVER$BUILD_ISO_ACME_EAB_KID$BUILD_ISO_ACME_EAB_HMAC_KEY$BUILD_ISO_IGNORE_FILE" || ${#keyfiles[@]} -gt 0 || ${#BUILD_ISO_PREFILL[@]} -gt 0 ]]; then
            build_iso_log "$kickstart is not a template; --hostname, --ip, --netmask, --gateway, --nameserver, --ntp-server, --repo, --branch, --sshkey, --organization, --org-name, --ad-ou-dn, --org-mail, --account-pattern, --ignore-account-file, --affiliation, --sikt-account, --public-name, --smtp-host, --slapd-idle-timeout, --slapd-write-timeout, --connection-limit, --two-factor, --acme-server, --acme-eab-kid, --acme-eab-hmac-key, --acme-eab-hmac-key-file, --allow-weak-dc-key and --debug are for templates only"
            return 1
        fi
        echo "$kickstart"
        return 0
    fi
    missing=()
    [[ -n "$hostname" ]] || missing+=(--hostname)
    [[ -n "$ip" ]] || missing+=(--ip)
    [[ -n "$netmask" ]] || missing+=(--netmask)
    [[ -n "$gateway" ]] || missing+=(--gateway)
    [[ -n "$nameservers" ]] || missing+=(--nameserver)
    [[ ${#keyfiles[@]} -gt 0 ]] || missing+=(--sshkey)
    if [[ ${#missing[@]} -gt 0 ]]; then
        build_iso_log "$kickstart is a template and needs: ${missing[*]}"
        return 1
    fi
    if [[ ! "$hostname" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
        build_iso_log "--hostname must be a full host name in lower case, such as feide.example.no, got '$hostname'"
        return 1
    fi
    build_iso_check_ipv4 --ip "$ip" || return 1
    build_iso_check_ipv4 --netmask "$netmask" || return 1
    build_iso_check_ipv4 --gateway "$gateway" || return 1
    for (( index = 0; index < ${#BUILD_ISO_PREFILL[@]}; index += 2 )); do
        if [[ "${BUILD_ISO_PREFILL[index]}" == --account-pattern ]]; then
            build_iso_check_account_pattern "${BUILD_ISO_PREFILL[index + 1]}" || return 1
        fi
        if [[ "${BUILD_ISO_PREFILL[index]}" == --smtp-host ]]; then
            build_iso_check_smtp_host "${BUILD_ISO_PREFILL[index + 1]}" || return 1
        fi
        # The account name ends up inside quotes in slapd.conf, so only
        # the characters an account name is made of are let through. The
        # same rule is in prefill_env.sh, orchestrator.sh,
        # feide_registration.py and feide_people.py.
        if [[ "${BUILD_ISO_PREFILL[index]}" == --sikt-account ]]; then
            if [[ ! "${BUILD_ISO_PREFILL[index + 1]}" =~ ^[A-Za-z0-9._-]+$ ]]; then
                build_iso_log "--sikt-account must be an account name of letters, digits, dot, underscore and hyphen, got '${BUILD_ISO_PREFILL[index + 1]}'"
                return 1
            fi
        fi
        if [[ "${BUILD_ISO_PREFILL[index]}" == --slapd-idle-timeout ]]; then
            if [[ ! "${BUILD_ISO_PREFILL[index + 1]}" =~ ^[0-9]+$ ]]; then
                build_iso_log "--slapd-idle-timeout must be an integer of 0 or more seconds, got '${BUILD_ISO_PREFILL[index + 1]}'"
                return 1
            fi
        fi
        if [[ "${BUILD_ISO_PREFILL[index]}" == --slapd-write-timeout ]]; then
            if [[ ! "${BUILD_ISO_PREFILL[index + 1]}" =~ ^[0-9]+$ ]]; then
                build_iso_log "--slapd-write-timeout must be an integer of 0 or more seconds, got '${BUILD_ISO_PREFILL[index + 1]}'"
                return 1
            fi
        fi
        if [[ "${BUILD_ISO_PREFILL[index]}" == --connection-limit ]]; then
            if [[ ! "${BUILD_ISO_PREFILL[index + 1]}" =~ ^[1-9][0-9]*$ ]]; then
                build_iso_log "--connection-limit must be an integer of 1 or more, got '${BUILD_ISO_PREFILL[index + 1]}'"
                return 1
            fi
        fi
        if [[ "${BUILD_ISO_PREFILL[index]}" == --two-factor ]]; then
            if [[ "${BUILD_ISO_PREFILL[index + 1]}" != on && "${BUILD_ISO_PREFILL[index + 1]}" != off ]]; then
                build_iso_log "--two-factor must be on or off, got '${BUILD_ISO_PREFILL[index + 1]}'"
                return 1
            fi
            if [[ "${BUILD_ISO_PREFILL[index + 1]}" == off ]]; then
                build_iso_log "WARNING: FEIDE second factor authentication disabled."
            fi
        fi
    done
    IFS=, read -r -a servers <<< "$nameservers"
    for server in "${servers[@]}"; do
        build_iso_check_ipv4 --nameserver "$server" || return 1
    done
    ntps=()
    if [[ -n "$ntpservers" ]]; then
        IFS=, read -r -a ntps <<< "$ntpservers"
    fi
    for ntp in "${ntps[@]}"; do
        if [[ ! "$ntp" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$ ]]; then
            build_iso_log "--ntp-server must be a host name in lower case or an IPv4 address, got '$ntp'"
            return 1
        fi
    done
    repo="${repo:-$BUILD_ISO_REPO_DEFAULT}"
    if [[ ! "$repo" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9._~/-]+$ ]]; then
        build_iso_log "--repo must be an https URL with no spaces or quotes, such as $BUILD_ISO_REPO_DEFAULT, got '$repo'"
        return 1
    fi
    # @BRANCH@ becomes "--branch <name>" on the git clone line, or nothing.
    branch=""
    if [[ -n "$BUILD_ISO_BRANCH" ]]; then
        if [[ ! "$BUILD_ISO_BRANCH" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]]; then
            build_iso_log "--branch must be a branch name of letters, digits, dots, dashes, underscores and slashes, got '$BUILD_ISO_BRANCH'"
            return 1
        fi
        branch="--branch $BUILD_ISO_BRANCH"
    fi
    if [[ -n "$BUILD_ISO_ACME_SERVER$BUILD_ISO_ACME_EAB_KID$BUILD_ISO_ACME_EAB_HMAC_KEY" ]]; then
        if [[ -z "$BUILD_ISO_ACME_SERVER" || -z "$BUILD_ISO_ACME_EAB_KID" || -z "$BUILD_ISO_ACME_EAB_HMAC_KEY" ]]; then
            build_iso_log "--acme-server, --acme-eab-kid and --acme-eab-hmac-key (or --acme-eab-hmac-key-file) go together: give all three or none"
            return 1
        fi
        if [[ ! "$BUILD_ISO_ACME_SERVER" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$ ]]; then
            build_iso_log "--acme-server must be an https URL, such as https://acme.example.com/directory, got '$BUILD_ISO_ACME_SERVER'"
            return 1
        fi
        if [[ ! "$BUILD_ISO_ACME_EAB_KID" =~ ^[A-Za-z0-9+/_=.-]+$ ]]; then
            build_iso_log "--acme-eab-kid may hold letters, digits and + / _ = . - only"
            return 1
        fi
        if [[ ! "$BUILD_ISO_ACME_EAB_HMAC_KEY" =~ ^[A-Za-z0-9+/_=.-]+$ ]]; then
            build_iso_log "--acme-eab-hmac-key may hold letters, digits and + / _ = . - only"
            return 1
        fi
    fi
    key_pattern='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+=*( [^"]*)?$'
    keys=()
    for keyfile in "${keyfiles[@]}"; do
        if [[ ! -r "$keyfile" ]]; then
            build_iso_log "cannot read --sshkey $keyfile"
            return 1
        fi
        while IFS= read -r key || [[ -n "$key" ]]; do
            [[ -z "$key" || "$key" == \#* ]] && continue
            if [[ ! "$key" =~ $key_pattern ]]; then
                build_iso_log "$keyfile holds a line that is not an OpenSSH public key"
                return 1
            fi
            keys+=("$key")
        done < "$keyfile"
    done
    if [[ ${#keys[@]} -eq 0 ]]; then
        build_iso_log "the --sshkey files hold no public key"
        return 1
    fi
    # One shell word per value, single quoted: %post runs it with bash.
    prefill=""
    for arg in ${BUILD_ISO_PREFILL[@]+"${BUILD_ISO_PREFILL[@]}"}; do
        if [[ "$arg" == *$'\n'* ]]; then
            build_iso_log "a value for /etc/feide/env holds a line break"
            return 1
        fi
        prefill="$prefill $(build_iso_quote "$arg")"
    done
    [[ -n "$BUILD_ISO_DEBUG" ]] && prefill="$prefill --debug"
    [[ -n "$BUILD_ISO_WEAK_KEY" ]] && prefill="$prefill --allow-weak-dc-key"
    prefill="${prefill# }"
    debug="${BUILD_ISO_DEBUG:-no}"
    /usr/bin/install -d -m 0700 "$BUILD_ISO_STAGE/fill"
    filled="$BUILD_ISO_STAGE/fill/$hostname.ks"
    while IFS= read -r ksline || [[ -n "$ksline" ]]; do
        if [[ "$ksline" =~ ^[[:space:]]*# ]]; then
            printf '%s\n' "$ksline"
            continue
        fi
        ksline="${ksline//@RELEASE@/$release}"
        ksline="${ksline//@HOSTNAME@/$hostname}"
        ksline="${ksline//@IP@/$ip}"
        ksline="${ksline//@NETMASK@/$netmask}"
        ksline="${ksline//@GATEWAY@/$gateway}"
        ksline="${ksline//@NAMESERVERS@/$nameservers}"
        ksline="${ksline//@REPO@/$repo}"
        ksline="${ksline//@BRANCH@/$branch}"
        ksline="${ksline//@DEBUG@/$debug}"
        # Checked above: no character in them needs quoting.
        ksline="${ksline//@ACMESERVER@/"$BUILD_ISO_ACME_SERVER"}"
        ksline="${ksline//@ACMEEABKID@/"$BUILD_ISO_ACME_EAB_KID"}"
        ksline="${ksline//@ACMEEABHMACKEY@/"$BUILD_ISO_ACME_EAB_HMAC_KEY"}"
        ksline="${ksline//@IGNOREFILE@/"$BUILD_ISO_IGNORE_FILE"}"
        ksline="${ksline//@BUILDOPTIONS@/"$BUILD_ISO_OPTIONS"}"
        # Quoted, so a "&" in a value stays a "&" under bash 5.2.
        ksline="${ksline//@PREFILL@/"$prefill"}"
        if [[ "$ksline" == *@NTPSERVER@* ]]; then
            for ntp in "${ntps[@]}"; do
                printf '%s\n' "${ksline//@NTPSERVER@/$ntp}"
            done
        elif [[ "$ksline" == *@SSHKEY@* ]]; then
            for key in "${keys[@]}"; do
                printf '%s\n' "${ksline//@SSHKEY@/"\"$key\""}"
            done
        else
            printf '%s\n' "$ksline"
        fi
    done < "$kickstart" > "$filled"
    /usr/bin/chmod 0600 "$filled"
    if build_iso_is_template "$filled"; then
        build_iso_log "$kickstart has values build_iso.sh does not know:"
        /usr/bin/grep -v '^[[:space:]]*#' "$filled" | /usr/bin/grep -Eo '@[A-Z]+@' | /usr/bin/sort -u >&2
        return 1
    fi
    echo "$filled"
}

# Takes the kickstart, the join domain, user and password (each may be
# empty) and "yes" or "" for --add-rc4. Prints the path of the kickstart to
# put on the ISO: the original when all four are empty, otherwise a copy
# in the work directory, with the same file name, whose
# %addon org_nvi_ad_join line carries them.
build_iso_join_kickstart() {
    kickstart="$1"
    domain="$2"
    user="$3"
    password="$4"
    add_rc4="$5"
    if [[ -z "$domain" && -z "$user" && -z "$password" && -z "$add_rc4" ]]; then
        echo "$kickstart"
        return 0
    fi
    line="%addon $BUILD_ISO_ADDON"
    [[ -n "$domain" ]] && line="$line --domain=$(build_iso_quote "$domain")"
    [[ -n "$user" ]] && line="$line --user=$(build_iso_quote "$user")"
    [[ -n "$password" ]] && line="$line --password=$(build_iso_quote "$password")"
    [[ -n "$add_rc4" ]] && line="$line --add-rc4"
    /usr/bin/install -d -m 0700 "$BUILD_ISO_STAGE/ks"
    copy="$BUILD_ISO_STAGE/ks/$(/usr/bin/basename "$kickstart")"
    while IFS= read -r ksline || [[ -n "$ksline" ]]; do
        if [[ "$ksline" =~ ^%addon\ $BUILD_ISO_ADDON(\ |$) ]]; then
            printf '%s\n' "$line"
        else
            printf '%s\n' "$ksline"
        fi
    done < "$kickstart" > "$copy"
    /usr/bin/chmod 0600 "$copy"
    echo "$copy"
}

# Takes the release, the kickstart, the extra boot arguments, the join
# domain, user and password, the host name, IP, netmask, gateway, DNS
# servers, NTP servers and repository URL, and then the public key files.
# Builds the final ISO into
# BUILD_ISO_OUTDIR.
build_iso() {
    release="$1"
    kickstart="$(/usr/bin/readlink -f "$2")"
    cmdline="$3"
    join_domain="$4"
    join_user="$5"
    join_password="$6"
    hostname="$7"
    ip="$8"
    netmask="$9"
    gateway="${10}"
    nameservers="${11}"
    ntpservers="${12}"
    repo="${13}"
    shift 13
    keyfiles=("$@")
    out="$BUILD_ISO_OUTDIR/AlmaLinux-$release-feide-x86_64-boot.iso"
    build_iso_check_release "$release"
    build_iso_check_kickstart "$kickstart"
    build_iso_cleanup
    /usr/bin/install -d -m 0700 "$BUILD_ISO_STAGE" "$BUILD_ISO_STAGE/gnupg"
    trap build_iso_cleanup EXIT
    # Filled in first, so a missing or bad value stops the build before
    # any download.
    filled_kickstart="$(build_iso_fill_kickstart "$kickstart" "$release" "$hostname" "$ip" "$netmask" "$gateway" "$nameservers" "$ntpservers" "$repo" ${keyfiles[@]+"${keyfiles[@]}"})"
    build_iso_fetch_iso "$release"
    build_iso_fetch_packages "$release"
    build_iso_rebuild_install_img "$release"
    build_iso_boot_menu
    /usr/bin/install -d -m 0755 "$BUILD_ISO_OUTDIR"
    /usr/bin/rm -f "$out"
    iso_kickstart="$(build_iso_join_kickstart "$filled_kickstart" "$join_domain" "$join_user" "$join_password" "$BUILD_ISO_ADD_RC4")"
    if [[ -n "$join_password" ]]; then
        build_iso_log "WARNING: the join password is in plain text in the ISO; anyone who has the ISO can read it"
    fi
    if [[ -n "$BUILD_ISO_ACME_EAB_HMAC_KEY" ]]; then
        build_iso_log "WARNING: the EAB HMAC key is in plain text in the ISO; anyone who has the ISO can read it"
    fi
    if [[ -n "$BUILD_ISO_ADD_RC4" ]]; then
        build_iso_log "WARNING: --add-rc4: the installer and the join use RC4, a weak Kerberos encryption type; give the join user AES keys in Active Directory and drop --add-rc4"
    fi
    /usr/bin/mkksiso --ks "$iso_kickstart" -c "$BUILD_ISO_CMDLINE${cmdline:+ $cmdline}" -r "rd.live.check" "$BUILD_ISO_STAGE/stage.iso" "$out"
    /usr/bin/chmod 0644 "$out"
    build_iso_log "written: $out"
}

# Takes the way the HMAC key is given, key or file. Returns 1 when the
# other way was used already: the two options exclude each other, since
# the last one would win without a word.
build_iso_hmac_once() {
    if [[ -n "$BUILD_ISO_HMAC_GIVEN" && "$BUILD_ISO_HMAC_GIVEN" != "$1" ]]; then
        build_iso_log "--acme-eab-hmac-key and --acme-eab-hmac-key-file cannot be used together"
        return 1
    fi
    BUILD_ISO_HMAC_GIVEN="$1"
}

# Takes a file. Sets BUILD_ISO_ACME_EAB_HMAC_KEY to its first line;
# returns 1 when the file cannot be read or the line is empty.
build_iso_read_hmac() {
    if [[ ! -r "$1" ]]; then
        build_iso_log "cannot read --acme-eab-hmac-key-file $1"
        return 1
    fi
    IFS= read -r BUILD_ISO_ACME_EAB_HMAC_KEY < "$1" || true
    if [[ -z "$BUILD_ISO_ACME_EAB_HMAC_KEY" ]]; then
        build_iso_log "--acme-eab-hmac-key-file $1 holds no key on its first line"
        return 1
    fi
}

# Takes a value of --contact-email. Returns 1 when it is not a full name
# followed by one address in angle brackets. The value is not used yet.
build_iso_check_contact() {
    contact_re='^[^<>@[:space:]][^<>@]* <[^<>@[:space:]]+@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+>$'
    if [[ ! "$1" =~ $contact_re ]]; then
        build_iso_log "--contact-email must be \"Full Name <address@org>\", got '$1'"
        return 1
    fi
}

# Takes a file of ignore rules. Sets BUILD_ISO_IGNORE_FILE to its content
# in base64; returns 1 when the file cannot be read, when a line is not
# blank, a comment or attribute:pattern, or when it holds no rule. The
# proxy would only refuse a bad line with an ALARM after the host is
# built.
build_iso_read_ignore() {
    if [[ ! -f "$1" || ! -r "$1" ]]; then
        build_iso_log "cannot read --ignore-account-file $1"
        return 1
    fi
    number=0
    rules=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        number=$(( number + 1 ))
        [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
        if [[ ! "$line" =~ ^[[:space:]]*[A-Za-z][A-Za-z0-9-]*[[:space:]]*:[[:space:]]*[^[:space:]] ]]; then
            build_iso_log "--ignore-account-file $1 line $number is not attribute:pattern"
            return 1
        fi
        rules=$(( rules + 1 ))
    done < "$1"
    if (( rules == 0 )); then
        build_iso_log "--ignore-account-file $1 holds no rules"
        return 1
    fi
    BUILD_ISO_IGNORE_FILE="$(/usr/bin/base64 -w 0 "$1")"
}

# Takes the arguments of the script as typed. Sets BUILD_ISO_OPTIONS to
# the date and the command line, quoted so it can be pasted into a shell.
# The values of --join-password and --acme-eab-hmac-key are left out: the
# host keeps this as proof of how it was built, and the kickstart removes
# the files of anaconda for holding the same password.
build_iso_record_options() {
    record="$0"
    hide=""
    for argument in "$@"; do
        if [[ -n "$hide" ]]; then
            hide=""
            record+=" '<not recorded>'"
            continue
        fi
        case "$argument" in
            --join-password|--acme-eab-hmac-key) hide="yes" ;;
            --join-password=*|--acme-eab-hmac-key=*) record+=" ${argument%%=*}='<not recorded>'"; continue ;;
        esac
        if [[ "$argument" =~ ^[A-Za-z0-9_./:=@,+-]+$ ]]; then
            record+=" $argument"
        else
            record+=" ${argument@Q}"
        fi
    done
    BUILD_ISO_OPTIONS="$(/usr/bin/printf 'Built %s\n%s\n' "$(/usr/bin/date '+%Y-%m-%d %H:%M %Z')" "$record" | /usr/bin/base64 -w 0)"
}

build_iso_main() {
    build_iso_record_options "$@"
    release=""
    kickstart=""
    cmdline=""
    join_domain=""
    join_user=""
    join_password=""
    hostname=""
    ip=""
    netmask=""
    gateway=""
    nameservers=""
    ntpservers=""
    repo=""
    keyfiles=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --release|--kickstart|--cmdline|--join-domain|--join-user|--join-password|--hostname|--ip|--netmask|--gateway|--nameserver|--ntp-server|--repo|--branch|--sshkey|--organization|--org-name|--ad-ou-dn|--org-mail|--account-pattern|--affiliation|--sikt-account|--public-name|--smtp-host|--slapd-idle-timeout|--slapd-write-timeout|--connection-limit|--two-factor|--acme-server|--acme-eab-kid|--acme-eab-hmac-key|--acme-eab-hmac-key-file|--ignore-account-file|--contact-email)
                if [[ $# -lt 2 ]]; then
                    build_iso_log "$1 needs a value"
                    build_iso_usage
                    exit 2
                fi
                case "$1" in
                    --release) release="$2" ;;
                    --kickstart) kickstart="$2" ;;
                    --cmdline) cmdline="$2" ;;
                    --join-domain) join_domain="$2" ;;
                    --join-user) join_user="$2" ;;
                    --join-password) join_password="$2" ;;
                    --hostname) hostname="$2" ;;
                    --ip) ip="$2" ;;
                    --netmask) netmask="$2" ;;
                    --gateway) gateway="$2" ;;
                    --nameserver) nameservers="$2" ;;
                    --ntp-server) ntpservers="${ntpservers:+$ntpservers,}$2" ;;
                    --repo) repo="$2" ;;
                    --branch) BUILD_ISO_BRANCH="$2" ;;
                    --sshkey) keyfiles+=("$2") ;;
                    --organization|--org-name|--ad-ou-dn|--org-mail|--account-pattern|--affiliation|--sikt-account|--public-name|--smtp-host|--slapd-idle-timeout|--slapd-write-timeout|--connection-limit|--two-factor) BUILD_ISO_PREFILL+=("$1" "$2") ;;
                    --acme-server) BUILD_ISO_ACME_SERVER="$2" ;;
                    --acme-eab-kid) BUILD_ISO_ACME_EAB_KID="$2" ;;
                    --acme-eab-hmac-key) build_iso_hmac_once key || exit 1; BUILD_ISO_ACME_EAB_HMAC_KEY="$2" ;;
                    --acme-eab-hmac-key-file) build_iso_hmac_once file || exit 1; build_iso_read_hmac "$2" || exit 1 ;;
                    --ignore-account-file) build_iso_read_ignore "$2" || exit 1 ;;
                    --contact-email) build_iso_check_contact "$2" || exit 1 ;;
                esac
                shift 2
                ;;
            --release=*) release="${1#*=}"; shift ;;
            --kickstart=*) kickstart="${1#*=}"; shift ;;
            --cmdline=*) cmdline="${1#*=}"; shift ;;
            --join-domain=*) join_domain="${1#*=}"; shift ;;
            --join-user=*) join_user="${1#*=}"; shift ;;
            --join-password=*) join_password="${1#*=}"; shift ;;
            --hostname=*) hostname="${1#*=}"; shift ;;
            --ip=*) ip="${1#*=}"; shift ;;
            --netmask=*) netmask="${1#*=}"; shift ;;
            --gateway=*) gateway="${1#*=}"; shift ;;
            --nameserver=*) nameservers="${1#*=}"; shift ;;
            --ntp-server=*) ntpservers="${ntpservers:+$ntpservers,}${1#*=}"; shift ;;
            --repo=*) repo="${1#*=}"; shift ;;
            --branch=*) BUILD_ISO_BRANCH="${1#*=}"; shift ;;
            --sshkey=*) keyfiles+=("${1#*=}"); shift ;;
            --organization=*|--org-name=*|--ad-ou-dn=*|--org-mail=*|--account-pattern=*|--affiliation=*|--sikt-account=*|--public-name=*|--smtp-host=*|--slapd-idle-timeout=*|--slapd-write-timeout=*|--connection-limit=*|--two-factor=*) BUILD_ISO_PREFILL+=("${1%%=*}" "${1#*=}"); shift ;;
            --acme-server=*) BUILD_ISO_ACME_SERVER="${1#*=}"; shift ;;
            --acme-eab-kid=*) BUILD_ISO_ACME_EAB_KID="${1#*=}"; shift ;;
            --acme-eab-hmac-key=*) build_iso_hmac_once key || exit 1; BUILD_ISO_ACME_EAB_HMAC_KEY="${1#*=}"; shift ;;
            --acme-eab-hmac-key-file=*) build_iso_hmac_once file || exit 1; build_iso_read_hmac "${1#*=}" || exit 1; shift ;;
            --ignore-account-file=*) build_iso_read_ignore "${1#*=}" || exit 1; shift ;;
            --contact-email=*) build_iso_check_contact "${1#*=}" || exit 1; shift ;;
            --debug) BUILD_ISO_DEBUG="yes"; shift ;;
            --allow-weak-dc-key) BUILD_ISO_WEAK_KEY="yes"; shift ;;
            --add-rc4) BUILD_ISO_ADD_RC4="yes"; shift ;;
            --help) build_iso_usage; exit 0 ;;
            *) build_iso_log "unknown option $1"; build_iso_usage; exit 2 ;;
        esac
    done
    [[ -n "$release" && -n "$kickstart" ]] || { build_iso_usage; exit 2; }
    # The join domain is the AD domain, and DOMAIN of the env file with it.
    if [[ -n "$join_domain" ]] && build_iso_is_template "$kickstart"; then
        BUILD_ISO_PREFILL+=(--domain "$(echo "$join_domain" | /usr/bin/tr 'A-Z' 'a-z')")
    fi
    # An --ip with a prefix, such as 192.0.2.10/23, gives the netmask.
    if [[ "$ip" == */* ]]; then
        prefix="${ip#*/}"
        ip="${ip%%/*}"
        if [[ ! "$prefix" =~ ^[0-9]{1,2}$ ]] || (( 10#$prefix < 1 || 10#$prefix > 32 )); then
            build_iso_log "--ip prefix must be an integer from 1 to 32, got '$prefix'"
            exit 1
        fi
        if [[ -n "$netmask" ]]; then
            build_iso_log "warning: prefix is specified, ignoring netmask"
        fi
        bits=$(( ( 0xFFFFFFFF << ( 32 - 10#$prefix ) ) & 0xFFFFFFFF ))
        netmask="$(( bits >> 24 & 255 )).$(( bits >> 16 & 255 )).$(( bits >> 8 & 255 )).$(( bits & 255 ))"
    fi
    # The host name defaults to feide.<join domain>, and the public name of
    # the proxy defaults to the host name.
    if build_iso_is_template "$kickstart"; then
        if [[ -z "$hostname" && -n "$join_domain" ]]; then
            hostname="feide.$(echo "$join_domain" | /usr/bin/tr 'A-Z' 'a-z')"
        fi
        public_name_given=""
        for (( index = 0; index < ${#BUILD_ISO_PREFILL[@]}; index += 2 )); do
            [[ "${BUILD_ISO_PREFILL[index]}" == --public-name ]] && public_name_given="yes"
        done
        if [[ -n "$hostname" && -z "$public_name_given" ]]; then
            BUILD_ISO_PREFILL+=(--public-name "$hostname")
        fi
    fi
    # Code from another repository or branch is code under test, so --repo
    # and --branch turn debug on.
    if [[ -z "$BUILD_ISO_DEBUG" && -n "$repo$BUILD_ISO_BRANCH" ]]; then
        build_iso_log "WARNING: --repo or --branch is set, turning --debug on"
        BUILD_ISO_DEBUG="yes"
    fi
    if [[ -n "$BUILD_ISO_DEBUG" ]]; then
        build_iso_log "WARNING: --debug: the host answers FEIDE requests from any address and trusts a throwaway AD CA; never use this ISO in production"
    fi
    if [[ -n "$BUILD_ISO_WEAK_KEY" ]]; then
        build_iso_log "WARNING: --allow-weak-dc-key: the proxy accepts a domain controller certificate with a key under 2048 bits; set AD_ALLOW_WEAK_KEY to false in /etc/feide/env when the domain controller has a new certificate"
    fi
    build_iso_check_tools || exit 1
    build_iso_require_root || exit 1
    # Called on its own line, not with "|| exit 1": bash turns set -e off
    # inside a function called that way, and a failed download would then
    # go unnoticed.
    build_iso "$release" "$kickstart" "$cmdline" "$join_domain" "$join_user" "$join_password" "$hostname" "$ip" "$netmask" "$gateway" "$nameservers" "$ntpservers" "$repo" ${keyfiles[@]+"${keyfiles[@]}"}
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    build_iso_main "$@"
fi
