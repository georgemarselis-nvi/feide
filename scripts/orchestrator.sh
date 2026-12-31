#!/usr/bin/bash
# scripts/orchestrator.sh
#
# Fill /etc/feide/env with the values the FEIDE proxy needs, running only the
# lookups whose answers are still missing.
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
# Sources the lookup scripts that sit next to it and consults the env file for
# each value in turn. A value already present is kept; a missing one is
# looked up and written back, so every lookup runs once and the next
# start is silent. This is what makes brreg_lookup's interactive menu
# acceptable: the operator answers it once.
#
# config/env-template lists every value below with a comment; copy it to
# /etc/feide/env to start. An empty value counts as missing.
#
# Values, in the order they are resolved:
#
#   DOMAIN                  discover_domain.sh, from the egress address
#   NAVN                    brreg_lookup.sh, from DOMAIN
#   ORGANISASJONSNUMMER     brreg_lookup.sh, from DOMAIN
#   NOREDUORGSCHEMAVERSION  set in the env file; defaults to 2.0 if absent
#   AD_SERVER               from the _ldap._tcp.dc._msdcs SRV record of
#                           DOMAIN; the first domain controller listed
#   AD_OU_DN                the OU directly under the base DN of DOMAIN
#                           that holds SIKT_ACCOUNT: Domain Controllers,
#                           Microsoft Exchange Security Groups and OUs
#                           without users are dropped, and the rest are
#                           searched for the account. No OU or more than
#                           one stops the run with the list, and
#                           AD_OU_DN is then set in the env file
#   NOREDUORGACRONYM        ad_ou_acronym.sh, from AD_SERVER and AD_OU_DN
#   AD_TLS                  how feide_people.py protects its connections
#                           to AD: ldaps (port 636) or starttls (port
#                           389, then StartTLS); ldaps when AD_SERVER
#                           answers on 636, starttls otherwise
#   ORG_MAIL                the organisation's FEIDE contact addresses,
#                           comma separated; defaults to feide@DOMAIN
#                           if not set in the env file
#   EDUPERSONAFFILIATION    the affiliations every person gets, space
#                           separated; defaults to "member employee" if
#                           absent
#   FEIDE_PEOPLE_ACCOUNT_PATTERN
#                           which account names are people; defaults to
#                           .* (every account) if not set in the env file
#   SIKT_ACCOUNT            the AD account Sikt logs in with; defaults to
#                           feide if absent. feide_people.py looks it up
#                           at start and stops when it is missing,
#                           disabled or ignored
#   SIKT_BIND_DN            from SIKT_ACCOUNT and DOMAIN:
#                           uid=<SIKT_ACCOUNT>,ou=people,<base DN>
#   DISABLE_SIKT_ADDRESS_CHECKING
#                           true answers requests from any address, for
#                           testing during development; defaults to
#                           false if absent. Must be false in production
#   FEIDE_PEOPLE_SIKT_ADDRESSES
#                           the addresses Sikt's servers connect from,
#                           space separated; defaults to the list Sikt
#                           gave if absent
#   AD_BASE_DN              optional, set in the env file; where people are
#                           searched in AD. Without it, the whole domain
#   LDAP_HOSTNAME           the public name of the proxy; defaults to
#                           feide.<DOMAIN> if absent
#   SIKT_TEST_URL           optional, set in the env file; Sikt's LDAP test tool
#                           API, called once at container start. Sikt
#                           has no such API yet (feature request
#                           registered 2026-11-10); unset, the check is
#                           skipped
#   SIKT_TEST_ACCOUNT       the account the test tool searches for;
#                           defaults to feide if absent
#   AD_BIND_METHOD          how feide_people.py authenticates to Active
#                           Directory: keytab (the machine keytab of a
#                           host joined to the domain) or certificate (a
#                           client certificate from the Active Directory
#                           certificate authority); defaults to keytab
#                           if absent
#   AD_CLIENT_ACCOUNT       set in the env file when AD_BIND_METHOD is
#                           certificate; the sAMAccountName the client
#                           certificate is issued for
#
# Anything that can neither be found in the env file nor derived stops the run
# with a message naming the variable to add. Nothing is asked for
# interactively except brreg_lookup's own menu, which a run without a
# terminal (the feide-orchestrator unit) answers with abort; NAVN and
# ORGANISASJONSNUMMER are then set in the env file or by prefill_env.sh.
#
# The lookups in Active Directory (AD_OU_DN, NOREDUORGACRONYM) need a
# Kerberos ticket. When none is valid and the machine keytab exists, the
# script gets one for the machine account itself (kinit -k) into its own
# credentials cache, which it removes when it ends.
#
# scripts/prefill_env.sh writes values into the env file before the first
# run; this script keeps them.
#
# The CA certificates of Active Directory are fetched too. feide_people.py
# trusts a domain controller only when a CA in
# /etc/pki/tls/certs/ad-ca.crt signed its certificate. Active Directory
# publishes its CA certificates in the directory, under
# CN=Certification Authorities,CN=Public Key Services,CN=Services in the
# configuration partition. When the file is missing, empty or the
# throwaway certificate of a --debug installation, the script reads every
# certificate there, with the Kerberos ticket and over a connection
# Kerberos signs, and writes them to the file. Kerberos proves the answer
# comes from a domain controller of the domain, so the certificates need
# no other check. A file the operator placed is kept. A failed fetch is
# reported and does not stop the run; the file is then placed by hand. To
# fetch again, after the CA was renewed, delete the file and run again.
#
# The credentials for Active Directory are checked last. With keytab, a
# missing machine keytab stops the run and tells the operator to run
# join_domain.sh first; joining a domain is provisioning done once by
# hand, not something this script does. With certificate, a missing
# client certificate (/etc/pki/tls/certs/ad-client.crt) or key
# (/etc/pki/tls/private/ad-client.key) stops the run.
#
# Ends by printing every value it is running with, the organisation
# number first, since a wrong number breaks service activation in the
# FEIDE customer portal and is the first thing to check.
#
# Executed directly, it runs as root only: it writes the env file and
# reads the machine keytab, both owned by root. Run by any other user, it
# stops with a message to run it again with sudo.
#
# Usable two ways:
#   - executed directly: fills the env file (first argument, default
#     /etc/feide/env, where the container reads it)
#     and prints the summary, exit 1 on failure
#   - sourced ("source orchestrator.sh"): defines the functions below and
#     does nothing else

set -eu

ORCHESTRATOR_DIR=$(/usr/bin/dirname "${BASH_SOURCE[0]}")
ORCHESTRATOR_ENV_FILE="${ORCHESTRATOR_ENV_FILE:-/etc/feide/env}"
ORCHESTRATOR_KEYTAB="${ORCHESTRATOR_KEYTAB:-/etc/krb5.keytab}"
ORCHESTRATOR_AD_CLIENT_CERT="${ORCHESTRATOR_AD_CLIENT_CERT:-/etc/pki/tls/certs/ad-client.crt}"
ORCHESTRATOR_AD_CLIENT_KEY="${ORCHESTRATOR_AD_CLIENT_KEY:-/etc/pki/tls/private/ad-client.key}"
ORCHESTRATOR_CCACHE="${ORCHESTRATOR_CCACHE:-/run/feide-orchestrator.ccache}"
ORCHESTRATOR_AD_CA="${ORCHESTRATOR_AD_CA:-/etc/pki/tls/certs/ad-ca.crt}"
# The start of the common name of the throwaway CA
# config/feide.ks.template makes for a --debug installation. Only the
# part before the comma: certtool prints a comma inside a name with a
# backslash before it, so the whole name never matches its output.
ORCHESTRATOR_THROWAWAY_CA="FEIDE throwaway AD CA"
# How the AD CA file came to be, for the summary.
ORCHESTRATOR_AD_CA_SOURCE=""
ORCHESTRATOR_DEFAULT_SCHEMA_VERSION="2.0"
ORCHESTRATOR_DEFAULT_AFFILIATION="member employee"
ORCHESTRATOR_DEFAULT_SIKT_ACCOUNT="feide"
ORCHESTRATOR_DEFAULT_SIKT_ADDRESSES="13.49.2.131 13.49.86.217 13.49.194.146 18.192.97.158 18.193.183.248 18.198.58.80 2a05:d016:15b:5a00::/56 2a05:d014:909:ad00::/56"

orchestrator_usage() {
    echo "usage: $0 [env-file]" >&2
    echo "example: $0 /etc/feide/env" >&2
    return 2
}

# Stops the run unless it runs as root.
orchestrator_require_root() {
    [[ $EUID -eq 0 ]] && return 0
    echo "$0: must run as root. Run with sudo: sudo $0" >&2
    return 1
}

orchestrator_load_scripts() {
    source "$ORCHESTRATOR_DIR/discover_domain.sh"
    source "$ORCHESTRATOR_DIR/brreg_lookup.sh"
    source "$ORCHESTRATOR_DIR/ad_ou_acronym.sh"
}

# Creates the env file if absent and loads what it holds.
orchestrator_load_env() {
    # source looks up a bare name like "env" in PATH, not in the
    # current directory, so a name without a slash gets "./" in front.
    case "$ORCHESTRATOR_ENV_FILE" in
        */*) ;;
        *) ORCHESTRATOR_ENV_FILE="./$ORCHESTRATOR_ENV_FILE" ;;
    esac
    /usr/bin/mkdir -p "$(/usr/bin/dirname "$ORCHESTRATOR_ENV_FILE")"
    [[ -f "$ORCHESTRATOR_ENV_FILE" ]] || /usr/bin/touch "$ORCHESTRATOR_ENV_FILE"
    source "$ORCHESTRATOR_ENV_FILE"
}

# Takes a variable name. Returns 0 if it is set and non-empty.
orchestrator_has() {
    [[ -n "${!1:-}" ]]
}

# Takes a variable name and a value. Sets it in the shell and in the
# env file, replacing any earlier line for the same name. The env file is
# sourced as root, and some values come from outside (reverse DNS, the
# Brønnøysund register), so the value is written in single quotes, with
# each single quote inside it closed, escaped and reopened ('\''); the
# shell expands nothing inside single quotes. A value with a line break
# is refused: deleting the old line would leave the rest of it behind
# as a line of its own.
orchestrator_set() {
    if [[ "$2" == *$'\n'* ]]; then
        echo "$0: refusing a line break in the value of $1" >&2
        return 1
    fi
    printf -v "$1" '%s' "$2"
    quoted=$(printf '%s' "$2" | /usr/bin/sed "s/'/'\\\\''/g")
    /usr/bin/sed -i "/^$1=/d" "$ORCHESTRATOR_ENV_FILE"
    printf "%s='%s'\n" "$1" "$quoted" >> "$ORCHESTRATOR_ENV_FILE"
}

# Takes a variable name and a hint. Stops with a message if the value
# is missing and cannot be derived.
orchestrator_require() {
    orchestrator_has "$1" && return 0
    echo "$0: $1 is not set and cannot be derived. Add it to $ORCHESTRATOR_ENV_FILE, for example $1=\"$2\", and run again." >&2
    return 1
}

# Takes a name. Returns 0 when it is a host name or an IPv4 address:
# letters, digits and hyphens in labels joined by dots, nothing else. A
# name that passes holds no character the shell or an LDAP URL reads as
# anything but itself.
orchestrator_is_hostname() {
    [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$ ]]
}

# Takes a domain. Prints the first domain controller from its SRV
# record, or nothing. The name comes from DNS, which anyone on the path
# can answer, so a name that is not a host name is refused and logged,
# and nothing is printed.
orchestrator_first_dc() {
    first=$(/usr/bin/dig +short SRV "_ldap._tcp.dc._msdcs.$1" 2>/dev/null | /usr/bin/sort -n | /usr/bin/awk 'NR==1 {sub(/\.$/, "", $4); print $4}')
    [[ -n "$first" ]] || return 0
    if ! orchestrator_is_hostname "$first"; then
        echo "$0: DNS names a domain controller for $1 that is not a host name; refused: $(printf '%q' "$first")" >&2
        return 0
    fi
    printf '%s\n' "$first"
}

orchestrator_resolve_domain() {
    orchestrator_has DOMAIN && return 0
    domain=$(discover_domain) || return 1
    orchestrator_set DOMAIN "$domain"
}

orchestrator_resolve_brreg() {
    orchestrator_has NAVN && orchestrator_has ORGANISASJONSNUMMER && return 0
    # brreg_lookup prints plain lines, never shell code: the name comes
    # from the register and is only ever assigned, not evaluated.
    result=$(brreg_lookup "$DOMAIN") || return 1
    ORGANISASJONSNUMMER=$(printf '%s\n' "$result" | /usr/bin/sed -n 1p)
    NAVN=$(printf '%s\n' "$result" | /usr/bin/sed -n 2p)
    orchestrator_set NAVN "$NAVN" || return 1
    orchestrator_set ORGANISASJONSNUMMER "$ORGANISASJONSNUMMER"
}

orchestrator_resolve_schema_version() {
    orchestrator_has NOREDUORGSCHEMAVERSION && return 0
    orchestrator_set NOREDUORGSCHEMAVERSION "$ORCHESTRATOR_DEFAULT_SCHEMA_VERSION"
}

orchestrator_resolve_sikt_addresses() {
    orchestrator_has FEIDE_PEOPLE_SIKT_ADDRESSES && return 0
    orchestrator_set FEIDE_PEOPLE_SIKT_ADDRESSES "$ORCHESTRATOR_DEFAULT_SIKT_ADDRESSES"
}

orchestrator_resolve_ldap_hostname() {
    orchestrator_has LDAP_HOSTNAME && return 0
    orchestrator_set LDAP_HOSTNAME "feide.$DOMAIN"
}

orchestrator_resolve_sikt_test() {
    orchestrator_has SIKT_TEST_ACCOUNT && return 0
    orchestrator_set SIKT_TEST_ACCOUNT feide
}

# AD_SERVER is the first domain controller DNS names for DOMAIN. At boot
# DNS may not answer yet, so the lookup is tried 5 times, waiting 5, 10,
# 20 and 40 seconds between the tries. An AD_SERVER already in the env
# file is used only when it is a host name.
orchestrator_resolve_ad_server() {
    if orchestrator_has AD_SERVER; then
        orchestrator_is_hostname "$AD_SERVER" && return 0
        echo "$0: AD_SERVER in $ORCHESTRATOR_ENV_FILE is not a host name: $(printf '%q' "$AD_SERVER")" >&2
        return 1
    fi
    try=1
    for wait in 5 10 20 40 0; do
        dc=$(orchestrator_first_dc "$DOMAIN")
        if [[ -n "$dc" ]]; then
            orchestrator_set AD_SERVER "$dc"
            return 0
        fi
        if [[ "$wait" -gt 0 ]]; then
            echo "$0: no domain controller found for $DOMAIN in DNS, try $try of 5; trying again in $wait seconds" >&2
            /usr/bin/sleep "$wait"
        fi
        try=$((try + 1))
    done
    echo "$0: AD/DNS was not responding." >&2
    orchestrator_require AD_SERVER "dc01.$DOMAIN"
}

# Takes nothing. Makes sure a Kerberos ticket is there for the lookups in
# Active Directory: an existing valid ticket is used as it is; otherwise
# the first machine account principal (NAME$@REALM) of the machine keytab
# gets one in ORCHESTRATOR_CCACHE.
orchestrator_kinit() {
    /usr/bin/klist -s 2>/dev/null && return 0
    if [[ ! -f "$ORCHESTRATOR_KEYTAB" ]]; then
        echo "$0: no Kerberos ticket and no keytab at $ORCHESTRATOR_KEYTAB. Run join_domain.sh $DOMAIN as root on this host first, then run again." >&2
        return 1
    fi
    principal=$(/usr/bin/klist -k "$ORCHESTRATOR_KEYTAB" | /usr/bin/awk '$2 ~ /\$@/ {print $2; exit}')
    if [[ -z "$principal" ]]; then
        echo "$0: $ORCHESTRATOR_KEYTAB holds no machine account principal (NAME\$@REALM)" >&2
        return 1
    fi
    export KRB5CCNAME="FILE:$ORCHESTRATOR_CCACHE"
    if ! /usr/bin/kinit -k -t "$ORCHESTRATOR_KEYTAB" "$principal"; then
        echo "$0: kinit as $principal from $ORCHESTRATOR_KEYTAB failed" >&2
        return 1
    fi
}

# Takes nothing. Removes the credentials cache orchestrator_kinit made.
orchestrator_kdestroy() {
    [[ "${KRB5CCNAME:-}" == "FILE:$ORCHESTRATOR_CCACHE" ]] || return 0
    /usr/bin/kdestroy -q 2>/dev/null || true
}

# Takes a server and a base DN. Prints the DN of every OU directly under
# the base, one per line, Domain Controllers and Microsoft Exchange
# Security Groups (made by Exchange setup, groups only) left out.
orchestrator_list_ous() {
    /usr/bin/ldapsearch -LLL -Q -Y GSSAPI -o ldif-wrap=no -H "ldap://$1" -b "$2" -s one '(objectClass=organizationalUnit)' 1.1 | while IFS= read -r line; do
        case "$line" in
            'dn:: '*) printf '%s\n' "${line#dn:: }" | /usr/bin/base64 -d; echo ;;
            'dn: '*) printf '%s\n' "${line#dn: }" ;;
        esac
    done | /usr/bin/grep -iv -e '^OU=Domain Controllers,' -e '^OU=Microsoft Exchange Security Groups,'
}

# Takes a server, a base DN and an LDAP filter. Returns 0 when at least
# one user under the base matches the filter.
orchestrator_has_user() {
    /usr/bin/ldapsearch -LLL -Q -Y GSSAPI -o ldif-wrap=no -z 1 -H "ldap://$1" -b "$2" -s sub "(&(objectCategory=person)(objectClass=user)$3)" 1.1 2>/dev/null | /usr/bin/grep -q '^dn'
}

# Takes a server, a base DN and an LDAP filter. Prints the DN of the
# first user under the base (whole subtree) that matches the filter, and
# nothing when none matches. A base64 DN (dn::) is decoded.
orchestrator_user_dn() {
    /usr/bin/ldapsearch -LLL -Q -Y GSSAPI -o ldif-wrap=no -z 1 -H "ldap://$1" -b "$2" -s sub "(&(objectCategory=person)(objectClass=user)$3)" 1.1 2>/dev/null | while IFS= read -r line; do
        case "$line" in
            'dn:: '*) printf '%s\n' "${line#dn:: }" | /usr/bin/base64 -d; echo ;;
            'dn: '*) printf '%s\n' "${line#dn: }" ;;
        esac
    done
}

# AD_OU_DN is the OU directly under the base DN that holds SIKT_ACCOUNT.
# One recursive search finds the account wherever it lives under the base
# DN. When the account does not exist yet or sits outside every OU
# (CN=Users), the first OU directly under the base that holds users is
# taken and a line says so.
orchestrator_resolve_ou() {
    orchestrator_has AD_OU_DN && return 0
    base=$(echo "$DOMAIN" | /usr/bin/sed 's/\./,DC=/g; s/^/DC=/')
    # The account name goes into an LDAP filter, so only the characters an
    # sAMAccountName is made of are let through.
    if [[ ! "$SIKT_ACCOUNT" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo "$0: SIKT_ACCOUNT holds characters an account name does not have: $SIKT_ACCOUNT" >&2
        return 1
    fi
    dn=$(orchestrator_user_dn "$AD_SERVER" "$base" "(sAMAccountName=$SIKT_ACCOUNT)")
    if [[ -n "$dn" ]]; then
        # The container directly under the base: the last component left
        # when the base is taken off the end of the account DN.
        # An account outside every OU (CN=Users) falls through to the
        # first OU with users, because CN=Users has no 'ou' attribute.
        rest="${dn%,"$base"}"
        top="${rest##*,}"
        if [[ "$rest" != "$dn" && "${top^^}" == OU=* ]]; then
            orchestrator_set AD_OU_DN "$top,$base"
            return 0
        fi
    fi
    # The account does not exist yet or sits outside every OU: AD_OU_DN
    # only gives the acronym, so the first OU directly under the base that
    # holds users is taken.
    while IFS= read -r ou; do
        [[ -n "$ou" ]] || continue
        if orchestrator_has_user "$AD_SERVER" "$ou" ""; then
            echo "$0: SIKT_ACCOUNT $SIKT_ACCOUNT is in no OU under $base on $AD_SERVER; AD_OU_DN taken from the first OU with users: $ou" >&2
            orchestrator_set AD_OU_DN "$ou"
            return 0
        fi
    done <<< "$(orchestrator_list_ous "$AD_SERVER" "$base" || true)"
    echo "$0: SIKT_ACCOUNT $SIKT_ACCOUNT is in no OU under $base on $AD_SERVER and no OU directly under it holds users." >&2
    orchestrator_require AD_OU_DN "OU=XYZ,$base"
    return 1
}

orchestrator_resolve_acronym() {
    orchestrator_has NOREDUORGACRONYM && return 0
    orchestrator_resolve_ad_server || return 1
    orchestrator_has SIKT_ACCOUNT || orchestrator_set SIKT_ACCOUNT "$ORCHESTRATOR_DEFAULT_SIKT_ACCOUNT" || return 1
    orchestrator_kinit || return 1
    orchestrator_resolve_ou || return 1
    # ad_ou_acronym prints the bare value, never shell code: the name comes
    # from AD and is only ever assigned, not evaluated.
    NOREDUORGACRONYM=$(ad_ou_acronym "$AD_SERVER" "$AD_OU_DN") || return 1
    orchestrator_set NOREDUORGACRONYM "$NOREDUORGACRONYM"
}

# Port 636 is often filtered between a host and its domain controllers
# while 389 is open; StartTLS on 389 gives the same protection.
orchestrator_resolve_ad_tls() {
    orchestrator_has AD_TLS && return 0
    orchestrator_resolve_ad_server || return 1
    # The name goes to bash as an argument, never inside the command
    # text, so bash cannot read any part of it as a command.
    if /usr/bin/timeout 5 /usr/bin/bash -c 'exec 3<>"/dev/tcp/$1/636"' bash "$AD_SERVER" 2>/dev/null; then
        orchestrator_set AD_TLS ldaps
    else
        echo "$0: $AD_SERVER does not answer on 636; using StartTLS on 389" >&2
        orchestrator_set AD_TLS starttls
    fi
}

orchestrator_resolve_by_hand() {
    orchestrator_has ORG_MAIL || orchestrator_set ORG_MAIL "feide@$DOMAIN" || return 1
    orchestrator_has EDUPERSONAFFILIATION || orchestrator_set EDUPERSONAFFILIATION "$ORCHESTRATOR_DEFAULT_AFFILIATION" || return 1
    orchestrator_has FEIDE_PEOPLE_ACCOUNT_PATTERN || orchestrator_set FEIDE_PEOPLE_ACCOUNT_PATTERN '.*' || return 1
}

orchestrator_resolve_address_checking() {
    orchestrator_has DISABLE_SIKT_ADDRESS_CHECKING && return 0
    orchestrator_set DISABLE_SIKT_ADDRESS_CHECKING false
}

# The DN Sikt logs in with is built here rather than typed, since the
# FEIDE server only accepts the form uid=<account>,ou=people,<base DN>.
orchestrator_resolve_sikt() {
    orchestrator_has SIKT_BIND_DN && return 0
    orchestrator_has SIKT_ACCOUNT || orchestrator_set SIKT_ACCOUNT "$ORCHESTRATOR_DEFAULT_SIKT_ACCOUNT" || return 1
    # The DN ends up inside quotes in slapd.conf, so only the characters
    # an account name is made of are let through.
    if [[ ! "$SIKT_ACCOUNT" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo "$0: SIKT_ACCOUNT holds characters an account name does not have: $SIKT_ACCOUNT" >&2
        return 1
    fi
    base=$(echo "$DOMAIN" | /usr/bin/sed 's/\./,dc=/g; s/^/dc=/')
    orchestrator_set SIKT_BIND_DN "uid=$SIKT_ACCOUNT,ou=people,$base"
}

# Takes a server. Prints the DN of the configuration partition of the
# forest, read from the root entry, or nothing.
orchestrator_configuration_dn() {
    /usr/bin/ldapsearch -LLL -Q -Y GSSAPI -O minssf=1 -o ldif-wrap=no -H "ldap://$1" -b "" -s base configurationNamingContext 2>/dev/null | /usr/bin/awk -F': ' '/^configurationNamingContext:/ {print $2; exit}'
}

# Takes a server and the DN of the configuration partition. Prints every
# CA certificate Active Directory publishes, in PEM. The connection is
# signed by Kerberos (minssf=1), so nobody on the network can put a
# certificate of their own in the answer.
orchestrator_read_ad_ca() {
    /usr/bin/ldapsearch -LLL -Q -Y GSSAPI -O minssf=1 -o ldif-wrap=no -H "ldap://$1" -b "CN=Certification Authorities,CN=Public Key Services,CN=Services,$2" -s one '(objectClass=certificationAuthority)' cACertificate 2>/dev/null | while IFS= read -r line; do
        case "$line" in
            'cACertificate:: '*|'cACertificate;binary:: '*)
                echo "-----BEGIN CERTIFICATE-----"
                printf '%s\n' "${line#*:: }" | /usr/bin/fold -w 64
                echo "-----END CERTIFICATE-----"
                ;;
        esac
    done
}

# Takes nothing. Returns 0 when the AD CA file must be fetched: it is
# missing, empty or the throwaway certificate of a --debug installation.
orchestrator_ad_ca_wanted() {
    [[ -s "$ORCHESTRATOR_AD_CA" ]] || return 0
    /usr/bin/certtool --certificate-info --infile "$ORCHESTRATOR_AD_CA" 2>/dev/null | /usr/bin/grep -qF "$ORCHESTRATOR_THROWAWAY_CA"
}

# Takes nothing. Fills the AD CA file from Active Directory when it is
# wanted. Never stops the run: on any failure it says what failed and
# leaves the file as it was, for the operator to place by hand.
orchestrator_resolve_ad_ca() {
    if ! orchestrator_ad_ca_wanted; then
        ORCHESTRATOR_AD_CA_SOURCE="kept as found"
        return 0
    fi
    ORCHESTRATOR_AD_CA_SOURCE="NOT fetched; place the CA certificate of Active Directory there by hand"
    if ! orchestrator_resolve_ad_server || ! orchestrator_kinit; then
        echo "$0: cannot fetch the CA certificates of Active Directory for $ORCHESTRATOR_AD_CA without a domain controller and a Kerberos ticket" >&2
        return 0
    fi
    configuration=$(orchestrator_configuration_dn "$AD_SERVER") || configuration=""
    if [[ -z "$configuration" ]]; then
        echo "$0: $AD_SERVER did not give the configuration partition; $ORCHESTRATOR_AD_CA is not fetched" >&2
        return 0
    fi
    fetched=$(/usr/bin/mktemp "$ORCHESTRATOR_AD_CA.XXXXXX") || return 0
    orchestrator_read_ad_ca "$AD_SERVER" "$configuration" > "$fetched" || true
    count=$(/usr/bin/grep -c '^-----BEGIN CERTIFICATE-----$' "$fetched") || count=0
    if (( count == 0 )); then
        echo "$0: Active Directory publishes no CA certificate under CN=Certification Authorities,CN=Public Key Services,CN=Services,$configuration; $ORCHESTRATOR_AD_CA is not fetched" >&2
        /usr/bin/rm -f "$fetched"
        return 0
    fi
    if ! /usr/bin/certtool --certificate-info --infile "$fetched" > /dev/null 2>&1; then
        echo "$0: the CA certificates read from $AD_SERVER do not parse; $ORCHESTRATOR_AD_CA is not fetched" >&2
        /usr/bin/rm -f "$fetched"
        return 0
    fi
    /usr/bin/chmod 0644 "$fetched"
    if ! /usr/bin/mv -f "$fetched" "$ORCHESTRATOR_AD_CA"; then
        /usr/bin/rm -f "$fetched"
        return 0
    fi
    ORCHESTRATOR_AD_CA_SOURCE="fetched from $AD_SERVER, $count certificates"
    echo "$0: wrote $count CA certificates of Active Directory from $AD_SERVER to $ORCHESTRATOR_AD_CA" >&2
}

orchestrator_resolve_bind_method() {
    orchestrator_has AD_BIND_METHOD || orchestrator_set AD_BIND_METHOD keytab
    case "$AD_BIND_METHOD" in
        keytab) return 0 ;;
        certificate) orchestrator_require AD_CLIENT_ACCOUNT feide ;;
        *)
            echo "$0: AD_BIND_METHOD in $ORCHESTRATOR_ENV_FILE is neither keytab nor certificate: $AD_BIND_METHOD" >&2
            return 1
            ;;
    esac
}

orchestrator_resolve_credentials() {
    if [[ "$AD_BIND_METHOD" == keytab ]]; then
        [[ -f "$ORCHESTRATOR_KEYTAB" ]] && return 0
        echo "$0: no keytab at $ORCHESTRATOR_KEYTAB. Run join_domain.sh $DOMAIN as root on this host first, then run again." >&2
        return 1
    fi
    if [[ ! -f "$ORCHESTRATOR_AD_CLIENT_CERT" ]]; then
        echo "$0: no Active Directory client certificate at $ORCHESTRATOR_AD_CLIENT_CERT. Place the certificate the Active Directory certificate authority issued for $AD_CLIENT_ACCOUNT there, then run again." >&2
        return 1
    fi
    if [[ ! -f "$ORCHESTRATOR_AD_CLIENT_KEY" ]]; then
        echo "$0: no Active Directory client key at $ORCHESTRATOR_AD_CLIENT_KEY. Place the key there, owned feide-in-a-box:feide-in-a-box with mode 0400, then run again." >&2
        return 1
    fi
}

# Takes a name and a value. Prints one summary line, the name padded to
# the longest name and followed by a tab.
orchestrator_show() {
    printf '  %-29s\t%s\n' "$1" "$2"
}

orchestrator_summary() {
    # The same derivation the entrypoint makes at start.
    base_dn=$(echo "$DOMAIN" | /usr/bin/sed 's/\./,dc=/g; s/^/dc=/')
    echo
    echo "FEIDE proxy settings ($ORCHESTRATOR_ENV_FILE):"
    echo
    orchestrator_show ORGANISASJONSNUMMER "$ORGANISASJONSNUMMER"
    orchestrator_show NAVN "$NAVN"
    orchestrator_show NOREDUORGACRONYM "$NOREDUORGACRONYM"
    orchestrator_show DOMAIN "$DOMAIN"
    orchestrator_show BASE_DN "$base_dn (derived from DOMAIN)"
    orchestrator_show NOREDUORGSCHEMAVERSION "$NOREDUORGSCHEMAVERSION"
    orchestrator_show AD_SERVER "$AD_SERVER"
    orchestrator_show AD_TLS "$AD_TLS"
    orchestrator_show AD_OU_DN "$AD_OU_DN"
    if orchestrator_has AD_BASE_DN; then
        orchestrator_show AD_BASE_DN "$AD_BASE_DN"
    else
        orchestrator_show AD_BASE_DN "$(echo "$base_dn" | /usr/bin/tr 'a-z' 'A-Z') (derived from DOMAIN; set AD_BASE_DN to narrow it)"
    fi
    orchestrator_show SIKT_ACCOUNT "$SIKT_ACCOUNT"
    orchestrator_show SIKT_BIND_DN "$SIKT_BIND_DN"
    orchestrator_show ORG_MAIL "$ORG_MAIL"
    orchestrator_show EDUPERSONAFFILIATION "$EDUPERSONAFFILIATION"
    orchestrator_show FEIDE_PEOPLE_ACCOUNT_PATTERN "$FEIDE_PEOPLE_ACCOUNT_PATTERN"
    orchestrator_show FEIDE_PEOPLE_SIKT_ADDRESSES "$FEIDE_PEOPLE_SIKT_ADDRESSES"
    orchestrator_show LDAP_HOSTNAME "$LDAP_HOSTNAME"
    orchestrator_show DISABLE_SIKT_ADDRESS_CHECKING "$DISABLE_SIKT_ADDRESS_CHECKING"
    if orchestrator_has SIKT_TEST_URL; then
        orchestrator_show SIKT_TEST_URL "$SIKT_TEST_URL"
        orchestrator_show SIKT_TEST_ACCOUNT "$SIKT_TEST_ACCOUNT"
    else
        orchestrator_show SIKT_TEST_URL "(unset; the Sikt test tool check is skipped)"
    fi
    orchestrator_show AD_BIND_METHOD "$AD_BIND_METHOD"
    if [[ "$AD_BIND_METHOD" == keytab ]]; then
        orchestrator_show keytab "$ORCHESTRATOR_KEYTAB"
    else
        orchestrator_show AD_CLIENT_ACCOUNT "$AD_CLIENT_ACCOUNT"
        orchestrator_show "AD client certificate" "$ORCHESTRATOR_AD_CLIENT_CERT"
        orchestrator_show "AD client key" "$ORCHESTRATOR_AD_CLIENT_KEY"
    fi
    orchestrator_show "AD CA certificate" "$ORCHESTRATOR_AD_CA ($ORCHESTRATOR_AD_CA_SOURCE)"
    echo
    echo "Check the organisation number against Brønnøysundregisteret before going further."
}

orchestrator() {
    orchestrator_load_scripts
    orchestrator_load_env
    orchestrator_resolve_domain || return 1
    orchestrator_resolve_brreg || return 1
    orchestrator_resolve_schema_version || return 1
    orchestrator_resolve_sikt_addresses || return 1
    orchestrator_resolve_ldap_hostname || return 1
    orchestrator_resolve_sikt_test || return 1
    orchestrator_resolve_acronym || return 1
    orchestrator_resolve_ad_tls || return 1
    orchestrator_resolve_by_hand || return 1
    orchestrator_resolve_sikt || return 1
    orchestrator_resolve_address_checking || return 1
    orchestrator_resolve_bind_method || return 1
    orchestrator_resolve_credentials || return 1
    orchestrator_resolve_ad_ca
    orchestrator_summary
}

orchestrator_main() {
    [[ $# -le 1 ]] || { orchestrator_usage; exit 2; }
    [[ $# -eq 1 ]] && ORCHESTRATOR_ENV_FILE="$1"
    orchestrator_require_root "$@" || exit 1
    trap orchestrator_kdestroy EXIT
    orchestrator || exit 1
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    orchestrator_main "$@"
fi
