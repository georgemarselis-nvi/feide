#!/usr/bin/bash
# scripts/entrypoint.sh
#
# Container start for the FEIDE proxy: fill the templates from the env file,
# load the organisation entry, print the settings and run slapd.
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
# Reads /etc/feide/env, written on the host by orchestrator.sh, and
# refuses to start if any value it needs is missing. Derives the LDAP
# base DN from DOMAIN (dfo.no -> dc=dfo,dc=no). Fills slapd.conf from
# its template, checks it with slaptest, prints every setting with the
# organisation number first, starts feide_people.py (which answers the
# organisation entry and the people) and slapd on LDAPS only, and then
# watches the two.
#
# Nothing here is interactive and nothing here writes a secret: the
# socket of gssproxy or the client certificate, the certificate and the
# key are mounted in by the host.
#
# AD_BIND_METHOD in the env file chooses how feide_people.py
# authenticates to Active Directory: keytab (the default) needs a host
# joined to the domain that runs gssproxy with config/gssproxy.conf;
# the machine keytab stays on the host and is not in the container.
# certificate needs a
# client certificate (/etc/pki/tls/certs/ad-client.crt) and its key
# (/etc/pki/tls/private/ad-client.key), issued by the Active Directory
# certificate authority for the account in AD_CLIENT_ACCOUNT.
#
# Two users, so that a bug in one program does not hand over the secret
# of the other:
#   ldap            slapd. Faces the network and is the only one that
#                   can read the LDAPS key.
#   feide-in-a-box  feide_people.py, user ID 636. The only one
#                   gssproxy does the Kerberos work for, and the only
#                   one that can read the client key of the certificate
#                   method.
# They meet at the Unix socket, which belongs to feide-in-a-box, mode
# 0660; the ldap user is a member of the feide-in-a-box group, and that
# membership gives it the socket and nothing else.
#
# The container starts as root, and root does five things: it loads the
# rate limit on 636 (ratelimit.nft, which needs NET_ADMIN, added in
# compose.yaml); it loads the rule that lets only the addresses in
# FEIDE_PEOPLE_SIKT_ADDRESSES open a connection to 636, read from the
# env file as text; it starts feide_people.py as feide-in-a-box; it
# starts slapd as ldap; and it watches the two. Root handles no secret.
#
# slapd without feide_people.py answers every request with an error, and
# feide_people.py without slapd answers nobody. So when either one ends,
# root writes an ALARM line and stops the container, and Docker starts
# the container again (restart in compose.yaml), with every check of the
# start.
#
# The machine keytab is not in the container. gssproxy runs on the host,
# reads /etc/krb5.keytab there and does the Kerberos work for the user
# number of feide-in-a-box alone, 636 (config/gssproxy.conf). compose.yaml
# mounts the directory of its socket, and feide_people.py sends its
# Kerberos calls through that socket (GSS_USE_PROXY, GSSPROXY_SOCKET).
# Root never reads the env file. The script runs itself again for each
# step under the user of that step:
#   --prepare  as ldap: fill slapd.conf and print the settings
#   --people   as feide-in-a-box: run feide_people.py
#   --slapd    as ldap: run slapd
#
# compose.yaml drops every capability of root except NET_ADMIN (nft),
# SETUID and SETGID (runuser).
# Started as any other user, the script stops: it cannot split the users.
#
# No key is copied. slapd reads the LDAPS key
# (/etc/pki/tls/private/feide.key) straight from the mount, so on the
# host it is ldap:ldap, mode 0400; the kickstart of the host sets that.
# feide_people.py reads the client key of the certificate method
# (/etc/pki/tls/private/ad-client.key) the same way, so on the host it
# is feide-in-a-box:feide-in-a-box, mode 0400. The host has both users
# with the numbers of the image: ldap 55, feide-in-a-box 636.
#
# slapd logs through syslog to /dev/log of the host (mounted in
# compose.yaml), and compose.yaml sets the journald log driver for the
# container, so slapd, feide_people.py and this script
# all end up in the journal of the host with readable timestamps. The stderr output
# of slapd itself carries its time as a hexadecimal Unix timestamp and
# cannot be formatted, so it is not used.
#
# After slapd is up, and only when SIKT_TEST_URL is set in the env file,
# the proxy asks the LDAP test tool of Sikt to check it from the outside:
# reachable, TLS accepted, account found. Sikt has no such API yet
# (feature request registered 2026-11-10), so the call is written
# against the request: GET <SIKT_TEST_URL>?host=<LDAP_HOSTNAME>&account=
# <SIKT_TEST_ACCOUNT>, JSON back with the keys reachable, tls and
# account, each true or false. A failed or unexpected answer is logged
# as ALARM and never stops the container.
#
# Certificates follow the AlmaLinux layout: certificates in
# /etc/pki/tls/certs, keys in /etc/pki/tls/private. Each file is mounted
# on its own, so the CA bundle of the image in /etc/pki/tls/certs stays
# visible.

set -eu

ENTRYPOINT_ENV_FILE="${ENTRYPOINT_ENV_FILE:-/etc/feide/env}"
# The socket file of the gssproxy of the host. On the host it is
# /var/lib/gssproxy/feide/feide.sock (socket in config/gssproxy.conf);
# compose.yaml mounts that directory here.
ENTRYPOINT_GSSPROXY_SOCKET=/run/feide-gssproxy/feide.sock
ENTRYPOINT_SLAPD_USER=ldap
ENTRYPOINT_PEOPLE_USER=feide-in-a-box
ENTRYPOINT_CERT=/etc/pki/tls/certs/feide.crt
ENTRYPOINT_KEY=/etc/pki/tls/private/feide.key
ENTRYPOINT_AD_CA=/etc/pki/tls/certs/ad-ca.crt
ENTRYPOINT_AD_CLIENT_CERT=/etc/pki/tls/certs/ad-client.crt
ENTRYPOINT_AD_CLIENT_KEY=/etc/pki/tls/private/ad-client.key
ENTRYPOINT_CONF=/etc/openldap/slapd.conf
ENTRYPOINT_PEOPLE=/usr/local/bin/feide_people.py
ENTRYPOINT_PEOPLE_SOCKET=/run/feide-in-a-box/feide-people.sock
# The Kerberos ticket is kept by gssproxy on the host, in its own memory
# (config/gssproxy.conf). feide_people.py gets the same kind of cache
# for what libkrb5 keeps on its side. The default of AlmaLinux,
# KEYRING:persistent:<uid>, is the kernel keyring, which Docker denies
# to containers (the keyctl system call is not in its default seccomp
# profile); libkrb5 then fails with "Invalid UID in persistent keyring
# name". A MEMORY cache is never on disk, no other process can read it
# and it is gone when its process stops.
ENTRYPOINT_PEOPLE_CCACHE=MEMORY:feide-people
# Seconds the start waits for feide_people.py to open its socket.
ENTRYPOINT_PEOPLE_WAIT=60
ENTRYPOINT_RATELIMIT=/etc/nftables/feide-ratelimit.nft
ENTRYPOINT_LIMIT_WATCH=10
ENTRYPOINT_SELF=/usr/local/bin/entrypoint.sh

entrypoint_fail() {
    echo "$0: $1" >&2
    exit 1
}

# Takes a variable name. Fails if it is unset or empty.
entrypoint_require() {
    [[ -n "${!1:-}" ]] || entrypoint_fail "$1 is not set in $ENTRYPOINT_ENV_FILE; run orchestrator.sh on the host"
}

entrypoint_load_env() {
    [[ -f "$ENTRYPOINT_ENV_FILE" ]] || entrypoint_fail "no env file at $ENTRYPOINT_ENV_FILE"
    source "$ENTRYPOINT_ENV_FILE"
    for name in DOMAIN NAVN ORGANISASJONSNUMMER NOREDUORGACRONYM NOREDUORGSCHEMAVERSION AD_SERVER SIKT_ACCOUNT SIKT_BIND_DN ORG_MAIL EDUPERSONAFFILIATION FEIDE_PEOPLE_ACCOUNT_PATTERN FEIDE_PEOPLE_SIKT_ADDRESSES LDAP_HOSTNAME; do
        entrypoint_require "$name"
    done
    AD_BIND_METHOD="${AD_BIND_METHOD:-keytab}"
    case "$AD_BIND_METHOD" in
        keytab) ;;
        certificate) entrypoint_require AD_CLIENT_ACCOUNT ;;
        *) entrypoint_fail "AD_BIND_METHOD in $ENTRYPOINT_ENV_FILE is neither keytab nor certificate: $AD_BIND_METHOD" ;;
    esac
    AD_TLS="${AD_TLS:-ldaps}"
    case "$AD_TLS" in
        ldaps|starttls) ;;
        *) entrypoint_fail "AD_TLS in $ENTRYPOINT_ENV_FILE is neither ldaps nor starttls: $AD_TLS" ;;
    esac
}

# Takes a domain, prints its base DN: dfo.no -> dc=dfo,dc=no
entrypoint_base_dn() {
    echo "$1" | /usr/bin/sed 's/\./,dc=/g; s/^/dc=/'
}

entrypoint_derive() {
    BASE_DN=$(entrypoint_base_dn "$DOMAIN")
    # Where feide_people.py searches Active Directory. The env file may narrow it
    # to the OU that holds people (for example OU=People,DC=example,DC=no);
    # without it the whole domain is searched.
    AD_BASE_DN=${AD_BASE_DN:-$(echo "$BASE_DN" | /usr/bin/tr 'a-z' 'A-Z')}
    DC=$(echo "$DOMAIN" | /usr/bin/cut -d. -f1)
    FEIDE_PEOPLE_SOCKET=$ENTRYPOINT_PEOPLE_SOCKET
    FEIDE_PEOPLE_AD_CA=$ENTRYPOINT_AD_CA
    export BASE_DN AD_BASE_DN DC DOMAIN NAVN ORGANISASJONSNUMMER NOREDUORGACRONYM NOREDUORGSCHEMAVERSION AD_SERVER SIKT_ACCOUNT SIKT_BIND_DN ORG_MAIL EDUPERSONAFFILIATION FEIDE_PEOPLE_ACCOUNT_PATTERN FEIDE_PEOPLE_SIKT_ADDRESSES FEIDE_PEOPLE_SOCKET FEIDE_PEOPLE_AD_CA
    export DISABLE_SIKT_ADDRESS_CHECKING="${DISABLE_SIKT_ADDRESS_CHECKING:-false}"
    # true makes feide_people.py accept a domain controller certificate
    # with a key under 2048 bits; false when the env file does not set it.
    export AD_ALLOW_WEAK_KEY="${AD_ALLOW_WEAK_KEY:-false}"
    # true makes feide_people.py send the two-factor attributes; true
    # when the env file does not set it.
    TWO_FACTOR="${TWO_FACTOR:-true}"
    [[ "$TWO_FACTOR" == true || "$TWO_FACTOR" == false ]] || entrypoint_fail "TWO_FACTOR in $ENTRYPOINT_ENV_FILE is neither true nor false: $TWO_FACTOR"
    # Seconds before slapd closes a connection that has sent nothing; 0
    # turns it off. 30 when the env file does not set it.
    SLAPD_IDLE_TIMEOUT="${SLAPD_IDLE_TIMEOUT:-30}"
    [[ "$SLAPD_IDLE_TIMEOUT" =~ ^[0-9]+$ ]] || entrypoint_fail "SLAPD_IDLE_TIMEOUT in $ENTRYPOINT_ENV_FILE is not an integer of 0 or more seconds: $SLAPD_IDLE_TIMEOUT"
    export SLAPD_IDLE_TIMEOUT
    # Seconds before slapd closes a connection whose client has not read
    # the answer; 0 turns it off. 30 when the env file does not set it.
    SLAPD_WRITE_TIMEOUT="${SLAPD_WRITE_TIMEOUT:-30}"
    [[ "$SLAPD_WRITE_TIMEOUT" =~ ^[0-9]+$ ]] || entrypoint_fail "SLAPD_WRITE_TIMEOUT in $ENTRYPOINT_ENV_FILE is not an integer of 0 or more seconds: $SLAPD_WRITE_TIMEOUT"
    export SLAPD_WRITE_TIMEOUT
    export AD_BIND_METHOD AD_TLS
    if [[ "$AD_BIND_METHOD" == certificate ]]; then
        export FEIDE_PEOPLE_AD_CLIENT_CERT="$ENTRYPOINT_AD_CLIENT_CERT"
        export FEIDE_PEOPLE_AD_CLIENT_KEY="$ENTRYPOINT_AD_CLIENT_KEY"
        export AD_CLIENT_ACCOUNT
    fi
}

# What slapd needs, checked as the ldap user.
entrypoint_check_slapd_mounts() {
    [[ -r "$ENTRYPOINT_CERT" ]] || entrypoint_fail "certificate $ENTRYPOINT_CERT is missing"
    [[ -r "$ENTRYPOINT_KEY" ]] || entrypoint_fail "key $ENTRYPOINT_KEY is missing or not readable by $(/usr/bin/id -un); on the host: chown ldap:ldap and chmod 0400 the key"
}

# What feide_people.py needs, checked as the feide-in-a-box user. With
# the keytab method that is the socket of gssproxy; the keytab itself is
# on the host. The client key is read straight from the mount. A file
# that is there but empty or broken is refused here with its name, since
# it would fail later as a TLS error that names no file: the Active
# Directory CA file must hold a CA certificate (certtool, from GnuTLS).
entrypoint_check_people_mounts() {
    if [[ "$AD_BIND_METHOD" == keytab ]]; then
        [[ -S "$ENTRYPOINT_GSSPROXY_SOCKET" ]] || entrypoint_fail "gssproxy socket $ENTRYPOINT_GSSPROXY_SOCKET is missing; on the host: install config/gssproxy.conf as /etc/gssproxy/80-feide.conf and start gssproxy.service"
    else
        [[ -r "$ENTRYPOINT_AD_CLIENT_CERT" ]] || entrypoint_fail "Active Directory client certificate $ENTRYPOINT_AD_CLIENT_CERT is missing"
        [[ -r "$ENTRYPOINT_AD_CLIENT_KEY" ]] || entrypoint_fail "Active Directory client key $ENTRYPOINT_AD_CLIENT_KEY is missing or not readable by $(/usr/bin/id -un); on the host: chown feide-in-a-box:feide-in-a-box and chmod 0400 the key"
    fi
    [[ -r "$ENTRYPOINT_AD_CA" ]] || entrypoint_fail "Active Directory CA certificate $ENTRYPOINT_AD_CA is missing"
    ca_info=$(/usr/bin/certtool --certificate-info --infile "$ENTRYPOINT_AD_CA" 2>/dev/null) || entrypoint_fail "Active Directory CA certificate $ENTRYPOINT_AD_CA is empty or not a certificate; put the CA certificate of Active Directory there or run orchestrator.sh on the host"
    [[ "$ca_info" == *"Certificate Authority (CA): TRUE"* ]] || entrypoint_fail "$ENTRYPOINT_AD_CA is not a CA certificate. Replace it with the CA certificate of your Active Directory."
}

entrypoint_render() {
    /usr/bin/envsubst < /etc/openldap/slapd.conf.template > "$ENTRYPOINT_CONF"
    /usr/sbin/slaptest -Q -f "$ENTRYPOINT_CONF" || entrypoint_fail "slapd.conf did not pass slaptest"
}

# Takes a name and a value. Prints one summary line, the name padded to
# the longest name and followed by a tab, the same layout as the
# orchestrator.
entrypoint_show() {
    printf '  %-30s\t%s\n' "$1" "$2"
}

entrypoint_summary() {
    echo "FEIDE proxy starting with:"
    echo
    entrypoint_show ORGANISASJONSNUMMER "$ORGANISASJONSNUMMER"
    entrypoint_show NAVN "$NAVN"
    entrypoint_show NOREDUORGACRONYM "$NOREDUORGACRONYM"
    entrypoint_show DOMAIN "$DOMAIN"
    entrypoint_show BASE_DN "$BASE_DN"
    entrypoint_show NOREDUORGSCHEMAVERSION "$NOREDUORGSCHEMAVERSION"
    entrypoint_show AD_SERVER "$AD_SERVER"
    entrypoint_show AD_TLS "$AD_TLS"
    entrypoint_show AD_BASE_DN "$AD_BASE_DN"
    entrypoint_show SIKT_ACCOUNT "$SIKT_ACCOUNT"
    entrypoint_show SIKT_BIND_DN "$SIKT_BIND_DN"
    entrypoint_show FEIDE_PEOPLE_ACCOUNT_PATTERN "$FEIDE_PEOPLE_ACCOUNT_PATTERN"
    for affiliation in $EDUPERSONAFFILIATION; do
        entrypoint_show EDUPERSONAFFILIATION "$affiliation"
    done
    for addr in ${ORG_MAIL//,/ }; do
        entrypoint_show ORG_MAIL "$addr"
    done
    for addr in $FEIDE_PEOPLE_SIKT_ADDRESSES; do
        entrypoint_show FEIDE_PEOPLE_SIKT_ADDRESSES "$addr"
    done
    entrypoint_show LDAP_HOSTNAME "$LDAP_HOSTNAME"
    entrypoint_show DISABLE_SIKT_ADDRESS_CHECKING "$DISABLE_SIKT_ADDRESS_CHECKING"
    entrypoint_show AD_ALLOW_WEAK_KEY "$AD_ALLOW_WEAK_KEY"
    entrypoint_show TWO_FACTOR "$TWO_FACTOR"
    entrypoint_show SLAPD_IDLE_TIMEOUT "$SLAPD_IDLE_TIMEOUT"
    entrypoint_show SLAPD_WRITE_TIMEOUT "$SLAPD_WRITE_TIMEOUT"
    if [[ -n "${SIKT_TEST_URL:-}" ]]; then
        entrypoint_show SIKT_TEST_URL "$SIKT_TEST_URL"
        entrypoint_show SIKT_TEST_ACCOUNT "${SIKT_TEST_ACCOUNT:-feide}"
    fi
    entrypoint_show AD_BIND_METHOD "$AD_BIND_METHOD"
    if [[ "$AD_BIND_METHOD" == keytab ]]; then
        entrypoint_show "gssproxy socket" "$ENTRYPOINT_GSSPROXY_SOCKET"
    else
        entrypoint_show AD_CLIENT_ACCOUNT "$AD_CLIENT_ACCOUNT"
        entrypoint_show "AD client certificate" "$ENTRYPOINT_AD_CLIENT_CERT"
        entrypoint_show "AD client key" "$ENTRYPOINT_AD_CLIENT_KEY"
    fi
    entrypoint_show "slapd runs as" "$ENTRYPOINT_SLAPD_USER"
    entrypoint_show "feide_people.py runs as" "$ENTRYPOINT_PEOPLE_USER"
    entrypoint_show certificate "$ENTRYPOINT_CERT"
    entrypoint_show key "$ENTRYPOINT_KEY"
    entrypoint_show "AD CA certificate" "$ENTRYPOINT_AD_CA"
    echo
    echo "The organisation number must match Brønnøysundregisteret exactly."
    echo
}

# As root: starts feide_people.py in the background as the feide-in-a-box
# user and waits up to ENTRYPOINT_PEOPLE_WAIT seconds for its socket;
# slapd cannot answer anything without it. feide_people.py opens the
# socket after its startup check, and the first lookup in Active
# Directory has taken 8 seconds and more on a real network. When the
# socket does not appear, says whether feide_people.py exited or is
# still running.
entrypoint_start_people() {
    /usr/sbin/runuser -u "$ENTRYPOINT_PEOPLE_USER" -- "$ENTRYPOINT_SELF" --people &
    people_pid=$!
    for (( second = 0; second < ENTRYPOINT_PEOPLE_WAIT; second++ )); do
        # Asked as the slapd user: root has no capability to look into
        # the directory of feide-in-a-box, and slapd is the one that has
        # to reach the socket.
        /usr/sbin/runuser -u "$ENTRYPOINT_SLAPD_USER" -- /usr/bin/test -S "$ENTRYPOINT_PEOPLE_SOCKET" && return 0
        if ! kill -0 "$people_pid" 2> /dev/null; then
            people_status=0
            wait "$people_pid" || people_status=$?
            entrypoint_fail "feide_people.py exited with code $people_status before opening $ENTRYPOINT_PEOPLE_SOCKET; the lines above say why"
        fi
        /usr/bin/sleep 1
    done
    entrypoint_fail "feide_people.py is still running after $ENTRYPOINT_PEOPLE_WAIT seconds without opening $ENTRYPOINT_PEOPLE_SOCKET; its startup check is most likely still waiting for Active Directory (AD_SERVER, port 636, or 389 with AD_TLS=starttls)"
}

# Asks the LDAP test tool of Sikt to check the proxy from the outside and
# logs the three answers. Runs in the background after slapd starts,
# waits for slapd to listen, and only logs: an ALARM line on any
# failure, never an exit. Skipped when SIKT_TEST_URL is unset.
entrypoint_sikt_test() {
    [[ -n "${SIKT_TEST_URL:-}" ]] || return 0
    /usr/bin/sleep 5
    answer=$(/usr/bin/curl -sS --fail --max-time 20 --get --data-urlencode "host=$LDAP_HOSTNAME" --data-urlencode "account=${SIKT_TEST_ACCOUNT:-feide}" "$SIKT_TEST_URL" 2>&1) || {
        echo "$0: ALARM Sikt test tool at $SIKT_TEST_URL did not answer: $answer"
        return 0
    }
    result=$(printf '%s' "$answer" | /usr/bin/python3.14 -c 'import json, sys
raw = sys.stdin.read()
try:
    d = json.loads(raw)
    keys = ("reachable", "tls", "account")
    line = " ".join("%s=%s" % (k, str(d[k]).lower()) for k in keys)
except (ValueError, KeyError, TypeError):
    print(raw[:200])
    sys.exit(2)
print(line)
sys.exit(0 if all(d[k] is True for k in keys) else 1)') && status=0 || status=$?
    case $status in
        0) echo "$0: Sikt test tool: $result" ;;
        1) echo "$0: ALARM Sikt test tool: $result" ;;
        *) echo "$0: ALARM Sikt test tool answered something other than the expected JSON: $result" ;;
    esac
}

# As root: loads the rate limit on 636 with the number of
# CONNECTION_LIMIT, read from the env file as text, 100 when it is not
# set. Fails when the rule cannot be loaded, since a proxy without the
# limit must not start quietly.
entrypoint_ratelimit() {
    connection_limit=$(entrypoint_env_text CONNECTION_LIMIT)
    connection_limit="${connection_limit:-100}"
    [[ "$connection_limit" =~ ^[1-9][0-9]*$ ]] || entrypoint_fail "CONNECTION_LIMIT in $ENTRYPOINT_ENV_FILE is not an integer of 1 or more: $connection_limit"
    /usr/bin/sed "s/@CONNECTION_LIMIT@/$connection_limit/g" "$ENTRYPOINT_RATELIMIT" | /usr/sbin/nft -f - || entrypoint_fail "could not load $ENTRYPOINT_RATELIMIT; start the container with --cap-add NET_ADMIN"
}

# As root, in the background: every ENTRYPOINT_LIMIT_WATCH seconds it
# reads the counter of the rate limit, the number of packets dropped so
# far, and prints a WARNING line when the number went up. The kernel
# cannot print the line itself: a log rule inside a container writes
# nothing unless the host sets net.netfilter.nf_log_all_netns.
entrypoint_limit_watch() {
    counter_pattern='counter packets ([0-9]+)'
    seen=0
    while true; do
        /usr/bin/sleep "$ENTRYPOINT_LIMIT_WATCH"
        listing=$(/usr/sbin/nft list chain inet feide_ratelimit input 2>/dev/null) || listing=""
        if [[ "$listing" =~ $counter_pattern ]]; then
            dropped="${BASH_REMATCH[1]}"
            if (( dropped > seen )); then
                echo "$0: WARNING: Limit of $connection_limit new connections a second reached on 636, $(( dropped - seen )) dropped in the last $ENTRYPOINT_LIMIT_WATCH seconds"
            fi
            seen="$dropped"
        else
            echo "$0: ALARM cannot read the counter of the connection limit"
        fi
    done
}

# As root: takes a variable name; prints the value of its last
# assignment in the env file with one pair of quotes around it taken
# off. The file is read as text and never run: root does not source a
# file another party writes.
entrypoint_env_text() {
    line=$(/usr/bin/grep -E "^$1=" "$ENTRYPOINT_ENV_FILE" | /usr/bin/tail -n 1) || line=""
    value="${line#*=}"
    case "$value" in
        \'*\') value="${value#\'}"; value="${value%\'}" ;;
        \"*\") value="${value#\"}"; value="${value%\"}" ;;
    esac
    printf '%s' "$value"
}

# As root: lets only the addresses of Sikt open a connection to 636.
# FEIDE_PEOPLE_SIKT_ADDRESSES of the env file becomes two nft sets, IPv4
# and IPv6, and a new connection to 636 from any other address is
# dropped before slapd sees it, so the TLS and LDAP code of slapd is not
# reachable from the rest of the network. feide_people.py still checks
# the address of every request; this rule is the first of the two locks.
# Connections from inside the container (lo) pass. slapd and
# feide_people.py run without NET_ADMIN and cannot change the rule.
# With DISABLE_SIKT_ADDRESS_CHECKING=true, the debug case, no rule is
# loaded and every address reaches 636. Fails on an entry that is not
# an address or a network, and when the rule cannot be loaded.
entrypoint_sikt_only() {
    [[ -f "$ENTRYPOINT_ENV_FILE" ]] || entrypoint_fail "no env file at $ENTRYPOINT_ENV_FILE"
    disable=$(entrypoint_env_text DISABLE_SIKT_ADDRESS_CHECKING)
    case "${disable,,}" in
        true)
            echo "$0: ALARM DISABLE_SIKT_ADDRESS_CHECKING is true: 636 is open to every address"
            return 0
            ;;
        false|'') ;;
        *) entrypoint_fail "DISABLE_SIKT_ADDRESS_CHECKING in $ENTRYPOINT_ENV_FILE is neither true nor false" ;;
    esac
    addresses=$(entrypoint_env_text FEIDE_PEOPLE_SIKT_ADDRESSES)
    [[ -n "${addresses// /}" ]] || entrypoint_fail "FEIDE_PEOPLE_SIKT_ADDRESSES is not set in $ENTRYPOINT_ENV_FILE; run orchestrator.sh on the host"
    sikt4=""
    sikt6=""
    count=0
    for address in $addresses; do
        if [[ "$address" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(/[0-9]{1,2})?$ ]]; then
            # nft looks a number above 255 up in DNS as a host name.
            for octet in "${BASH_REMATCH[@]:1:4}"; do
                (( 10#$octet <= 255 )) || entrypoint_fail "FEIDE_PEOPLE_SIKT_ADDRESSES in $ENTRYPOINT_ENV_FILE holds an entry that is not an address or a network"
            done
            sikt4="$sikt4${sikt4:+, }$address"
        elif [[ "$address" == *:* && "$address" =~ ^[0-9A-Fa-f:]+(/[0-9]{1,3})?$ ]]; then
            sikt6="$sikt6${sikt6:+, }$address"
        else
            entrypoint_fail "FEIDE_PEOPLE_SIKT_ADDRESSES in $ENTRYPOINT_ENV_FILE holds an entry that is not an address or a network"
        fi
        count=$((count + 1))
    done
    {
        echo "table inet feide_sikt_only {"
        echo "    set sikt4 { type ipv4_addr; flags interval; ${sikt4:+elements = { $sikt4 \}} }"
        echo "    set sikt6 { type ipv6_addr; flags interval; ${sikt6:+elements = { $sikt6 \}} }"
        echo "    chain input {"
        echo "        type filter hook input priority -10; policy accept;"
        echo "        iifname != \"lo\" tcp dport 636 ct state new ip saddr != @sikt4 drop"
        echo "        iifname != \"lo\" tcp dport 636 ct state new ip6 saddr != @sikt6 drop"
        echo "    }"
        echo "}"
    } | /usr/sbin/nft -f - || entrypoint_fail "could not load the rule that lets only FEIDE_PEOPLE_SIKT_ADDRESSES reach 636; check the entries in $ENTRYPOINT_ENV_FILE and start the container with --cap-add NET_ADMIN"
    echo "$0: 636 accepts new connections from the $count entries of FEIDE_PEOPLE_SIKT_ADDRESSES only"
}

# As root, the whole start: the rate limit and its watcher, the
# Sikt-only rule,
# slapd.conf and the summary as ldap, feide_people.py as feide-in-a-box,
# then slapd as ldap. After that root waits for the first of the two to
# end, says which one it was and stops the container with code 1.
entrypoint_root() {
    entrypoint_ratelimit
    entrypoint_limit_watch &
    entrypoint_sikt_only
    /usr/sbin/runuser -u "$ENTRYPOINT_SLAPD_USER" -- "$ENTRYPOINT_SELF" --prepare || exit 1
    entrypoint_start_people
    /usr/sbin/runuser -u "$ENTRYPOINT_SLAPD_USER" -- "$ENTRYPOINT_SELF" --slapd &
    slapd_pid=$!
    ended_pid=""
    ended_status=0
    wait -n -p ended_pid "$people_pid" "$slapd_pid" || ended_status=$?
    ended_name=slapd
    if [[ "$ended_pid" == "$people_pid" ]]; then
        ended_name=feide_people.py
    fi
    entrypoint_fail "ALARM $ended_name ended with code $ended_status; the container stops and Docker starts it again"
}

# Takes the user a step must run as. Fails when the script runs as
# anyone else, so no step can run with the wrong secrets in reach.
entrypoint_require_user() {
    [[ "$(/usr/bin/id -un)" == "$1" ]] || entrypoint_fail "this step runs as $1, not as $(/usr/bin/id -un); start the container as root and let the entrypoint choose the users"
}

entrypoint_main() {
    case "${1:-}" in
        --prepare)
            entrypoint_require_user "$ENTRYPOINT_SLAPD_USER"
            entrypoint_load_env
            entrypoint_derive
            entrypoint_check_slapd_mounts
            entrypoint_render
            entrypoint_summary
            ;;
        --people)
            entrypoint_require_user "$ENTRYPOINT_PEOPLE_USER"
            entrypoint_load_env
            entrypoint_derive
            entrypoint_check_people_mounts
            export KRB5CCNAME="$ENTRYPOINT_PEOPLE_CCACHE"
            # With the keytab method the Kerberos calls of
            # feide_people.py go to the gssproxy of the host.
            if [[ "$AD_BIND_METHOD" == keytab ]]; then
                export GSS_USE_PROXY=yes
                export GSSPROXY_SOCKET="$ENTRYPOINT_GSSPROXY_SOCKET"
            fi
            if [[ "$TWO_FACTOR" == true ]]; then
                exec /usr/bin/python3.14 "$ENTRYPOINT_PEOPLE" --two-factor on
            fi
            exec /usr/bin/python3.14 "$ENTRYPOINT_PEOPLE" --two-factor off
            ;;
        --slapd)
            entrypoint_require_user "$ENTRYPOINT_SLAPD_USER"
            entrypoint_load_env
            entrypoint_derive
            entrypoint_sikt_test &
            # -d 0 keeps slapd in the foreground and writes nothing to stderr;
            # the loglevel in slapd.conf goes to syslog through /dev/log.
            exec /usr/sbin/slapd -d 0 -f "$ENTRYPOINT_CONF" -h "ldaps:///"
            ;;
        '')
            [[ "$(/usr/bin/id -u)" -eq 0 ]] || entrypoint_fail "the container must start as root: the entrypoint runs slapd as $ENTRYPOINT_SLAPD_USER and feide_people.py as $ENTRYPOINT_PEOPLE_USER itself"
            entrypoint_root
            ;;
        *)
            entrypoint_fail "unknown argument $1"
            ;;
    esac
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    entrypoint_main "$@"
fi
