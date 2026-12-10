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
# organisation entry and the people) and hands over to slapd on LDAPS
# only.
#
# Nothing here is interactive and nothing here writes a secret: the
# keytab or the client certificate, the certificate and the key are
# mounted in by the host.
#
# AD_BIND_METHOD in the env file chooses how feide_people.py
# authenticates to Active Directory: keytab (the default) needs the
# machine keytab of a host joined to the domain; certificate needs a
# client certificate (/etc/pki/tls/certs/ad-client.crt) and its key
# (/etc/pki/tls/private/ad-client.key), issued by the Active Directory
# certificate authority for the account in AD_CLIENT_ACCOUNT.
#
# Two users, so that a bug in one program does not hand over the secret
# of the other:
#   ldap            slapd. Faces the network and is the only one that
#                   can read the LDAPS key.
#   feide-in-a-box  feide_people.py. The only one that can read the
#                   machine keytab, or the client key of the certificate
#                   method.
# They meet at the Unix socket, which belongs to feide-in-a-box, mode
# 0660; the ldap user is a member of the feide-in-a-box group, and that
# membership gives it the socket and nothing else.
#
# The container starts as root, and root does five things: it loads the
# rate limit on 636 (ratelimit.nft, which needs NET_ADMIN, added in
# compose.yaml); it loads the rule that lets only the addresses in
# FEIDE_PEOPLE_SIKT_ADDRESSES open a connection to 636, read from the
# env file as text; it copies the machine keytab (/etc/krb5.keytab) and,
# when it is mounted, the client key, both owned by root on the host,
# to copies only feide-in-a-box can read; it starts feide_people.py as
# feide-in-a-box; and it hands over to slapd as ldap.
# Root never reads the env file. The script runs itself again for each
# step under the user of that step:
#   --prepare  as ldap: fill slapd.conf and print the settings
#   --keep     as feide-in-a-box: write a secret that root opened into
#              /run/feide-in-a-box
#   --people   as feide-in-a-box: run feide_people.py
#   --slapd    as ldap: run slapd
#
# compose.yaml drops every capability of root except NET_ADMIN (nft),
# SETUID and SETGID (runuser). Root can therefore read only the files it
# owns and cannot write into /run/feide-in-a-box; that is why the copies
# are written by feide-in-a-box in the --keep step.
# Started as any other user, the script stops: it cannot split the users.
#
# The LDAPS key (/etc/pki/tls/private/feide.key) is not copied: slapd
# reads it straight from the mount, so on the host it is ldap:ldap,
# mode 0400; the kickstart of the host sets that.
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
ENTRYPOINT_KEYTAB_MOUNT=/etc/krb5.keytab
ENTRYPOINT_KEYTAB="${KRB5_CLIENT_KTNAME:-/run/feide-in-a-box/krb5.keytab}"
ENTRYPOINT_SLAPD_USER=ldap
ENTRYPOINT_PEOPLE_USER=feide-in-a-box
ENTRYPOINT_CERT=/etc/pki/tls/certs/feide.crt
ENTRYPOINT_KEY=/etc/pki/tls/private/feide.key
ENTRYPOINT_AD_CA=/etc/pki/tls/certs/ad-ca.crt
ENTRYPOINT_AD_CLIENT_CERT=/etc/pki/tls/certs/ad-client.crt
# The client key as mounted, and the copy feide_people.py reads.
ENTRYPOINT_AD_CLIENT_KEY_MOUNT=/etc/pki/tls/private/ad-client.key
ENTRYPOINT_AD_CLIENT_KEY=/run/feide-in-a-box/ad-client.key
ENTRYPOINT_CONF=/etc/openldap/slapd.conf
ENTRYPOINT_PEOPLE=/usr/local/bin/feide_people.py
ENTRYPOINT_PEOPLE_SOCKET=/run/feide-in-a-box/feide-people.sock
# Where feide_people.py keeps its Kerberos ticket: in its own memory. The
# default of AlmaLinux, KEYRING:persistent:<uid>, is the kernel keyring,
# which Docker denies to containers (the keyctl system call is not in its
# default seccomp profile); libkrb5 then fails with "Invalid UID in
# persistent keyring name". A MEMORY cache is never on disk, no other
# process can read it and it is gone when feide_people.py stops.
ENTRYPOINT_PEOPLE_CCACHE=MEMORY:feide-people
# Seconds the start waits for feide_people.py to open its socket.
ENTRYPOINT_PEOPLE_WAIT=60
ENTRYPOINT_RATELIMIT=/etc/nftables/feide-ratelimit.nft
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
	# to the OU that holds people (NVI: OU=Bruker,OU=VI,DC=vetinst,DC=no);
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

# What feide_people.py needs, checked as the feide-in-a-box user. The
# keytab and the client key are the copies root made at start. A file
# that is there but empty or broken is refused here with its name, since
# it would fail later as a Kerberos or TLS error that names no file: the
# keytab must hold at least one principal (klist -k) and the Active
# Directory CA file must hold a CA certificate (certtool, from GnuTLS).
entrypoint_check_people_mounts() {
	if [[ "$AD_BIND_METHOD" == keytab ]]; then
		[[ -r "$ENTRYPOINT_KEYTAB" ]] || entrypoint_fail "keytab $ENTRYPOINT_KEYTAB is missing or not readable by $(/usr/bin/id -un); mount the machine keytab at $ENTRYPOINT_KEYTAB_MOUNT"
		principals=$(/usr/bin/klist -k "$ENTRYPOINT_KEYTAB" 2>/dev/null | /usr/bin/grep -c '@') || principals=0
		(( principals > 0 )) || entrypoint_fail "keytab $ENTRYPOINT_KEYTAB_MOUNT contains no principals. Join the domain to get a host principal (scripts/join_domain.sh)"
	else
		[[ -r "$ENTRYPOINT_AD_CLIENT_CERT" ]] || entrypoint_fail "Active Directory client certificate $ENTRYPOINT_AD_CLIENT_CERT is missing"
		[[ -r "$ENTRYPOINT_AD_CLIENT_KEY" ]] || entrypoint_fail "Active Directory client key $ENTRYPOINT_AD_CLIENT_KEY is missing or not readable by $(/usr/bin/id -un); mount the key at $ENTRYPOINT_AD_CLIENT_KEY_MOUNT"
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
	if [[ -n "${SIKT_TEST_URL:-}" ]]; then
		entrypoint_show SIKT_TEST_URL "$SIKT_TEST_URL"
		entrypoint_show SIKT_TEST_ACCOUNT "${SIKT_TEST_ACCOUNT:-feide}"
	fi
	entrypoint_show AD_BIND_METHOD "$AD_BIND_METHOD"
	if [[ "$AD_BIND_METHOD" == keytab ]]; then
		entrypoint_show keytab "$ENTRYPOINT_KEYTAB_MOUNT, copied to $ENTRYPOINT_KEYTAB"
		entrypoint_show "Kerberos ticket" "$ENTRYPOINT_PEOPLE_CCACHE"
	else
		entrypoint_show AD_CLIENT_ACCOUNT "$AD_CLIENT_ACCOUNT"
		entrypoint_show "AD client certificate" "$ENTRYPOINT_AD_CLIENT_CERT"
		entrypoint_show "AD client key" "$ENTRYPOINT_AD_CLIENT_KEY_MOUNT, copied to $ENTRYPOINT_AD_CLIENT_KEY"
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

# As root: takes what a file is, a mounted file and a destination;
# copies the file to the destination owned by the feide-in-a-box user,
# readable by nobody else. Root opens the file and the feide-in-a-box
# user writes the copy (--keep), so root needs no capability to write
# into the directory of another user or to give a file away.
entrypoint_copy_for_people() {
	[[ -f "$2" ]] || entrypoint_fail "$1 $2 is not mounted"
	[[ -r "$2" ]] || entrypoint_fail "$1 $2 is not readable by root; on the host: chown root:root and chmod 0600 the file"
	/usr/sbin/runuser -u "$ENTRYPOINT_PEOPLE_USER" -- "$ENTRYPOINT_SELF" --keep "$3" < "$2" || entrypoint_fail "could not copy $1 $2 to $3"
}

# As feide-in-a-box: takes a destination and writes what arrives on
# standard input to it, mode 0400. Only the two copies of
# entrypoint_root are accepted as destination.
entrypoint_keep() {
	[[ "$1" == "$ENTRYPOINT_KEYTAB" || "$1" == "$ENTRYPOINT_AD_CLIENT_KEY" ]] || entrypoint_fail "--keep writes the keytab copy and the client key copy, not $1"
	umask 0377
	# A copy from an earlier start is mode 0400 and cannot be written over.
	/usr/bin/rm -f "$1" || entrypoint_fail "could not remove the old $1"
	/usr/bin/cat > "$1" || entrypoint_fail "could not write $1"
}

# As root: loads the rate limit on 636. Fails when the rule cannot be
# loaded, since a proxy without the limit must not start quietly.
entrypoint_ratelimit() {
	/usr/sbin/nft -f "$ENTRYPOINT_RATELIMIT" || entrypoint_fail "could not load $ENTRYPOINT_RATELIMIT; start the container with --cap-add NET_ADMIN"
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

# As root, the whole start: the copies for feide-in-a-box, the rate
# limit, the Sikt-only rule, slapd.conf and the summary as ldap,
# feide_people.py as
# feide-in-a-box, then slapd as ldap in place of this script.
entrypoint_root() {
	# Without a keytab mounted, AD_BIND_METHOD must be certificate;
	# entrypoint_check_people_mounts refuses a missing keytab otherwise.
	if [[ -e "$ENTRYPOINT_KEYTAB_MOUNT" ]]; then
		entrypoint_copy_for_people keytab "$ENTRYPOINT_KEYTAB_MOUNT" "$ENTRYPOINT_KEYTAB"
	fi
	if [[ -e "$ENTRYPOINT_AD_CLIENT_KEY_MOUNT" ]]; then
		entrypoint_copy_for_people "Active Directory client key" "$ENTRYPOINT_AD_CLIENT_KEY_MOUNT" "$ENTRYPOINT_AD_CLIENT_KEY"
	fi
	entrypoint_ratelimit
	entrypoint_sikt_only
	/usr/sbin/runuser -u "$ENTRYPOINT_SLAPD_USER" -- "$ENTRYPOINT_SELF" --prepare || exit 1
	entrypoint_start_people
	exec /usr/sbin/runuser -u "$ENTRYPOINT_SLAPD_USER" -- "$ENTRYPOINT_SELF" --slapd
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
		--keep)
			entrypoint_require_user "$ENTRYPOINT_PEOPLE_USER"
			entrypoint_keep "${2:-}"
			;;
		--people)
			entrypoint_require_user "$ENTRYPOINT_PEOPLE_USER"
			entrypoint_load_env
			entrypoint_derive
			entrypoint_check_people_mounts
			export KRB5CCNAME="$ENTRYPOINT_PEOPLE_CCACHE"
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
