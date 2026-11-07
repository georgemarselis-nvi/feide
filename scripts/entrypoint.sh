#!/bin/sh
# entrypoint.sh
#
# Container start for the FEIDE proxy: fill the templates from the env file,
# load the organisation entry, print the settings and run slapd.
#
# Copyright (C) 2026 George Marselis <george.marselis@vetinst.no>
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
# keytab, the certificate and the key are mounted in by the host.
#
# The container starts as root only to load the rate limit on 636
# (ratelimit.nft, which needs NET_ADMIN: docker run --cap-add NET_ADMIN)
# and to copy the host's machine keytab, mounted at /etc/krb5.keytab and
# readable by root alone, to a copy the ldap user can read. It then runs
# itself again as the ldap user for everything else. The host's keytab
# is never changed.

set -eu

ENTRYPOINT_ENV_FILE="${ENTRYPOINT_ENV_FILE:-/etc/feide/env}"
ENTRYPOINT_KEYTAB_MOUNT=/etc/krb5.keytab
ENTRYPOINT_KEYTAB="${KRB5_CLIENT_KTNAME:-/run/openldap/krb5.keytab}"
ENTRYPOINT_CERT=/etc/openldap/certs/fullchain.pem
ENTRYPOINT_KEY=/etc/openldap/certs/privkey.pem
ENTRYPOINT_AD_CA=/etc/openldap/certs/ad-ca.pem
ENTRYPOINT_CONF=/etc/openldap/slapd.conf
ENTRYPOINT_PEOPLE=/usr/local/bin/feide_people.py
ENTRYPOINT_PEOPLE_SOCKET=/run/openldap/feide-people.sock
ENTRYPOINT_RATELIMIT=/etc/nftables/feide-ratelimit.nft
ENTRYPOINT_SELF=/usr/local/bin/entrypoint.sh

entrypoint_fail() {
	echo "entrypoint: $1" >&2
	exit 1
}

# Takes a variable name. Fails if it is unset or empty.
entrypoint_require() {
	eval "[ -n \"\${$1:-}\" ]" || entrypoint_fail "$1 is not set in $ENTRYPOINT_ENV_FILE; run orchestrator.sh on the host"
}

entrypoint_load_env() {
	[ -f "$ENTRYPOINT_ENV_FILE" ] || entrypoint_fail "no env file at $ENTRYPOINT_ENV_FILE"
	. "$ENTRYPOINT_ENV_FILE"
	for name in DOMAIN NAVN ORGANISASJONSNUMMER NOREDUORGACRONYM NOREDUORGSCHEMAVERSION AD_SERVER SIKT_BIND_DN ORG_MAIL EDUPERSONAFFILIATION FEIDE_PEOPLE_ACCOUNT_PATTERN FEIDE_PEOPLE_SIKT_ADDRESSES; do
		entrypoint_require "$name"
	done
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
	export BASE_DN AD_BASE_DN DC DOMAIN NAVN ORGANISASJONSNUMMER NOREDUORGACRONYM NOREDUORGSCHEMAVERSION AD_SERVER SIKT_BIND_DN ORG_MAIL EDUPERSONAFFILIATION FEIDE_PEOPLE_ACCOUNT_PATTERN FEIDE_PEOPLE_SIKT_ADDRESSES FEIDE_PEOPLE_SOCKET FEIDE_PEOPLE_AD_CA
	export FEIDE_PEOPLE_ACCOUNT_BLOCKLIST="${FEIDE_PEOPLE_ACCOUNT_BLOCKLIST:-}"
}

entrypoint_check_mounts() {
	[ -r "$ENTRYPOINT_KEYTAB" ] || entrypoint_fail "keytab $ENTRYPOINT_KEYTAB is missing or not readable by $(/usr/bin/id -un)"
	[ -r "$ENTRYPOINT_CERT" ] || entrypoint_fail "certificate $ENTRYPOINT_CERT is missing"
	[ -r "$ENTRYPOINT_KEY" ] || entrypoint_fail "key $ENTRYPOINT_KEY is missing"
	[ -r "$ENTRYPOINT_AD_CA" ] || entrypoint_fail "Active Directory CA certificate $ENTRYPOINT_AD_CA is missing"
}

entrypoint_render() {
	/usr/bin/envsubst < /etc/openldap/slapd.conf.template > "$ENTRYPOINT_CONF"
	/usr/sbin/slaptest -Q -f "$ENTRYPOINT_CONF" || entrypoint_fail "slapd.conf did not pass slaptest"
}

entrypoint_summary() {
	echo "FEIDE proxy starting with:"
	echo
	echo "  ORGANISASJONSNUMMER     $ORGANISASJONSNUMMER"
	echo "  NAVN                    $NAVN"
	echo "  NOREDUORGACRONYM        $NOREDUORGACRONYM"
	echo "  DOMAIN                  $DOMAIN"
	echo "  BASE_DN                 $BASE_DN"
	echo "  NOREDUORGSCHEMAVERSION  $NOREDUORGSCHEMAVERSION"
	echo "  AD_SERVER               $AD_SERVER"
	echo "  AD_BASE_DN              $AD_BASE_DN"
	echo "  SIKT_BIND_DN            $SIKT_BIND_DN"
	echo "  FEIDE_PEOPLE_ACCOUNT_PATTERN  $FEIDE_PEOPLE_ACCOUNT_PATTERN"
	for account in $FEIDE_PEOPLE_ACCOUNT_BLOCKLIST; do
		echo "  FEIDE_PEOPLE_ACCOUNT_BLOCKLIST  $account"
	done
	for affiliation in $EDUPERSONAFFILIATION; do
		echo "  EDUPERSONAFFILIATION    $affiliation"
	done
	for addr in $ORG_MAIL; do
		echo "  ORG_MAIL                $addr"
	done
	for addr in $FEIDE_PEOPLE_SIKT_ADDRESSES; do
		echo "  FEIDE_PEOPLE_SIKT_ADDRESSES  $addr"
	done
	echo "  keytab                  $ENTRYPOINT_KEYTAB_MOUNT, copied to $ENTRYPOINT_KEYTAB"
	echo "  certificate             $ENTRYPOINT_CERT"
	echo "  AD CA certificate       $ENTRYPOINT_AD_CA"
	echo
	echo "The organisation number must match Brønnøysundregisteret exactly."
	echo
}

# Starts feide_people.py in the background and waits up to ten seconds
# for its socket; slapd cannot answer anything without it.
entrypoint_start_people() {
	/usr/bin/python3.14 "$ENTRYPOINT_PEOPLE" &
	for second in 1 2 3 4 5 6 7 8 9 10; do
		[ -S "$ENTRYPOINT_PEOPLE_SOCKET" ] && return 0
		/usr/bin/sleep 1
	done
	entrypoint_fail "feide_people.py did not open $ENTRYPOINT_PEOPLE_SOCKET"
}

# As root: copies the mounted keytab to one owned by ldap, readable by
# nobody else.
entrypoint_copy_keytab() {
	[ -f "$ENTRYPOINT_KEYTAB_MOUNT" ] || entrypoint_fail "keytab $ENTRYPOINT_KEYTAB_MOUNT is not mounted; mount the host's /etc/krb5.keytab there"
	/usr/bin/install -o ldap -g ldap -m 0400 "$ENTRYPOINT_KEYTAB_MOUNT" "$ENTRYPOINT_KEYTAB" || entrypoint_fail "could not copy $ENTRYPOINT_KEYTAB_MOUNT to $ENTRYPOINT_KEYTAB"
}

# As root: loads the rate limit on 636, then runs this script again as
# ldap. Fails when the rule cannot be loaded, since a proxy without the
# limit must not start quietly.
entrypoint_ratelimit() {
	/usr/sbin/nft -f "$ENTRYPOINT_RATELIMIT" || entrypoint_fail "could not load $ENTRYPOINT_RATELIMIT; start the container with --cap-add NET_ADMIN"
	exec /usr/sbin/runuser -u ldap -- "$ENTRYPOINT_SELF" "$@"
}

entrypoint_main() {
	if [ "$(/usr/bin/id -u)" -eq 0 ]; then
		entrypoint_copy_keytab
		entrypoint_ratelimit "$@"
	fi
	entrypoint_load_env
	entrypoint_derive
	entrypoint_check_mounts
	entrypoint_render
	entrypoint_summary
	entrypoint_start_people
	exec /usr/sbin/slapd -d stats -f "$ENTRYPOINT_CONF" -h "ldaps:///"
}

case "$0" in
	*entrypoint.sh) entrypoint_main "$@" ;;
esac
