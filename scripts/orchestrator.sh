#!/usr/bin/bash
# orchestrator.sh
#
# Fill /etc/feide/env with the values the FEIDE proxy needs, running only the
# lookups whose answers are still missing.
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
# Sources the lookup scripts that sit next to it and consults the env file for
# each value in turn. A value already present is kept; a missing one is
# looked up and written back, so every lookup runs once and the next
# start is silent. This is what makes brreg-lookup's interactive menu
# acceptable: the operator answers it once.
#
# config/env-template lists every value below with a comment; copy it to
# /etc/feide/env to start. An empty value counts as missing.
#
# Values, in the order they are resolved:
#
#   DOMAIN                  discover-domain.sh, from the egress address
#   NAVN                    brreg-lookup.sh, from DOMAIN
#   ORGANISASJONSNUMMER     brreg-lookup.sh, from DOMAIN
#   NOREDUORGSCHEMAVERSION  set by hand; defaults to 2.0 if absent
#   AD_SERVER               from the _ldap._tcp.dc._msdcs SRV record of
#                           DOMAIN; the first domain controller listed
#   AD_OU_DN                set by hand; the OU whose name is the acronym
#   NOREDUORGACRONYM        ad-ou-acronym.sh, from AD_SERVER and AD_OU_DN
#   ORG_MAIL                set by hand; the organisation's FEIDE
#                           contact addresses, space separated
#   EDUPERSONAFFILIATION    set by hand; the affiliations every person
#                           gets, space separated
#   FEIDE_PEOPLE_ACCOUNT_PATTERN
#                           set by hand; which account names are people
#   SIKT_ACCOUNT            set by hand; the AD account Sikt logs in with
#   SIKT_BIND_DN            from SIKT_ACCOUNT and DOMAIN:
#                           uid=<SIKT_ACCOUNT>,ou=people,<base DN>
#   FEIDE_PEOPLE_SIKT_ADDRESSES
#                           the addresses Sikt's servers connect from,
#                           space separated; defaults to the list Sikt
#                           gave if absent
#   AD_BASE_DN              optional, set by hand; where people are
#                           searched in AD. Without it, the whole domain
#   LDAP_HOSTNAME           the public name of the proxy; defaults to
#                           ldap.<DOMAIN> if absent
#   SIKT_TEST_URL           optional, set by hand; Sikt's LDAP test tool
#                           API, called once at container start. Sikt
#                           has no such API yet (feature request
#                           registered 2026-11-10); unset, the check is
#                           skipped
#   SIKT_TEST_ACCOUNT       the account the test tool searches for;
#                           defaults to feide if absent
#   FEIDE_PEOPLE_STARTUP_ACCOUNT
#                           optional, set by hand; an account
#                           feide_people.py looks up in Active Directory
#                           at start, ALARM when missing. Required before
#                           production
#   DISABLE_SIKT_ADDRESS_CHECKING
#                           optional, set by hand; true answers requests
#                           from any address, for testing during
#                           development. false or absent keeps the check.
#                           Must be false in production
#   AD_BIND_METHOD          how feide_people.py authenticates to Active
#                           Directory: keytab (the machine keytab of a
#                           host joined to the domain) or certificate (a
#                           client certificate from the Active Directory
#                           certificate authority); defaults to keytab
#                           if absent
#   AD_CLIENT_ACCOUNT       set by hand when AD_BIND_METHOD is
#                           certificate; the sAMAccountName the client
#                           certificate is issued for
#
# Anything that can neither be found in the env file nor derived stops the run
# with a message naming the variable to add. Nothing is asked for
# interactively except brreg-lookup's own menu.
#
# The credentials for Active Directory are checked last. With keytab, a
# missing machine keytab stops the run and tells the operator to run
# join-domain.sh first; joining a domain is provisioning done once by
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
ORCHESTRATOR_DEFAULT_SCHEMA_VERSION="2.0"
ORCHESTRATOR_DEFAULT_SIKT_ADDRESSES="13.49.2.131 13.49.86.217 13.49.194.146 18.192.97.158 18.193.183.248 18.198.58.80 2a05:d016:15b:5a00::/56 2a05:d014:909:ad00::/56"

orchestrator_usage() {
	echo "usage: $0 [env-file]" >&2
	echo "example: $0 /etc/feide/env" >&2
	return 2
}

# Stops the run unless it runs as root.
orchestrator_require_root() {
	[[ $EUID -eq 0 ]] && return 0
	echo "orchestrator: must run as root, since it writes $ORCHESTRATOR_ENV_FILE and reads the machine keytab $ORCHESTRATOR_KEYTAB. Run it again with sudo: sudo $0 $*" >&2
	return 1
}

orchestrator_load_scripts() {
	source "$ORCHESTRATOR_DIR/discover-domain.sh"
	source "$ORCHESTRATOR_DIR/brreg-lookup.sh"
	source "$ORCHESTRATOR_DIR/ad-ou-acronym.sh"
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
		echo "orchestrator: refusing a line break in the value of $1" >&2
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
	echo "orchestrator: $1 is not set and cannot be derived. Add it to $ORCHESTRATOR_ENV_FILE, for example $1=\"$2\", and run again." >&2
	return 1
}

# Takes a domain. Prints the first domain controller from its SRV
# record, or nothing.
orchestrator_first_dc() {
	/usr/bin/dig +short SRV "_ldap._tcp.dc._msdcs.$1" 2>/dev/null | /usr/bin/sort -n | /usr/bin/awk 'NR==1 {sub(/\.$/, "", $4); print $4}'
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
	orchestrator_set LDAP_HOSTNAME "ldap.$DOMAIN"
}

orchestrator_resolve_sikt_test() {
	orchestrator_has SIKT_TEST_ACCOUNT && return 0
	orchestrator_set SIKT_TEST_ACCOUNT feide
}

orchestrator_resolve_ad_server() {
	orchestrator_has AD_SERVER && return 0
	dc=$(orchestrator_first_dc "$DOMAIN")
	if [[ -n "$dc" ]]; then
		orchestrator_set AD_SERVER "$dc"
		return 0
	fi
	orchestrator_require AD_SERVER "dc01.$DOMAIN"
}

orchestrator_resolve_acronym() {
	orchestrator_has NOREDUORGACRONYM && return 0
	orchestrator_resolve_ad_server || return 1
	orchestrator_require AD_OU_DN "OU=DFO,DC=dfo,DC=no" || return 1
	# ad_ou_acronym prints the bare value, never shell code: the name comes
	# from AD and is only ever assigned, not evaluated.
	NOREDUORGACRONYM=$(ad_ou_acronym "$AD_SERVER" "$AD_OU_DN") || return 1
	orchestrator_set NOREDUORGACRONYM "$NOREDUORGACRONYM"
}

orchestrator_resolve_by_hand() {
	orchestrator_require ORG_MAIL "feide@$DOMAIN" || return 1
	orchestrator_require EDUPERSONAFFILIATION "member employee" || return 1
	orchestrator_require FEIDE_PEOPLE_ACCOUNT_PATTERN "dfo[0-9]{4}" || return 1
}

# The DN Sikt logs in with is built here rather than typed, since the
# FEIDE server only accepts the form uid=<account>,ou=people,<base DN>.
orchestrator_resolve_sikt() {
	orchestrator_has SIKT_BIND_DN && return 0
	orchestrator_require SIKT_ACCOUNT "feide-search-dfo" || return 1
	base=$(echo "$DOMAIN" | /usr/bin/sed 's/\./,dc=/g; s/^/dc=/')
	orchestrator_set SIKT_BIND_DN "uid=$SIKT_ACCOUNT,ou=people,$base"
}

orchestrator_resolve_bind_method() {
	orchestrator_has AD_BIND_METHOD || orchestrator_set AD_BIND_METHOD keytab
	case "$AD_BIND_METHOD" in
		keytab) return 0 ;;
		certificate) orchestrator_require AD_CLIENT_ACCOUNT feide ;;
		*)
			echo "orchestrator: AD_BIND_METHOD in $ORCHESTRATOR_ENV_FILE is neither keytab nor certificate: $AD_BIND_METHOD" >&2
			return 1
			;;
	esac
}

orchestrator_resolve_credentials() {
	if [[ "$AD_BIND_METHOD" == keytab ]]; then
		[[ -f "$ORCHESTRATOR_KEYTAB" ]] && return 0
		echo "orchestrator: no keytab at $ORCHESTRATOR_KEYTAB. Run join-domain.sh $DOMAIN as root on this host first, then run again." >&2
		return 1
	fi
	if [[ ! -f "$ORCHESTRATOR_AD_CLIENT_CERT" ]]; then
		echo "orchestrator: no Active Directory client certificate at $ORCHESTRATOR_AD_CLIENT_CERT. Place the certificate the Active Directory certificate authority issued for $AD_CLIENT_ACCOUNT there, then run again." >&2
		return 1
	fi
	if [[ ! -f "$ORCHESTRATOR_AD_CLIENT_KEY" ]]; then
		echo "orchestrator: no Active Directory client key at $ORCHESTRATOR_AD_CLIENT_KEY. Place the key there, owned ldap:ldap with mode 0400, then run again." >&2
		return 1
	fi
}

# Takes a name and a value. Prints one summary line, the name padded to
# the longest name and followed by a tab.
orchestrator_show() {
	printf '  %-28s\t%s\n' "$1" "$2"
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
	orchestrator_show AD_OU_DN "$AD_OU_DN"
	if orchestrator_has AD_BASE_DN; then
		orchestrator_show AD_BASE_DN "$AD_BASE_DN"
	else
		orchestrator_show AD_BASE_DN "$(echo "$base_dn" | /usr/bin/tr 'a-z' 'A-Z') (derived from DOMAIN; set AD_BASE_DN to narrow it)"
	fi
	orchestrator_show SIKT_BIND_DN "$SIKT_BIND_DN"
	orchestrator_show ORG_MAIL "$ORG_MAIL"
	orchestrator_show EDUPERSONAFFILIATION "$EDUPERSONAFFILIATION"
	orchestrator_show FEIDE_PEOPLE_ACCOUNT_PATTERN "$FEIDE_PEOPLE_ACCOUNT_PATTERN"
	orchestrator_show FEIDE_PEOPLE_SIKT_ADDRESSES "$FEIDE_PEOPLE_SIKT_ADDRESSES"
	orchestrator_show LDAP_HOSTNAME "$LDAP_HOSTNAME"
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
	orchestrator_resolve_by_hand || return 1
	orchestrator_resolve_sikt || return 1
	orchestrator_resolve_bind_method || return 1
	orchestrator_resolve_credentials || return 1
	orchestrator_summary
}

orchestrator_main() {
	[[ $# -le 1 ]] || { orchestrator_usage; exit 2; }
	[[ $# -eq 1 ]] && ORCHESTRATOR_ENV_FILE="$1"
	orchestrator_require_root "$@" || exit 1
	orchestrator || exit 1
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	orchestrator_main "$@"
fi
