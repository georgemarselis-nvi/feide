#!/usr/bin/bash
# scripts/ldapsearch.sh
#
# Show the Active Directory entries behind a feide_scanner.py run, one
# ldapsearch per account.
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
# The account is taken from the DN, the second tab separated field of
# every finding line (EXCEPTED and NEW lines included); TOTAL lines are
# skipped. Each account is searched once.
#
# Requires a valid Kerberos ticket (kinit).
#
# Usable two ways:
#   - executed directly: reads the scanner output from the file given
#     as the third argument, or from stdin, and prints the entries
#   - sourced ("source ldapsearch.sh"): defines the functions below and
#     does nothing else; the caller invokes ldapsearch_accounts itself

set -eu

LDAPSEARCH_ATTRIBUTES="sAMAccountName displayName givenName sn mail userPrincipalName mobile telephoneNumber otherMobile info description accountExpires lastLogonTimestamp whenCreated"

ldapsearch_usage() {
    echo "usage: $0 <ldap-server> <base-dn> [scanner-output]" >&2
    echo "example: $0 dc01.dfo.no OU=DFO,DC=dfo,DC=no scanner-output.txt" >&2
    echo "example: scripts/feide_scanner.py --uri ldap://dc01.dfo.no | $0 dc01.dfo.no OU=DFO,DC=dfo,DC=no" >&2
    return 2
}

# Takes a file (or /dev/stdin) of scanner output. Prints each account
# once, case ignored.
ldapsearch_accounts_in() {
    /usr/bin/awk -F'\t' '$2 ~ /^CN=/ { split($2, dn, ","); sub(/^CN=/, "", dn[1]); print dn[1] }' "$1" | /usr/bin/sort -uf
}

# Takes a string, returns 0 if it is a plain account name: letters,
# digits, ".", "-" and "_", the same rule feide_people.py uses. The name
# goes into a search filter, where ")", "(", "*" and "\" would change
# what is searched for, so anything else is refused, not escaped.
ldapsearch_is_account() {
    case "$1" in
        ''|*[!A-Za-z0-9._-]*) return 1 ;;
    esac
}

# Takes a server, a base DN and a file of scanner output. Prints the
# entry of every account found in it; skips, with a warning, any account
# name that is not plain. A search from the domain root also returns AD's
# references to other partitions, which -LLL prints as blank lines;
# cat -s squeezes them, leaving one blank line between entries.
ldapsearch_accounts() {
    ldapsearch_accounts_in "$3" | while read -r account; do
        if ! ldapsearch_is_account "$account"; then
            echo "$0: skipping '$account': not a plain account name" >&2
            continue
        fi
        # LDAPSEARCH_ATTRIBUTES is left unquoted on purpose: one word per attribute.
        /usr/bin/ldapsearch -LLL -Q -Y GSSAPI -H "ldap://$1" -b "$2" "(&(objectCategory=person)(objectClass=user)(sAMAccountName=${account}))" $LDAPSEARCH_ATTRIBUTES
    done | /usr/bin/cat -s
}

ldapsearch_main() {
    [[ $# -eq 2 || $# -eq 3 ]] || { ldapsearch_usage; exit 2; }
    ldapsearch_accounts "$1" "$2" "${3:-/dev/stdin}"
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    ldapsearch_main "$@"
fi
