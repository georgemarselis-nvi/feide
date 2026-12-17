#!/usr/bin/bash
# scripts/brreg_lookup.sh
#
# Look up an organisation in Enhetsregisteret by its domain and print
# the organisation number and the legal name, one per line.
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
# Brreg matches every field fuzzily, so a domain search can return more
# than one organisation. Exactly one hit on hjemmeside is taken as is.
# Zero or several hits fall back to a name search on the first label of
# the domain and an interactive menu; the orchestrator caches the answer
# in the env file so the menu is shown once.
#
# Brreg stores names in upper case. They are converted to title case,
# then the Norwegian words that are not capitalised mid-name are put
# back to lower case.
#
# Usable two ways:
#   - executed directly: prints the organisation number on the first
#     line and the legal name on the second, exit 1 on failure
#
# The output is plain text, not shell code: a name in the register can
# hold any character, and the caller runs as root, so nothing here is
# ever meant to be evaluated.
#   - sourced ("source brreg_lookup.sh"): defines the functions below and
#     does nothing else; the caller invokes brreg_lookup itself

set -eu

BRREG_LOOKUP_API="${BRREG_LOOKUP_API:-https://data.brreg.no/enhetsregisteret/api/enheter}"
BRREG_LOOKUP_STOPWORDS="og i for av på til med"

brreg_lookup_usage() {
    echo "usage: $0 <domain>" >&2
    echo "example: $0 dfo.no" >&2
    return 2
}

# Query brreg on one field. Prints the JSON response; returns 1 if the
# request fails. BRREG_LOOKUP_API can be overridden, so it is checked
# first: the answer becomes the organisation's name and number, and it
# must come from brreg. curl checks the certificate and that it names
# data.brreg.no; -S --fail makes a TLS or HTTP failure show as an error
# instead of an empty answer that would read as "no matches".
brreg_lookup_fetch() {
    case "$BRREG_LOOKUP_API" in
        https://data.brreg.no/*) ;;
        *)
            echo "${BASH_SOURCE[0]}: refusing BRREG_LOOKUP_API '$BRREG_LOOKUP_API': it must start with https://data.brreg.no/" >&2
            return 1
            ;;
    esac
    /usr/bin/curl -sS --fail --max-time 10 -G "$BRREG_LOOKUP_API" --data-urlencode "$1=$2"
}

brreg_lookup_hit_count() {
    echo "$1" | /usr/bin/jq -r '.page.totalElements'
}

brreg_lookup_field() {
    echo "$1" | /usr/bin/jq -r "._embedded.enheter[0].$2"
}

brreg_lookup_title_case() {
    echo "$1" | /usr/bin/sed -e 's/.*/\L&/' -e 's/\(^\|[ -]\)\([a-zæøå]\)/\1\u\2/g'
}

brreg_lookup_lower_stopwords() {
    name="$1"
    for word in $BRREG_LOOKUP_STOPWORDS; do
        cap=$(echo "$word" | /usr/bin/sed 's/^./\u&/')
        name=$(echo "$name" | /usr/bin/sed "s/ $cap / $word /g")
    done
    echo "$name"
}

brreg_lookup_pretty_name() {
    brreg_lookup_lower_stopwords "$(brreg_lookup_title_case "$1")"
}

# Name search with an interactive menu. Prints "orgnr<TAB>name" on
# stdout; returns 1 on no matches, abort or bad choice.
brreg_lookup_fallback_by_name() {
    keyword="$1"
    fallback=$(brreg_lookup_fetch navn "$keyword") || {
        echo "${BASH_SOURCE[0]}: the name search at brreg failed" >&2
        return 1
    }

    names=$(echo "$fallback" | /usr/bin/jq -r '._embedded.enheter[] | .organisasjonsnummer + "\t" + .navn')
    if [[ -z "$names" ]]; then
        echo "${BASH_SOURCE[0]}: no matches for '$keyword' either" >&2
        return 1
    fi

    echo "Matches for '$keyword':" >&2
    echo "$names" | /usr/bin/nl -w2 -s') ' >&2

    printf "Pick a number, or 0 to abort: " >&2
    read -r choice
    # A pattern, not -ge: inside [[ ]] a number comparison evaluates its
    # operands as arithmetic, which runs command substitutions in them.
    if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]]; then
        echo "${BASH_SOURCE[0]}: aborted" >&2
        return 1
    fi

    picked=$(echo "$names" | /usr/bin/sed -n "${choice}p")
    if [[ -z "$picked" ]]; then
        echo "${BASH_SOURCE[0]}: no such choice" >&2
        return 1
    fi

    orgnr=$(echo "$picked" | /usr/bin/cut -f1)
    raw_name=$(echo "$picked" | /usr/bin/cut -f2)
    printf '%s\t%s\n' "$orgnr" "$(brreg_lookup_pretty_name "$raw_name")"
}

# Takes a domain. Prints the organisation number on the first line and
# the legal name on the second; returns 1 if the organisation cannot be
# determined or the number is not nine digits.
brreg_lookup() {
    domain="$1"
    keyword=$(echo "$domain" | /usr/bin/cut -d. -f1)

    response=$(brreg_lookup_fetch hjemmeside "$domain") || {
        echo "${BASH_SOURCE[0]}: the lookup of '$domain' at brreg failed" >&2
        return 1
    }
    count=$(brreg_lookup_hit_count "$response")

    if [[ "$count" == 1 ]]; then
        orgnr=$(brreg_lookup_field "$response" organisasjonsnummer)
        name=$(brreg_lookup_pretty_name "$(brreg_lookup_field "$response" navn)")
    else
        echo "${BASH_SOURCE[0]}: $count matches for '$domain' on hjemmeside, falling back to name search" >&2
        picked=$(brreg_lookup_fallback_by_name "$keyword") || return 1
        orgnr=$(echo "$picked" | /usr/bin/cut -f1)
        name=$(echo "$picked" | /usr/bin/cut -f2)
    fi

    case "$orgnr" in
        [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
        *)
            echo "${BASH_SOURCE[0]}: '$orgnr' is not a nine-digit organisation number" >&2
            return 1
            ;;
    esac
    if [[ -z "$name" ]]; then
        echo "${BASH_SOURCE[0]}: no name for $orgnr" >&2
        return 1
    fi

    printf '%s\n%s\n' "$orgnr" "$name"
}

brreg_lookup_main() {
    [[ $# -eq 1 ]] || { brreg_lookup_usage; exit 2; }
    brreg_lookup "$1" || exit 1
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    brreg_lookup_main "$@"
fi
