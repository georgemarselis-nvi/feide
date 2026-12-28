#!/usr/bin/bash
# scripts/prefill_env.sh
#
# Write the values an operator already knows into /etc/feide/env before
# orchestrator.sh runs, so orchestrator.sh finds them and asks for nothing.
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
# scripts/build_iso.py puts a call to this script in the kickstart, with
# the values given to build_iso.py; the installer runs it at the end of the
# installation. It can also be run by hand on the host.
#
# Each option sets one value; a value not given is left as it is in the
# env file. The values are written the way orchestrator.sh writes them
# (orchestrator_set), single quoted, one line each.
#
# Options:
#   --domain <domain>          DOMAIN, such as example.no
#   --organization <number>    ORGANISASJONSNUMMER, nine digits; give it
#                              with --org-name to skip the Brønnøysund
#                              lookup and its menu
#   --org-name <name>          NAVN, the legal name
#   --ad-ou-dn <dn>            AD_OU_DN, the OU whose name is the acronym
#   --org-mail <addresses>     ORG_MAIL, comma separated
#   --account-pattern <list>   FEIDE_PEOPLE_ACCOUNT_PATTERN, comma separated
#   --affiliation <list>       EDUPERSONAFFILIATION, space separated
#   --sikt-account <account>   SIKT_ACCOUNT
#   --public-name <name>       LDAP_HOSTNAME, the public name of the proxy,
#                              the one Sikt connects to
#   --smtp-host <host[:port]>  SMTP_HOST, the mail relay of the
#                              organisation, as host or host:port; the
#                              port is 25 when it is left out. Nothing
#                              reads SMTP_HOST yet
#   --slapd-idle-timeout <seconds>
#                              SLAPD_IDLE_TIMEOUT: slapd closes a
#                              connection that has sent nothing for this
#                              many seconds. 0 turns it off. Without the
#                              option the env file keeps its value
#   --slapd-write-timeout <seconds>
#                              SLAPD_WRITE_TIMEOUT: slapd closes a
#                              connection whose client has not read the
#                              answer for this many seconds. 0 turns it
#                              off. Without the option the env file
#                              keeps its value
#   --connection-limit <number>
#                              CONNECTION_LIMIT: how many new
#                              connections a second reach 636, the rest
#                              are dropped. 1 or more. Without the
#                              option the env file keeps its value
#   --two-factor <on|off>      TWO_FACTOR: on is written as 'true', off as
#                              'false'. Without the option it is written
#                              as 'true'
#   --allow-weak-dc-key        AD_ALLOW_WEAK_KEY='true': the proxy accepts
#                              a domain controller certificate with a
#                              key under 2048 bits. Without the option it
#                              is written as 'false'
#   --debug                    DISABLE_SIKT_ADDRESS_CHECKING='true': the
#                              proxy answers requests from any address.
#                              Without --debug it is written as 'false'
#   -h, --help                 print the options and exit
# A long option takes its value after a space or after "=".
#
# Usage:
#   sudo scripts/prefill_env.sh [options] [env-file]
#   sudo scripts/prefill_env.sh --domain example.no --org-mail feide@example.no --account-pattern 'ab[0-9]{4}' --debug
#
# The env file defaults to /etc/feide/env. Runs as root only.
#
# Usable two ways:
#   - executed directly: writes the values, exit 1 on failure
#   - sourced ("source prefill_env.sh"): defines the functions below and
#     does nothing else

set -eu

PREFILL_ENV_DIR=$(/usr/bin/dirname "${BASH_SOURCE[0]}")
source "$PREFILL_ENV_DIR/orchestrator.sh"

prefill_env_usage() {
    echo "usage: $0 [options] [env-file]" >&2
    echo "  --domain <domain>          DOMAIN" >&2
    echo "  --organization <number>    ORGANISASJONSNUMMER, nine digits" >&2
    echo "  --org-name <name>          NAVN" >&2
    echo "  --ad-ou-dn <dn>            AD_OU_DN" >&2
    echo "  --org-mail <addresses>     ORG_MAIL, comma separated" >&2
    echo "  --account-pattern <list>   FEIDE_PEOPLE_ACCOUNT_PATTERN, comma separated" >&2
    echo "  --affiliation <list>       EDUPERSONAFFILIATION, space separated" >&2
    echo "  --sikt-account <account>   SIKT_ACCOUNT" >&2
    echo "  --public-name <name>       LDAP_HOSTNAME, the public name of the proxy" >&2
    echo "  --smtp-host <host[:port]>  SMTP_HOST, the mail relay, as host or host:port" >&2
    echo "  --slapd-idle-timeout <seconds>  SLAPD_IDLE_TIMEOUT, seconds before slapd closes a silent connection, 0 turns it off (default 30)" >&2
    echo "  --connection-limit <number>  CONNECTION_LIMIT, how many new connections a second reach 636, the rest are dropped, 1 or more (default 100)" >&2
    echo "  --slapd-write-timeout <seconds>  SLAPD_WRITE_TIMEOUT, seconds before slapd closes a connection whose client has not read the answer, 0 turns it off (default 30)" >&2
    echo "  --two-factor <on|off>      TWO_FACTOR, 'true' for on and 'false' for off (default on)" >&2
    echo "  --allow-weak-dc-key        AD_ALLOW_WEAK_KEY='true' (default 'false')" >&2
    echo "  --debug                    DISABLE_SIKT_ADDRESS_CHECKING='true' (default 'false')" >&2
    echo "  -h, --help                 print this and exit" >&2
    echo "example: $0 --domain example.no --org-mail feide@example.no --account-pattern 'ab[0-9]{4}' /etc/feide/env" >&2
}

prefill_env_log() {
    echo "$0: $*" >&2
}

# Takes an option name and a value. Prints the env file variable the
# option sets; returns 1 for an unknown option.
prefill_env_name() {
    case "$1" in
        --domain) echo DOMAIN ;;
        --organization) echo ORGANISASJONSNUMMER ;;
        --org-name) echo NAVN ;;
        --ad-ou-dn) echo AD_OU_DN ;;
        --org-mail) echo ORG_MAIL ;;
        --account-pattern) echo FEIDE_PEOPLE_ACCOUNT_PATTERN ;;
        --affiliation) echo EDUPERSONAFFILIATION ;;
        --sikt-account) echo SIKT_ACCOUNT ;;
        --public-name) echo LDAP_HOSTNAME ;;
        --smtp-host) echo SMTP_HOST ;;
        --slapd-idle-timeout) echo SLAPD_IDLE_TIMEOUT ;;
        --slapd-write-timeout) echo SLAPD_WRITE_TIMEOUT ;;
        --connection-limit) echo CONNECTION_LIMIT ;;
        --two-factor) echo TWO_FACTOR ;;
        *) return 1 ;;
    esac
}

# Takes a variable name and a value. Returns 1 when the value does not fit
# the variable.
prefill_env_check() {
    case "$1" in
        DOMAIN)
            if [[ ! "$2" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
                prefill_env_log "--domain must be a domain in lower case, such as example.no, got '$2'"
                return 1
            fi
            ;;
        ORGANISASJONSNUMMER)
            if [[ ! "$2" =~ ^[0-9]{9}$ ]]; then
                prefill_env_log "--organization must be nine digits, got '$2'"
                return 1
            fi
            ;;
        LDAP_HOSTNAME)
            if [[ ! "$2" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
                prefill_env_log "--public-name must be a full host name in lower case, such as feide.example.no, got '$2'"
                return 1
            fi
            ;;
        SMTP_HOST)
            # A host name or an IPv4 address, alone or followed by :port.
            # The same rule is in build_iso.py, feide_registration.py and
            # feide_scanner.py.
            if [[ ! "$2" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:([0-9]{1,5}))?$ ]] || { [[ -n "${BASH_REMATCH[5]}" ]] && (( 10#${BASH_REMATCH[5]} < 1 || 10#${BASH_REMATCH[5]} > 65535 )); }; then
                prefill_env_log "--smtp-host must be host or host:port in lower case with a port from 1 to 65535, such as smtp.example.no:587, got '$2'"
                return 1
            fi
            ;;
        SIKT_ACCOUNT)
            if [[ ! "$2" =~ ^[A-Za-z0-9._-]+$ ]]; then
                prefill_env_log "--sikt-account must be an account name of letters, digits, dot, underscore and hyphen, got '$2'"
                return 1
            fi
            ;;
        SLAPD_IDLE_TIMEOUT)
            if [[ ! "$2" =~ ^[0-9]+$ ]]; then
                prefill_env_log "--slapd-idle-timeout must be an integer of 0 or more seconds, got '$2'"
                return 1
            fi
            ;;
        SLAPD_WRITE_TIMEOUT)
            if [[ ! "$2" =~ ^[0-9]+$ ]]; then
                prefill_env_log "--slapd-write-timeout must be an integer of 0 or more seconds, got '$2'"
                return 1
            fi
            ;;
        CONNECTION_LIMIT)
            if [[ ! "$2" =~ ^[1-9][0-9]*$ ]]; then
                prefill_env_log "--connection-limit must be an integer of 1 or more, got '$2'"
                return 1
            fi
            ;;
        TWO_FACTOR)
            if [[ "$2" != on && "$2" != off ]]; then
                prefill_env_log "--two-factor must be on or off, got '$2'"
                return 1
            fi
            ;;
        AD_OU_DN)
            if [[ ! "$2" =~ ^[Oo][Uu]= ]]; then
                prefill_env_log "--ad-ou-dn must start with OU=, got '$2'"
                return 1
            fi
            ;;
    esac
    if [[ -z "$2" ]]; then
        prefill_env_log "the value for $1 is empty"
        return 1
    fi
}

prefill_env_main() {
    names=()
    values=()
    debug=false
    weak_key=false
    env_file=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --debug) debug=true; shift ;;
            --allow-weak-dc-key) weak_key=true; shift ;;
            -h|--help) prefill_env_usage; exit 0 ;;
            --*=*)
                name=$(prefill_env_name "${1%%=*}") || { prefill_env_log "unknown option ${1%%=*}"; prefill_env_usage; exit 2; }
                names+=("$name")
                values+=("${1#*=}")
                shift
                ;;
            --*)
                name=$(prefill_env_name "$1") || { prefill_env_log "unknown option $1"; prefill_env_usage; exit 2; }
                if [[ $# -lt 2 ]]; then
                    prefill_env_log "$1 needs a value"
                    exit 2
                fi
                names+=("$name")
                values+=("$2")
                shift 2
                ;;
            *)
                if [[ -n "$env_file" ]]; then
                    prefill_env_log "more than one env file: $env_file and $1"
                    exit 2
                fi
                env_file="$1"
                shift
                ;;
        esac
    done
    [[ -n "$env_file" ]] && ORCHESTRATOR_ENV_FILE="$env_file"
    orchestrator_require_root || exit 1
    for i in "${!names[@]}"; do
        prefill_env_check "${names[$i]}" "${values[$i]}" || exit 1
    done
    orchestrator_load_env
    # The env file holds TWO_FACTOR as true or false; the option takes
    # on or off. Without the option it is on.
    two_factor=true
    for i in "${!names[@]}"; do
        if [[ "${names[$i]}" == TWO_FACTOR ]]; then
            [[ "${values[$i]}" == on ]] && two_factor=true || two_factor=false
            continue
        fi
        orchestrator_set "${names[$i]}" "${values[$i]}" || exit 1
    done
    orchestrator_set DISABLE_SIKT_ADDRESS_CHECKING "$debug" || exit 1
    orchestrator_set AD_ALLOW_WEAK_KEY "$weak_key" || exit 1
    orchestrator_set TWO_FACTOR "$two_factor" || exit 1
    prefill_env_log "wrote ${#names[@]} values, DISABLE_SIKT_ADDRESS_CHECKING='$debug', AD_ALLOW_WEAK_KEY='$weak_key' and TWO_FACTOR='$two_factor' to $ORCHESTRATOR_ENV_FILE"
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    prefill_env_main "$@"
fi
