#!/usr/bin/bash
# scripts/join_domain.sh
#
# One-time interactive AD domain join for the host or VM that will run
# this container, using realmd with the sssd backend.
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
# Run this ONCE, by hand, before the container ever starts. It prompts
# for a join password interactively and never writes that password
# anywhere; realm join uses it only for the join operation itself.
# --join-password gives the password on the command line instead, where
# the shell history and the process list can show it.
#
# Options:
#   --join-user <account>       the account that joins the host; without
#                               it realm join uses Administrator
#   --join-password <password>  the password of that account; without it
#                               realm join asks for it
#   --add-rc4                   set the crypto policy
#                               DEFAULT:AD-SUPPORT-LEGACY for the join and
#                               set it back afterwards, for a join account
#                               that has only RC4 keys
#   -h, --help                  print the options and exit
# A long option takes its value after a space or after "=".
#
# scripts/register_org_with_sikt.py prints the command with --join-user
# when "Boot from" is container.
# The result is a machine keytab at /etc/krb5.keytab, which is what
# the container mounts afterward. There is nothing here for the
# container to run again on every start: rejoining recreates the
# machine account, so this script is provisioning, not runtime.
#
# After the join it runs realm deny --all. The host joins the domain only
# for the machine keytab; no AD user has any business logging in to it.
# Without it, which AD accounts may log in is left to AD.
#
# Requires: realmd, sssd-ad, sssd-tools, adcli.
#
# Usable two ways:
#   - executed directly: joins the domain, exit 1 on failure
#   - sourced ("source join_domain.sh"): defines the functions below and
#     does nothing else; the caller invokes join_domain itself

set -eu

JOIN_DOMAIN_KEYTAB="${JOIN_DOMAIN_KEYTAB:-/etc/krb5.keytab}"
JOIN_DOMAIN_RC4_POLICY="DEFAULT:AD-SUPPORT-LEGACY"
JOIN_DOMAIN_UPDATE_CRYPTO_POLICIES="/usr/bin/update-crypto-policies"

join_domain_usage() {
    echo "Usage: $0 [options] <domain>"
    echo
    echo "Options:"
    echo "  --join-user <account>       Account that joins the host to the domain. Defaults to Administrator"
    echo "  --join-password <password>  Password of the join account. If not set, you are asked for it"
    echo "  --add-rc4                   Allow use of RC4 for the join. Set it when the join account has only RC4 keys"
    echo "  -h, --help                  Print this help and exit"
    echo
    echo "Example:"
    echo "    sudo $0 --join-user joinaccount example.no"
}

join_domain_log() {
    echo "$0: $*" >&2
}

join_domain_require_root() {
    if [[ "$(/usr/bin/id -u)" -ne 0 ]]; then
        echo "$0: must run as root" >&2
        return 1
    fi
}

# Takes a domain, a join account, a password and true or false for RC4.
# An empty account leaves the choice to realm join (Administrator); an
# empty password makes realm join ask for it. Joins the domain and
# verifies the keytab; returns 1 on failure.
join_domain() {
    domain="$1"
    user="${2:-}"
    password="${3:-}"
    add_rc4="${4:-false}"

    join_domain_require_root || return 1

    echo "Joining $domain via realmd (sssd backend)."
    if [[ -z "$password" ]]; then
        echo "You will be prompted for the password of the domain join account."
        echo "The password is used once, for this join, and is not stored by this script."
    fi

    arguments=(--client-software=sssd)
    [[ -n "$user" ]] && arguments+=("--user=$user")

    # A join account with only RC4 keys needs the legacy crypto policy
    # for the join; the policy the host had is set back afterwards.
    policy=""
    if [[ "$add_rc4" == true ]]; then
        if [[ ! -x "$JOIN_DOMAIN_UPDATE_CRYPTO_POLICIES" ]]; then
            join_domain_log "--add-rc4 needs $JOIN_DOMAIN_UPDATE_CRYPTO_POLICIES (package crypto-policies-scripts)"
            return 1
        fi
        policy=$("$JOIN_DOMAIN_UPDATE_CRYPTO_POLICIES" --show) || { join_domain_log "cannot read the crypto policy of this host"; return 1; }
        "$JOIN_DOMAIN_UPDATE_CRYPTO_POLICIES" --set "$JOIN_DOMAIN_RC4_POLICY" >/dev/null || { join_domain_log "cannot set the crypto policy $JOIN_DOMAIN_RC4_POLICY for the join"; return 1; }
    fi

    joined=0
    if [[ -n "$password" ]]; then
        /usr/bin/printf '%s\n' "$password" | /usr/sbin/realm join "${arguments[@]}" "$domain" || joined=1
    else
        /usr/sbin/realm join "${arguments[@]}" "$domain" || joined=1
    fi

    if [[ -n "$policy" ]]; then
        "$JOIN_DOMAIN_UPDATE_CRYPTO_POLICIES" --set "$policy" >/dev/null || { join_domain_log "cannot set the crypto policy of this host back to $policy"; return 1; }
    fi
    [[ "$joined" -eq 0 ]] || return 1

    if [[ ! -f "$JOIN_DOMAIN_KEYTAB" ]]; then
        echo "$0: realm join reported success but $JOIN_DOMAIN_KEYTAB is missing" >&2
        return 1
    fi

    # The join is for the keytab only: deny every AD account a login on
    # this host.
    if ! /usr/sbin/realm deny --all; then
        echo "$0: realm deny --all failed; AD users can still log in to this host" >&2
        return 1
    fi

    echo "Join complete. Machine keytab at $JOIN_DOMAIN_KEYTAB. Logins by AD users are denied."
    echo "Mount this keytab into the container; do not run this script again unless the machine leaves and rejoins the domain."
}

join_domain_main() {
    domain=""
    user=""
    password=""
    add_rc4=false
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help) join_domain_usage; exit 0 ;;
            --add-rc4) add_rc4=true; shift ;;
            --join-user=*) user="${1#*=}"; shift ;;
            --join-password=*) password="${1#*=}"; shift ;;
            --join-user|--join-password)
                if [[ $# -lt 2 ]]; then
                    join_domain_log "$1 needs a value"
                    exit 2
                fi
                if [[ "$1" == --join-user ]]; then user="$2"; else password="$2"; fi
                shift 2
                ;;
            -*)
                join_domain_log "unknown option ${1%%=*}"
                join_domain_usage >&2
                exit 2
                ;;
            *)
                if [[ -n "$domain" ]]; then
                    join_domain_log "more than one domain: $domain and $1"
                    exit 2
                fi
                domain="$1"
                shift
                ;;
        esac
    done
    if [[ -z "$domain" ]]; then
        join_domain_usage >&2
        exit 2
    fi
    join_domain "$domain" "$user" "$password" "$add_rc4" || exit 1
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    join_domain_main "$@"
fi
