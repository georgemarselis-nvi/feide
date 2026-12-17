#!/usr/bin/bash
# scripts/discover_domain.sh
#
# Find the organisation's domain (for schacHomeOrganization and the
# FEIDE realm) from the network the host sits on, without trusting
# anything local to the host.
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
# Determines the organisation's domain from the network's egress
# address. Ask an external service for the public IP this host leaves
# the network with, then reverse-look it up. The host's own private
# address is not used; a container cannot trust local network state,
# and RFC1918 addresses have no public reverse DNS.
#
# Two ways to get a domain out of that lookup:
#
#   1. The PTR record of the egress address, if it has one.
#   2. Failing that, the hostname of the DNS server this host is
#      configured to use. dig reports the resolver's IP in its SERVER
#      line; a second reverse lookup turns that into a name. On a
#      correctly set up AD network that resolver is a domain
#      controller and its hostname carries the domain (dc01.vetinst.no).
#
# In both cases the domain is the last two labels of the name.
#
# The egress lookup itself is a hard requirement. Three public services
# are tried in turn (ifconfig.me, api.ipify.org, icanhazip.com); the
# first that answers with a plausible IPv4 address wins. If none does,
# this exits nonzero and the caller aborts. A missing egress address
# means the network is not set up for this to run, and that is for the
# operator to fix, not to guess around. The service list can be
# overridden with DISCOVER_DOMAIN_EGRESS_SERVICES (space separated).
#
# Usable two ways:
#   - executed directly: prints the domain on stdout, exit 1 on failure
#   - sourced ("source discover_domain.sh"): defines the functions below and
#     does nothing else; the caller invokes discover_domain itself

set -eu

DISCOVER_DOMAIN_EGRESS_SERVICES="${DISCOVER_DOMAIN_EGRESS_SERVICES:-https://ifconfig.me/ip https://api.ipify.org https://icanhazip.com}"

# Takes a string, returns 0 if it is a dotted-quad IPv4 address.
discover_domain_is_ipv4() {
    echo "$1" | /usr/bin/grep -E -x '([0-9]{1,3}\.){3}[0-9]{1,3}' >/dev/null
}

# Asks each egress service in turn; prints the first plausible address.
discover_domain_egress_ip() {
    for service in $DISCOVER_DOMAIN_EGRESS_SERVICES; do
        # -S --fail: a TLS or HTTP failure is reported on stderr, not
        # silently turned into an empty answer.
        ip=$(/usr/bin/curl -sS --fail --max-time 10 "$service" | /usr/bin/tr -d '[:space:]')
        if discover_domain_is_ipv4 "$ip"; then
            echo "$ip"
            return 0
        fi
        echo "${BASH_SOURCE[0]}: no usable answer from $service, trying next" >&2
    done
    return 1
}

# Takes a string, returns 0 if it is a hostname of at least two labels:
# lowercase letters, digits and hyphens, no label longer than 63
# characters or starting or ending with a hyphen. The domain comes from
# outside services and reverse DNS and ends up in a file that is sourced
# as root, so nothing else may pass. The case test rejects any other
# character first, a newline included, since grep matches line by line.
discover_domain_is_hostname() {
    case "$1" in
        ''|*[!a-z0-9.-]*) return 1 ;;
    esac
    echo "$1" | /usr/bin/grep -E -x '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+' >/dev/null
}

# Takes a hostname, prints its last two labels.
discover_domain_last_two_labels() {
    echo "$1" | /usr/bin/awk -F. '{print $(NF-1)"."$NF}'
}

# PTR for an address, or empty.
discover_domain_ptr_of() {
    /usr/bin/dig +short -x "$1" 2>/dev/null | /usr/bin/sed 's/\.$//'
}

# IP of the resolver dig used for a reverse lookup of the address.
discover_domain_resolver_ip() {
    /usr/bin/dig -x "$1" 2>/dev/null | /usr/bin/awk -F'[()]' '/^;; SERVER:/ {print $2; exit}'
}

# Prints the domain on stdout; returns 1 if it cannot be determined.
discover_domain() {
    ip=$(discover_domain_egress_ip)
    [[ -n "$ip" ]] || return 1

    ptr=$(discover_domain_ptr_of "$ip")
    if [[ -n "$ptr" ]]; then
        domain=$(discover_domain_last_two_labels "$ptr")
    else
        resolver=$(discover_domain_resolver_ip "$ip")
        [[ -n "$resolver" ]] || return 1

        resolver_name=$(discover_domain_ptr_of "$resolver")
        [[ -n "$resolver_name" ]] || return 1

        domain=$(discover_domain_last_two_labels "$resolver_name")
    fi

    domain=$(echo "$domain" | /usr/bin/tr '[:upper:]' '[:lower:]')
    if ! discover_domain_is_hostname "$domain"; then
        echo "${BASH_SOURCE[0]}: refusing '$domain': not a hostname" >&2
        return 1
    fi
    echo "$domain"
}

discover_domain_main() {
    if domain=$(discover_domain); then
        echo "$domain"
    else
        echo "${BASH_SOURCE[0]}: could not determine domain; no egress address, or no PTR and no resolvable resolver name" >&2
        exit 1
    fi
}

# Run main only when executed, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    discover_domain_main "$@"
fi
