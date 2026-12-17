#!/usr/bin/python3.14 -Xpycache_prefix=/tmp/feide-pycache -Xpycache_prefix=/tmp/feide-pycache
# scripts/feide_people.py
# Answers the requests of slapd for the whole directory over the back-sock socket: the organisation entry from the env file, and people read live from Active Directory with the values FEIDE expects.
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
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# How it fits: slapd owns the LDAPS listener, TLS and the ACLs. For every
# operation under the base DN it opens the Unix socket of this program, writes
# the request as plain text (slapd-sock(5)) and relays whatever comes back.
# Nothing is stored here. The organisation entry (the base DN itself) is
# built from env file values at start-up; every person is read from Active
# Directory at that moment. Each request runs in its own thread with its own Active
# Directory connection; nothing shared is changed after start-up.
#
# Searches: no text from the request reaches Active Directory. Every search
# fetches the people with a fixed filter, and the request filter is
# evaluated here against each entry as FEIDE sees it (slapd does not test
# filters for back-sock). The one exception is a filter that asks for one
# uid, (uid=<name>) alone or inside an &: the name is checked against the
# account pattern and the allowed characters, rebuilt from the program's
# own character list, and only that rebuilt name narrows the search.
#
# Account names: every name taken from a request (a uid in a filter, a
# search base or a bind DN) is accepted only when each character is a
# letter, digit, ".", "-" or "_", and is then rebuilt character by
# character from that list, so Active Directory only ever sees a name made
# by this program. The bind password is the one value passed on as sent.
#
# Binds: the DN uid=<name>,ou=people,<base> becomes a simple bind to Active
# Directory as <name>@<domain>, so Active Directory checks the password.
# Before that the account is looked up; an account that is not found, is
# disabled or is excluded (below), is refused as if it did not exist, and
# the real reason is logged on the FILTERED line.
#
# Only accounts whose sAMAccountName matches FEIDE_PEOPLE_ACCOUNT_PATTERN in
# the env file are people. It is a comma separated list of regular
# expressions; the whole name must match one of them, case ignored; for
# example ab[0-9]{4},13jane. Every
# other account (shared mailboxes, rooms, instruments, admin and service
# accounts) is filtered: searches never return it, a base search on it
# answers "no such object", a bind as it fails, and each time a FILTERED
# line is logged.
# The system user in SIKT_BIND_DN is exempt for binds only.
#
# Failed logins: every wrong password is a failed bind in Active
# Directory, and Active Directory locks the Windows account after
# lockoutThreshold of them. At start the program reads that threshold
# and its window from the domain. Once an account has
# FEIDE_PEOPLE_GUARD_MARGIN fewer failed logins in a row than the
# threshold, further logins for it are refused without asking Active
# Directory, on a LOCKOUTGUARD line, until the window has passed since
# the last failed one. The person cannot log in to FEIDE for that time,
# with the right password either, and the Windows account stays
# unlocked. The counts are kept in memory only and are empty after a
# restart. The system user is not limited.
#
# Excluded accounts are filtered the same way, with the reason in the
# FILTERED line, even when they are people:
#   disabled accounts;
#   accountExpires in the past: the account has expired but is still enabled;
#   accounts the ignore file matches (below).
#
# Ignore file: /etc/feide/ignore, or the path in FEIDE_PEOPLE_IGNORE_FILE.
# The image carries config/ignore there, with the rules of NVI; another
# organisation mounts its own over it in compose.yaml. It must exist (it
# may be empty), be owned by root and be writable by nobody else;
# otherwise the program stops. One rule per line, attribute:pattern, split on the first colon.
# Blank lines and lines starting with # are skipped. An account is ignored
# when any value of the attribute contains the pattern, a Python regular
# expression, with case ignored and both sides in Unicode NFC. Any
# attribute may be named; it is added to what the program fetches from
# Active Directory. A line with no colon, an attribute name that is not
# LDAP attribute syntax (a letter, then letters, digits and hyphens), an
# empty pattern or a pattern that does not compile is refused with an
# ALARM line naming the line, and the rest of the file is used. A search
# over all people logs one IGNORED line with the number of accounts each
# rule ignored, 0 included, so a misspelt attribute name shows.
#
# Only the system user in SIKT_BIND_DN may search. slapd sends the bound DN
# with every request (extensions binddn); any other search is refused before
# Active Directory is contacted. Binds are open, since FEIDE checks each
# user's password on a connection that is not bound yet.
#
# Only the servers of Sikt may ask at all. The firewall already blocks every
# other address; this is the second line. slapd sends the client address
# with every request (extensions peername). A request from an address
# outside FEIDE_PEOPLE_SIKT_ADDRESSES in the env file gets the answer an unknown
# account gets, invalid credentials on a bind and no such object on a
# search, and an ALARM line is logged, since it means the firewall let it
# through. For testing from other machines during development,
# DISABLE_SIKT_ADDRESS_CHECKING=true in the env file turns this check off:
# such a request is still logged as an ALARM but is answered, and one ALARM
# line at start says the check is off. false, or the variable absent, keeps
# the check; any other value stops the program. The rule that only
# SIKT_BIND_DN may search stays in force either way.
#
# Startup check: before the first request is served, SIKT_ACCOUNT, the
# Active Directory account Sikt logs in with, is looked up in Active
# Directory with the same credentials, CA and search the requests use.
# The program stops when the account is not under AD_BASE_DN, is disabled,
# or is matched by a rule of the ignore file: Sikt could not log in in any
# of those cases. When Active Directory is not reachable (keytab, client
# certificate, CA, network), the lookup is an ALARM line and the program
# keeps running.
#
# Waiting connections: slapd runs SLAPD_THREADS workers (the Dockerfile
# sets it for the whole container) and each worker opens its own
# connection to the socket. The socket keeps as many connections waiting
# as slapd has workers, so a burst of requests never finds the queue
# full. The program stops when SLAPD_THREADS is not set or is not a whole
# number above zero.
#
# Users: the program runs as its own user (feide-in-a-box in the image).
# With the keytab method it cannot read the keytab: gssproxy on the
# host reads it and does the Kerberos work for this user alone. With the
# certificate method this user alone can read the client key. slapd runs
# as another user and gets neither. The socket is mode 0660 and belongs to the
# group of this program; slapd is a member of that group, and that is
# all it shares with this program.
#
# Releasing: every request gets a new thread, a new connection from slapd
# and a new connection to Active Directory, and all three end with the
# request; nothing is pooled. Active Directory gets
# FEIDE_PEOPLE_AD_TIMEOUT seconds to accept a connection and the same for
# each answer; after that the request is answered "unavailable" and the
# thread ends. The bind password is taken out of the request as soon as
# the request is read, the read buffer is closed at the same moment, and
# the last reference to the password is dropped when Active Directory has
# answered, before the answer is logged and written. Python frees the
# memory then; it cannot wipe it. On SIGTERM and SIGINT the program closes
# the listening socket and deletes the socket file.
#
# Active Directory bind for searches: AD_BIND_METHOD in the env file
# chooses how the program authenticates to Active Directory. No password
# is used either way.
#   keytab       the machine keytab of the host, which must be joined to
#                the domain, through SASL GSSAPI (Kerberos) on the
#                connection AD_TLS chooses
#   certificate  a client certificate that the Active Directory
#                certificate authority issued for the account in
#                AD_CLIENT_ACCOUNT, for organisations that do not join
#                the host to the domain. The program first connects with
#                LDAPS on 636, where Active Directory maps the
#                certificate to the account during the TLS handshake and
#                no bind is sent. A failed certificate mapping leaves an
#                LDAPS connection anonymous without an error, so a
#                WhoAmI request must name AD_CLIENT_ACCOUNT before the
#                connection is used. When the LDAPS connection fails or
#                WhoAmI names another account, an ALARM line is logged
#                and the program connects to 389, starts TLS (never
#                plain text), binds with SASL EXTERNAL and checks WhoAmI
#                again. Active Directory accepts SASL EXTERNAL only after
#                StartTLS, never on LDAPS. When that fails too, the
#                request fails.
#
# AD_TLS in the env file chooses how the searches with the keytab and the
# password checks of users reach Active Directory; ldaps when absent.
#   ldaps        LDAPS on 636
#   starttls     389, then StartTLS before anything else is sent, for a
#                host where 636 is filtered. Never plain text either way
# The simple binds that check user passwords never present the client
# certificate.
#
# Domain controller check: the CA and the name in the certificate prove
# a machine of the domain, not a domain controller; a member server can
# hold a certificate from the same CA. So on every connection, once TLS
# is up and before a bind, a password or a search is sent, the program
# reads the certificate the server presented and requires one of the
# marks an Active Directory CA gives to domain controllers only:
#   the template name DomainController (extension 1.3.6.1.4.1.311.20.2)
#   the key purpose KDC Authentication (1.3.6.1.5.2.3.5), from the
#     Kerberos Authentication template
#   the key purpose smart card logon (1.3.6.1.4.1.311.20.2.2), from the
#     Domain Controller Authentication template
# Without a mark the connection is closed, an ALARM line names the
# server and the request is answered "unavailable". On LDAPS the TLS
# handshake happens with the first request, so an anonymous read of the
# root entry is sent first: it carries no credential.
#
# Weak key: AD_ALLOW_WEAK_KEY in the env file, false when absent. A
# domain controller whose certificate has a key under 2048 bits is
# refused by the TLS library ("EE certificate key too weak"). true makes
# the connections to Active Directory accept such a key, by lowering the
# OpenSSL security level of those connections from 2 to 1; one ALARM
# line at start says so. It is for the time until the domain controller
# has a new certificate. Everything else about the certificate is still
# checked: the CA, the name and the domain controller mark.
#
# Logging: every request is logged on a REQUEST line when it arrives
# (command, binddn, dn, base, scope and filter; never the password) and on
# one more line with its outcome. A search that asks for attributes this
# program never returns is logged on a NOTSERVED line with their names;
# the rest of the answer is not affected. No log line carries a raw value: every
# character outside printable ASCII and the letters in
# FEIDE_PEOPLE_LOG_LETTERS is written as U+FFFD, so a value holding a line
# break cannot forge a log line.
#
# Values Active Directory does not hold in the form FEIDE wants:
#   displayName, cn          "Surname, Given" -> "Given Surname"
#                            "Surname, NFN" -> "Surname Surname"
#   givenName                sn when Active Directory has no givenName
#   norEduPersonLegalName    givenName plus sn
#   eduPersonPrincipalName   userPrincipalName in lower case
#   uid, mail                "å", "æ", "ø" and "ö" become "a", "ae", "o" and
#                            "o" (and "Å", "Æ", "Ø", "Ö" become "A", "AE", "O",
#                            "O"), since FEIDE takes ASCII only; any other
#                            non-ASCII character is left as it is and logged
#                            on a NONASCII line
#   eduPersonAffiliation     constants from EDUPERSONAFFILIATION in the env file
#   eduPersonScopedAffiliation, schacHomeOrganization, eduPersonOrgDN
#                            derived from DOMAIN and BASE_DN
#   norEduPersonAuthnMethod  one SMS method per mobile number, for FEIDE's
#                            two-factor login by text message:
#                            "urn:mace:feide.no:auth:method:sms +4792345678";
#                            every number is passed on as Active Directory
#                            holds it, so a bad one fails loudly at login
#   norEduPersonServiceAuthnLevel
#                            the same for everyone: two-factor on every
#                            service, "urn:mace:feide.no:spid:all
#                            urn:mace:feide.no:auth:level:fad08:3"
#
# Two-factor is on by default. --two-factor off disables FEIDE second
# factor authentication: the program sends neither
# norEduPersonAuthnMethod nor norEduPersonServiceAuthnLevel. The
# entrypoint passes the option from TWO_FACTOR in the env file.
#
# Not returned: userPassword (never), norEduPersonNIN (the organisation may
# not hold it).

from __future__ import annotations

import argparse
import base64
import datetime
import ipaddress
import os
import re
import signal
import socketserver
import stat
import sys
import threading
import time
import unicodedata
from typing import Any, Callable, Iterator, Optional

import ldap
import ldap.dn
import ldap.sasl
from ldap.controls import SimplePagedResultsControl
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import char as asn1_char
from pyasn1_modules import rfc5280

# Active Directory attributes of one user: name as Active Directory spells it -> values.
AdAttrs = dict[str, list[str]]
# A FEIDE entry: lower-case attribute name -> values.
Entry = dict[str, list[str]]
# A parsed filter, see "Filters" below.
FilterTree = tuple[Any, ...]
# A request from slapd: field name -> value.
Request = dict[str, str]
# Settings read from the environment at start-up.
Config = dict[str, Any]

FEIDE_PEOPLE_AD_PERSON_FILTER: str = "(&(objectCategory=person)(objectClass=user))"
FEIDE_PEOPLE_AD_USER_FILTER: str = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
FEIDE_PEOPLE_AD_ATTRS: list[str] = ["sAMAccountName", "userPrincipalName", "displayName", "givenName", "sn", "mail", "mobile", "telephoneNumber", "info", "description", "accountExpires", "userAccountControl"]
# userAccountControl bit set on a disabled account.
FEIDE_PEOPLE_UAC_DISABLED: int = 0x2
FEIDE_PEOPLE_OBJECTCLASSES: list[str] = ["top", "person", "organizationalPerson", "inetOrgPerson", "eduPerson", "norEduPerson", "schacContactLocation"]
FEIDE_PEOPLE_PAGE_SIZE: int = 500
FEIDE_PEOPLE_IGNORE_FILE: str = "/etc/feide/ignore"
# LDAP attribute syntax (RFC 4512 descr): a letter, then letters, digits and hyphens.
FEIDE_PEOPLE_ATTRIBUTE_RE: re.Pattern[str] = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
# Letters beyond printable ASCII that log lines keep: Norwegian, é, ö, ü and Sámi.
FEIDE_PEOPLE_LOG_LETTERS: str = "æøåéöüáčđŋšŧžÆØÅÉÖÜÁČĐŊŠŦŽ"
# Windows counts time from 1601-01-01 UTC, not from the Unix epoch
# (1970-01-01). Windows keeps time from before the Unix epoch.
# accountExpires counts 100 ns intervals since 1601-01-01 UTC; 0 and the
# largest value (0x7FFFFFFFFFFFFFFF) both mean the account never expires.
FEIDE_PEOPLE_FILETIME_EPOCH: datetime.datetime = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
FEIDE_PEOPLE_FILETIME_NEVER: int = 0x7FFFFFFFFFFFFFFF
FEIDE_PEOPLE_REQUIRED_ENV: tuple[str, ...] = ("FEIDE_PEOPLE_SOCKET", "FEIDE_PEOPLE_AD_CA", "AD_BIND_METHOD", "AD_SERVER", "DOMAIN", "BASE_DN", "AD_BASE_DN", "EDUPERSONAFFILIATION", "SIKT_BIND_DN", "FEIDE_PEOPLE_ACCOUNT_PATTERN", "DC", "NAVN", "ORGANISASJONSNUMMER", "NOREDUORGACRONYM", "NOREDUORGSCHEMAVERSION", "ORG_MAIL", "FEIDE_PEOPLE_SIKT_ADDRESSES", "SIKT_ACCOUNT")
# Ways to authenticate to Active Directory for searches, chosen by
# AD_BIND_METHOD, and what the certificate way needs on top.
FEIDE_PEOPLE_AD_BIND_METHODS: tuple[str, ...] = ("keytab", "certificate")
# AD_TLS, optional: how the keytab searches and the user binds reach
# Active Directory.
FEIDE_PEOPLE_AD_TLS_MODES: tuple[str, ...] = ("ldaps", "starttls")
FEIDE_PEOPLE_CERTIFICATE_ENV: tuple[str, ...] = ("FEIDE_PEOPLE_AD_CLIENT_CERT", "FEIDE_PEOPLE_AD_CLIENT_KEY", "AD_CLIENT_ACCOUNT")
FEIDE_PEOPLE_ORG_OBJECTCLASSES: list[str] =["top", "dcObject", "organization", "eduOrg", "norEduOrg"]
FEIDE_PEOPLE_COMMANDS: tuple[str, ...] = ("SEARCH", "BIND", "UNBIND")
# Norwegian letters, and ö, -> ASCII, for uid and mail, which FEIDE takes in ASCII only.
FEIDE_PEOPLE_ASCII_MAP: dict[int, str] = str.maketrans({"å": "a", "æ": "ae", "ø": "o", "ö": "o", "Å": "A", "Æ": "AE", "Ø": "O", "Ö": "O"})
# The two-factor method of FEIDE by text message, followed by the number
# (docs.feide.no/reference/mfa/technical_reqs.html).
FEIDE_PEOPLE_SMS_METHOD: str = "urn:mace:feide.no:auth:method:sms"
# Two-factor for every person on every service, at level 3, the only level
# FEIDE supports today.
FEIDE_PEOPLE_SERVICE_AUTHN_LEVEL: str = "urn:mace:feide.no:spid:all urn:mace:feide.no:auth:level:fad08:3"
# Seconds Active Directory gets to accept a connection, and seconds it gets
# for each answer after that. A request that waits longer gives up, so a
# silent Active Directory cannot hold a thread and a slapd worker.
FEIDE_PEOPLE_AD_TIMEOUT: int = 10
# The marks an Active Directory CA puts in the certificate of a domain
# controller and of nothing else: the name of the old template, and the
# key purposes of the two newer templates.
FEIDE_PEOPLE_DC_TEMPLATE_EXTENSION: str = "1.3.6.1.4.1.311.20.2"
FEIDE_PEOPLE_DC_TEMPLATE_NAME: str = "DomainController"
FEIDE_PEOPLE_EKU_EXTENSION: str = "2.5.29.37"
FEIDE_PEOPLE_DC_KEY_PURPOSES: dict[str, str] = {"1.3.6.1.5.2.3.5": "KDC Authentication", "1.3.6.1.4.1.311.20.2.2": "smart card logon"}
# OpenSSL cipher list for AD_ALLOW_WEAK_KEY=true: the default suites at
# security level 1, which accepts a certificate key of 1024 bits. The
# system default is level 2, which wants 2048.
FEIDE_PEOPLE_WEAK_KEY_CIPHERS: str = "DEFAULT:@SECLEVEL=1"
# Longest request line accepted from slapd, so a broken peer cannot exhaust memory.
FEIDE_PEOPLE_MAX_LINE: int = 65536
# Deepest filter nesting accepted. Deeper filters are refused as a bad
# request instead of exhausting the recursion limit of Python and killing the
# thread without an answer.
FEIDE_PEOPLE_MAX_FILTER_DEPTH: int = 32

# Characters an account name taken from a request may hold. Names are
# rebuilt from this string, never passed on as received.
FEIDE_PEOPLE_ACCOUNT_CHARS: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_"

# The limit on failed logins per account stays this many below the
# lockout threshold of Active Directory, since Windows logins with a
# wrong password count against the same threshold. With a threshold of
# 4 a person gets 3 tries.
FEIDE_PEOPLE_GUARD_MARGIN: int = 1
FEIDE_PEOPLE_LDAP_SUCCESS: int = 0
FEIDE_PEOPLE_LDAP_PROTOCOL_ERROR: int = 2
FEIDE_PEOPLE_LDAP_SIZELIMIT_EXCEEDED: int = 4
FEIDE_PEOPLE_LDAP_AUTH_METHOD_NOT_SUPPORTED: int = 7
FEIDE_PEOPLE_LDAP_NO_SUCH_OBJECT: int = 32
FEIDE_PEOPLE_LDAP_INVALID_DN_SYNTAX: int = 34
FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS: int = 49
FEIDE_PEOPLE_LDAP_INSUFFICIENT_ACCESS: int = 50
FEIDE_PEOPLE_LDAP_UNAVAILABLE: int = 52
FEIDE_PEOPLE_LDAP_UNWILLING_TO_PERFORM: int = 53
FEIDE_PEOPLE_LDAP_OTHER: int = 80
FEIDE_PEOPLE_RESULT_CODES: frozenset[int] = frozenset({
    FEIDE_PEOPLE_LDAP_SUCCESS, FEIDE_PEOPLE_LDAP_PROTOCOL_ERROR, FEIDE_PEOPLE_LDAP_SIZELIMIT_EXCEEDED,
    FEIDE_PEOPLE_LDAP_AUTH_METHOD_NOT_SUPPORTED, FEIDE_PEOPLE_LDAP_NO_SUCH_OBJECT, FEIDE_PEOPLE_LDAP_INVALID_DN_SYNTAX,
    FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS, FEIDE_PEOPLE_LDAP_INSUFFICIENT_ACCESS, FEIDE_PEOPLE_LDAP_UNAVAILABLE,
    FEIDE_PEOPLE_LDAP_UNWILLING_TO_PERFORM, FEIDE_PEOPLE_LDAP_OTHER,
})
FEIDE_PEOPLE_AUTH_SIMPLE: int = 128
# Scope 3 (children): everything below the base, not the base itself.
FEIDE_PEOPLE_SCOPE_CHILDREN: int = 3
FEIDE_PEOPLE_SCOPES: tuple[int, ...] = (ldap.SCOPE_BASE, ldap.SCOPE_ONELEVEL, ldap.SCOPE_SUBTREE, FEIDE_PEOPLE_SCOPE_CHILDREN)


class feide_people_bad_request(ValueError):
    """A request from slapd that cannot be answered as sent."""


class feide_people_slapd_gone(Exception):
    """slapd closed the connection before the request was read or the
    answer was written. There is nobody left to answer."""


class feide_people_not_domain_controller(ldap.LDAPError):
    """The server at AD_SERVER presented a certificate without a domain
    controller mark."""


def feide_people_log_clean(text: str) -> str:
    """Takes text; returns it with every character outside printable ASCII
    and FEIDE_PEOPLE_LOG_LETTERS replaced by U+FFFD."""
    return "".join(char if " " <= char <= "~" or char in FEIDE_PEOPLE_LOG_LETTERS else "\ufffd" for char in text)


def feide_people_log(message: str) -> None:
    """Takes a message; writes it cleaned to standard error with the
    program name, flushed at once so lines from different threads do not
    wait in a buffer. A line that cannot be written is dropped: a full or
    closed log must not stop a request."""
    try:
        print(sys.argv[0] + ": " + feide_people_log_clean(message), file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def feide_people_parse_args(argv: list[str]) -> argparse.Namespace:
    """Takes the command line arguments; returns them parsed. The only
    choice is --two-factor on or --two-factor off, on by default; the
    result is in two_factor, True or False."""
    parser = argparse.ArgumentParser(description="Answer the back-sock requests of slapd for ou=people from Active Directory.")
    parser.add_argument("--two-factor", dest="two_factor", choices=("on", "off"), default="on", help="on (default): send the SMS two-factor method and require two-factor on every service; off: send no two-factor attributes")
    args = parser.parse_args(argv)
    args.two_factor = args.two_factor == "on"
    return args


def feide_people_split_patterns(value: str) -> list[str]:
    """Takes a comma separated list of regular expressions; returns the
    entries with the spaces around them removed. A comma splits only
    outside [...], {...} and (...) and when no backslash stands before it,
    so vi[0-9]{2,4} stays one entry. The same rule is in feide_registration.py and in
    feide_scanner.py."""
    entries: list[str] = []
    current = ""
    depth = 0
    in_class = False
    position = 0
    while position < len(value):
        character = value[position]
        if character == "\\":
            current += value[position:position + 2]
            position += 2
            continue
        if in_class:
            if character == "]":
                in_class = False
        elif character == "[":
            in_class = True
            current += character
            position += 1
            # A ] right after [ or [^ is a literal one.
            if value[position:position + 1] == "^":
                current += "^"
                position += 1
            if value[position:position + 1] == "]":
                current += "]"
                position += 1
            continue
        elif character in "({":
            depth += 1
        elif character in ")}":
            depth = max(0, depth - 1)
        elif character == "," and depth == 0:
            entries.append(current.strip())
            current = ""
            position += 1
            continue
        current += character
        position += 1
    entries.append(current.strip())
    return entries


def feide_people_regex_braces(value: str) -> Optional[str]:
    """Takes a regular expression that compiles; returns a sentence when
    it holds a brace that is not a whole repeat count, None otherwise.
    Python compiles an unclosed { as a literal brace, so "vi[0-9]{" and
    "vi[0-9]{4" pass re.compile and then match no account. A brace
    written as \\{ or inside [...] is a literal one and is allowed. The
    same rule is in feide_registration.py and in build_iso.sh."""
    position = 0
    in_class = False
    while position < len(value):
        character = value[position]
        if character == "\\":
            # \N{NAME} carries braces of its own.
            named = re.match(r"\\N\{[^}]*\}", value[position:])
            position += len(named.group(0)) if named else 2
            continue
        if in_class:
            if character == "]":
                in_class = False
            position += 1
            continue
        if character == "[":
            in_class = True
            position += 1
            # A ] right after [ or [^ is a literal one.
            if value[position:position + 1] == "^":
                position += 1
            if value[position:position + 1] == "]":
                position += 1
            continue
        if character == "{":
            count = re.match(r"\{(\d+(,\d*)?|,\d+)\}", value[position:])
            if count is None:
                return "unfinished { at position %d; write {4}, {2,}, {2,4} or {,4}, or \\{ for a literal brace" % (position + 1)
            position += len(count.group(0))
            continue
        if character == "}":
            return "the } at position %d has no opening {; write \\} for a literal brace" % (position + 1)
        position += 1
    return None


def feide_people_config() -> Config:
    """Reads the settings from the environment; returns them checked and
    prepared. Exits with an error line when a setting is missing or does
    not parse."""
    config: Config = {}
    for name in FEIDE_PEOPLE_REQUIRED_ENV:
        value = os.environ.get(name, "")
        if not value:
            feide_people_log(name + " is not set")
            sys.exit(1)
        config[name] = value
    if config["AD_BIND_METHOD"] not in FEIDE_PEOPLE_AD_BIND_METHODS:
        feide_people_log("AD_BIND_METHOD is neither keytab nor certificate: " + config["AD_BIND_METHOD"])
        sys.exit(1)
    config["AD_TLS"] = os.environ.get("AD_TLS", "") or "ldaps"
    if config["AD_TLS"] not in FEIDE_PEOPLE_AD_TLS_MODES:
        feide_people_log("AD_TLS is neither ldaps nor starttls: " + config["AD_TLS"])
        sys.exit(1)
    if config["AD_BIND_METHOD"] == "certificate":
        for name in FEIDE_PEOPLE_CERTIFICATE_ENV:
            value = os.environ.get(name, "")
            if not value:
                feide_people_log(name + " is not set, and AD_BIND_METHOD is certificate")
                sys.exit(1)
            config[name] = value
    if not os.path.isabs(config["FEIDE_PEOPLE_SOCKET"]):
        feide_people_log("FEIDE_PEOPLE_SOCKET is not an absolute path: " + config["FEIDE_PEOPLE_SOCKET"])
        sys.exit(1)
    for name in ("BASE_DN", "AD_BASE_DN", "SIKT_BIND_DN"):
        try:
            ldap.dn.str2dn(config[name])
        except ldap.DECODING_ERROR:
            feide_people_log(name + " is not a valid DN: " + config[name])
            sys.exit(1)
    config["ACCOUNT_RES"] = []
    for pattern in feide_people_split_patterns(config["FEIDE_PEOPLE_ACCOUNT_PATTERN"]):
        if not pattern:
            feide_people_log("FEIDE_PEOPLE_ACCOUNT_PATTERN has an empty entry between its commas: " + config["FEIDE_PEOPLE_ACCOUNT_PATTERN"])
            sys.exit(1)
        try:
            config["ACCOUNT_RES"].append(re.compile(pattern, re.IGNORECASE))
        except re.error as error:
            feide_people_log("FEIDE_PEOPLE_ACCOUNT_PATTERN is not a valid regular expression: entry '%s': %s" % (pattern, error))
            sys.exit(1)
        braces = feide_people_regex_braces(pattern)
        if braces is not None:
            feide_people_log("FEIDE_PEOPLE_ACCOUNT_PATTERN has an unclosed bracket: entry '%s': %s" % (pattern, braces))
            sys.exit(1)
    threads = os.environ.get("SLAPD_THREADS", "")
    if not threads.isascii() or not threads.isdigit() or int(threads) < 1:
        feide_people_log("SLAPD_THREADS is not a whole number above zero: " + (threads or "not set"))
        sys.exit(1)
    config["BACKLOG"] = int(threads)
    config["AFFILIATIONS"] = config["EDUPERSONAFFILIATION"].split()
    config["PEOPLE_DN"] = "ou=people," + config["BASE_DN"]
    config["PEOPLE_DN_NORMALIZED"] = feide_people_normalize_dn(config["PEOPLE_DN"])
    config["BASE_DN_NORMALIZED"] = feide_people_normalize_dn(config["BASE_DN"])
    config["SIKT_BIND_DN_NORMALIZED"] = feide_people_normalize_dn(config["SIKT_BIND_DN"])
    config["IGNORE_FILE"] = os.environ.get("FEIDE_PEOPLE_IGNORE_FILE", "") or FEIDE_PEOPLE_IGNORE_FILE
    config["IGNORE_RULES"] = feide_people_load_ignore(config["IGNORE_FILE"])
    known = {name.lower() for name in FEIDE_PEOPLE_AD_ATTRS}
    config["AD_ATTRS"] = list(FEIDE_PEOPLE_AD_ATTRS)
    for rule in config["IGNORE_RULES"]:
        if rule["attribute"].lower() not in known:
            known.add(rule["attribute"].lower())
            config["AD_ATTRS"].append(rule["attribute"])
    try:
        config["SIKT_NETWORKS"] = [ipaddress.ip_network(text, strict=False) for text in config["FEIDE_PEOPLE_SIKT_ADDRESSES"].split()]
    except ValueError as error:
        feide_people_log("FEIDE_PEOPLE_SIKT_ADDRESSES holds an address that does not parse: %s" % error)
        sys.exit(1)
    disable = os.environ.get("DISABLE_SIKT_ADDRESS_CHECKING", "false").strip().lower() or "false"
    if disable not in ("true", "false"):
        feide_people_log("DISABLE_SIKT_ADDRESS_CHECKING is neither true nor false: %s" % disable)
        sys.exit(1)
    config["SIKT_ADDRESS_CHECK"] = disable == "false"
    weak = os.environ.get("AD_ALLOW_WEAK_KEY", "false").strip().lower() or "false"
    if weak not in ("true", "false"):
        feide_people_log("AD_ALLOW_WEAK_KEY is neither true nor false: %s" % weak)
        sys.exit(1)
    config["AD_ALLOW_WEAK_KEY"] = weak == "true"
    if config["AD_ALLOW_WEAK_KEY"]:
        feide_people_log("ALARM AD_ALLOW_WEAK_KEY is true: a domain controller certificate with a key under 2048 bits is accepted; set it to false when the domain controller has a new certificate")
    if not hasattr(ldap, "OPT_X_TLS_PEERCERT"):
        feide_people_log("this python-ldap cannot read the certificate of the server (no OPT_X_TLS_PEERCERT; it needs OpenLDAP 2.5 or newer), so the domain controller check cannot run")
        sys.exit(1)
    if not config["SIKT_ADDRESS_CHECK"]:
        feide_people_log("ALARM DISABLE_SIKT_ADDRESS_CHECKING is true: requests from any address are answered; set it to false before production")
    return config


def feide_people_load_ignore(path: str) -> list[dict[str, Any]]:
    """Takes the path of the ignore file; returns its rules, one dict per
    accepted line with line, attribute, pattern and regex. Stops the program
    when the file is missing, unreadable, not owned by root or writable by
    anyone else; a bad line is an ALARM and is left out."""
    try:
        info = os.stat(path)
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError) as error:
        feide_people_log("ignore file %s cannot be read: %s" % (path, error))
        sys.exit(1)
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        feide_people_log("ignore file %s must be owned by root and writable by root alone" % path)
        sys.exit(1)
    rules: list[dict[str, Any]] = []
    for number, raw in enumerate(lines, 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        attribute, colon, pattern = text.partition(":")
        attribute = attribute.strip()
        pattern = unicodedata.normalize("NFC", pattern.strip())
        if not colon or not FEIDE_PEOPLE_ATTRIBUTE_RE.fullmatch(attribute):
            feide_people_log("ALARM ignore file %s line %d refused: not attribute:pattern with a valid attribute name" % (path, number))
            continue
        if not pattern:
            feide_people_log("ALARM ignore file %s line %d refused: empty pattern" % (path, number))
            continue
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as error:
            feide_people_log("ALARM ignore file %s line %d refused: the pattern does not compile: %s" % (path, number, error))
            continue
        rules.append({"line": number, "attribute": attribute, "pattern": pattern, "regex": regex})
    feide_people_log("ignore file %s: %d rules" % (path, len(rules)))
    return rules


def feide_people_ignored_by(config: Config, ad: AdAttrs) -> Optional[dict[str, Any]]:
    """Takes the Active Directory attributes of a person; returns the first
    ignore rule whose attribute has a value containing its pattern, or
    None."""
    values = {name.lower(): found for name, found in ad.items()}
    for rule in config["IGNORE_RULES"]:
        for value in values.get(rule["attribute"].lower(), []):
            if rule["regex"].search(unicodedata.normalize("NFC", value)):
                return rule
    return None


def feide_people_rule_text(rule: dict[str, Any]) -> str:
    """Takes an ignore rule; returns how log lines name it."""
    return "ignore file line %d (%s:%s)" % (rule["line"], rule["attribute"], rule["pattern"])


def feide_people_clean_account(text: str) -> Optional[str]:
    """Takes an account name from a request; returns it rebuilt character by
    character from FEIDE_PEOPLE_ACCOUNT_CHARS, or None when it is empty or
    holds any other character."""
    if not text or any(char not in FEIDE_PEOPLE_ACCOUNT_CHARS for char in text):
        return None
    return "".join(FEIDE_PEOPLE_ACCOUNT_CHARS[FEIDE_PEOPLE_ACCOUNT_CHARS.index(char)] for char in text)


def feide_people_is_person(config: Config, account: str) -> bool:
    """Takes an sAMAccountName; returns True when it matches one entry of
    the account pattern list in full."""
    return any(pattern.fullmatch(account) is not None for pattern in config["ACCOUNT_RES"])


def feide_people_filetime(value: str) -> Optional[datetime.datetime]:
    """Takes an accountExpires value; returns it as a UTC datetime, or None
    when it means never (0 or the largest value) or is not a number."""
    try:
        ticks = int(value)
    except ValueError:
        return None
    if ticks <= 0 or ticks >= FEIDE_PEOPLE_FILETIME_NEVER:
        return None
    return FEIDE_PEOPLE_FILETIME_EPOCH + datetime.timedelta(microseconds=ticks // 10)


def feide_people_excluded_reason(config: Config, ad: AdAttrs) -> Optional[str]:
    """Takes the Active Directory attributes of a person; returns why the
    account must not reach FEIDE (disabled, an accountExpires date that has
    passed, or a rule of the ignore file), or None."""
    try:
        control = int(feide_people_first(ad, "userAccountControl") or "0")
    except ValueError:
        control = 0
    if control & FEIDE_PEOPLE_UAC_DISABLED:
        return "account disabled"
    expires = feide_people_filetime(feide_people_first(ad, "accountExpires") or "0")
    if expires is not None and expires <= datetime.datetime.now(datetime.timezone.utc):
        return "account expired " + expires.date().isoformat()
    rule = feide_people_ignored_by(config, ad)
    if rule is not None:
        return feide_people_rule_text(rule)
    return None


def feide_people_log_ignored(config: Config, counts: dict[int, int]) -> None:
    """Takes the number of accounts each ignore rule left out of a search
    over all people, by line; logs them on one IGNORED line, 0 included."""
    parts = ["%s=%d" % (feide_people_rule_text(rule), counts.get(rule["line"], 0)) for rule in config["IGNORE_RULES"]]
    feide_people_log("IGNORED " + (", ".join(parts) if parts else "no rules"))


def feide_people_filtered(operation: str, account: str, request: Request, reason: str) -> None:
    """Takes the operation, the account, the request and the reason; logs a
    FILTERED line. The password is never part of it."""
    feide_people_log("FILTERED %s account=%r reason=%r binddn=%r target=%r filter=%r" % (operation, account, reason, request.get("binddn", ""), request.get("base", request.get("dn", "")), request.get("filter", "")))


# ---------------------------------------------------------------------------
# Filters (RFC 4515). A parsed filter is a tuple:
#   ("and", [f, ...]) ("or", [f, ...]) ("not", f)
#   ("eq", attr, value) ("ge", attr, value) ("le", attr, value)
#   ("approx", attr, value) ("present", attr)
#   ("sub", attr, initial, [any, ...], final)
#   ("const", True | False | None)   (?=true), (?=false), (?=undefined) of slapd
#   ("unknown",)                     extensible match, never true here
# ---------------------------------------------------------------------------

def feide_people_filter_unescape(text: str) -> str:
    """Takes a filter value with \\XX escapes; returns it unescaped. Raises
    ValueError for an escape that is not two hex digits."""
    out = bytearray()
    i = 0
    raw = text.encode("utf-8")
    while i < len(raw):
        if raw[i:i + 1] == b"\\":
            pair = raw[i + 1:i + 3]
            if len(pair) != 2:
                raise ValueError("truncated escape in filter")
            out += bytes.fromhex(pair.decode("ascii"))
            i += 3
        else:
            out += raw[i:i + 1]
            i += 1
    return out.decode("utf-8", errors="replace")


def feide_people_filter_parse(text: str) -> FilterTree:
    """Takes a filter string; returns the parsed filter. Raises ValueError or
    IndexError for a malformed filter."""
    tree, pos = feide_people_filter_parse_at(text, 0, 1)
    if pos != len(text):
        raise ValueError("trailing characters in filter")
    return tree


def feide_people_filter_parse_at(text: str, pos: int, depth: int) -> tuple[FilterTree, int]:
    """Takes a filter string, a position at an opening parenthesis and the
    nesting depth there; returns the filter parsed from there and the
    position after it. Raises ValueError when the nesting is deeper than
    FEIDE_PEOPLE_MAX_FILTER_DEPTH."""
    if depth > FEIDE_PEOPLE_MAX_FILTER_DEPTH:
        raise ValueError("filter nested deeper than %d" % FEIDE_PEOPLE_MAX_FILTER_DEPTH)
    if text[pos] != "(":
        raise ValueError("filter does not start with (")
    pos += 1
    op = text[pos]
    if op in "&|":
        pos += 1
        children: list[FilterTree] = []
        while text[pos] == "(":
            child, pos = feide_people_filter_parse_at(text, pos, depth + 1)
            children.append(child)
        if text[pos] != ")":
            raise ValueError("unterminated filter list")
        return ("and" if op == "&" else "or", children), pos + 1
    if op == "!":
        child, pos = feide_people_filter_parse_at(text, pos + 1, depth + 1)
        if text[pos] != ")":
            raise ValueError("unterminated not")
        return ("not", child), pos + 1
    end = text.index(")", pos)
    item = text[pos:end]
    return feide_people_filter_item(item), end + 1


def feide_people_filter_item(item: str) -> FilterTree:
    """Takes one filter item without parentheses (attr=value and its
    variants); returns it parsed."""
    if item.startswith("?="):
        return ("const", {"true": True, "false": False}.get(item[2:]))
    equals = item.index("=")
    if equals > 0 and item[equals - 1] in "<>~":
        kind = {">": "ge", "<": "le", "~": "approx"}[item[equals - 1]]
        return (kind, item[:equals - 1].lower(), feide_people_filter_unescape(item[equals + 1:]))
    attr, value = item[:equals], item[equals + 1:]
    if not attr:
        raise ValueError("filter item without an attribute")
    if ":" in attr:
        return ("unknown",)
    attr = attr.lower()
    if value == "*":
        return ("present", attr)
    if "*" in value:
        parts = value.split("*")
        return ("sub", attr, feide_people_filter_unescape(parts[0]), [feide_people_filter_unescape(p) for p in parts[1:-1] if p], feide_people_filter_unescape(parts[-1]))
    return ("eq", attr, feide_people_filter_unescape(value))


def feide_people_filter_matches(tree: FilterTree, entry: Entry) -> Optional[bool]:
    """Takes a parsed filter and an entry; returns True, False or None
    (undefined), as the three-valued filter logic of LDAP requires."""
    kind = tree[0]
    if kind == "and":
        results = [feide_people_filter_matches(child, entry) for child in tree[1]]
        if False in results:
            return False
        return None if None in results else True
    if kind == "or":
        results = [feide_people_filter_matches(child, entry) for child in tree[1]]
        if True in results:
            return True
        return None if None in results else False
    if kind == "not":
        result = feide_people_filter_matches(tree[1], entry)
        return None if result is None else not result
    if kind == "const":
        return tree[1]
    if kind == "unknown":
        return None
    values = [v.casefold() for v in entry.get(tree[1], [])]
    if kind == "present":
        return bool(values)
    if kind == "sub":
        return any(feide_people_filter_substring(v, tree[2].casefold(), [a.casefold() for a in tree[3]], tree[4].casefold()) for v in values)
    wanted = tree[2].casefold()
    if kind in ("eq", "approx"):
        return wanted in values
    if kind == "ge":
        return any(v >= wanted for v in values)
    return any(v <= wanted for v in values)


def feide_people_filter_substring(value: str, initial: str, middle: list[str], final: str) -> bool:
    """Takes a value and the pieces of a substring filter; returns True when
    the value starts with initial, holds the middle pieces in order and ends
    with final, without the pieces overlapping."""
    if not value.startswith(initial):
        return False
    pos = len(initial)
    for part in middle:
        found = value.find(part, pos)
        if found < 0:
            return False
        pos = found + len(part)
    return value.endswith(final) and len(value) - len(final) >= pos


def feide_people_filter_uid(config: Config, tree: FilterTree) -> tuple[bool, Optional[str]]:
    """Takes a parsed filter; returns (search Active Directory, narrowing
    filter). A filter that asks for one uid, alone or as a direct part of an
    &, narrows the search to that account when the name is a valid person
    name, and skips Active Directory when it is not, since no person can
    match. Any other filter gives no narrowing. The narrowing is built only
    from the cleaned, rebuilt name."""
    wanted: Optional[str] = None
    if tree[0] == "eq" and tree[1] == "uid":
        wanted = tree[2]
    elif tree[0] == "and":
        for child in tree[1]:
            if child[0] == "eq" and child[1] == "uid":
                wanted = child[2]
                break
    if wanted is None:
        return True, None
    account = feide_people_clean_account(wanted)
    if account is None or not feide_people_is_person(config, account):
        return False, None
    return True, "(sAMAccountName=" + account + ")"


# ---------------------------------------------------------------------------
# Entries
# ---------------------------------------------------------------------------

def feide_people_display_name(value: str) -> str:
    """Takes an Active Directory displayName; returns it as FEIDE wants it:
    "Surname, Given" -> "Given Surname", "Surname, NFN" (no first name) ->
    "Surname Surname"; anything without ", " is left alone."""
    if ", " not in value:
        return value
    surname, given = value.split(", ", 1)
    if given == "NFN":
        given = surname
    return given + " " + surname


def feide_people_ascii(account: str, name: str, value: str) -> str:
    """Takes the account, the attribute name and a value; returns the value
    with "å", "æ", "ø" and "ö" (either case) turned into "a", "ae", "o" and
    "o". Logs a
    NONASCII line when non-ASCII characters remain, since FEIDE rejects
    them."""
    converted = value.translate(FEIDE_PEOPLE_ASCII_MAP)
    if not converted.isascii():
        feide_people_log("NONASCII account=%r attribute=%s value=%r" % (account, name, converted))
    return converted


def feide_people_authn_methods(mobiles: list[str]) -> list[str]:
    """Takes the mobile numbers of an account; returns one SMS two-factor
    method value per number, with the number exactly as Active Directory
    holds it. A badly formatted number is not hidden: the person's
    two-factor login fails and they report it, and the scanner reports it
    too."""
    return [FEIDE_PEOPLE_SMS_METHOD + " " + value for value in mobiles]


def feide_people_first(attrs: AdAttrs, name: str) -> Optional[str]:
    """Takes attributes and a name; returns the first value, or None."""
    values = attrs.get(name, [])
    return values[0] if values else None


def feide_people_build_entry(config: Config, ad: AdAttrs) -> Optional[tuple[str, Entry]]:
    """Takes the Active Directory attributes of one user; returns (DN, entry)
    with lower-case attribute keys, or None when the user has no
    sAMAccountName."""
    account = feide_people_first(ad, "sAMAccountName")
    if account is None:
        return None
    uid = feide_people_ascii(account, "uid", account)
    entry: Entry = {"objectclass": list(FEIDE_PEOPLE_OBJECTCLASSES), "uid": [uid]}
    display = feide_people_first(ad, "displayName")
    if display is not None:
        entry["displayname"] = [feide_people_display_name(display)]
        entry["cn"] = [feide_people_display_name(display)]
    given = feide_people_first(ad, "givenName")
    surname = feide_people_first(ad, "sn")
    # A person with one name has it in sn and no givenName; FEIDE requires
    # both, so the one name fills both.
    if given is None and surname is not None:
        given = surname
    if given is not None:
        entry["givenname"] = [given]
    if surname is not None:
        entry["sn"] = [surname]
    if given is not None and surname is not None:
        entry["noredupersonlegalname"] = [given + " " + surname]
    upn = feide_people_first(ad, "userPrincipalName")
    if upn is not None:
        entry["edupersonprincipalname"] = [upn.lower()]
    if ad.get("mail"):
        entry["mail"] = [feide_people_ascii(account, "mail", value) for value in ad["mail"]]
    if ad.get("mobile"):
        entry["mobile"] = list(ad["mobile"])
        if config["TWO_FACTOR"]:
            entry["noredupersonauthnmethod"] = feide_people_authn_methods(ad["mobile"])
    entry["edupersonaffiliation"] = list(config["AFFILIATIONS"])
    entry["edupersonscopedaffiliation"] = [a + "@" + config["DOMAIN"] for a in config["AFFILIATIONS"]]
    entry["edupersonorgdn"] = [config["BASE_DN"]]
    entry["schachomeorganization"] = [config["DOMAIN"]]
    if config["TWO_FACTOR"]:
        entry["noredupersonserviceauthnlevel"] = [FEIDE_PEOPLE_SERVICE_AUTHN_LEVEL]
    return "uid=" + ldap.dn.escape_dn_chars(uid) + "," + config["PEOPLE_DN"], entry


def feide_people_people_entry(config: Config) -> tuple[str, Entry]:
    """Takes the configuration; returns (DN, entry) for ou=people itself."""
    return config["PEOPLE_DN"], {"objectclass": ["top", "organizationalUnit"], "ou": ["people"]}


def feide_people_org_entry(config: Config) -> tuple[str, Entry]:
    """Takes the configuration; returns (DN, entry) for the organisation,
    the base DN itself, with the mandatory attributes of the FEIDE
    higher-education model. The organisation number must match
    Brønnøysundregisteret exactly."""
    return config["BASE_DN"], {
        "objectclass": list(FEIDE_PEOPLE_ORG_OBJECTCLASSES),
        "dc": [config["DC"]],
        "o": [config["NAVN"]],
        "eduorglegalname": [config["NAVN"]],
        "noreduorgnin": ["NO" + config["ORGANISASJONSNUMMER"]],
        "noreduorgacronym": [config["NOREDUORGACRONYM"]],
        "noreduorgschemaversion": [config["NOREDUORGSCHEMAVERSION"]],
        "mail": config["ORG_MAIL"].replace(",", " ").split(),
    }


# Output names, since entries are keyed in lower case for filter matching.
FEIDE_PEOPLE_ATTR_NAMES: dict[str, str] = {
    "objectclass": "objectClass", "uid": "uid", "cn": "cn", "displayname": "displayName",
    "givenname": "givenName", "sn": "sn", "noredupersonlegalname": "norEduPersonLegalName",
    "edupersonprincipalname": "eduPersonPrincipalName", "mail": "mail", "mobile": "mobile",
    "edupersonaffiliation": "eduPersonAffiliation", "edupersonscopedaffiliation": "eduPersonScopedAffiliation",
    "edupersonorgdn": "eduPersonOrgDN", "schachomeorganization": "schacHomeOrganization", "ou": "ou",
    "noredupersonauthnmethod": "norEduPersonAuthnMethod",
    "noredupersonserviceauthnlevel": "norEduPersonServiceAuthnLevel",
    "dc": "dc", "o": "o", "eduorglegalname": "eduOrgLegalName", "noreduorgnin": "norEduOrgNIN",
    "noreduorgacronym": "norEduOrgAcronym", "noreduorgschemaversion": "norEduOrgSchemaVersion",
}


def feide_people_ldif_line(name: str, value: str) -> str:
    """Takes an attribute name and value; returns one LDIF line, base64
    encoded whenever the value is not safe as plain text."""
    safe = value.isascii() and value == value.strip() and value[:1] not in (":", "<") and "\n" not in value and "\r" not in value and "\x00" not in value
    if safe:
        return name + ": " + value + "\n"
    return name + ":: " + base64.b64encode(value.encode("utf-8")).decode("ascii") + "\n"


def feide_people_ldif(dn: str, entry: Entry) -> str:
    """Takes a DN and an entry; returns the entry as LDIF, ending in a blank
    line. Only attributes FEIDE is meant to see are written."""
    out: list[str] = [feide_people_ldif_line("dn", dn)]
    for key, values in entry.items():
        name = FEIDE_PEOPLE_ATTR_NAMES.get(key)
        if name is None:
            continue
        for value in values:
            out.append(feide_people_ldif_line(name, value))
    return "".join(out) + "\n"


# ---------------------------------------------------------------------------
# Active Directory
# ---------------------------------------------------------------------------

def feide_people_ad_open(config: Config, scheme: str = "ldaps", client_certificate: bool = False) -> ldap.ldapobject.LDAPObject:
    """Takes the configuration, the URL scheme (ldaps, or ldap for a
    connection that starts TLS afterwards) and whether to present the
    client certificate; returns an unbound connection to Active Directory
    that checks the server certificate against the configured CA."""
    conn = ldap.initialize(scheme + "://" + config["AD_SERVER"])
    conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
    conn.set_option(ldap.OPT_REFERRALS, 0)
    conn.set_option(ldap.OPT_NETWORK_TIMEOUT, FEIDE_PEOPLE_AD_TIMEOUT)
    conn.set_option(ldap.OPT_TIMEOUT, FEIDE_PEOPLE_AD_TIMEOUT)
    conn.set_option(ldap.OPT_X_TLS_CACERTFILE, config["FEIDE_PEOPLE_AD_CA"])
    conn.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
    if client_certificate:
        conn.set_option(ldap.OPT_X_TLS_CERTFILE, config["FEIDE_PEOPLE_AD_CLIENT_CERT"])
        conn.set_option(ldap.OPT_X_TLS_KEYFILE, config["FEIDE_PEOPLE_AD_CLIENT_KEY"])
    if config["AD_ALLOW_WEAK_KEY"]:
        conn.set_option(ldap.OPT_X_TLS_CIPHER_SUITE, FEIDE_PEOPLE_WEAK_KEY_CIPHERS)
    # The TLS options above take effect only in a new TLS context, so this
    # comes after them.
    conn.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
    # Active Directory refuses a GSSAPI bind that negotiates signing or
    # sealing on a connection already protected by TLS; TLS carries it.
    conn.set_option(ldap.OPT_X_SASL_SSF_MAX, 0)
    return conn


def feide_people_certificate_marks(der: bytes) -> list[str]:
    """Takes a certificate in DER; returns the domain controller marks it
    carries, in words, or an empty list. A certificate that does not parse
    carries none."""
    marks: list[str] = []
    try:
        certificate, _ = der_decoder.decode(der, asn1Spec=rfc5280.Certificate())
        for extension in certificate["tbsCertificate"]["extensions"]:
            oid = str(extension["extnID"])
            value = bytes(extension["extnValue"])
            if oid == FEIDE_PEOPLE_DC_TEMPLATE_EXTENSION:
                name, _ = der_decoder.decode(value, asn1Spec=asn1_char.BMPString())
                if str(name) == FEIDE_PEOPLE_DC_TEMPLATE_NAME:
                    marks.append("template " + FEIDE_PEOPLE_DC_TEMPLATE_NAME)
            elif oid == FEIDE_PEOPLE_EKU_EXTENSION:
                purposes, _ = der_decoder.decode(value, asn1Spec=rfc5280.ExtKeyUsageSyntax())
                for purpose in purposes:
                    if str(purpose) in FEIDE_PEOPLE_DC_KEY_PURPOSES:
                        marks.append("key purpose " + FEIDE_PEOPLE_DC_KEY_PURPOSES[str(purpose)])
    except (PyAsn1Error, ValueError, TypeError, KeyError):
        return []
    return marks


def feide_people_ad_handshake(config: Config, conn: ldap.ldapobject.LDAPObject, scheme: str) -> None:
    """Takes the configuration, a new connection and its URL scheme; sets
    up TLS now and requires a domain controller mark in the certificate of
    the server, before anything else is sent on the connection. Raises
    ldap.LDAPError when TLS cannot be set up and
    feide_people_not_domain_controller when the mark is missing, and
    closes the connection first."""
    try:
        if scheme == "ldap":
            conn.start_tls_s()
        else:
            # LDAPS does its handshake with the first request. An anonymous
            # read of the root entry, which Active Directory answers before
            # any bind, makes it happen now and carries no credential.
            conn.search_s("", ldap.SCOPE_BASE, "(objectClass=*)", ["supportedLDAPVersion"])
        der = conn.get_option(ldap.OPT_X_TLS_PEERCERT)
        if not der or not feide_people_certificate_marks(der):
            feide_people_log("ALARM the certificate of %r carries no domain controller mark (template %s, or key purpose %s); connection closed" % (config["AD_SERVER"], FEIDE_PEOPLE_DC_TEMPLATE_NAME, " or ".join(FEIDE_PEOPLE_DC_KEY_PURPOSES.values())))
            raise feide_people_not_domain_controller({"desc": "the certificate of %s carries no domain controller mark" % config["AD_SERVER"]})
    except ldap.LDAPError:
        feide_people_ad_close(conn)
        raise


def feide_people_ad_open_tls(config: Config) -> ldap.ldapobject.LDAPObject:
    """Takes the configuration; returns an unbound connection to Active
    Directory that is already protected by TLS the way AD_TLS chooses,
    LDAPS, or 389 with StartTLS, and whose server has shown a domain
    controller certificate. Raises ldap.LDAPError when TLS cannot be set
    up or the certificate has no domain controller mark, and closes the
    connection first."""
    scheme = "ldaps" if config["AD_TLS"] == "ldaps" else "ldap"
    conn = feide_people_ad_open(config, scheme)
    feide_people_ad_handshake(config, conn, scheme)
    return conn


def feide_people_whoami_is(answer: str, account: str) -> bool:
    """Takes the answer of a WhoAmI request and an sAMAccountName; returns
    whether the answer names that account. Active Directory answers
    u:<NETBIOS domain>\\<sAMAccountName>; an anonymous connection gets an
    empty answer."""
    if not answer.startswith("u:") or "\\" not in answer:
        return False
    return answer[2:].rsplit("\\", 1)[1].lower() == account.lower()


def feide_people_ad_close(conn: ldap.ldapobject.LDAPObject) -> None:
    """Takes a connection; closes it, ignoring a connection that is
    already gone."""
    try:
        conn.unbind_s()
    except ldap.LDAPError:
        pass


def feide_people_ad_connect_certificate(config: Config) -> ldap.ldapobject.LDAPObject:
    """Takes the configuration; returns a connection to Active Directory
    authenticated as AD_CLIENT_ACCOUNT with the client certificate. Tries
    LDAPS on 636 first, then StartTLS on 389 with SASL EXTERNAL; raises
    ldap.LDAPError when neither works."""
    account = config["AD_CLIENT_ACCOUNT"]
    conn = feide_people_ad_open(config, "ldaps", client_certificate=True)
    try:
        feide_people_ad_handshake(config, conn, "ldaps")
        answer = conn.whoami_s()
        if feide_people_whoami_is(answer, account):
            return conn
        feide_people_log("ALARM Active Directory did not map the client certificate to %r on LDAPS (WhoAmI answered %r); trying StartTLS" % (account, answer))
    except ldap.LDAPError as error:
        feide_people_log("ALARM LDAPS to Active Directory with the client certificate failed: %s; trying StartTLS" % error)
    feide_people_ad_close(conn)
    conn = feide_people_ad_open(config, "ldap", client_certificate=True)
    feide_people_ad_handshake(config, conn, "ldap")
    try:
        conn.sasl_interactive_bind_s("", ldap.sasl.external())
        answer = conn.whoami_s()
    except ldap.LDAPError:
        feide_people_ad_close(conn)
        raise
    if not feide_people_whoami_is(answer, account):
        feide_people_ad_close(conn)
        raise ldap.INVALID_CREDENTIALS({"desc": "Active Directory did not map the client certificate to %r on StartTLS (WhoAmI answered %r)" % (account, answer)})
    return conn


def feide_people_ad_connect(config: Config) -> ldap.ldapobject.LDAPObject:
    """Takes the configuration; returns a connection to Active Directory
    authenticated the way AD_BIND_METHOD chooses, for searches."""
    if config["AD_BIND_METHOD"] == "certificate":
        return feide_people_ad_connect_certificate(config)
    conn = feide_people_ad_open_tls(config)
    try:
        conn.sasl_interactive_bind_s("", ldap.sasl.gssapi())
    except ldap.LDAPError:
        feide_people_ad_close(conn)
        raise
    return conn


def feide_people_ad_search(config: Config, ad_filter: Optional[str], limit: int, include_disabled: bool = False) -> Iterator[AdAttrs]:
    """Takes the configuration, an extra Active Directory filter (or None), a
    limit (0 for none) and whether disabled users count; yields the
    attributes of each user that matches, one page at a time. Searches over
    all people return enabled users only."""
    people = FEIDE_PEOPLE_AD_PERSON_FILTER if include_disabled else FEIDE_PEOPLE_AD_USER_FILTER
    search_filter = people if ad_filter is None else "(&" + people + ad_filter + ")"
    conn = feide_people_ad_connect(config)
    try:
        control =SimplePagedResultsControl(True, size=FEIDE_PEOPLE_PAGE_SIZE, cookie=b"")
        count = 0
        while True:
            msgid = conn.search_ext(config["AD_BASE_DN"], ldap.SCOPE_SUBTREE, search_filter, config["AD_ATTRS"], serverctrls=[control])
            _, results, _, server_controls = conn.result3(msgid)
            for dn, attrs in results:
                if dn is None:
                    continue
                count += 1
                if limit > 0 and count > limit:
                    return
                yield {name: [v.decode("utf-8", errors="replace") for v in values] for name, values in attrs.items()}
            cookie = b""
            for server_control in server_controls:
                if server_control.controlType == SimplePagedResultsControl.controlType:
                    cookie = server_control.cookie
            if not cookie:
                return
            control.cookie = cookie
    finally:
        feide_people_ad_close(conn)


def feide_people_ad_lookup(config: Config, uid: str) -> Optional[AdAttrs]:
    """Takes an sAMAccountName; returns the attributes of that user, enabled
    or not, so the caller can log the real reason for a refusal, or None
    when Active Directory has no user by that name."""
    account = feide_people_clean_account(uid)
    if account is None:
        return None
    found = list(feide_people_ad_search(config, "(sAMAccountName=" + account + ")", 1, include_disabled=True))
    return found[0] if found else None


def feide_people_ad_bind(config: Config, uid: str, password: str) -> int:
    """Takes an sAMAccountName and a password; returns the LDAP result code of
    a simple bind to Active Directory as uid@DOMAIN. The name is cleaned
    and rebuilt first; a name that fails gets invalid credentials without
    Active Directory being asked."""
    account = feide_people_clean_account(uid)
    if account is None:
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    try:
        conn = feide_people_ad_open_tls(config)
    except (ldap.SERVER_DOWN, ldap.TIMEOUT, ldap.CONNECT_ERROR):
        return FEIDE_PEOPLE_LDAP_UNAVAILABLE
    try:
        conn.simple_bind_s(account + "@" + config["DOMAIN"], password)
        return FEIDE_PEOPLE_LDAP_SUCCESS
    except ldap.INVALID_CREDENTIALS:
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    except (ldap.SERVER_DOWN, ldap.TIMEOUT, ldap.CONNECT_ERROR):
        return FEIDE_PEOPLE_LDAP_UNAVAILABLE
    finally:
        try:
            conn.unbind_s()
        except ldap.LDAPError:
            pass


def feide_people_lockout_policy(config: Config) -> tuple[int, float]:
    """Takes the configuration; returns the lockout policy of the domain as
    (threshold, window in seconds), read from the domain object that the
    root entry of Active Directory names. A threshold of 0 means Active
    Directory locks no account."""
    conn = feide_people_ad_connect(config)
    try:
        root = conn.search_s("", ldap.SCOPE_BASE, "(objectClass=*)", ["defaultNamingContext"])
        domain = root[0][1]["defaultNamingContext"][0].decode("utf-8")
        found = conn.search_s(domain, ldap.SCOPE_BASE, "(objectClass=*)", ["lockoutThreshold", "lockOutObservationWindow"])
        attrs = found[0][1]
        threshold = int(attrs["lockoutThreshold"][0])
        # The window is stored as a negative count of 100 nanoseconds.
        window = abs(int(attrs["lockOutObservationWindow"][0])) / 10000000
        return threshold, window
    finally:
        feide_people_ad_close(conn)


def feide_people_guard_setup(config: Config) -> None:
    """Reads the lockout policy of Active Directory and prepares the limit
    on failed logins per account. The counts live in the memory of this
    process only and start empty at every start. When the policy cannot
    be read, or Active Directory locks no account, there is no limit."""
    config["GUARD_LIMIT"] = 0
    config["GUARD_WINDOW"] = 0.0
    config["GUARD_FAILED"] = {}
    config["GUARD_LOCK"] = threading.Lock()
    try:
        threshold, window = feide_people_lockout_policy(config)
    except (ldap.LDAPError, KeyError, IndexError, ValueError) as error:
        feide_people_log("ALARM the lockout policy of Active Directory could not be read, failed logins are not limited: %r" % (error,))
        return
    if threshold <= 0:
        feide_people_log("Active Directory has no lockout policy. Failed logins are not limited.")
        return
    config["GUARD_LIMIT"] = max(1, threshold - FEIDE_PEOPLE_GUARD_MARGIN)
    config["GUARD_WINDOW"] = max(window, 60.0)
    feide_people_log("failed logins are limited to %d per account in %d minutes; Active Directory locks an account at %d" % (config["GUARD_LIMIT"], round(config["GUARD_WINDOW"] / 60), threshold))


def feide_people_guard_blocked(config: Config, account: str) -> bool:
    """Takes an account name; returns True when the account has reached
    the limit on failed logins and the window since its last failed
    login has not passed. Once it has passed the count is forgotten."""
    if not config.get("GUARD_LIMIT"):
        return False
    key = account.lower()
    with config["GUARD_LOCK"]:
        entry = config["GUARD_FAILED"].get(key)
        if entry is None:
            return False
        if time.monotonic() - entry[1] > config["GUARD_WINDOW"]:
            del config["GUARD_FAILED"][key]
            return False
        return entry[0] >= config["GUARD_LIMIT"]


def feide_people_guard_record(config: Config, account: str, code: int) -> None:
    """Takes an account name and the result code of its bind to Active
    Directory. A wrong password adds one to the count of the account, or
    starts it at one when the window since the last one has passed, which
    is how Active Directory counts. A good password forgets the count.
    Any other result changes nothing."""
    if not config.get("GUARD_LIMIT"):
        return
    key = account.lower()
    with config["GUARD_LOCK"]:
        if code == FEIDE_PEOPLE_LDAP_SUCCESS:
            config["GUARD_FAILED"].pop(key, None)
        elif code == FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS:
            now = time.monotonic()
            entry = config["GUARD_FAILED"].get(key)
            if entry is None or now - entry[1] > config["GUARD_WINDOW"]:
                config["GUARD_FAILED"][key] = (1, now)
            else:
                config["GUARD_FAILED"][key] = (entry[0] + 1, now)


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------

def feide_people_normalize_dn(dn: str) -> str:
    """Takes a DN; returns it in canonical lower-case form. Raises
    ldap.DECODING_ERROR for a DN that does not parse."""
    return ldap.dn.dn2str(ldap.dn.str2dn(dn)).lower()


def feide_people_uid_from_dn(config: Config, dn: str) -> Optional[str]:
    """Takes a DN; returns <name> for uid=<name>,ou=people,<base>, or None
    for anything else, including a DN that does not parse."""
    try:
        parts = ldap.dn.str2dn(dn)
    except ldap.DECODING_ERROR:
        return None
    if len(parts) < 2 or len(parts[0]) != 1 or parts[0][0][0].lower() != "uid":
        return None
    if ldap.dn.dn2str(parts[1:]).lower() != config["PEOPLE_DN_NORMALIZED"]:
        return None
    return parts[0][0][1]


def feide_people_matched_dn(config: Config, dn: str) -> str:
    """Takes the DN a search asked for; returns the matched DN for a "no
    such object" answer: the closest entry above it that this program
    answers, ou=people or the base DN, or nothing when there is none (the
    base DN itself, or a DN that does not parse). RFC 4511 requires the
    matched DN to be a superior of the DN asked for."""
    try:
        parts = ldap.dn.str2dn(dn)
    except ldap.DECODING_ERROR:
        return ""
    for start in range(1, len(parts)):
        superior = ldap.dn.dn2str(parts[start:]).lower()
        if superior == config["PEOPLE_DN_NORMALIZED"]:
            return config["PEOPLE_DN"]
        if superior == config["BASE_DN_NORMALIZED"]:
            return config["BASE_DN"]
    return ""


def feide_people_is_system_user(config: Config, binddn: str) -> bool:
    """Takes a bind DN; returns True when it is the Sikt system user."""
    if not binddn:
        return False
    try:
        return feide_people_normalize_dn(binddn) == config["SIKT_BIND_DN_NORMALIZED"]
    except ldap.DECODING_ERROR:
        return False


def feide_people_result(code: int, matched: str = "", info: str = "") -> str:
    """Takes a result code, a matched DN and a message; returns the RESULT
    block slapd expects. Raises ValueError for a code this program does not
    use, and drops line breaks from matched and info so they cannot break
    the block. str2result in slapd keeps everything after the colon of the
    matched and info lines, a space included, so no space follows it.
    Every result is logged, so what slapd was told can be read from the
    log and not only from the client. The block ends with a blank line:
    slapd reads until it sees one, and without it waits for the socket to
    close and logs "fgets failed"."""
    if code not in FEIDE_PEOPLE_RESULT_CODES:
        raise ValueError("unexpected result code %d" % code)
    matched = matched.replace("\n", " ").replace("\r", " ")
    info = info.replace("\n", " ").replace("\r", " ")
    feide_people_log("RESULT code=%d matched=%r info=%r" % (code, matched, info))
    out = "RESULT\ncode: %d\n" % code
    if matched:
        out += "matched:" + matched + "\n"
    if info:
        out += "info:" + info + "\n"
    return out + "\n"


def feide_people_int_field(request: Request, name: str, default: int) -> int:
    """Takes a request, a field name and a default; returns the field as an
    integer. Raises feide_people_bad_request when it is not a number."""
    text = request.get(name, str(default))
    try:
        return int(text)
    except ValueError:
        raise feide_people_bad_request("%s is not a number: %r" % (name, text)) from None


def feide_people_search(config: Config, request: Request, write: Callable[[str], None]) -> tuple[int, str, int]:
    """Takes a SEARCH request and a writer; writes the matching entries as
    LDIF and returns (code, matched DN, number of entries written)."""
    base = request.get("base", "")
    scope = feide_people_int_field(request, "scope", ldap.SCOPE_SUBTREE)
    if scope not in FEIDE_PEOPLE_SCOPES:
        raise feide_people_bad_request("unsupported scope %d" % scope)
    limit = feide_people_int_field(request, "sizelimit", -1)
    tree = feide_people_filter_parse(request.get("filter", "(objectClass=*)"))
    search_ad, ad_filter = feide_people_filter_uid(config, tree)
    try:
        base_normalized = feide_people_normalize_dn(base)
    except ldap.DECODING_ERROR:
        return FEIDE_PEOPLE_LDAP_INVALID_DN_SYNTAX, "", 0
    candidates: list[tuple[str, Entry]] = []

    if base_normalized == config["BASE_DN_NORMALIZED"]:
        # The organisation: base is the entry itself, one level is
        # ou=people, subtree is all of it and children all but the entry.
        if scope in (ldap.SCOPE_BASE, ldap.SCOPE_SUBTREE):
            candidates.append(feide_people_org_entry(config))
        if scope in (ldap.SCOPE_ONELEVEL, ldap.SCOPE_SUBTREE, FEIDE_PEOPLE_SCOPE_CHILDREN):
            candidates.append(feide_people_people_entry(config))
        users = search_ad and scope in (ldap.SCOPE_SUBTREE, FEIDE_PEOPLE_SCOPE_CHILDREN)
    elif base_normalized == config["PEOPLE_DN_NORMALIZED"]:
        if scope in (ldap.SCOPE_BASE, ldap.SCOPE_SUBTREE):
            candidates.append(feide_people_people_entry(config))
        users = search_ad and scope in (ldap.SCOPE_ONELEVEL, ldap.SCOPE_SUBTREE, FEIDE_PEOPLE_SCOPE_CHILDREN)
    else:
        uid = feide_people_uid_from_dn(config, base)
        if uid is None:
            return FEIDE_PEOPLE_LDAP_NO_SUCH_OBJECT, feide_people_matched_dn(config, base), 0
        if feide_people_clean_account(uid) is None or not feide_people_is_person(config, uid):
            feide_people_filtered("SEARCH", uid, request, "not a person")
            return FEIDE_PEOPLE_LDAP_NO_SUCH_OBJECT, feide_people_matched_dn(config, base), 0
        # A person entry is a leaf: base and subtree both mean the entry
        # itself, one level and children mean nothing. The entry is looked up without
        # the filter so that "no such entry" and "does not match" differ.
        ad = feide_people_ad_lookup(config, uid)
        if ad is None:
            feide_people_filtered("SEARCH", uid, request, "no such account")
            return FEIDE_PEOPLE_LDAP_NO_SUCH_OBJECT, feide_people_matched_dn(config, base), 0
        reason = feide_people_excluded_reason(config, ad)
        if reason is not None:
            feide_people_filtered("SEARCH", uid, request, reason)
            return FEIDE_PEOPLE_LDAP_NO_SUCH_OBJECT, feide_people_matched_dn(config, base), 0
        if scope in (ldap.SCOPE_ONELEVEL, FEIDE_PEOPLE_SCOPE_CHILDREN):
            return FEIDE_PEOPLE_LDAP_SUCCESS, "", 0
        built = feide_people_build_entry(config, ad)
        if built is not None:
            candidates.append(built)
        users = False

    count = 0
    for dn, entry in candidates:
        if feide_people_filter_matches(tree, entry) is True:
            count += 1
            write(feide_people_ldif(dn, entry))
    if users:
        ignored: dict[int, int] = {}
        for ad in feide_people_ad_search(config, ad_filter, 0):
            account = feide_people_first(ad, "sAMAccountName") or ""
            if not feide_people_is_person(config, account):
                feide_people_filtered("SEARCH", account, request, "not a person")
                continue
            reason = feide_people_excluded_reason(config, ad)
            rule = feide_people_ignored_by(config, ad)
            if rule is not None and reason == feide_people_rule_text(rule):
                ignored[rule["line"]] = ignored.get(rule["line"], 0) + 1
            if reason is not None:
                feide_people_filtered("SEARCH", account, request, reason)
                continue
            built = feide_people_build_entry(config, ad)
            if built is None or feide_people_filter_matches(tree, built[1]) is not True:
                continue
            count += 1
            if limit > 0 and count > limit:
                return FEIDE_PEOPLE_LDAP_SIZELIMIT_EXCEEDED, "", count - 1
            write(feide_people_ldif(*built))
        if ad_filter is None:
            feide_people_log_ignored(config, ignored)
    return FEIDE_PEOPLE_LDAP_SUCCESS, "", count


def feide_people_bind(config: Config, request: Request, password: str) -> int:
    """Takes a BIND request and its password, which the caller has taken
    out of the request; returns the LDAP result code. Only simple binds
    as uid=<name>,ou=people,<base> are accepted. A person is looked up in
    Active Directory first; one that is not found, or is excluded, gets
    invalid credentials, as if the account did not exist. The system user
    skips the lookup."""
    if request.get("method") != str(FEIDE_PEOPLE_AUTH_SIMPLE):
        return FEIDE_PEOPLE_LDAP_AUTH_METHOD_NOT_SUPPORTED
    # slapd writes the password raw on one line; a newline or NUL inside it
    # makes the length disagree, and an empty password would be an
    # anonymous bind in Active Directory. Both are refused.
    if not password or str(len(password.encode("utf-8"))) != request.get("credlen"):
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    dn = request.get("dn", "")
    uid = feide_people_uid_from_dn(config, dn)
    if uid is None:
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    if feide_people_is_system_user(config, dn):
        return feide_people_ad_bind(config, uid, password)
    if feide_people_clean_account(uid) is None or not feide_people_is_person(config, uid):
        feide_people_filtered("BIND", uid, request, "not a person")
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    ad = feide_people_ad_lookup(config, uid)
    if ad is None:
        feide_people_filtered("BIND", uid, request, "no such account")
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    reason = feide_people_excluded_reason(config, ad)
    if reason is not None:
        feide_people_filtered("BIND", uid, request, reason)
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    if feide_people_guard_blocked(config, uid):
        feide_people_log("LOCKOUTGUARD account=%r has %d failed logins in a row. Active Directory was not asked, so the Windows account stays unlocked." % (uid, config["GUARD_LIMIT"]))
        return FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS
    code = feide_people_ad_bind(config, uid, password)
    feide_people_guard_record(config, uid, code)
    return code


def feide_people_read_request(rfile: Any) -> tuple[str, Request]:
    """Takes the read side of the socket; returns (command, {field: value}). The
    cred value is kept byte for byte. Raises feide_people_bad_request for a
    line longer than FEIDE_PEOPLE_MAX_LINE."""
    first = rfile.readline(FEIDE_PEOPLE_MAX_LINE + 1)
    if len(first) > FEIDE_PEOPLE_MAX_LINE:
        raise feide_people_bad_request("request line too long")
    command = first.decode("utf-8", errors="replace").strip()
    request: Request = {}
    while True:
        line = rfile.readline(FEIDE_PEOPLE_MAX_LINE + 1)
        if len(line) > FEIDE_PEOPLE_MAX_LINE:
            raise feide_people_bad_request("request line too long")
        if not line or line == b"\n":
            break
        text = line.decode("utf-8", errors="replace")[:-1] if line.endswith(b"\n") else line.decode("utf-8", errors="replace")
        key, _, value = text.partition(": ")
        if key not in request:
            request[key] = value
    return command, request


def feide_people_peer_address(peername: str) -> Optional[str]:
    """Takes the peername slapd sends ("IP=1.2.3.4:5678" or "IP=[2001:db8::1]:5678");
    returns the address alone, or None for anything else (a Unix socket
    path, or nothing)."""
    if not peername.startswith("IP="):
        return None
    host = peername[3:].rsplit(":", 1)[0]
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def feide_people_from_sikt(config: Config, request: Request) -> bool:
    """Takes a request; returns True when its client address is one of
    Sikt's. A missing or unreadable address counts as not Sikt."""
    address = feide_people_peer_address(request.get("peername", ""))
    if address is None:
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in config["SIKT_NETWORKS"])


def feide_people_not_served(request: Request) -> list[str]:
    """Takes a SEARCH request; returns the attribute names it asks for that
    this program never returns, as they were written, each one once.
    slapd sends the wanted attributes on the attrs line, space separated,
    or the word all. The markers *, + and 1.1 name no attribute."""
    served = set(FEIDE_PEOPLE_ATTR_NAMES) | {"dn"}
    missing: list[str] = []
    seen: set[str] = set()
    for name in request.get("attrs", "").split():
        lower = name.lower()
        if lower in ("all", "*", "+", "1.1") or lower in served or lower in seen:
            continue
        seen.add(lower)
        missing.append(name)
    return missing


def feide_people_describe(command: str, request: Request) -> str:
    """Takes a command and its request; returns the fields worth logging.
    The password (cred) is never included."""
    fields = ("peername", "binddn", "dn", "base", "scope", "filter")
    return " ".join("%s=%r" % (name, request[name]) for name in fields if name in request)


class feide_people_handler(socketserver.StreamRequestHandler):
    """Answers one request from slapd on one connection."""

    def handle(self) -> None:
        """Answers the request. Whatever goes wrong, slapd gets an answer
        and the log gets a line; no error leaves this function. When
        slapd has closed the connection there is nobody to answer, and
        that is one log line."""
        try:
            self.answer()
        except feide_people_slapd_gone as error:
            feide_people_log("REQUEST not answered, slapd closed the connection: %s" % error)
        except Exception as error:
            feide_people_log("ALARM request failed with an unexpected error, %s: %s" % (type(error).__name__, error))
            try:
                self.wfile.write(feide_people_result(FEIDE_PEOPLE_LDAP_OTHER, info="internal error").encode("utf-8"))
            except OSError:
                pass

    def answer(self) -> None:
        """Reads the request, logs it, answers it and logs the outcome."""
        config: Config = self.server.config

        def write(text: str) -> None:
            """Takes text; sends it to slapd as UTF-8. Raises
            feide_people_slapd_gone when slapd has closed the
            connection."""
            try:
                self.wfile.write(text.encode("utf-8"))
            except OSError as error:
                raise feide_people_slapd_gone(str(error)) from None

        try:
            command, request = feide_people_read_request(self.rfile)
        except OSError as error:
            raise feide_people_slapd_gone(str(error)) from None
        except feide_people_bad_request as error:
            feide_people_log("REQUEST unreadable: %s" % error)
            write(feide_people_result(FEIDE_PEOPLE_LDAP_PROTOCOL_ERROR, info="bad request"))
            return
        # The whole request is read. Closing the read side frees its buffer,
        # which holds the request as slapd sent it, password included; the
        # connection stays open for the answer.
        self.rfile.close()
        # The password leaves the request here. Only a BIND keeps it, and
        # only until Active Directory has answered.
        password: str = request.pop("cred", "")
        if command != "BIND":
            password = ""
        feide_people_log("REQUEST %s %s" % (command or "<empty>", feide_people_describe(command, request)))
        if command == "SEARCH":
            missing = feide_people_not_served(request)
            if missing:
                feide_people_log("NOTSERVED Requested attributes=%r, filter=%r. These were not returned." % (missing, request.get("filter", "")))

        if command != "UNBIND" and not feide_people_from_sikt(config, request) and not config["SIKT_ADDRESS_CHECK"]:
            feide_people_log("ALARM %s from %r, which is not a Sikt address; answered because DISABLE_SIKT_ADDRESS_CHECKING is true" % (command or "<empty>", request.get("peername", "")))
        elif command != "UNBIND" and not feide_people_from_sikt(config, request):
            password = ""
            feide_people_log("ALARM %s from %r, which is not a Sikt address; the firewall should have blocked it" % (command or "<empty>", request.get("peername", "")))
            if command == "BIND":
                write(feide_people_result(FEIDE_PEOPLE_LDAP_INVALID_CREDENTIALS))
            elif command == "SEARCH":
                write(feide_people_result(FEIDE_PEOPLE_LDAP_NO_SUCH_OBJECT, feide_people_matched_dn(config, request.get("base", ""))))
            else:
                write(feide_people_result(FEIDE_PEOPLE_LDAP_UNWILLING_TO_PERFORM, info="read only"))
            return

        try:
            if command == "SEARCH" and not feide_people_is_system_user(config, request.get("binddn", "")):
                feide_people_log("SEARCH refused for binddn=%r" % request.get("binddn", ""))
                write(feide_people_result(FEIDE_PEOPLE_LDAP_INSUFFICIENT_ACCESS))
            elif command == "SEARCH":
                code, matched, count = feide_people_search(config, request, write)
                feide_people_log("SEARCH base=%r scope=%s filter=%r code=%d entries=%d" % (request.get("base"), request.get("scope"), request.get("filter"), code, count))
                write(feide_people_result(code, matched))
            elif command == "BIND":
                try:
                    code = feide_people_bind(config, request, password)
                finally:
                    password = ""
                feide_people_log("BIND dn=%r code=%d" % (request.get("dn"), code))
                write(feide_people_result(code))
            elif command == "UNBIND":
                feide_people_log("UNBIND binddn=%r" % request.get("binddn", ""))
                return
            else:
                feide_people_log("%s refused, read only" % (command or "<empty>"))
                write(feide_people_result(FEIDE_PEOPLE_LDAP_UNWILLING_TO_PERFORM, info="read only"))
        except (ValueError, IndexError) as error:
            feide_people_log("%s bad request: %s" % (command, error))
            write(feide_people_result(FEIDE_PEOPLE_LDAP_PROTOCOL_ERROR, info="bad request"))
        except ldap.LDAPError as error:
            feide_people_log("%s Active Directory error: %s" % (command, error))
            write(feide_people_result(FEIDE_PEOPLE_LDAP_UNAVAILABLE, info="Active Directory unavailable"))


class feide_people_server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Unix socket server that answers each connection in its own thread."""
    daemon_threads: bool = True
    config: Config

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Called by socketserver when a connection could not be handed to
        a thread or its handler raised. Writes one ALARM line in place of
        the traceback socketserver prints; the server keeps serving."""
        error = sys.exc_info()[1]
        feide_people_log("ALARM a connection from slapd was dropped, %s: %s" % (type(error).__name__, error))


def feide_people_startup_check(config: Config) -> None:
    """Looks up SIKT_ACCOUNT in Active Directory and logs the outcome.
    Exits when the account is not under AD_BASE_DN, is disabled or is
    matched by an ignore rule. Active Directory not reachable is an ALARM
    line, not a stopped proxy. In debug mode (DISABLE_SIKT_ADDRESS_CHECKING
    is true) the check still runs, but every failure is an ALARM line and
    the proxy keeps running, so the Sikt account can be created after the
    first boot."""
    account = config["SIKT_ACCOUNT"]
    debug = not config["SIKT_ADDRESS_CHECK"]

    def fail(message: str) -> None:
        if debug:
            feide_people_log("ALARM startup check: %s; running anyway because DISABLE_SIKT_ADDRESS_CHECKING is true" % message)
            return
        feide_people_log(message)
        sys.exit(1)

    try:
        found = feide_people_ad_lookup(config, account)
    except ldap.LDAPError as error:
        feide_people_log("ALARM startup check: Active Directory not reachable, lookup of %r failed: %s" % (account, error))
        return
    if found is None:
        fail("SIKT_ACCOUNT not under AD_BASE_DN, cannot continue. Please create/configure SIKT_ACCOUNT in your Active Directory")
        return
    try:
        control = int(feide_people_first(found, "userAccountControl") or "0")
    except ValueError:
        control = 0
    if control & FEIDE_PEOPLE_UAC_DISABLED:
        fail("SIKT_ACCOUNT is disabled in Active Directory, cannot continue")
        return
    rule = feide_people_ignored_by(config, found)
    if rule is not None:
        fail("ignore value found the same as SIKT_ACCOUNT value. Cannot continue (%s)" % feide_people_rule_text(rule))
        return
    feide_people_log("startup check: %r found in Active Directory" % account)


def feide_people_stop(signum: int, frame: Any) -> None:
    """Takes a signal number and the interrupted frame; ends the program.
    The exit travels up through serve_forever in the main thread, so
    feide_people_main closes the listening socket and deletes the socket
    file on the way out."""
    sys.exit(0)


def feide_people_main() -> None:
    """Reads the command line and the configuration, opens the socket
    for its owner and its group only and serves requests until the
    process is stopped. slapd runs as another user and reaches the
    socket through that group. On SIGTERM and SIGINT it closes the
    listening socket and deletes the socket file."""
    args = feide_people_parse_args(sys.argv[1:])
    config = feide_people_config()
    config["TWO_FACTOR"] = args.two_factor
    feide_people_startup_check(config)
    feide_people_guard_setup(config)
    path: str = config["FEIDE_PEOPLE_SOCKET"]
    try:
        if os.path.exists(path):
            os.unlink(path)
        # The socket is created with the umask, so set it first: the socket
        # is never reachable by anyone but its owner and its group, not
        # even for the moment between creating it and the chmod below. The
        # group is the one slapd is a member of. The program writes no
        # files, so the umask can stay.
        os.umask(0o007)
        # One waiting place per slapd worker. socketserver reads this when
        # it starts to listen, and its own default is 5.
        feide_people_server.request_queue_size = config["BACKLOG"]
        server = feide_people_server(path, feide_people_handler)
        os.chmod(path, 0o660)
    except OSError as error:
        feide_people_log("cannot open the socket %s: %s" % (path, error))
        sys.exit(1)
    server.config = config
    signal.signal(signal.SIGTERM, feide_people_stop)
    signal.signal(signal.SIGINT, feide_people_stop)
    feide_people_log("listening on " + path + " for " + config["PEOPLE_DN"])
    if config["TWO_FACTOR"]:
        feide_people_log("Two-factor authentication enabled.")
    else:
        feide_people_log("ALARM Two-factor authentication disabled.")
    try:
        # A request that fails is answered and logged by the handler and
        # never gets here. An error that does get here comes from the
        # server itself, and the state of the program is unknown after
        # it: the program says so and exits, and the entrypoint stops the
        # container, which Docker starts again with every check of the
        # start.
        try:
            server.serve_forever()
        except Exception as error:
            feide_people_log("ALARM serving stopped with an unexpected error, %s: %s; exiting so the container starts again" % (type(error).__name__, error))
            sys.exit(1)
    finally:
        server.server_close()
        try:
            os.unlink(path)
        except OSError:
            pass
        feide_people_log("stopped, " + path + " closed and deleted")


if __name__ == "__main__":
    feide_people_main()
