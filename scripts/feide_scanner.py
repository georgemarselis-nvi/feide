#!/usr/bin/python3 -Xpycache_prefix=/tmp/feide-pycache -Xpycache_prefix=/tmp/feide-pycache
# scripts/feide_scanner.py
# Checks the user entries of an LDAP directory for the attribute errors reported by the FEIDE customer portal and for violations of the eduPerson and norEdu schema definitions.
#
# run it as:
#
#   scripts/feide_scanner.py --uri ldap://dc01.dfo.no
#
# How to run it is in docs/feide_scanner.md; the rules it checks, and where each comes from, are in
# docs/feide_scanner_rules.md. --help lists every option.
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

from __future__ import annotations

import argparse
import collections
import datetime
import email.message
import io
import os
import re
import smtplib
import stat
import sys
import unicodedata
import urllib.parse
from typing import Iterator, Optional

import ldap
import ldap.dn
import ldap.filter
import ldap.sasl
from ldap.controls import SimplePagedResultsControl

# Decoded attributes of one entry: lower-case attribute name -> values.
Attrs = dict[str, list[str]]
# One problem found: (attribute, message, value).
Problem = tuple[str, str, str]
# One reported finding: (DN, uid, attribute, message, value).
Finding = tuple[str, str, str, str, str]
# Accepted findings: (lower-case uid, attribute or *) -> (until date, reason).
Exceptions = dict[tuple[str, str], tuple[datetime.date, str]]
# One ignore rule: where it comes from (a line of the ignore file, or
# --blocklist or --exclude), attribute, pattern, compiled pattern, the
# letters the misspelling check uses (empty for a regular expression and
# for a rule from --blocklist or --exclude) and the number of accounts it
# left out.
IgnoreRule = dict[str, object]

FEIDE_CHECK_WHITESPACE_ATTRS: tuple[str, ...] = ("cn", "displayName", "givenName", "mail", "sn", "postalAddress")
FEIDE_CHECK_SINGLE_ATTRS: tuple[str, ...] = ("displayName", "givenName", "sn")
FEIDE_CHECK_REQUIRED_ATTRS: tuple[str, ...] = ("cn", "sn", "givenName", "displayName", "mail")
FEIDE_CHECK_ORGUNIT_ATTR: str = "eduPersonOrgUnitDN"
FEIDE_CHECK_PRIMARY_ORGUNIT_ATTR: str = "eduPersonPrimaryOrgUnitDN"
# Every attribute a finding can name, on either server type; what --only accepts and
# --list-attributes prints for the bash completion.
FEIDE_CHECK_REPORTED_ATTRS: tuple[str, ...] = (
    "accountExpires", "cn", "description", "displayName", "eduPersonOrgUnitDN",
    "eduPersonPrimaryOrgUnitDN", "eduPersonPrincipalName", "givenName", "info",
    "lastLogonTimestamp", "mail", "mobile", "otherMobile", "postalAddress",
    "sAMAccountName", "sn", "telephoneNumber", "uid", "userPrincipalName",
)
FEIDE_CHECK_WHITESPACE_RE: re.Pattern[str] = re.compile(r"^\s|\s$|\s{2,}")
FEIDE_CHECK_CONTROL_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f]")
FEIDE_CHECK_NORWEGIAN_PHONE_PREFIX: str = "+47"
FEIDE_CHECK_NORWEGIAN_PHONE_RE: re.Pattern[str] = re.compile(r"^\+47[0-9]{8}$")
FEIDE_CHECK_INTERNATIONAL_PHONE_RE: re.Pattern[str] = re.compile(r"^\+[1-9][0-9]{2,}$")
# Every misspelt-marker finding starts with this, followed by the pattern.
FEIDE_CHECK_TYPO_PREFIX: str = "Close to "
# Information, not a failure: printed on INFO lines, never counted in the
# exit code and never written to the state file.
FEIDE_CHECK_EXPIRES_INFO_MESSAGE: str = "Account expires"
# Most letter changes (insert, delete, replace) between a value and a
# plain-text pattern of the ignore file that still count as a misspelt
# marker. A pattern written as a regular expression is not checked.
FEIDE_CHECK_TYPO_DISTANCE: int = 2
FEIDE_CHECK_IGNORE_FILE: str = "/etc/feide/ignore"
# LDAP attribute syntax (RFC 4512 descr): a letter, then letters, digits and hyphens.
FEIDE_CHECK_ATTRIBUTE_RE: re.Pattern[str] = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
# Windows counts time from 1601-01-01 UTC, not from the Unix epoch
# (1970-01-01). Windows keeps time from before the Unix epoch.
# lastLogonTimestamp counts 100 ns intervals since 1601-01-01 UTC.
FEIDE_CHECK_FILETIME_EPOCH: datetime.datetime = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
# Listed in supportedCapabilities of the root DSE by Active Directory only.
FEIDE_CHECK_AD_CAPABILITY: str = "1.2.840.113556.1.4.800"
FEIDE_CHECK_SERVER_AD: str = "ad"
FEIDE_CHECK_SERVER_OPENLDAP: str = "openldap"
FEIDE_CHECK_STATE_DIR: str = "/var/lib/feide"
# Seconds the scanner waits for the directory to accept a connection, and
# the same for each answer. Without them a directory that stops answering
# holds the scanner forever.
FEIDE_CHECK_AD_TIMEOUT: int = 30
# The report goes out by mail when --mail-relay and --mail-to are given;
# the relay is checked before the scan, so a dead relay is reported before
# the directory is read. Plain SMTP, no authentication: the relay is the
# internal one of the organisation. --mail-relay takes host or host:port;
# without a port it is FEIDE_CHECK_MAIL_PORT. The host is a host name or
# an IPv4 address.
FEIDE_CHECK_MAIL_PORT: int = 25
FEIDE_CHECK_MAIL_RELAY_RE: re.Pattern[str] = re.compile(r"([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*)(?::([0-9]{1,5}))?")
FEIDE_CHECK_MAIL_TIMEOUT: int = 10
FEIDE_CHECK_MAIL_SUBJECT: str = "FEIDE scanner report"
FEIDE_CHECK_EXCEPTIONS_FILE: str = "/etc/feide/scanner-exceptions.tsv"
# accountExpires holds this value, or 0, when the account never expires.
FEIDE_CHECK_FILETIME_NEVER: int = 0x7FFFFFFFFFFFFFFF
# Defaults per server type.
FEIDE_CHECK_PROFILES: dict[str, dict[str, str]] = {
    FEIDE_CHECK_SERVER_AD: {
        "people": "(objectCategory=person)(objectClass=user)",
        "uid_attr": "sAMAccountName",
        "eppn_attr": "userPrincipalName",
    },
    FEIDE_CHECK_SERVER_OPENLDAP: {
        "people": "(objectClass=norEduPerson)",
        "uid_attr": "uid",
        "eppn_attr": "eduPersonPrincipalName",
    },
}


def feide_check_parse_args(argv: list[str]) -> argparse.Namespace:
    """Takes the command line arguments; returns them parsed, with the realm
    and base derived from --uri when left out. The server type defaults are
    applied later by feide_check_apply_profile, once the server is known."""
    parser = argparse.ArgumentParser(description="Check LDAP user entries against the FEIDE customer portal attribute rules.")
    parser.add_argument("--uri", required=True, help="LDAP URI, for example ldap://dc01.dfo.no")
    parser.add_argument("--server", choices=("auto", FEIDE_CHECK_SERVER_AD, FEIDE_CHECK_SERVER_OPENLDAP), default="auto", help="server type; auto reads the root DSE (default auto)")
    parser.add_argument("--base", default=None, help="search base, for example DC=dfo,DC=no; derived from the realm when left out")
    parser.add_argument("--realm", default=None, help="FEIDE realm (schacHomeOrganization), for example dfo.no; derived from the --uri host when left out")
    parser.add_argument("--account", action="append", default=[], help="check only this uid; repeat for more, for example --account ab1234 --account emp56789")
    parser.add_argument("--include-disabled", action="store_true", help="Active Directory only: check disabled accounts too")
    parser.add_argument("--filter", default=None, help="raw LDAP search filter for special cases; overrides --account and --include-disabled")
    parser.add_argument("--state", default=None, help=f"file that keeps the findings of the previous full scan, to print NEW lines and the new and fixed counts; default {FEIDE_CHECK_STATE_DIR}/scanner-last-<server type>.tsv")
    parser.add_argument("--exceptions", default=FEIDE_CHECK_EXCEPTIONS_FILE, help=f"file of accepted findings, one per line: uid, attribute or *, until date (YYYY-MM-DD) and reason, tab separated; default {FEIDE_CHECK_EXCEPTIONS_FILE}")
    parser.add_argument("--eppn-attr", default=None, help="attribute that becomes eduPersonPrincipalName; default userPrincipalName on Active Directory, eduPersonPrincipalName on OpenLDAP")
    parser.add_argument("--uid-attr", default=None, help="attribute that becomes uid; default sAMAccountName on Active Directory, uid on OpenLDAP")
    parser.add_argument("--account-pattern", default=None, help="check only accounts whose uid (see --uid-attr) fully matches one of these comma separated regular expressions entries, ignoring case; for example ab[0-9]{4},13jane; without it every account is checked")
    parser.add_argument("--blocklist", default="", help="space separated uids to leave out, for example ab0001; each becomes an ignore rule for this run, with a warning")
    parser.add_argument("--ignore", default=FEIDE_CHECK_IGNORE_FILE, help=f"ignore file shared with feide_people.py: accounts it matches are left out and counted per rule, and its plain-text patterns are checked for misspellings; default {FEIDE_CHECK_IGNORE_FILE}")
    parser.add_argument("--stale-days", type=int, default=180, help="Active Directory only: report accounts with no logon in this many days")
    parser.add_argument("--page-size", type=int, default=500, help="paged search page size")
    parser.add_argument("--exclude", default="", help="comma separated uids to leave out, for example ab1234,ab5678; each becomes an ignore rule for this run, with a warning")
    parser.add_argument("--only", default="", help="print only the findings for these attributes, comma separated and case ignored, for example --only mail,mobile; the state file still records every finding")
    parser.add_argument("--mail-relay", default=os.environ.get("FEIDE_CHECK_MAIL_RELAY", ""), help="SMTP relay to mail the report through, as host or host:port, for example smtp.example.no or smtp.example.no:587; port 25 without a port; also FEIDE_CHECK_MAIL_RELAY in the environment. Without it nothing is mailed")
    parser.add_argument("--mail-to", default=os.environ.get("FEIDE_CHECK_MAIL_TO", ""), help="where the report goes, for example it@example.no; also FEIDE_CHECK_MAIL_TO. Required with --mail-relay")
    parser.add_argument("--mail-from", default=os.environ.get("FEIDE_CHECK_MAIL_FROM", ""), help="the sender address; also FEIDE_CHECK_MAIL_FROM. Default feide-scanner@<host of --uri>")
    args = parser.parse_args(argv)
    known: set[str] = {name.lower() for name in FEIDE_CHECK_REPORTED_ATTRS}
    unknown: list[str] = [name.strip() for name in args.only.split(",") if name.strip() and name.strip().lower() not in known]
    if unknown:
        parser.error(f"--only: unknown attribute {', '.join(unknown)}; the attributes are {', '.join(FEIDE_CHECK_REPORTED_ATTRS)}")
    args.mail_host, args.mail_port = "", FEIDE_CHECK_MAIL_PORT
    if args.mail_relay:
        relay = feide_check_mail_relay(args.mail_relay)
        if relay is None:
            parser.error(f"--mail-relay must be host or host:port with a port from 1 to 65535, for example smtp.example.no:587, got {args.mail_relay!r}")
        args.mail_host, args.mail_port = relay
    if args.mail_relay and not args.mail_to:
        parser.error("--mail-relay needs --mail-to")
    if args.mail_relay and not args.mail_from:
        args.mail_from = "feide-scanner@" + (urllib.parse.urlsplit(args.uri).hostname or "localhost")
    args.account_res = None
    if args.account_pattern:
        args.account_res = []
        for pattern in feide_check_split_patterns(args.account_pattern):
            if not pattern:
                parser.error("--account-pattern has an empty entry between its commas")
            try:
                args.account_res.append(re.compile(pattern, re.IGNORECASE))
            except re.error as error:
                parser.error("--account-pattern entry '%s' is not a valid regular expression: %s" % (pattern, error))
    try:
        args.ignore_rules = feide_check_load_ignore(args.ignore)
    except ValueError as error:
        parser.error(str(error))
    args.now = datetime.datetime.now(datetime.timezone.utc)
    args.full_scan = not args.account and args.filter is None
    if args.realm is None:
        args.realm = feide_check_realm_from_uri(args.uri)
        if args.realm is None:
            parser.error(f"cannot derive the realm from --uri {args.uri}; pass --realm")
    if args.base is None:
        args.base = ",".join("DC=" + label.upper() for label in args.realm.split("."))
    try:
        args.excepted = feide_check_load_exceptions(args.exceptions)
    except ValueError as error:
        parser.error(str(error))
    return args


def feide_check_load_exceptions(path: str) -> Exceptions:
    """Takes the exceptions file path; returns the accepted findings it lists,
    or none when the file does not exist. Raises ValueError, naming the file
    and line, for a line without four tab separated fields or with a date
    that is not YYYY-MM-DD."""
    exceptions: Exceptions = {}
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        return exceptions
    for number, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 4 or not all(field.strip() for field in fields):
            raise ValueError(f"{path} line {number}: expected uid, attribute or *, until date and reason, tab separated")
        uid, attr, until, reason = (field.strip() for field in fields)
        try:
            date = datetime.date.fromisoformat(until)
        except ValueError:
            raise ValueError(f"{path} line {number}: until date {until!r} is not YYYY-MM-DD") from None
        exceptions[(uid.lower(), attr.lower())] = (date, reason)
    return exceptions


def feide_check_letters(text: str) -> str:
    """Takes text; returns its letters alone, in lower case."""
    return "".join(char for char in text.lower() if char.isalpha())


def feide_check_load_ignore(path: str) -> list[IgnoreRule]:
    """Takes the ignore file path; returns its rules. Raises ValueError when
    the file is missing, unreadable, not owned by root or writable by anyone
    else. A bad line is printed as an ALARM on standard error and left out,
    as feide_people.py does."""
    try:
        info = os.stat(path)
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"ignore file {path} cannot be read: {error}") from None
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError(f"ignore file {path} must be owned by root and writable by root alone")
    rules: list[IgnoreRule] = []
    for number, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        attribute, colon, pattern = text.partition(":")
        attribute = attribute.strip()
        pattern = unicodedata.normalize("NFC", pattern.strip())
        if not colon or not FEIDE_CHECK_ATTRIBUTE_RE.fullmatch(attribute):
            print(f"{sys.argv[0]}: ALARM ignore file {path} line {number} refused: not attribute:pattern with a valid attribute name", file=sys.stderr)
            continue
        if not pattern:
            print(f"{sys.argv[0]}: ALARM ignore file {path} line {number} refused: empty pattern", file=sys.stderr)
            continue
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as error:
            print(f"{sys.argv[0]}: ALARM ignore file {path} line {number} refused: the pattern does not compile: {error}", file=sys.stderr)
            continue
        plain = pattern.replace(" ", "")
        letters = feide_check_letters(pattern) if re.escape(plain) == plain else ""
        rules.append({"source": f"{path} line {number}", "attribute": attribute, "pattern": pattern, "regex": regex, "letters": letters, "count": 0})
    return rules


def feide_check_flag_rules(args: argparse.Namespace) -> None:
    """Takes the arguments, once the uid attribute is known; adds one ignore
    rule per name in --blocklist and --exclude, matching the whole uid, and
    prints a warning for each."""
    names = [("--blocklist", name) for name in args.blocklist.split()]
    names += [("--exclude", name.strip()) for name in args.exclude.split(",") if name.strip()]
    for flag, name in names:
        pattern = "^" + re.escape(name) + "$"
        print(f"{sys.argv[0]}: internal ignore rule used, adding {flag} to rule: {args.uid_attr}:{pattern}", file=sys.stderr)
        args.ignore_rules.append({"source": flag, "attribute": args.uid_attr, "pattern": pattern, "regex": re.compile(pattern, re.IGNORECASE), "letters": "", "count": 0})


def feide_check_ignored_by(attrs: Attrs, args: argparse.Namespace) -> Optional[IgnoreRule]:
    """Takes the decoded attributes; returns the first ignore rule whose
    attribute has a value containing its pattern, or None."""
    for rule in args.ignore_rules:
        for value in attrs.get(str(rule["attribute"]).lower(), []):
            if rule["regex"].search(unicodedata.normalize("NFC", value)):
                return rule
    return None


def feide_check_typos(attrs: Attrs, args: argparse.Namespace) -> list[Problem]:
    """Takes the decoded attributes of an account no rule ignores; returns
    one problem for every value that holds something close to a plain-text
    pattern of the ignore file, since such an account reaches FEIDE."""
    problems: list[Problem] = []
    for rule in args.ignore_rules:
        if not rule["letters"]:
            continue
        for value in attrs.get(str(rule["attribute"]).lower(), []):
            if feide_check_typo(value, str(rule["letters"])):
                problems.append((str(rule["attribute"]), f"{FEIDE_CHECK_TYPO_PREFIX}\"{rule['pattern']}\", check the marker", value))
    return problems


def feide_check_exception(finding: Finding, args: argparse.Namespace) -> Optional[str]:
    """Takes a finding; returns the reason when an exception for its uid and
    attribute, or for its uid and *, is still in force today, otherwise
    None."""
    _, uid, attr, _, _ = finding
    today = args.now.date()
    for key in ((uid.lower(), attr.lower()), (uid.lower(), "*")):
        if key in args.excepted:
            until, reason = args.excepted[key]
            if today <= until:
                return reason
    return None


def feide_check_realm_from_uri(uri: str) -> Optional[str]:
    """Takes an LDAP URI; returns the domain of its host with the first label
    dropped (ldaps://dc01.dfo.no -> dfo.no), or None when the host is an
    address or has fewer than three labels."""
    host = urllib.parse.urlsplit(uri).hostname or ""
    labels = host.split(".")
    if len(labels) < 3 or all(label.isdigit() for label in labels) or ":" in host:
        return None
    return ".".join(labels[1:]).lower()


def feide_check_detect_server(conn: ldap.ldapobject.LDAPObject) -> str:
    """Takes a bound connection; returns "ad" when the root DSE lists the
    Active Directory capability in supportedCapabilities, otherwise
    "openldap"."""
    results = conn.search_s("", ldap.SCOPE_BASE, "(objectClass=*)", ["supportedCapabilities"])
    for _, entry in results:
        capabilities = [value.decode("utf-8", errors="replace") for value in (entry or {}).get("supportedCapabilities", [])]
        if FEIDE_CHECK_AD_CAPABILITY in capabilities:
            return FEIDE_CHECK_SERVER_AD
    return FEIDE_CHECK_SERVER_OPENLDAP


def feide_check_apply_profile(args: argparse.Namespace, server: str) -> None:
    """Takes the parsed arguments and the server type; fills in the uid and
    ePPN attributes, the search filter and the state file that were not
    given on the command line."""
    profile = FEIDE_CHECK_PROFILES[server]
    args.server = server
    args.is_ad = server == FEIDE_CHECK_SERVER_AD
    if args.uid_attr is None:
        args.uid_attr = profile["uid_attr"]
    if args.eppn_attr is None:
        args.eppn_attr = profile["eppn_attr"]
    if args.state is None:
        args.state = f"{FEIDE_CHECK_STATE_DIR}/scanner-last-{server}.tsv"
    if args.filter is None:
        args.filter = feide_check_build_filter(args, profile["people"])


def feide_check_build_filter(args: argparse.Namespace, people: str) -> str:
    """Takes the parsed arguments and the filter part that selects people;
    returns the search filter, without disabled accounts on Active Directory
    unless --include-disabled, narrowed to the --account uids when given."""
    parts = people
    if args.is_ad and not args.include_disabled:
        parts += "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
    if args.account:
        uids = "".join(f"({args.uid_attr}={ldap.filter.escape_filter_chars(uid)})" for uid in args.account)
        parts += uids if len(args.account) == 1 else f"(|{uids})"
    return f"(&{parts})"


def feide_check_connect(uri: str) -> ldap.ldapobject.LDAPObject:
    """Takes an LDAP URI; returns a connection bound with SASL GSSAPI, using
    the Kerberos ticket of the user running the scanner."""
    conn = ldap.initialize(uri)
    conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
    conn.set_option(ldap.OPT_REFERRALS, 0)
    conn.set_option(ldap.OPT_NETWORK_TIMEOUT, FEIDE_CHECK_AD_TIMEOUT)
    conn.set_option(ldap.OPT_TIMEOUT, FEIDE_CHECK_AD_TIMEOUT)
    conn.sasl_interactive_bind_s("", ldap.sasl.gssapi())
    return conn


def feide_check_search(conn: ldap.ldapobject.LDAPObject, base: str, search_filter: str, attrs: list[str], page_size: int) -> Iterator[tuple[str, dict[str, list[bytes]]]]:
    """Takes a connection, base, filter, attribute list and page size; yields
    (DN, raw entry) for every entry found, asking for one page at a time,
    since Active Directory stops an unpaged search at 1000 entries."""
    control = SimplePagedResultsControl(True, size=page_size, cookie=b"")
    while True:
        msgid = conn.search_ext(base, ldap.SCOPE_SUBTREE, search_filter, attrs, serverctrls=[control])
        _, results, _, server_controls = conn.result3(msgid)
        for dn, entry in results:
            if dn is not None:
                yield dn, entry
        cookie = b""
        for server_control in server_controls:
            if server_control.controlType == SimplePagedResultsControl.controlType:
                cookie = server_control.cookie
        if not cookie:
            return
        control.cookie = cookie


def feide_check_decode(entry: dict[str, list[bytes]]) -> Attrs:
    """Takes a raw entry; returns its attributes with lower-case names and
    values decoded from UTF-8."""
    return {name.lower(): [value.decode("utf-8", errors="replace") for value in values] for name, values in entry.items()}


def feide_check_entry(attrs: Attrs, args: argparse.Namespace) -> list[Problem]:
    """Takes the decoded attributes; returns the problems the FEIDE customer
    portal reports, on either server type."""
    errors: list[Problem] = []
    for value in attrs.get(args.eppn_attr.lower(), []):
        # The proxy lowercases userPrincipalName on its way to FEIDE, so its
        # case in Active Directory does not matter.
        if not args.is_ad and value != value.lower():
            errors.append((args.eppn_attr, "Uppercase characters in eduPersonPrincipalName", value))
        _, separator, realm = value.rpartition("@")
        if not separator or realm.lower() != args.realm.lower():
            errors.append((args.eppn_attr, "Mismatch between schacHomeOrganization and realm in eduPersonPrincipalName", value))
    for value in attrs.get(args.uid_attr.lower(), []):
        if not value.isascii():
            errors.append((args.uid_attr, "Non-ASCII characters in uid", value))
    for name in FEIDE_CHECK_WHITESPACE_ATTRS:
        for value in attrs.get(name.lower(), []):
            if FEIDE_CHECK_WHITESPACE_RE.search(value):
                errors.append((name, "Extra whitespace in attribute: " + name, value))
            if FEIDE_CHECK_CONTROL_RE.search(value):
                errors.append((name, "Control characters in attribute: " + name, value))
    for value in attrs.get("mobile", []):
        message = feide_check_phone(value)
        if message:
            errors.append(("mobile", "mobile " + message, value))
    for value in attrs.get("mail", []):
        if not value.isascii():
            errors.append(("mail", "Non-ASCII characters in mail", value))
    for name in (args.eppn_attr,) + FEIDE_CHECK_SINGLE_ATTRS:
        values = attrs.get(name.lower(), [])
        if len(values) > 1:
            errors.append((name, "Multiple values in single-valued attribute: " + name, "; ".join(values)))
    for name in (args.eppn_attr,) + FEIDE_CHECK_REQUIRED_ATTRS:
        if not attrs.get(name.lower()):
            errors.append((name, "Missing required attribute: " + name, ""))
    return errors


def feide_check_phone(value: str) -> Optional[str]:
    """Takes a phone number; returns None when it is +47 and eight digits, or
    + and a country code with at least three digits in all; otherwise
    returns what is wrong with it."""
    if value.startswith(FEIDE_CHECK_NORWEGIAN_PHONE_PREFIX):
        if FEIDE_CHECK_NORWEGIAN_PHONE_RE.match(value):
            return None
        return "contains an invalid Norwegian phone number (+47 and eight digits)"
    if FEIDE_CHECK_INTERNATIONAL_PHONE_RE.match(value):
        return None
    return "is not in international format (+ and country code, no spaces)"


def feide_check_distance(first: str, second: str) -> int:
    """Takes two strings; returns the Levenshtein distance between them: the
    fewest single-letter inserts, deletes and replacements that turn one
    into the other."""
    previous = list(range(len(second) + 1))
    for i, a in enumerate(first, 1):
        current = [i]
        for j, b in enumerate(second, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a != b)))
        previous = current
    return previous[-1]


def feide_check_typo(value: str, letters: str) -> bool:
    """Takes a value that no rule matched and the letters of a plain-text
    pattern; returns True when the value holds something close to them:
    after lower-casing and dropping everything but letters, a word, two
    neighbouring words joined, or the whole value is at most
    FEIDE_CHECK_TYPO_DISTANCE changes away."""
    words = [feide_check_letters(word) for word in value.split()]
    words = [word for word in words if word]
    candidates = words + [first + second for first, second in zip(words, words[1:])] + ["".join(words)]
    return any(feide_check_distance(candidate, letters) <= FEIDE_CHECK_TYPO_DISTANCE for candidate in candidates)


def feide_check_split_patterns(value: str) -> list[str]:
    """Takes a comma separated list of regular expressions; returns the
    entries with the spaces around them removed. A comma splits only
    outside [...], {...} and (...) and when no backslash stands before it,
    so vi[0-9]{2,4} stays one entry. The same rule is in feide_people.py and in
    feide_registration.py."""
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


def feide_check_is_person(attrs: Attrs, args: argparse.Namespace) -> bool:
    """Takes the decoded attributes; returns True when the account is a
    person by --account-pattern: the uid matches one entry of the list in
    full. Without a pattern every account is."""
    uid = (attrs.get(args.uid_attr.lower()) or [""])[0]
    return args.account_res is None or any(pattern.fullmatch(uid) is not None for pattern in args.account_res)


def feide_check_filetime(value: str) -> Optional[datetime.datetime]:
    """Takes a lastLogonTimestamp or accountExpires value; returns a UTC
    datetime, or None for 0 and for the largest value, which both mean
    never."""
    ticks = int(value)
    if ticks <= 0 or ticks >= FEIDE_CHECK_FILETIME_NEVER:
        return None
    return FEIDE_CHECK_FILETIME_EPOCH + datetime.timedelta(microseconds=ticks // 10)


def feide_check_ad(attrs: Attrs, args: argparse.Namespace) -> list[Problem]:
    """Takes the decoded attributes of an Active Directory account; returns
    the problems that only make sense against Active Directory: phone
    fields, the "Surname, Given" displayName, the last logon and an expiry
    date that has passed."""
    errors: list[Problem] = []
    if not attrs.get("mobile"):
        errors.append(("mobile", "Missing mobile", ""))
    if not attrs.get("telephonenumber"):
        errors.append(("telephoneNumber", "Missing telephoneNumber", ""))
    for name in ("telephoneNumber", "otherMobile"):
        for value in attrs.get(name.lower(), []):
            message = feide_check_phone(value)
            if message:
                errors.append((name, name + " " + message, value))
    sn = (attrs.get("sn") or [""])[0]
    given = (attrs.get("givenname") or [""])[0]
    for value in attrs.get("displayname", []):
        surname, comma, rest = value.partition(",")
        if not comma:
            errors.append(("displayName", "displayName is not in the form \"Surname, Given\"", value))
            continue
        if not rest.startswith(" "):
            errors.append(("displayName", "No space after the comma in displayName", value))
        if surname.strip() != sn.strip() or rest.strip() != given.strip():
            errors.append(("displayName", "displayName differs from sn and givenName", f"{value} (sn={sn!r}, givenName={given!r})"))
    stamps = attrs.get("lastlogontimestamp", [])
    last = feide_check_filetime(stamps[0]) if stamps else None
    if last is None:
        errors.append(("lastLogonTimestamp", "Never logged on to on-premises Active Directory", ""))
    elif (args.now - last).days > args.stale_days:
        errors.append(("lastLogonTimestamp", f"No logon to on-premises Active Directory in {args.stale_days} days", last.date().isoformat()))
    expires = attrs.get("accountexpires", [])
    expiry = feide_check_filetime(expires[0]) if expires else None
    if expiry is not None and expiry <= args.now:
        errors.append(("accountExpires", "Account expired but still enabled", expiry.date().isoformat()))
    elif expiry is not None:
        errors.append(("accountExpires", FEIDE_CHECK_EXPIRES_INFO_MESSAGE, expiry.date().isoformat()))
    return errors


def feide_check_normalize_dn(dn: str) -> str:
    """Takes a DN; returns it in a canonical lower-case form for comparison."""
    try:
        return ldap.dn.dn2str(ldap.dn.str2dn(dn)).lower()
    except ldap.DECODING_ERROR:
        return dn.lower()


def feide_check_dn_exists(conn: ldap.ldapobject.LDAPObject, dn: str, cache: dict[str, bool]) -> bool:
    """Takes a connection, a DN and a cache; returns True when the DN resolves
    to an entry, asking the server once per DN."""
    key = feide_check_normalize_dn(dn)
    if key not in cache:
        try:
            conn.search_s(dn, ldap.SCOPE_BASE, "(objectClass=*)", ["1.1"])
            cache[key] = True
        except (ldap.NO_SUCH_OBJECT, ldap.INVALID_DN_SYNTAX):
            cache[key] = False
    return cache[key]


def feide_check_orgunits(conn: ldap.ldapobject.LDAPObject, attrs: Attrs, cache: dict[str, bool]) -> list[Problem]:
    """Takes a connection, the decoded attributes and the DN cache; returns
    the problems with eduPersonOrgUnitDN and eduPersonPrimaryOrgUnitDN."""
    errors: list[Problem] = []
    units = attrs.get(FEIDE_CHECK_ORGUNIT_ATTR.lower(), [])
    primaries = attrs.get(FEIDE_CHECK_PRIMARY_ORGUNIT_ATTR.lower(), [])
    unit_keys = {feide_check_normalize_dn(unit) for unit in units}
    for primary in primaries:
        if feide_check_normalize_dn(primary) not in unit_keys:
            errors.append((FEIDE_CHECK_PRIMARY_ORGUNIT_ATTR, "eduPersonPrimaryOrgUnitDN is not among eduPersonOrgUnitDN", primary))
    for name, values in ((FEIDE_CHECK_ORGUNIT_ATTR, units), (FEIDE_CHECK_PRIMARY_ORGUNIT_ATTR, primaries)):
        for value in values:
            if not feide_check_dn_exists(conn, value, cache):
                errors.append((name, "DN does not resolve to an entry in attribute: " + name, value))
    return errors



def feide_check_format(finding: Finding) -> str:
    """Takes a finding; returns it as one tab separated state file line: DN,
    attribute, message and value."""
    return "\t".join(feide_check_fields(finding))


def feide_check_fields(finding: Finding) -> list[str]:
    """Takes a finding; returns its output fields: DN, attribute, message
    and value."""
    dn, _, attr, message, value = finding
    return [dn, attr, message, repr(value)]


def feide_check_print_table(rows: list[list[str]]) -> None:
    """Takes rows of fields; prints them with every column padded to its
    widest value and a tab after each field, so the columns line up on
    screen and the output still splits on tabs. The last field of a row
    gets no padding, since nothing follows it."""
    widths: list[int] = []
    for row in rows:
        for index, field in enumerate(row):
            if index == len(widths):
                widths.append(0)
            widths[index] = max(widths[index], len(field))
    for row in rows:
        padded = [field.ljust(widths[index]) for index, field in enumerate(row[:-1])]
        print("\t".join(padded + row[-1:]))


def feide_check_load_state(path: str) -> Optional[set[str]]:
    """Takes the state file path; returns the finding lines it holds, or None
    when there is no previous scan. Raises ValueError for a state file
    that is there and cannot be read."""
    try:
        with open(path, encoding="utf-8") as handle:
            return {line.rstrip("\n") for line in handle if line.strip()}
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"state file {path} cannot be read: {error}") from None


def feide_check_save_state(path: str, lines: set[str]) -> None:
    """Takes the state file path and the finding lines; writes them through a
    temporary file, so a failed run never leaves half a state file behind."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        for line in sorted(lines):
            handle.write(line + "\n")
    os.replace(temporary, path)


def feide_check_scan(conn: ldap.ldapobject.LDAPObject, args: argparse.Namespace) -> set[Finding]:
    """Takes a bound connection and the parsed arguments; searches every page
    and returns all findings, including duplicate uid and ePPN values across
    accounts. Nothing is printed here."""
    attrs = [args.eppn_attr, args.uid_attr, "mobile", FEIDE_CHECK_ORGUNIT_ATTR, FEIDE_CHECK_PRIMARY_ORGUNIT_ATTR]
    if args.is_ad:
        attrs += ["telephoneNumber", "otherMobile", "info", "description", "lastLogonTimestamp", "accountExpires"]
    attrs += [name for name in FEIDE_CHECK_WHITESPACE_ATTRS + FEIDE_CHECK_REQUIRED_ATTRS if name not in attrs]
    attrs += [str(rule["attribute"]) for rule in args.ignore_rules if str(rule["attribute"]).lower() not in {name.lower() for name in attrs}]
    findings: set[Finding] = set()
    seen: dict[str, collections.defaultdict[str, set[str]]] = {args.eppn_attr: collections.defaultdict(set), args.uid_attr: collections.defaultdict(set)}
    cache: dict[str, bool] = {}
    uids: dict[str, str] = {}
    for dn, entry in feide_check_search(conn, args.base, args.filter, attrs, args.page_size):
        decoded = feide_check_decode(entry)
        if not feide_check_is_person(decoded, args):
            continue
        rule = feide_check_ignored_by(decoded, args)
        if rule is not None:
            rule["count"] += 1
            continue
        uid = (decoded.get(args.uid_attr.lower()) or [""])[0]
        uids[dn] = uid
        problems = feide_check_entry(decoded, args) + feide_check_orgunits(conn, decoded, cache) + feide_check_typos(decoded, args)
        if args.is_ad:
            problems += feide_check_ad(decoded, args)
        for problem in problems:
            findings.add((dn, uid) + problem)
        for name, index in seen.items():
            for value in decoded.get(name.lower(), []):
                index[value.lower()].add(dn)
    for name, index in seen.items():
        for value, dns in index.items():
            if len(dns) > 1:
                for dn in dns:
                    findings.add((dn, uids[dn], name, "Duplicate value in attribute: " + name, value))
    return findings


def feide_check_report(findings: set[Finding], args: argparse.Namespace) -> int:
    """Takes all findings and the parsed arguments; prints them with the
    totals and, on a full scan, the changes since the previous scan, then
    replaces the state file. With --only, only the findings for those
    attributes are printed, counted and returned, while the state file
    still records every finding. One IGNORED line per rule of the ignore
    file gives the number of accounts it left out, 0 included. Information
    (a future expiry date) is printed on INFO lines with its own total and
    is left out of the state file and the exit code. Returns the exit code:
    0 for no findings, 1 for findings, 2 when the state file cannot be
    saved."""
    excepted: list[tuple[Finding, str]] = []
    open_findings: set[Finding] = set()
    info: set[Finding] = {finding for finding in findings if finding[3] == FEIDE_CHECK_EXPIRES_INFO_MESSAGE}
    findings = findings - info
    for finding in findings:
        reason = feide_check_exception(finding, args)
        if reason is None:
            open_findings.add(finding)
        else:
            excepted.append((finding, reason))
    findings = open_findings
    lines = {feide_check_format(finding) for finding in findings}
    try:
        previous = feide_check_load_state(args.state) if args.full_scan else None
    except ValueError as error:
        print(f"{sys.argv[0]}: {error}", file=sys.stderr)
        return 2
    new: list[str] = sorted(lines - previous) if previous is not None else []
    fixed: set[str] = previous - lines if previous is not None else set()
    only: set[str] = {name.strip().lower() for name in args.only.split(",") if name.strip()}
    if only:
        findings = {finding for finding in findings if finding[2].lower() in only}
        info = {finding for finding in info if finding[2].lower() in only}
        excepted = [(finding, reason) for finding, reason in excepted if finding[2].lower() in only]
        new = [line for line in new if line.split("\t")[1].lower() in only]
        fixed = {line for line in fixed if line.split("\t")[1].lower() in only}
    hidden: set[Finding] = {finding for finding in findings if finding[3].startswith(FEIDE_CHECK_TYPO_PREFIX)}
    # Every finding row starts with a status column (empty, EXCEPTED, INFO
    # or NEW), so the DN is always the second field.
    rows: list[list[str]] = [[""] + feide_check_fields(finding) for finding in sorted(findings - hidden)]
    rows += [["EXCEPTED"] + feide_check_fields(finding) + [reason] for finding, reason in sorted(excepted)]
    rows += [["INFO"] + feide_check_fields(finding) for finding in sorted(info)]
    rows += [[""] + feide_check_fields(finding) for finding in sorted(hidden)]
    rows += [["NEW"] + line.split("\t") for line in new]
    feide_check_print_table(rows)
    users: collections.defaultdict[str, set[str]] = collections.defaultdict(set)
    for dn, _, _, message, _ in findings:
        users[message].add(dn)
    totals: list[list[str]] = [["TOTAL", str(len(users[message])), message] for message in sorted(users)]
    if excepted:
        totals.append(["TOTAL", str(len(excepted)), "Excepted"])
    if info:
        totals.append(["TOTAL", str(len(info)), "Info"])
    if previous is not None:
        totals.append(["TOTAL", str(len(new)), "New since the previous scan"])
        totals.append(["TOTAL", str(len(fixed)), "Fixed since the previous scan"])
    for rule in args.ignore_rules:
        totals.append(["IGNORED", str(rule["count"]), f"{rule['source']}: {rule['attribute']}:{rule['pattern']}"])
    feide_check_print_table(totals)
    if args.full_scan:
        try:
            feide_check_save_state(args.state, lines)
        except OSError as error:
            print(f"{sys.argv[0]}: cannot save {args.state}: {error}", file=sys.stderr)
            return 2
    return 1 if findings else 0


def feide_check_mail_relay(value: str) -> Optional[tuple[str, int]]:
    """Takes the value of --mail-relay; returns (host, port), with
    FEIDE_CHECK_MAIL_PORT when the value has no port, or None when the
    value is not host or host:port with a port from 1 to 65535."""
    match = FEIDE_CHECK_MAIL_RELAY_RE.fullmatch(value)
    if match is None:
        return None
    port = int(match.group(4)) if match.group(4) else FEIDE_CHECK_MAIL_PORT
    if not 1 <= port <= 65535:
        return None
    return match.group(1), port


def feide_check_mail_check(host: str, port: int) -> Optional[str]:
    """Takes the host and the port of the relay; connects, says EHLO and
    QUIT. Returns None when the relay answers, or the reason it did not."""
    try:
        with smtplib.SMTP(host, port, timeout=FEIDE_CHECK_MAIL_TIMEOUT) as smtp:
            smtp.ehlo()
    except (OSError, smtplib.SMTPException) as error:
        return str(error)
    return None


def feide_check_mail_send(args: argparse.Namespace, body: str) -> Optional[str]:
    """Takes the arguments and the report text; sends it as one plain-text
    mail through the relay. Returns None when the relay accepted it, or the
    reason it did not."""
    message = email.message.EmailMessage()
    message["Subject"] = FEIDE_CHECK_MAIL_SUBJECT + " " + args.uri
    message["From"] = args.mail_from
    message["To"] = args.mail_to
    message.set_content(body)
    try:
        with smtplib.SMTP(args.mail_host, args.mail_port, timeout=FEIDE_CHECK_MAIL_TIMEOUT) as smtp:
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        return str(error)
    return None


def feide_check_main(argv: list[str]) -> int:
    """Takes the command line arguments; connects, works out the server type,
    scans and reports. Returns the exit code. --list-attributes, used by the
    bash completion, prints the attributes --only accepts and exits before
    the other options are checked."""
    if "--list-attributes" in argv:
        print("\n".join(FEIDE_CHECK_REPORTED_ATTRS))
        return 0
    args = feide_check_parse_args(argv)
    if args.mail_relay:
        reason = feide_check_mail_check(args.mail_host, args.mail_port)
        if reason is not None:
            print(f"{sys.argv[0]}: mail relay {args.mail_relay} does not answer: {reason}", file=sys.stderr)
            return 2
    try:
        conn = feide_check_connect(args.uri)
        server = feide_check_detect_server(conn) if args.server == "auto" else args.server
        feide_check_apply_profile(args, server)
        feide_check_flag_rules(args)
        findings = feide_check_scan(conn, args)
        conn.unbind_s()
    except ldap.LDAPError as error:
        print(f"{sys.argv[0]}: {error}", file=sys.stderr)
        return 2
    if not args.mail_relay:
        return feide_check_report(findings, args)
    # The report is printed as usual and the same text is mailed.
    captured = io.StringIO()
    stdout = sys.stdout
    sys.stdout = captured
    try:
        code = feide_check_report(findings, args)
    finally:
        sys.stdout = stdout
    body = captured.getvalue()
    print(body, end="")
    reason = feide_check_mail_send(args, body)
    if reason is not None:
        print(f"{sys.argv[0]}: mail relay {args.mail_relay} did not accept the report: {reason}", file=sys.stderr)
        return 2
    return code


def feide_check_run(argv: list[str]) -> int:
    """Takes the command line arguments; runs feide_check_main and returns
    its exit code. An error nothing else caught becomes one line on
    standard error and exit code 2, not a traceback."""
    try:
        return feide_check_main(argv)
    except Exception as error:
        print(f"{sys.argv[0]}: unexpected error, {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(feide_check_run(sys.argv[1:]))
