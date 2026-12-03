#!/usr/bin/python3
# scripts/register_org_with_sikt.py
#
# Registration form for a new FEIDE-in-a-box organisation. Runs on the
# build host, before the ISO is built.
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
# What it does, in order:
#   1. discovers what it can from the build host and the network: the
#      domain (discover_domain.sh), the name and organisation number
#      (brreg_lookup.sh), the domain controllers (the
#      _ldap._tcp.dc._msdcs SRV record), the DNS servers
#      (/etc/resolv.conf), the AlmaLinux release of the build host and
#      the SSH public key of the user who runs it
#   2. shows a form with every value, the discovered ones filled in, and
#      asks for the rest; required values are marked with *
#   3. prepares the registration email to Sikt: written to
#      feide_registration_<domain>.eml in the current directory, ready to
#      open in a mail client, and printed to the terminal
#   4. prints the next steps, then the build_iso.sh command last
#
# Nothing is sent and nothing on the system is changed apart from the
# .eml file. The AD join password is never asked for: the installer asks
# for it.
#
# Form keys:
#   Up, Down, Tab, Shift+Tab   move between fields
#   Left, Right, Home, End     move inside a field
#   Backspace, Delete          delete a character
#   F10 or Ctrl+D              done
#   Esc                        quit without output
#
# Requires: python3 (standard library only), bind-utils (dig), curl and
# jq (for discover_domain.sh and brreg_lookup.sh). Run from anywhere; the
# scripts next to it are found from its own path.
#
# Usage:
#   scripts/register_org_with_sikt.py

import curses
import email.message
import email.utils
import glob
import ipaddress
import os
import pwd
import re
import shlex
import subprocess
import sys
from typing import Callable, Dict, List, Optional

REGISTER_ORG_WITH_SIKT_DIR = os.path.dirname(os.path.realpath(__file__))
REGISTER_ORG_WITH_SIKT_SIKT_TO = "kontakt@sikt.no"
REGISTER_ORG_WITH_SIKT_SUBJECT = "[feide-in-a-box] New org registration"
REGISTER_ORG_WITH_SIKT_DEFAULT_RELEASE = "9.8"

Validator = Callable[[str], Optional[str]]


class Field:
    """One line of the form."""

    def __init__(self, key: str, label: str, value: str, required: bool, help_text: str, check: Optional[Validator] = None) -> None:
        self.key = key
        self.label = label
        self.value = value
        self.required = required
        self.help_text = help_text
        self.check = check


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def register_org_with_sikt_run(argv: List[str], timeout: int = 30) -> Optional[str]:
    """Takes a command; returns its standard output, or None when it fails,
    times out or does not exist. Standard input is closed, so a script that
    asks a question gets end of file and gives up."""
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, text=True)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout


def register_org_with_sikt_discover_domain() -> str:
    """Returns the domain of the organisation from discover_domain.sh, or
    from the domain part of the host name of the build host."""
    out = register_org_with_sikt_run([os.path.join(REGISTER_ORG_WITH_SIKT_DIR, "discover_domain.sh")])
    if out and out.strip():
        return out.strip().lower()
    fqdn = (register_org_with_sikt_run(["/usr/bin/hostname", "-f"]) or "").strip().lower()
    if "." in fqdn:
        return fqdn.split(".", 1)[1]
    return ""


def register_org_with_sikt_discover_brreg(domain: str) -> List[str]:
    """Takes a domain; returns [organisation number, name] from
    brreg_lookup.sh, or two empty strings when brreg has no single match."""
    if not domain:
        return ["", ""]
    out = register_org_with_sikt_run([os.path.join(REGISTER_ORG_WITH_SIKT_DIR, "brreg_lookup.sh"), domain])
    lines = (out or "").splitlines()
    if len(lines) >= 2 and re.fullmatch(r"[0-9]{9}", lines[0]):
        return [lines[0], lines[1]]
    return ["", ""]


def register_org_with_sikt_discover_dcs(domain: str) -> List[str]:
    """Takes a domain; returns its domain controllers from the
    _ldap._tcp.dc._msdcs SRV record, lowest priority first."""
    if not domain:
        return []
    out = register_org_with_sikt_run(["/usr/bin/dig", "+short", "SRV", "_ldap._tcp.dc._msdcs." + domain])
    records = []
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0].isdigit():
            records.append((int(parts[0]), int(parts[1]) if parts[1].isdigit() else 0, parts[3].rstrip(".").lower()))
    records.sort()
    hosts: List[str] = []
    for _, _, host in records:
        if host not in hosts:
            hosts.append(host)
    return hosts


def register_org_with_sikt_discover_nameservers() -> List[str]:
    """Returns the IPv4 DNS servers of the build host from /etc/resolv.conf."""
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as resolv:
            for line in resolv:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and register_org_with_sikt_check_ipv4(parts[1]) is None:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def register_org_with_sikt_discover_release() -> str:
    """Returns the AlmaLinux release of the build host, such as 9.8, or the
    default when the build host is not AlmaLinux 9."""
    info: Dict[str, str] = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as release:
            for line in release:
                if "=" in line:
                    name, value = line.rstrip("\n").split("=", 1)
                    info[name] = value.strip('"')
    except OSError:
        pass
    version = info.get("VERSION_ID", "")
    if info.get("ID") == "almalinux" and re.fullmatch(r"9\.[0-9]+", version):
        return version
    return REGISTER_ORG_WITH_SIKT_DEFAULT_RELEASE


def register_org_with_sikt_discover_sshkey() -> str:
    """Returns the first SSH public key file of the user who runs the
    script (the user behind sudo, when run with sudo)."""
    user = os.environ.get("SUDO_USER") or ""
    try:
        home = pwd.getpwnam(user).pw_dir if user else os.path.expanduser("~")
    except KeyError:
        home = os.path.expanduser("~")
    keys = sorted(glob.glob(os.path.join(home, ".ssh", "*.pub")))
    return keys[0] if keys else ""


def register_org_with_sikt_discover_sikt_addresses() -> str:
    """Returns the addresses Sikt connects from, as orchestrator.sh lists
    them."""
    try:
        with open(os.path.join(REGISTER_ORG_WITH_SIKT_DIR, "orchestrator.sh"), encoding="utf-8") as script:
            match = re.search(r'^ORCHESTRATOR_DEFAULT_SIKT_ADDRESSES="([^"]*)"', script.read(), re.MULTILINE)
    except OSError:
        return ""
    return match.group(1) if match else ""


# ---------------------------------------------------------------------------
# Checks: each takes a value and returns an error message or None
# ---------------------------------------------------------------------------

REGISTER_ORG_WITH_SIKT_HOSTNAME = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"


def register_org_with_sikt_check_hostname(value: str) -> Optional[str]:
    if not re.fullmatch(REGISTER_ORG_WITH_SIKT_HOSTNAME, value):
        return "must be a full host name in lower case, such as feide.example.no"
    return None


def register_org_with_sikt_check_ipv4(value: str) -> Optional[str]:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return "must be an IPv4 address"
    return None


def register_org_with_sikt_check_netmask(value: str) -> Optional[str]:
    try:
        ipaddress.IPv4Network("0.0.0.0/" + value)
    except ValueError:
        return "must be an IPv4 netmask, such as 255.255.255.0"
    return None


def register_org_with_sikt_check_ipv4_list(value: str) -> Optional[str]:
    for part in value.split(","):
        if register_org_with_sikt_check_ipv4(part.strip()) is not None:
            return "must be IPv4 addresses separated by commas"
    return None


def register_org_with_sikt_check_hosts(value: str) -> Optional[str]:
    for part in value.split(","):
        part = part.strip()
        if part and not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*", part):
            return "must be host names in lower case or IPv4 addresses, separated by commas"
    return None


def register_org_with_sikt_check_orgnr(value: str) -> Optional[str]:
    if not re.fullmatch(r"[0-9]{9}", value):
        return "must be nine digits"
    return None


def register_org_with_sikt_check_mail(value: str) -> Optional[str]:
    for part in value.split():
        if not re.fullmatch(r"[^@\s]+@[a-z0-9.-]+\.[a-z]{2,}", part):
            return "must be email addresses separated by spaces"
    return None


def register_org_with_sikt_check_regex(value: str) -> Optional[str]:
    try:
        re.compile(value)
    except re.error as error:
        return "is not a valid regular expression: %s" % error
    return None


def register_org_with_sikt_check_file(value: str) -> Optional[str]:
    if not os.path.isfile(os.path.expanduser(value)):
        return "no such file"
    return None


def register_org_with_sikt_check_release(value: str) -> Optional[str]:
    if not re.fullmatch(r"9\.[0-9]+", value):
        return "must look like 9.8"
    return None


def register_org_with_sikt_check_account(value: str) -> Optional[str]:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", value):
        return "must be an account name: letters, digits, dot, underscore and hyphen"
    return None


def register_org_with_sikt_check_yes_no(value: str) -> Optional[str]:
    if value not in ("yes", "no"):
        return "must be yes or no"
    return None


# ---------------------------------------------------------------------------
# Form
# ---------------------------------------------------------------------------

def register_org_with_sikt_fields() -> List[Field]:
    """Runs the discovery and returns the form fields, the discovered
    values filled in."""
    print("Discovering the domain...", flush=True)
    domain = register_org_with_sikt_discover_domain()
    print("Looking up the organisation in Brønnøysundregisteret...", flush=True)
    orgnr, name = register_org_with_sikt_discover_brreg(domain)
    print("Looking up the domain controllers...", flush=True)
    dcs = register_org_with_sikt_discover_dcs(domain)
    return [
        Field("name", "Organisation name", name, True, "Legal name, as in Brønnøysundregisteret"),
        Field("orgnr", "Organisation number", orgnr, True, "Nine digits, from Brønnøysundregisteret", register_org_with_sikt_check_orgnr),
        Field("domain", "Domain", domain, True, "Domain of the organisation and of Active Directory, such as example.no", register_org_with_sikt_check_hostname),
        Field("org_mail", "FEIDE contact addresses", "", True, "Where Sikt and FEIDE users reach the organisation; space separated", register_org_with_sikt_check_mail),
        Field("account_pattern", "People account pattern", "", True, "Regular expression every person's sAMAccountName matches, such as ab[0-9]{4}", register_org_with_sikt_check_regex),
        Field("ldap_hostname", "Public name of the proxy", "ldap." + domain if domain else "", True, "The name Sikt connects to on 636; needs a DNS record and a public certificate", register_org_with_sikt_check_hostname),
        Field("hostname", "Host name of the VM", "feide." + domain if domain else "", True, "Full host name of the FEIDE host", register_org_with_sikt_check_hostname),
        Field("ip", "IPv4 address of the VM", "", True, "Static address of the FEIDE host", register_org_with_sikt_check_ipv4),
        Field("netmask", "Netmask", "", True, "Such as 255.255.255.0", register_org_with_sikt_check_netmask),
        Field("gateway", "Gateway", "", True, "Default gateway of the FEIDE host", register_org_with_sikt_check_ipv4),
        Field("nameservers", "DNS servers", ",".join(register_org_with_sikt_discover_nameservers()), True, "IPv4 addresses separated by commas; from /etc/resolv.conf of this host", register_org_with_sikt_check_ipv4_list),
        Field("ntp", "NTP servers", ",".join(dcs[:2]), False, "Separated by commas; the domain controllers found in DNS", register_org_with_sikt_check_hosts),
        Field("sshkey", "SSH public key file", register_org_with_sikt_discover_sshkey(), True, "Public key file for the alma user on the FEIDE host", register_org_with_sikt_check_file),
        Field("join_user", "AD join user", "", True, "Account allowed to join computers to Active Directory; the installer asks for its password", register_org_with_sikt_check_account),
        Field("sikt_account", "Sikt account in AD", "feide", True, "The AD account Sikt logs in with; it must be inside the OU of the organisation", register_org_with_sikt_check_account),
        Field("add_rc4", "Join user has only RC4 keys", "no", True, "yes or no; yes when the join user has no AES keys in Active Directory", register_org_with_sikt_check_yes_no),
        Field("release", "AlmaLinux release", register_org_with_sikt_discover_release(), True, "Release the ISO is built from, such as 9.8", register_org_with_sikt_check_release),
        Field("debug", "Debug build", "no", True, "yes or no; yes answers any address and uses a throwaway AD CA. Never in production", register_org_with_sikt_check_yes_no),
    ]


def register_org_with_sikt_error(field: Field) -> Optional[str]:
    """Takes a field; returns what is wrong with its value, or None."""
    value = field.value.strip()
    if not value:
        return "is required" if field.required else None
    if field.check is not None:
        return field.check(value)
    return None


class Form:
    """A curses form over a list of fields."""

    def __init__(self, screen: "curses._CursesWindow", fields: List[Field]) -> None:
        self.screen = screen
        self.fields = fields
        self.current = 0
        self.cursor = len(fields[0].value)
        self.top = 0
        self.message = ""
        self.label_width = max(len(field.label) for field in fields) + 4

    def colours(self) -> None:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)
        curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(3, curses.COLOR_RED, -1)
        curses.init_pair(4, curses.COLOR_GREEN, -1)
        curses.init_pair(5, -1, -1)

    def draw(self) -> None:
        height, width = self.screen.getmaxyx()
        self.screen.erase()
        title = " FEIDE-in-a-box: new organisation "
        self.screen.addnstr(0, 0, title.ljust(width), width - 1, curses.color_pair(1) | curses.A_BOLD)
        rows = max(1, height - 5)
        if self.current < self.top:
            self.top = self.current
        if self.current >= self.top + rows:
            self.top = self.current - rows + 1
        value_width = max(10, min(60, width - self.label_width - 4))
        for row, index in enumerate(range(self.top, min(len(self.fields), self.top + rows))):
            field = self.fields[index]
            y = row + 2
            marker = "*" if field.required else " "
            self.screen.addnstr(y, 1, marker, 1, curses.color_pair(3) | curses.A_BOLD)
            self.screen.addnstr(y, 3, field.label, self.label_width - 3)
            error = register_org_with_sikt_error(field)
            attribute = curses.color_pair(2) if index == self.current else curses.A_UNDERLINE
            shown = field.value
            if index == self.current and self.cursor > value_width - 1:
                shown = field.value[self.cursor - value_width + 1:]
            self.screen.addnstr(y, self.label_width, shown.ljust(value_width), value_width, attribute)
            if index != self.current:
                state = " !" if error else " ok" if field.value.strip() else ""
                self.screen.addnstr(y, self.label_width + value_width, state, max(0, width - self.label_width - value_width - 1), curses.color_pair(3 if error else 4))
        field = self.fields[self.current]
        error = register_org_with_sikt_error(field)
        help_line = field.help_text if not error else field.label + " " + error
        self.screen.addnstr(height - 3, 1, help_line.ljust(width - 2), width - 2, curses.color_pair(3) if error else curses.A_DIM)
        if self.message:
            self.screen.addnstr(height - 2, 1, self.message.ljust(width - 2), width - 2, curses.color_pair(3) | curses.A_BOLD)
        keys = " Up/Down move   F10 or Ctrl+D done   Esc quit "
        self.screen.addnstr(height - 1, 0, keys.ljust(width), width - 1, curses.color_pair(1))
        y = self.current - self.top + 2
        x = self.label_width + min(self.cursor, value_width - 1)
        try:
            self.screen.move(y, x)
        except curses.error:
            pass
        self.screen.refresh()

    def move(self, step: int) -> None:
        self.current = (self.current + step) % len(self.fields)
        self.cursor = len(self.fields[self.current].value)

    def run(self) -> bool:
        """Returns True when the form is done with every value valid, False
        when the user quits."""
        self.colours()
        curses.curs_set(1)
        self.screen.keypad(True)
        while True:
            self.draw()
            key = self.screen.get_wch()
            field = self.fields[self.current]
            self.message = ""
            if key in (curses.KEY_DOWN, "\t", "\n", curses.KEY_ENTER):
                self.move(1)
            elif key in (curses.KEY_UP, curses.KEY_BTAB):
                self.move(-1)
            elif key == curses.KEY_LEFT:
                self.cursor = max(0, self.cursor - 1)
            elif key == curses.KEY_RIGHT:
                self.cursor = min(len(field.value), self.cursor + 1)
            elif key == curses.KEY_HOME:
                self.cursor = 0
            elif key == curses.KEY_END:
                self.cursor = len(field.value)
            elif key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                if self.cursor > 0:
                    field.value = field.value[:self.cursor - 1] + field.value[self.cursor:]
                    self.cursor -= 1
            elif key == curses.KEY_DC:
                field.value = field.value[:self.cursor] + field.value[self.cursor + 1:]
            elif key == "\x1b":
                return False
            elif key in (curses.KEY_F10, "\x04"):
                bad = [index for index, item in enumerate(self.fields) if register_org_with_sikt_error(item)]
                if not bad:
                    return True
                self.current = bad[0]
                self.cursor = len(self.fields[self.current].value)
                self.message = "%d value(s) missing or wrong; the first one is selected" % len(bad)
            elif key == curses.KEY_RESIZE:
                pass
            elif isinstance(key, str) and key.isprintable():
                field.value = field.value[:self.cursor] + key + field.value[self.cursor:]
                self.cursor += 1


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def register_org_with_sikt_values(fields: List[Field]) -> Dict[str, str]:
    return {field.key: field.value.strip() for field in fields}


def register_org_with_sikt_build_command(values: Dict[str, str]) -> str:
    """Takes the form values; returns the build_iso.sh command on one line."""
    args = ["sudo", "scripts/build_iso.sh",
            "--release", values["release"],
            "--kickstart", "config/feide.ks.template",
            "--hostname", values["hostname"],
            "--ip", values["ip"],
            "--netmask", values["netmask"],
            "--gateway", values["gateway"],
            "--nameserver", values["nameservers"],
            "--sshkey", os.path.expanduser(values["sshkey"])]
    for ntp in [part.strip() for part in values["ntp"].split(",") if part.strip()]:
        args += ["--ntp-server", ntp]
    args += ["--join-domain", values["domain"], "--join-user", values["join_user"]]
    if values["add_rc4"] == "yes":
        args.append("--add-rc4")
    args += ["--org-mail", values["org_mail"], "--account-pattern", values["account_pattern"]]
    if values["sikt_account"] != "feide":
        args += ["--sikt-account", values["sikt_account"]]
    if values["debug"] == "yes":
        args.append("--debug")
    return " ".join(shlex.quote(arg) for arg in args)


def register_org_with_sikt_base_dn(domain: str) -> str:
    return ",".join("dc=" + label for label in domain.split("."))


def register_org_with_sikt_instructions(values: Dict[str, str], eml: str) -> str:
    """Takes the form values and the path of the .eml file; returns what the
    operator does next. The build_iso.sh command is not in it: it is
    printed last, on its own."""
    addresses = register_org_with_sikt_discover_sikt_addresses()
    lines = [
        "Next steps",
        "",
        "1. Send the registration email to %s: open %s in a mail client, or copy it from above." % (REGISTER_ORG_WITH_SIKT_SIKT_TO, eml),
        "",
        "2. In Active Directory:",
        "   - create the account %s inside the OU of the organisation, not in CN=Users; orchestrator.sh finds the OU through it" % values["sikt_account"],
        "   - give the domain controllers certificates with keys of 2048 bits or more; weaker keys fail with \"EE certificate key too weak\"",
        "",
        "3. In DNS and the firewall:",
        "   - point %s at the public address of the FEIDE host" % values["ldap_hostname"],
        "   - let the Sikt addresses reach port 636: %s" % addresses,
        "",
        "4. Build the ISO with the command at the end, from the root of the feide repository, on the build host.",
        "",
        "5. Roll the VM from /var/lib/libvirt/iso/AlmaLinux-%s-feide-x86_64-boot.iso; the installer asks for the password of %s." % (values["release"], values["join_user"]),
        "",
        "6. On the FEIDE host:",
        "   - put the CA certificate of the domain controllers at /etc/pki/tls/certs/ad-ca.crt",
        "   - put a public certificate for %s at /etc/pki/tls/certs/feide.crt and its key at /etc/pki/tls/private/feide.key (ldap:ldap, mode 0400)" % values["ldap_hostname"],
        "   - restart the proxy: systemctl restart feide-orchestrator feide-start",
    ]
    return "\n".join(lines)


def register_org_with_sikt_email(values: Dict[str, str]) -> email.message.EmailMessage:
    """Takes the form values; returns the registration email to Sikt."""
    base_dn = register_org_with_sikt_base_dn(values["domain"])
    message = email.message.EmailMessage()
    message["To"] = REGISTER_ORG_WITH_SIKT_SIKT_TO
    message["From"] = values["org_mail"].split()[0]
    message["Subject"] = REGISTER_ORG_WITH_SIKT_SUBJECT
    message["Date"] = email.utils.formatdate(localtime=True)
    body = "\n".join([
        "Hey,",
        "",
        "%s would like to register as a FEIDE host organisation, using FEIDE-in-a-box as its LDAP server." % values["name"],
        "",
        "Organisation name:       %s" % values["name"],
        "Organisation number:     %s" % values["orgnr"],
        "Domain:                  %s" % values["domain"],
        "LDAP server:             ldaps://%s:636" % values["ldap_hostname"],
        "Base DN:                 %s" % base_dn,
        "People:                  ou=people,%s" % base_dn,
        "Bind DN for Sikt:        uid=%s,ou=people,%s" % (values["sikt_account"], base_dn),
        "norEdu schema version:   2.0",
        "Contact addresses:       %s" % values["org_mail"],
        "",
        "Let us know what else you need.",
        "",
    ])
    message.set_content(body)
    return message


def register_org_with_sikt_main() -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("%s: needs a terminal" % sys.argv[0], file=sys.stderr)
        return 2
    fields = register_org_with_sikt_fields()
    os.environ.setdefault("ESCDELAY", "25")
    done = curses.wrapper(lambda screen: Form(screen, fields).run())
    if not done:
        print("%s: quit; nothing written" % sys.argv[0], file=sys.stderr)
        return 1
    values = register_org_with_sikt_values(fields)
    message = register_org_with_sikt_email(values)
    path = os.path.abspath("feide_registration_%s.eml" % values["domain"])
    with open(path, "wb") as eml:
        eml.write(bytes(message))
    print("Registration email, written to %s:" % path)
    print()
    print("To: %s" % message["To"])
    print("Subject: %s" % message["Subject"])
    print()
    print(message.get_content())
    print(register_org_with_sikt_instructions(values, path))
    print()
    print("Build the ISO:")
    print()
    print(register_org_with_sikt_build_command(values))
    return 0


if __name__ == "__main__":
    sys.exit(register_org_with_sikt_main())
