# scripts/feide_registration.py
#
# Library behind the registration of a new FEIDE-in-a-box organisation:
# discovery, the form fields and their checks, the registration email to
# Sikt, the next steps for the operator, the build_iso.sh command and the
# virt-install command. No user interface: register_org_with_sikt.py is
# the terminal front end, and a web front end can import the same module.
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
# Rules for every function here:
#   - nothing is printed and no file is written; a front end gets the
#     text back and decides where it goes
#   - discovery runs commands on the host the module runs on (dig,
#     discover_domain.sh, brreg_lookup.sh); a web app runs it on the
#     build host or leaves the fields for the user to fill in
#   - formatting of the next steps goes through a Style object; the
#     default Style adds nothing, a front end passes its own (ANSI codes
#     for a terminal, HTML tags for a web page)
#
# Use:
#   import feide_registration
#   fields = feide_registration.feide_registration_fields()
#   ... the front end fills field.value for each field ...
#   errors = feide_registration.feide_registration_errors(fields)
#   values = feide_registration.feide_registration_values(fields)
#   key = feide_registration.feide_registration_pasted_key(values)
#   ... when key is not None, the front end writes it to a file and sets
#       values["sshkey_file"] to its path; otherwise:
#   values["sshkey_file"] = feide_registration.feide_registration_key_path(values)
#   ... when values["acme_eab_hmac"] is not empty, the front end writes it
#       to a file only its owner reads and sets values["acme_eab_hmac_file"]
#   message = feide_registration.feide_registration_email(values)
#   first = feide_registration.feide_registration_send_step(style)
#   steps = feide_registration.feide_registration_instructions(values, style)
#   build = feide_registration.feide_registration_build_command(values)
#   roll = feide_registration.feide_registration_virt_install_command(values)

import email.message
import email.utils
import glob
import ipaddress
import os
import pwd
import re
import shlex
import subprocess
from typing import Callable, Dict, List, Optional

FEIDE_REGISTRATION_DIR = os.path.dirname(os.path.realpath(__file__))
FEIDE_REGISTRATION_SIKT_TO = "kontakt@sikt.no"
FEIDE_REGISTRATION_SUBJECT = "[feide-in-a-box] New org registration"
FEIDE_REGISTRATION_DEFAULT_RELEASE = "9.8"
FEIDE_REGISTRATION_MINIMUM_MINOR = 8
# The account build_iso.sh installs the SSH key for.
FEIDE_REGISTRATION_SSH_ACCOUNT = "alma"
FEIDE_REGISTRATION_ACME_KEYS = ("acme_server", "acme_eab_kid", "acme_eab_hmac")
FEIDE_REGISTRATION_ISO_DIR = "/var/lib/libvirt/iso"
FEIDE_REGISTRATION_KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
FEIDE_REGISTRATION_EXAMPLE_PUBLIC = "203.0.113.10"

Validator = Callable[[str], Optional[str]]


class Field:
    """One value of the form. kind is "text", "toggle" (yes or no),
    "sshkey" (a key file or a pasted key) or "secret" (a front end shows
    it masked). help_text may hold {value}, which stands for the value of
    the field. warning is shown next to the help in red, when the front
    end can."""

    def __init__(self, key: str, label: str, value: str, required: bool, help_text: str, check: Optional[Validator] = None, kind: str = "text", warning: str = "") -> None:
        self.key = key
        self.label = label
        self.value = value
        self.required = required
        self.help_text = help_text
        self.check = check
        self.kind = kind
        self.warning = warning


class Style:
    """Formatting of the next steps. This one adds nothing; a front end
    subclasses it."""

    def strong(self, text: str) -> str:
        return text

    def number(self, text: str) -> str:
        return text

    def account(self, text: str) -> str:
        return text


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def feide_registration_run(argv: List[str], timeout: int = 30) -> Optional[str]:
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


def feide_registration_discover_domain() -> str:
    """Returns the domain of the organisation from discover_domain.sh, or
    from the domain part of the host name of this host."""
    out = feide_registration_run([os.path.join(FEIDE_REGISTRATION_DIR, "discover_domain.sh")])
    if out and out.strip():
        return out.strip().lower()
    fqdn = (feide_registration_run(["/usr/bin/hostname", "-f"]) or "").strip().lower()
    if "." in fqdn:
        return fqdn.split(".", 1)[1]
    return ""


def feide_registration_discover_brreg(domain: str) -> List[str]:
    """Takes a domain; returns [organisation number, name] from
    brreg_lookup.sh, or two empty strings when brreg has no single match."""
    if not domain:
        return ["", ""]
    out = feide_registration_run([os.path.join(FEIDE_REGISTRATION_DIR, "brreg_lookup.sh"), domain])
    lines = (out or "").splitlines()
    if len(lines) >= 2 and re.fullmatch(r"[0-9]{9}", lines[0]):
        return [lines[0], lines[1]]
    return ["", ""]


def feide_registration_discover_dcs(domain: str) -> List[str]:
    """Takes a domain; returns its domain controllers from the
    _ldap._tcp.dc._msdcs SRV record, lowest priority first."""
    if not domain:
        return []
    out = feide_registration_run(["/usr/bin/dig", "+short", "SRV", "_ldap._tcp.dc._msdcs." + domain])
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


def feide_registration_discover_nameservers() -> List[str]:
    """Returns the IPv4 DNS servers of this host from /etc/resolv.conf."""
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as resolv:
            for line in resolv:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and feide_registration_check_ipv4(parts[1]) is None:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def feide_registration_discover_gateway() -> str:
    """Returns the IPv4 default gateway of this host from "ip route show
    default", or an empty string when it has none."""
    out = feide_registration_run(["/usr/sbin/ip", "-4", "route", "show", "default"])
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "default" and parts[1] == "via" and feide_registration_check_ipv4(parts[2]) is None:
            return parts[2]
    return ""


def feide_registration_discover_release() -> str:
    """Returns the AlmaLinux release of this host, such as 9.8, or the
    default when this host is not AlmaLinux 9."""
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
    return FEIDE_REGISTRATION_DEFAULT_RELEASE


def feide_registration_home() -> str:
    """Returns the home directory of the user who runs the program (the
    user behind sudo, when run with sudo)."""
    user = os.environ.get("SUDO_USER") or ""
    try:
        return pwd.getpwnam(user).pw_dir if user else os.path.expanduser("~")
    except KeyError:
        return os.path.expanduser("~")


def feide_registration_discover_sshkey() -> str:
    """Returns the SSH public key file of the user who runs the program,
    an ssh-ed25519 key first."""
    keys = sorted(glob.glob(os.path.join(feide_registration_home(), ".ssh", "*.pub")))
    for key in keys:
        if feide_registration_key_type(feide_registration_read_key(key)) == "ssh-ed25519":
            return key
    return keys[0] if keys else ""


def feide_registration_discover_sikt_addresses() -> List[str]:
    """Returns the addresses Sikt connects from, as orchestrator.sh lists
    them."""
    try:
        with open(os.path.join(FEIDE_REGISTRATION_DIR, "orchestrator.sh"), encoding="utf-8") as script:
            match = re.search(r'^ORCHESTRATOR_DEFAULT_SIKT_ADDRESSES="([^"]*)"', script.read(), re.MULTILINE)
    except OSError:
        return []
    return match.group(1).split() if match else []


# ---------------------------------------------------------------------------
# SSH keys
# ---------------------------------------------------------------------------

def feide_registration_key_type(line: str) -> Optional[str]:
    """Takes one line; returns its key type when it is an OpenSSH public
    key, or None."""
    parts = line.split()
    if len(parts) >= 2 and parts[0] in FEIDE_REGISTRATION_KEY_TYPES and re.fullmatch(r"[A-Za-z0-9+/]+={0,3}", parts[1]):
        return parts[0]
    return None


def feide_registration_read_key(path: str) -> str:
    """Takes a path; returns the first line of the file, or an empty string
    when it cannot be read or is larger than a public key file can be."""
    try:
        path = os.path.expanduser(path)
        if not os.path.isfile(path) or os.path.getsize(path) > 16384:
            return ""
        with open(path, encoding="utf-8", errors="replace") as key:
            return key.readline().strip()
    except OSError:
        return ""


def feide_registration_key_found(value: str) -> bool:
    """Takes the value of the SSH key field; returns True when it is a key
    file that holds an OpenSSH public key."""
    return feide_registration_key_type(feide_registration_read_key(value)) is not None


# ---------------------------------------------------------------------------
# Checks: each takes a value and returns an error message or None
# ---------------------------------------------------------------------------

FEIDE_REGISTRATION_HOSTNAME = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"


def feide_registration_check_name(value: str) -> Optional[str]:
    if len(value) < 2 or not any(character.isalpha() for character in value) or not value.isprintable():
        return "must be the legal name of the organisation"
    return None


def feide_registration_check_hostname(value: str) -> Optional[str]:
    if not re.fullmatch(FEIDE_REGISTRATION_HOSTNAME, value):
        return "must be a full host name in lower case, such as feide.example.no"
    return None


def feide_registration_check_ipv4(value: str) -> Optional[str]:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return "must be an IPv4 address"
    return None


def feide_registration_check_ipv4_or_cidr(value: str) -> Optional[str]:
    try:
        ipaddress.IPv4Interface(value)
    except ValueError:
        return "must be an IPv4 address, or an address with its prefix such as 10.10.71.32/24"
    return None


def feide_registration_check_netmask(value: str) -> Optional[str]:
    try:
        ipaddress.IPv4Network("0.0.0.0/" + value)
    except ValueError:
        return "must be an IPv4 netmask, such as 255.255.255.0"
    return None


def feide_registration_check_ipv4_list(value: str) -> Optional[str]:
    for part in value.split(","):
        if feide_registration_check_ipv4(part.strip()) is not None:
            return "must be IPv4 addresses separated by commas"
    return None


def feide_registration_check_hosts(value: str) -> Optional[str]:
    for part in value.split(","):
        part = part.strip()
        if part and not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*", part):
            return "must be host names in lower case or IPv4 addresses, separated by commas"
    return None


def feide_registration_check_orgnr(value: str) -> Optional[str]:
    if not re.fullmatch(r"[0-9]{9}", value):
        return "must be nine digits"
    return None


def feide_registration_check_mail(value: str) -> Optional[str]:
    for part in value.split():
        if not re.fullmatch(r"[^@\s]+@[a-z0-9.-]+\.[a-z]{2,}", part):
            return "must be email addresses separated by spaces"
    return None


def feide_registration_check_regex(value: str) -> Optional[str]:
    try:
        re.compile(value)
    except re.error as error:
        return "is not a valid regular expression: %s" % error
    return None


def feide_registration_check_sshkey(value: str) -> Optional[str]:
    if feide_registration_key_type(value) is not None:
        return None
    if not os.path.isfile(os.path.expanduser(value)):
        return "is neither a file nor an OpenSSH public key"
    if not feide_registration_key_found(value):
        return "file holds no OpenSSH public key"
    return None


def feide_registration_check_release(value: str) -> Optional[str]:
    if not re.fullmatch(r"9\.[0-9]+", value):
        return "must look like 9.8"
    if int(value.split(".")[1]) < FEIDE_REGISTRATION_MINIMUM_MINOR:
        return "must be 9.%d or later" % FEIDE_REGISTRATION_MINIMUM_MINOR
    return None


def feide_registration_check_acme_url(value: str) -> Optional[str]:
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?", value):
        return "must be an https URL, such as https://acme.example.com/directory"
    return None


def feide_registration_check_eab(value: str) -> Optional[str]:
    if not re.fullmatch(r"[A-Za-z0-9+/_=.-]+", value):
        return "must be the value your certificate authority gave you: letters, digits and + / _ = . -"
    return None


def feide_registration_check_account(value: str) -> Optional[str]:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", value):
        return "must be an account name: letters, digits, dot, underscore and hyphen"
    return None


def feide_registration_check_yes_no(value: str) -> Optional[str]:
    if value not in ("yes", "no"):
        return "must be yes or no"
    return None


# ---------------------------------------------------------------------------
# Fields
# ---------------------------------------------------------------------------

def feide_registration_fields(progress: Optional[Callable[[str], None]] = None) -> List[Field]:
    """Runs the discovery and returns the form fields, the discovered
    values filled in. progress, when given, gets one line before each slow
    step."""
    def say(text: str) -> None:
        if progress is not None:
            progress(text)

    say("Discovering the domain...")
    domain = feide_registration_discover_domain()
    say("Looking up the organisation in Brønnøysundregisteret...")
    orgnr, name = feide_registration_discover_brreg(domain)
    say("Looking up the domain controllers...")
    dcs = feide_registration_discover_dcs(domain)
    return [
        Field("name", "Organisation name", name, True, "Legal name, as in Brønnøysundregisteret", feide_registration_check_name),
        Field("orgnr", "Organisation number", orgnr, True, "Nine digits, from Brønnøysundregisteret", feide_registration_check_orgnr),
        Field("domain", "Domain", domain, True, "Domain of the organisation and of Active Directory, such as example.no", feide_registration_check_hostname),
        Field("org_mail", "FEIDE contact addresses", "", True, "Where Sikt and FEIDE users reach the organisation; space separated", feide_registration_check_mail),
        Field("account_pattern", "People account pattern", ".*", True, "Regular expression that every person's account name matches. The pattern .* matches every account name, so every enabled account becomes a FEIDE user unless the ignore file leaves it out. A pattern such as vi[0-9]{4} matches only names such as vi2158", feide_registration_check_regex),
        Field("ldap_hostname", "Public name of the proxy", "feide." + domain if domain else "", True, "The name Sikt connects to on port 636. Sikt insists on LDAPS and does not accept StartTLS", feide_registration_check_hostname),
        Field("acme_server", "ACME directory URL", "", False, "Optional; from your certificate authority. With the two EAB values, certbot requests the certificate of the public name. Fill in all three or none", feide_registration_check_acme_url),
        Field("acme_eab_kid", "EAB key ID", "", False, "Optional; the External Account Binding key ID from your certificate authority. Fill in all three or none", feide_registration_check_eab),
        Field("acme_eab_hmac", "EAB HMAC key", "", False, "Optional; the External Account Binding HMAC key from your certificate authority. Never written to the email. Fill in all three or none", feide_registration_check_eab, "secret"),
        Field("hostname", "Host name of the VM", "feide." + domain if domain else "", True, "Full host name of the FEIDE host", feide_registration_check_hostname),
        Field("ip", "IPv4 address of the VM", "", True, "Static address of the FEIDE host; with its prefix (10.10.71.32/24) the netmask is filled in", feide_registration_check_ipv4_or_cidr),
        Field("netmask", "Netmask", "", True, "Such as 255.255.255.0", feide_registration_check_netmask),
        Field("gateway", "Gateway", "", True, "Default gateway of the FEIDE host; filled in with the gateway of this host when it is in the subnet of the VM", feide_registration_check_ipv4),
        Field("nameservers", "DNS servers", ",".join(feide_registration_discover_nameservers()), True, "IPv4 addresses separated by commas; from /etc/resolv.conf of this host", feide_registration_check_ipv4_list),
        Field("ntp", "NTP servers", ",".join(dcs[:2]), False, "Separated by commas; the domain controllers found in DNS", feide_registration_check_hosts),
        Field("sshkey", "SSH public key", feide_registration_discover_sshkey(), True, "Key file or the key itself, for the %s user; ssh-ed25519 keys are preferred. Enter: pick a file" % FEIDE_REGISTRATION_SSH_ACCOUNT, feide_registration_check_sshkey, "sshkey"),
        Field("join_user", "AD join user", "", True, "Account allowed to join computers to Active Directory; the installer asks for its password", feide_registration_check_account),
        Field("sikt_account", "Sikt account in AD", "feide", True, "The AD account Sikt logs in with", feide_registration_check_account),
        Field("add_rc4", "Join user has only weak RC4 keys", "no", True, "Enter or Left/Right: switch; yes when the join user has no AES keys in Active Directory", feide_registration_check_yes_no, "toggle"),
        Field("release", "AlmaLinux release", feide_registration_discover_release(), True, "The ISO is built from AlmaLinux {value}. Currently we are supporting AlmaLinux minimum 9.%d but the last upgrade will get you the latest" % FEIDE_REGISTRATION_MINIMUM_MINOR, feide_registration_check_release),
        Field("debug", "Debug build", "no", True, "Enter or Left/Right: switch; yes answers any address and not just Sikt. Also, it makes a throw-away certificate for itself.", feide_registration_check_yes_no, "toggle", "NEVER USE IN PRODUCTION"),
    ]


def feide_registration_error(field: Field) -> Optional[str]:
    """Takes a field; returns what is wrong with its value, or None."""
    value = field.value.strip()
    if not value:
        return "is required" if field.required else None
    if field.check is not None:
        return field.check(value)
    return None


def feide_registration_errors(fields: List[Field]) -> Dict[str, Optional[str]]:
    """Takes the fields; returns what is wrong with each value, by key,
    None for a good one. On top of the check of each field: the three
    certificate fields go together, so with one filled in, an empty one
    is an error."""
    errors = {field.key: feide_registration_error(field) for field in fields}
    acme = [field for field in fields if field.key in FEIDE_REGISTRATION_ACME_KEYS]
    if any(field.value.strip() for field in acme):
        for field in acme:
            if not field.value.strip():
                errors[field.key] = "is required when another certificate field is filled in"
    return errors


def feide_registration_validated(field: Field) -> bool:
    """Takes a field; returns True when it has a value and a check, and
    the value passes the check."""
    return bool(field.value.strip()) and field.check is not None and field.check(field.value.strip()) is None


def feide_registration_help(field: Field) -> str:
    """Takes a field; returns its help, with {value} replaced by the value
    of the field."""
    return field.help_text.replace("{value}", field.value.strip())


def feide_registration_gateway_for(address: str, netmask: str, gateway: str) -> Optional[str]:
    """Takes the value of the IP field, of the netmask field and a
    gateway; returns the gateway when it is inside the subnet of the
    address, or None."""
    try:
        if "/" in address:
            network = ipaddress.IPv4Interface(address.strip()).network
        else:
            network = ipaddress.IPv4Interface("%s/%s" % (address.strip(), netmask.strip())).network
        if ipaddress.IPv4Address(gateway) in network and gateway != address.split("/", 1)[0].strip():
            return gateway
    except ValueError:
        pass
    return None


def feide_registration_netmask_from(value: str) -> Optional[str]:
    """Takes the value of the IP field; returns the netmask of its prefix
    when it is an address with a prefix (10.10.71.32/24), or None."""
    if "/" not in value:
        return None
    try:
        return str(ipaddress.IPv4Interface(value.strip()).netmask)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def feide_registration_values(fields: List[Field]) -> Dict[str, str]:
    """Takes the fields; returns their values by key, the prefix taken off
    the IP address."""
    values = {field.key: field.value.strip() for field in fields}
    values["ip"] = values["ip"].split("/", 1)[0]
    return values


def feide_registration_pasted_key(values: Dict[str, str]) -> Optional[str]:
    """Takes the form values; returns the key line when the SSH key field
    holds a pasted key, or None when it holds a file. A pasted key goes in
    a file before build_iso.sh, which takes key files only."""
    if feide_registration_key_type(values["sshkey"]) is not None:
        return values["sshkey"] + "\n"
    return None


def feide_registration_key_path(values: Dict[str, str]) -> str:
    """Takes the form values; returns the absolute path of the key file in
    the SSH key field."""
    return os.path.abspath(os.path.expanduser(values["sshkey"]))


def feide_registration_key_file_name(values: Dict[str, str]) -> str:
    """Takes the form values; returns the file name for a pasted key."""
    return "feide_sshkey_%s.pub" % values["domain"]


def feide_registration_hmac_file_name(values: Dict[str, str]) -> str:
    """Takes the form values; returns the file name for the EAB HMAC
    key, which a front end writes readable by its owner only and names in
    values["acme_eab_hmac_file"]."""
    return "feide_eab_hmac_%s.key" % values["domain"]


def feide_registration_eml_file_name(values: Dict[str, str]) -> str:
    """Takes the form values; returns the file name for the email."""
    return "feide_registration_%s.eml" % values["domain"]


def feide_registration_iso(values: Dict[str, str]) -> str:
    return os.path.join(FEIDE_REGISTRATION_ISO_DIR, "AlmaLinux-%s-feide-x86_64-boot.iso" % values["release"])


def feide_registration_build_command(values: Dict[str, str]) -> str:
    """Takes the form values, with sshkey_file set, and acme_eab_hmac_file
    when the certificate fields are filled in; returns the build_iso.sh
    command on one line."""
    args = ["sudo", "scripts/build_iso.sh",
            "--release", values["release"],
            "--kickstart", "config/feide.ks.template",
            "--hostname", values["hostname"],
            "--ip", values["ip"],
            "--netmask", values["netmask"],
            "--gateway", values["gateway"],
            "--nameserver", values["nameservers"],
            "--sshkey", values["sshkey_file"]]
    for ntp in [part.strip() for part in values["ntp"].split(",") if part.strip()]:
        args += ["--ntp-server", ntp]
    args += ["--join-domain", values["domain"], "--join-user", values["join_user"]]
    if values["add_rc4"] == "yes":
        args.append("--add-rc4")
    args += ["--org-mail", values["org_mail"], "--account-pattern", values["account_pattern"], "--public-name", values["ldap_hostname"]]
    if values.get("acme_server"):
        args += ["--acme-server", values["acme_server"], "--acme-eab-kid", values["acme_eab_kid"]]
        # The key file keeps the HMAC key off the command line.
        if values.get("acme_eab_hmac_file"):
            args += ["--acme-eab-hmac-key-file", values["acme_eab_hmac_file"]]
        else:
            args += ["--acme-eab-hmac-key", values["acme_eab_hmac"]]
    if values["sikt_account"] != "feide":
        args += ["--sikt-account", values["sikt_account"]]
    if values["debug"] == "yes":
        args.append("--debug")
    return " ".join(shlex.quote(arg) for arg in args)


def feide_registration_virt_install_command(values: Dict[str, str]) -> str:
    """Takes the form values; returns the virt-install command on one line
    that creates the VM and boots it from the ISO, as in the comment of
    config/feide.ks.template: 4096 MB, 2 CPUs, a 40 GB qcow2 disk in the
    default pool, UEFI, bridge br0 and the installer on the serial console
    of the terminal it runs in."""
    args = ["sudo", "/usr/bin/virt-install",
            "--name", values["hostname"],
            "--memory", "4096",
            "--vcpus", "2",
            "--disk", "pool=default,size=40,format=qcow2",
            "--cdrom", feide_registration_iso(values),
            "--os-variant", "almalinux9",
            "--boot", "uefi",
            "--network", "bridge=br0,model=e1000",
            "--graphics", "none",
            "--console", "pty,target_type=serial",
            "--wait=-1"]
    return " ".join(shlex.quote(arg) for arg in args)


def feide_registration_base_dn(domain: str) -> str:
    return ",".join("dc=" + label for label in domain.split("."))


def feide_registration_send_step(style: Optional[Style] = None) -> str:
    """Takes a Style; returns step 1, sending the email, which a front end
    shows with the email."""
    style = style or Style()
    lines = [
        "%s Send this registration email to %s" % (style.number("1."), FEIDE_REGISTRATION_SIKT_TO),
        "   Do not email them the password. When they get back to you, communicate a secure way of exchanging the password",
    ]
    return "\n".join(lines)


def feide_registration_instructions(values: Dict[str, str], style: Optional[Style] = None) -> str:
    """Takes the form values and a Style; returns what the operator does
    after sending the email, from step 2 on. The build_iso.sh and
    virt-install commands are not in it: a front end shows them last, on
    their own."""
    style = style or Style()
    public = values["ldap_hostname"]
    addresses = feide_registration_discover_sikt_addresses()
    ipv4 = [address for address in addresses if ":" not in address]
    ipv6 = [address for address in addresses if ":" in address]
    if values.get("acme_eab_hmac"):
        certificates = "We have tried to automate the certificates with the HMAC you provided. If this does not work, you will have to go in using SSH in account %s and apply the certificates" % FEIDE_REGISTRATION_SSH_ACCOUNT
    else:
        certificates = "You provided no HMAC, so the certificates are not automated. You will have to go in using SSH in account %s and apply the certificates" % FEIDE_REGISTRATION_SSH_ACCOUNT
    lines = [
        style.strong("After you send the email, here are the next steps to follow:"),
        "",
        "%s Create the account %s in Active Directory." % (style.number("2."), style.account(values["sikt_account"])),
        "   Give the domain controllers certificates with keys of 2048 bits or more. AlmaLinux 9 refuses weaker keys. If the key is weak, the connection will fail with \"EE certificate key too weak\".",
        "",
        "%s DNS and the firewall:" % style.number("3."),
        "   - in your public-facing DNS, create an A record for %s with the public IPv4 address that you have chosen." % public,
        "     Example:",
        "       %s.  3600  IN  A  %s" % (public, FEIDE_REGISTRATION_EXAMPLE_PUBLIC),
        "   - let the Sikt addresses reach port 636:",
        "       IPv4:",
    ]
    lines += ["         " + address for address in ipv4]
    lines += ["       IPv6:"]
    lines += ["         " + address for address in ipv6]
    lines += [
        "",
        "%s %s" % (style.number("4."), certificates),
        "",
        "%s We printed the command you can use to build the iso at the bottom of this message. Use the command inside the root of the feide repository on the build host to build the iso" % style.number("5."),
        "",
        "Use your preferred virtualization method to boot the iso and install feide-in-a-box. Since this is your first time using the software, you will have to remain at the console to enter the join password. Once you are more familiar, you will be able to automate this part, as well",
    ]
    return "\n".join(lines)


def feide_registration_email(values: Dict[str, str]) -> email.message.EmailMessage:
    """Takes the form values; returns the registration email to Sikt, with
    what Sikt asks of a host organisation (ticket #551520): the LDAPS
    server, the search base, the bind DN of the system user, the
    organisation and a contact. The password of the system user and the
    certificate values (ACME, EAB) are never in it."""
    base_dn = feide_registration_base_dn(values["domain"])
    message = email.message.EmailMessage()
    message["To"] = FEIDE_REGISTRATION_SIKT_TO
    message["From"] = values["org_mail"].split()[0]
    message["Subject"] = FEIDE_REGISTRATION_SUBJECT
    message["Date"] = email.utils.formatdate(localtime=True)
    body = "\n".join([
        "Hey,",
        "",
        "%s would like to register as a FEIDE host organisation." % values["name"],
        "",
        "Here are the details you requested",
        "",
        "Organisation name:       %s" % values["name"],
        "Organisation number:     %s" % values["orgnr"],
        "LDAPS server:            %s, port 636" % values["ldap_hostname"],
        "Search base:             %s" % base_dn,
        "Bind DN:                 uid=%s,ou=people,%s" % (values["sikt_account"], base_dn),
        "Password:                sent to you separately",
        "Contact addresses:       %s" % values["org_mail"],
        "",
        "Let us know what else you need.",
        "",
    ])
    message.set_content(body)
    return message
