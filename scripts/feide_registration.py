# scripts/feide_registration.py
#
# Library behind the registration of a new FEIDE-in-a-box organisation:
# discovery, the form fields, the registration email to
# Sikt, the next steps for the operator, the build_iso.py command and the
# commands that boot the ISO (virt-install, PowerCLI or VBoxManage, by
# the "Boot from" field). No user interface: register_org_with_sikt.py is
# the terminal front end and a web front end can import the same module.
# The checks of the field values live in feide_checks.py.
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
#   ... when the user leaves the Repository or the Branch field, and
#       before the last check of the form:
#   feide_registration.feide_registration_lookup_branch(fields)
#   errors = feide_registration.feide_registration_errors(fields)
#   values = feide_registration.feide_registration_values(fields)
#   key = feide_registration.feide_registration_pasted_key(values)
#   ... when key is not None, the front end writes it to a file and sets
#       values["sshkey_file"] to its path; otherwise:
#   values["sshkey_file"] = feide_registration.feide_registration_key_path(values)
#   ... when values["acme_eab_hmac"] is not empty, the front end writes it
#       to a file only its owner reads and sets values["acme_eab_hmac_file"]
#   message = feide_registration.feide_registration_email(values)
#   opening = feide_registration.feide_registration_opening(fields, style)
#   first = feide_registration.feide_registration_send_step(style)
#   saved = feide_registration.feide_registration_saved_step(path of the .eml)
#   steps = feide_registration.feide_registration_instructions(values, style)
#   build = feide_registration.feide_registration_build_command(values)
#   roll = feide_registration.feide_registration_virt_install_command(values)
#   boot = feide_registration.feide_registration_boot_step(style)

import email.message
import email.utils
import glob
import ipaddress
import os
import pwd
import re
import shlex
import subprocess
import xml.etree.ElementTree
from typing import Callable, Dict, List, Optional, Tuple

import feide_checks

FEIDE_REGISTRATION_DIR = os.path.dirname(os.path.realpath(__file__))
FEIDE_REGISTRATION_SIKT_TO = "kontakt@sikt.no"
FEIDE_REGISTRATION_SUBJECT = "[feide-in-a-box] New org registration"
FEIDE_REGISTRATION_DEFAULT_RELEASE = "9.8"
FEIDE_REGISTRATION_MINIMUM_MINOR = feide_checks.FEIDE_CHECKS_MINIMUM_MINOR
# The account build_iso.py installs the SSH key for.
FEIDE_REGISTRATION_SSH_ACCOUNT = "alma"
# The same two defaults are in orchestrator.sh and in build_iso.py. A
# value equal to its default is left out of the build command.
FEIDE_REGISTRATION_DEFAULT_AFFILIATION = feide_checks.FEIDE_CHECKS_DEFAULT_AFFILIATION
FEIDE_REGISTRATION_DEFAULT_REPO = feide_checks.FEIDE_CHECKS_DEFAULT_REPO
FEIDE_REGISTRATION_DEFAULT_BRANCH = feide_checks.FEIDE_CHECKS_DEFAULT_BRANCH
# What the repositories answered about their branches, by (repository,
# branch): True for a branch that exists, False for one that does not
# and None when the repository could not be asked. Filled by
# feide_registration_lookup_branch and read by feide_registration_errors.
FEIDE_REGISTRATION_BRANCHES: Dict[Tuple[str, str], Optional[bool]] = {}
# Seconds git gets to ask a repository for a branch.
FEIDE_REGISTRATION_BRANCH_TIMEOUT = 10
FEIDE_REGISTRATION_ACME_KEYS = ("acme_server", "acme_eab_kid", "acme_eab_hmac")
FEIDE_REGISTRATION_ISO_DIR = "/var/lib/libvirt/iso"
# Where the kernel of a KVM hypervisor with an AMD processor says whether
# it offers SEV, the memory encryption of virtual machines: Y or 1 when
# it does.
FEIDE_REGISTRATION_SEV_FILE = "/sys/module/kvm_amd/parameters/sev"
FEIDE_REGISTRATION_CPUINFO_FILE = "/proc/cpuinfo"
# What virt-install gets when the hypervisor offers SEV. The policy 0x03
# asks for plain SEV, which starts whether SEV-ES is on or off. SEV pins
# all memory of the host, and with a hard limit libvirt lets QEMU lock
# that much: 5 GB in KiB, the 4 GB of the host and 1 GB for QEMU itself.
FEIDE_REGISTRATION_SEV_OPTIONS = ["--launchSecurity", "sev,policy=0x03", "--memtune", "hard_limit=5242880"]
# The values of the "Boot from" field: where the ISO boots. Each one gets
# its own commands from feide_registration_boot_commands; host is a
# physical machine and gets none. container is a host that already runs
# Docker: no ISO is built, the form prints the prefill_env.sh command
# that writes /etc/feide/env.
FEIDE_REGISTRATION_BOOT_FROM = feide_checks.FEIDE_CHECKS_BOOT_FROM
FEIDE_REGISTRATION_DEFAULT_BOOT_FROM = "KVM/QEMU"
# The keys of the fields nothing reads when "Boot from" is container:
# the values of the ISO, of the network of the host and of the
# certificate automation. A front end greys them out.
FEIDE_REGISTRATION_CONTAINER_UNUSED = ("acme_server", "acme_eab_kid", "acme_eab_hmac", "netmask", "gateway", "nameservers", "ntp", "sshkey", "release", "repo", "branch")
FEIDE_REGISTRATION_UNUSED_HELP = "Not used when \"Boot from\" is container"
FEIDE_REGISTRATION_EXAMPLE_PUBLIC = feide_checks.FEIDE_CHECKS_EXAMPLE_PUBLIC
FEIDE_REGISTRATION_EXAMPLE_PREFIX = feide_checks.FEIDE_CHECKS_EXAMPLE_PREFIX

Validator = Callable[[str], Optional[str]]


class Field:
    """One value of the form. kind is "text", "toggle" (yes or no),
    "choice" (one of the values in choices), "sshkey" (a key file or a
    pasted key) or "secret" (a front end shows it masked). help_text may
    hold {value}, which stands for the value of
    the field. It may hold line breaks and lines that start with "- "
    (bullets). Text between two ** is shown in bold and text between two __
    in italics. lower means the front end turns typed capitals into lower
    case. warning is shown
    under the help in red, when the front end can. empty is the error for
    a required field with no value. Without it the error is "<label> is
    required". fixed means the help is shown in every state of the field,
    in place of the error too. default, when set, is the value the field
    starts with: a front end shows it greyed out while it is unchanged and
    asks before it lets the user edit it."""

    def __init__(self, key: str, label: str, value: str, required: bool, help_text: str, check: Optional[Validator] = None, kind: str = "text", warning: str = "", empty: str = "", fixed: bool = False, lower: bool = False, default: str = "", choices: Tuple[str, ...] = ()) -> None:
        self.key = key
        self.label = label
        self.value = value
        self.required = required
        self.help_text = help_text
        self.check = check
        self.kind = kind
        self.warning = warning
        self.empty = empty
        self.fixed = fixed
        self.lower = lower
        self.default = default
        self.choices = choices


class Style:
    """Formatting of the next steps. This one adds nothing; a front end
    subclasses it."""

    def strong(self, text: str) -> str:
        return text

    def number(self, text: str) -> str:
        return text

    def account(self, text: str) -> str:
        return text

    def heading(self, text: str) -> str:
        return text

    def emphasis(self, text: str) -> str:
        return text


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def feide_registration_run(argv: List[str], timeout: int = 30) -> Optional[str]:
    """Takes a command; returns its standard output. Returns None when it fails,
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
    """Returns the domain of the organisation from discover_domain.sh or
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
    brreg_lookup.sh. Returns two empty strings when brreg has no single match."""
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
                if len(parts) >= 2 and parts[0] == "nameserver" and feide_checks.feide_checks_ipv4(parts[1]) is None:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def feide_registration_discover_gateway() -> str:
    """Returns the IPv4 default gateway of this host from "ip route show
    default". Returns an empty string when it has none."""
    out = feide_registration_run(["/usr/sbin/ip", "-4", "route", "show", "default"])
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "default" and parts[1] == "via" and feide_checks.feide_checks_ipv4(parts[2]) is None:
            return parts[2]
    return ""


def feide_registration_discover_address() -> str:
    """Returns the IPv4 address of this host, the one its default route
    sends from, from "ip route get". Returns an empty string when it has
    none."""
    out = feide_registration_run(["/usr/sbin/ip", "-4", "route", "get", "1.1.1.1"])
    parts = (out or "").split()
    for position, part in enumerate(parts[:-1]):
        if part == "src" and feide_checks.feide_checks_ipv4(parts[position + 1]) is None:
            return parts[position + 1]
    return ""


def feide_registration_read(path: str) -> str:
    """Takes the path of a file; returns its text. Returns an empty string
    when the file does not exist or cannot be read."""
    try:
        with open(path, "r", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def feide_registration_discover_sev() -> str:
    """Returns what this machine says about AMD SEV, the encryption of
    the memory of a virtual machine against its hypervisor: "on" when
    KVM offers it, "off" when the processor is an AMD EPYC and KVM does
    not offer it, which is the case with memory encryption switched off
    in the BIOS, and an empty string on any other machine."""
    if feide_registration_read(FEIDE_REGISTRATION_SEV_FILE).strip() in ("Y", "1"):
        return "on"
    for line in feide_registration_read(FEIDE_REGISTRATION_CPUINFO_FILE).splitlines():
        if line.startswith("model name") and "AMD EPYC" in line:
            return "off"
    return ""


# What feide_registration_sev found, so the machine is read once and the
# heading and the command agree.
FEIDE_REGISTRATION_SEV: List[str] = []


def feide_registration_sev() -> str:
    """Returns feide_registration_discover_sev of this machine. Reads the
    machine the first time only."""
    if not FEIDE_REGISTRATION_SEV:
        FEIDE_REGISTRATION_SEV.append(feide_registration_discover_sev())
    return FEIDE_REGISTRATION_SEV[0]


def feide_registration_discover_release() -> str:
    """Returns the AlmaLinux release of this host, such as 9.8. Returns the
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
        if feide_checks.feide_checks_key_type(feide_checks.feide_checks_read_key(key)) == "ssh-ed25519":
            return key
    return keys[0] if keys else ""


def feide_registration_branch_exists(repo: str, branch: str) -> Optional[bool]:
    """Takes a repository and a branch name; asks the repository with
    git ls-remote. Returns True when the branch exists and False when it
    does not. Returns None when the repository cannot be asked: no git,
    no network, no answer in FEIDE_REGISTRATION_BRANCH_TIMEOUT seconds or
    a repository that wants a password. git never asks for one here."""
    environment = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/usr/bin/true", SSH_ASKPASS="/usr/bin/true")
    try:
        result = subprocess.run(["git", "ls-remote", "--exit-code", "--heads", repo, "refs/heads/" + branch], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=FEIDE_REGISTRATION_BRANCH_TIMEOUT, env=environment)
    except (OSError, subprocess.TimeoutExpired):
        return None
    # git ls-remote --exit-code ends with 2 when no branch matches.
    if result.returncode == 0:
        return True
    if result.returncode == 2:
        return False
    return None


def feide_registration_unused(fields: List["Field"]) -> Tuple[str, ...]:
    """Takes the fields; returns the keys of the fields nothing reads
    with the current value of "Boot from". Empty unless that value is
    container."""
    for field in fields:
        if field.key == "boot_from" and field.value == "container":
            return FEIDE_REGISTRATION_CONTAINER_UNUSED
    return ()


def feide_registration_branch_key(fields: List["Field"]) -> Optional[Tuple[str, str]]:
    """Takes the fields; returns the (repository, branch) pair to look
    up. Returns None when there is nothing to look up: an empty branch, a
    repository or a branch that fails its own check, both still at
    their defaults, a pair that is known to exist, or a "Boot from" value
    that does not use the two fields."""
    if "branch" in feide_registration_unused(fields):
        return None
    by_key = {field.key: field.value.strip() for field in fields}
    repo = by_key.get("repo", "")
    branch = by_key.get("branch", "")
    if not branch or feide_checks.feide_checks_branch(branch) is not None or feide_checks.feide_checks_repo(repo) is not None:
        return None
    if repo == FEIDE_REGISTRATION_DEFAULT_REPO and branch == FEIDE_REGISTRATION_DEFAULT_BRANCH:
        return None
    return (repo, branch)


def feide_registration_branch_lookup_needed(fields: List["Field"]) -> bool:
    """Takes the fields; returns True when feide_registration_lookup_branch
    would ask a repository, so a front end can say that it is waiting."""
    key = feide_registration_branch_key(fields)
    return key is not None and key not in FEIDE_REGISTRATION_BRANCHES


def feide_registration_lookup_branch(fields: List["Field"]) -> None:
    """Takes the fields; asks the repository of the Repository field
    whether the branch of the Branch field exists and remembers the
    answer, once for every pair. feide_registration_errors reports a
    branch that does not exist."""
    key = feide_registration_branch_key(fields)
    if key is not None and key not in FEIDE_REGISTRATION_BRANCHES:
        FEIDE_REGISTRATION_BRANCHES[key] = feide_registration_branch_exists(key[0], key[1])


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
# Mail addresses
# ---------------------------------------------------------------------------

def feide_registration_mail_list(value: str) -> List[str]:
    """Takes the value of the contact address field; returns its
    addresses."""
    return [part.strip() for part in value.split(",") if part.strip()]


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
        Field("name", "Organisation name", name, True, "Legal name, as fetched from Brønnøysundregisteret", feide_checks.feide_checks_name),
        Field("orgnr", "Organisation number", orgnr, True, "Organisation number, as fetched from Brønnøysundregisteret", feide_checks.feide_checks_orgnr),
        Field("domain", "Domain", domain, True, "Domain of the organisation, e.g. example.no", feide_checks.feide_checks_hostname, fixed=True, lower=True),
        Field("org_mail", "FEIDE contact addresses", "", True, "Where Sikt and FEIDE users can reach your organisation. Comma-separated list.", feide_checks.feide_checks_mail, empty="FEIDE contact addresses are required"),
        Field("contact_person", "Contact person", "", True, "Full name of the person who signs the registration documents for your organisation.", feide_checks.feide_checks_person, empty="A contact person is required"),
        Field("contact_email", "Email of contact person", "", True, "Email of the contact person who signs the documents.\nIt may be the same as a FEIDE contact address above.", feide_checks.feide_checks_single_mail, empty="A contact email is required"),
        Field("account_pattern", "People account pattern", ".*", True, "Comma separated list of regular expressions, in case your organisation requires a pattern, such as \"foo[0-9]{4},13jane\".\nAn account is a person when its whole name matches one entry.\nThe default **.*** matches every account.", feide_checks.feide_checks_regex),
        Field("affiliation", "Affiliation", FEIDE_REGISTRATION_DEFAULT_AFFILIATION, True, "The affiliations every person gets in FEIDE. Space separated list.\nThe default is **%s**." % FEIDE_REGISTRATION_DEFAULT_AFFILIATION, feide_checks.feide_checks_affiliation, lower=True, default=FEIDE_REGISTRATION_DEFAULT_AFFILIATION),
        Field("ldap_hostname", "Public name of the proxy", "feide." + domain if domain else "", True, "The name Sikt connects to on port 636. Sikt insists on LDAPS and does not accept StartTLS", feide_checks.feide_checks_hostname, lower=True),
        Field("acme_server", "ACME directory URL", "", False, "Optional. This is the address of the ACME service of your certificate authority.\nIf you have these three values, we can automate certificate generation for __feide-in-a-box__.", feide_checks.feide_checks_acme_url),
        Field("acme_eab_kid", "EAB key ID", "", False, "Optional. This is the key ID that your certificate authority gave you.\nIf you have these three values, we can automate certificate generation for __feide-in-a-box__.", feide_checks.feide_checks_eab),
        Field("acme_eab_hmac", "EAB HMAC key", "", False, "Optional. This is the secret key that your certificate authority gave you.\nIf you have these three values, we can automate certificate generation for __feide-in-a-box__.", feide_checks.feide_checks_eab, "secret"),
        Field("hostname", "Host name", "feide." + domain if domain else "", True, "Full host name of the FEIDE host", feide_checks.feide_checks_hostname, lower=True),
        Field("ip", "IPv4 address of the host", "", True, "Static IPv4 address of your host. With a prefix such as %s the netmask is filled in for you. Without a prefix you have to insert the netmask by hand." % FEIDE_REGISTRATION_EXAMPLE_PREFIX, feide_checks.feide_checks_ipv4_or_cidr, empty="Please insert the IPv4 of your host"),
        Field("netmask", "Netmask", "", True, "Insert the netmask of your host. It is filled in for you when the IPv4 address has a prefix.", feide_checks.feide_checks_netmask),
        Field("gateway", "Gateway", "", True, "Default gateway of your host. It is filled in with the gateway of this build host when that gateway is inside the subnet of your host.", feide_checks.feide_checks_ipv4),
        Field("nameservers", "DNS servers", ",".join(feide_registration_discover_nameservers()), True, "Insert the DNS servers you want to use. Comma-separated list.", feide_checks.feide_checks_ipv4_list, empty="DNS servers are required"),
        Field("ntp", "NTP servers", ",".join(dcs[:2]), False, "Insert the NTP servers you want to use. Comma-separated list.", feide_checks.feide_checks_hosts, lower=True),
        Field("smtp_host", "SMTP host", "", False, "Optional. The mail relay of your organisation, as host or host:port, e.g. smtp.example.no:587.\nWithout a port it is 25. It is stored on the host for the mail alerts; nothing sends mail through it yet.", feide_checks.feide_checks_smtp_host, lower=True),
        Field("sshkey", "SSH public key", feide_registration_discover_sshkey(), True, "Please insert the key value or press ENTER to select the key file.\nssh-ed25519 keys are preferred. The key will be used by the **%s** user\nto admin the host." % FEIDE_REGISTRATION_SSH_ACCOUNT, feide_checks.feide_checks_sshkey, "sshkey", fixed=True),
        Field("join_user", "AD join user", "", True, "Insert the account you will use to join this host to Active Directory. During installation, you will be asked for the password.", feide_checks.feide_checks_account, fixed=True),
        Field("sikt_account", "Sikt account in AD", "feide", True, "Please insert the Sikt account you use in AD.", feide_checks.feide_checks_account, fixed=True),
        Field("add_rc4", "AD requires weak RC4 keys to join", "no", True, "Some sites give the join user only RC4 keys in Active Directory.\nAlmaLinux 9 considers those keys weak and refuses them by default.\nIf you cannot join, switch this to **yes**. The installer will allow RC4 temporarily.\nFor a permanent fix, ask your Active Directory administrators to give the join user AES keys.", feide_checks.feide_checks_yes_no, "toggle", fixed=True),
        Field("ad_allow_weak_key", "AD domain controller has a weak key", "no", True, "Some domain controllers have a certificate with a key under 2048 bits.\nAlmaLinux 9 considers such a key weak and feide-in-a-box refuses the domain controller.\nIf the log says \"EE certificate key too weak\", switch this to **yes**.\nFor a permanent fix, ask your Active Directory administrators for a new certificate on the domain controller.", feide_checks.feide_checks_yes_no, "toggle", fixed=True),
        Field("two_factor", "Two-factor authentication", "yes", True, "Yes: FEIDE asks for a code every time a user uses a service.\nNo: Disable 2FA\nNOTE: In order to activate 2FA you need to get in contact with Sikt.", feide_checks.feide_checks_yes_no, "toggle", fixed=True),
        Field("release", "AlmaLinux release", feide_registration_discover_release(), True, "Currently we are supporting AlmaLinux 9.%d, minimum." % FEIDE_REGISTRATION_MINIMUM_MINOR, feide_checks.feide_checks_release, fixed=True),
        Field("repo", "Repository", FEIDE_REGISTRATION_DEFAULT_REPO, True, "The repository the host clones __feide-in-a-box__ from, as an https URL.\nChange it only when you install from your own copy.", feide_checks.feide_checks_repo, default=FEIDE_REGISTRATION_DEFAULT_REPO),
        Field("branch", "Branch", FEIDE_REGISTRATION_DEFAULT_BRANCH, False, "Optional. The branch of the repository the host clones, when you experiment with new features.", feide_checks.feide_checks_branch, warning="SETTING THE BRANCH VALUE TURNS DEBUG ON", default=FEIDE_REGISTRATION_DEFAULT_BRANCH),
        Field("debug", "Debug build", "no", True, "Enter changes value. Setting this to yes:\n- enables feide-in-a-box to answer an LDAP/LDAPS request from any IP address.\n- creates a throw-away certificate for testing purposes\n- starts without the feide account in Active Directory", feide_checks.feide_checks_yes_no, "toggle", "NEVER ENABLE DEBUGGING IN PRODUCTION", fixed=True),
        Field("boot_from", "Boot from", FEIDE_REGISTRATION_DEFAULT_BOOT_FROM, True, "Enter changes value. Where the ISO boots:\n- host: a physical machine. No command is printed.\n- KVM/QEMU: prints the virt-install command.\n- VMware: prints the PowerCLI commands.\n- VirtualBox: prints the VBoxManage commands.\n- container: a host that already runs Docker. Prints the prefill_env.sh command.", feide_checks.feide_checks_boot_from, kind="choice", fixed=True, choices=FEIDE_REGISTRATION_BOOT_FROM),
    ]


def feide_registration_error(field: Field) -> Optional[str]:
    """Takes a field; returns a sentence that says what is wrong with its
    value. Returns None for a good value."""
    value = field.value.strip()
    if not value:
        if not field.required:
            return None
        return field.empty or "%s is required" % field.label
    if field.check is not None:
        return field.check(value)
    return None


def feide_registration_errors(fields: List[Field]) -> Dict[str, Optional[str]]:
    """Takes the fields; returns what is wrong with each value, by key.
    The value is None for a good one. On top of the check of each field:
    the three certificate fields go together, so with one filled in, an
    empty one is an error. A branch that its repository does not have is
    an error, once feide_registration_lookup_branch has asked. A field
    of feide_registration_unused has no error, whatever it holds."""
    unused = feide_registration_unused(fields)
    errors = {field.key: None if field.key in unused else feide_registration_error(field) for field in fields}
    acme = [field for field in fields if field.key in FEIDE_REGISTRATION_ACME_KEYS and field.key not in unused]
    if any(field.value.strip() for field in acme):
        for field in acme:
            if not field.value.strip():
                errors[field.key] = "Fill in all three certificate values or none"
    key = feide_registration_branch_key(fields)
    if key is not None and FEIDE_REGISTRATION_BRANCHES.get(key) is False:
        errors["branch"] = "The branch '%s' does not exist in %s" % (key[1], key[0])
    return errors


def feide_registration_validated(field: Field) -> bool:
    """Takes a field; returns True when it has a value and a check and
    the value passes the check."""
    return bool(field.value.strip()) and field.check is not None and field.check(field.value.strip()) is None


def feide_registration_help(field: Field) -> str:
    """Takes a field; returns its help, with {value} replaced by the value
    of the field."""
    return field.help_text.replace("{value}", field.value.strip())


def feide_registration_marked(text: str) -> List[Tuple[str, str]]:
    """Takes a help text; returns its pieces in order, each with its
    style: "bold" when it stood between two **, "italic" when it stood
    between two __ and "" otherwise. The marks themselves are left out."""
    pieces: List[Tuple[str, str]] = []
    position = 0
    # A bold piece may end in an asterisk of its own, as in **.***.
    for match in re.finditer(r"\*\*(.+?)\*\*(?!\*)|__(.+?)__", text, re.DOTALL):
        if match.start() > position:
            pieces.append((text[position:match.start()], ""))
        if match.group(1) is not None:
            pieces.append((match.group(1), "bold"))
        else:
            pieces.append((match.group(2), "italic"))
        position = match.end()
    if position < len(text):
        pieces.append((text[position:], ""))
    return pieces


def feide_registration_gateway_for(address: str, netmask: str, gateway: str) -> Optional[str]:
    """Takes the value of the IP field, of the netmask field and a
    gateway; returns the gateway when it is inside the subnet of the
    address. Returns None otherwise."""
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
    when it is an address with a prefix (203.0.113.10/24). Returns None
    otherwise."""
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
    the IP address and the spaces taken out of the contact addresses."""
    values = {field.key: field.value.strip() for field in fields}
    values["ip"] = values["ip"].split("/", 1)[0]
    values["org_mail"] = ",".join(feide_registration_mail_list(values["org_mail"]))
    values["affiliation"] = " ".join(values["affiliation"].split())
    return values


def feide_registration_pasted_key(values: Dict[str, str]) -> Optional[str]:
    """Takes the form values; returns the key line when the SSH key field
    holds a pasted key. Returns None when it holds a file. A pasted key goes in
    a file before build_iso.py, which takes key files only."""
    if feide_checks.feide_checks_key_type(values["sshkey"]) is not None:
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


def feide_registration_is_container(values: Dict[str, str]) -> bool:
    """Takes the form values; returns True when "Boot from" is container:
    a host that already runs Docker, for which no ISO is built."""
    return values.get("boot_from", FEIDE_REGISTRATION_DEFAULT_BOOT_FROM) == "container"


def feide_registration_join_command(values: Dict[str, str]) -> str:
    """Takes the form values; returns the join_domain.sh command on one
    line, which joins a host that already runs Docker to Active
    Directory. The password is never in it: the script asks for it."""
    args = ["sudo", "scripts/join_domain.sh", "--join-user", values["join_user"]]
    if values.get("add_rc4") == "yes":
        args.append("--add-rc4")
    args.append(values["domain"])
    return " ".join(shlex.quote(arg) for arg in args)


def feide_registration_prefill_command(values: Dict[str, str]) -> str:
    """Takes the form values; returns the prefill_env.sh command on one
    line, which writes the values into /etc/feide/env on a host that
    already runs Docker. The values of the ISO and of the network of the
    host are not in it."""
    args = ["sudo", "scripts/prefill_env.sh", "--domain", values["domain"]]
    if values.get("orgnr"):
        args += ["--organization", values["orgnr"]]
    if values.get("name"):
        args += ["--org-name", values["name"]]
    args += ["--org-mail", values["org_mail"], "--account-pattern", values["account_pattern"], "--public-name", values["ldap_hostname"]]
    if values.get("affiliation", FEIDE_REGISTRATION_DEFAULT_AFFILIATION) != FEIDE_REGISTRATION_DEFAULT_AFFILIATION:
        args += ["--affiliation", values["affiliation"]]
    if values["sikt_account"] != "feide":
        args += ["--sikt-account", values["sikt_account"]]
    if values.get("smtp_host"):
        args += ["--smtp-host", values["smtp_host"]]
    if values.get("two_factor", "yes") == "no":
        args += ["--two-factor", "off"]
    if values.get("ad_allow_weak_key") == "yes":
        args.append("--allow-weak-dc-key")
    if values["debug"] == "yes":
        args.append("--debug")
    return " ".join(shlex.quote(arg) for arg in args)


def feide_registration_build_command(values: Dict[str, str]) -> str:
    """Takes the form values, with sshkey_file set and acme_eab_hmac_file
    when the certificate fields are filled in; returns the build_iso.py
    command on one line. The netmask goes in as the prefix of --ip. When
    "Boot from" is container it returns the prefill_env.sh command."""
    if feide_registration_is_container(values):
        return feide_registration_prefill_command(values)
    args = ["sudo", "scripts/build_iso.py",
            "--release", values["release"],
            "--kickstart", "config/feide.ks.template",
            "--hostname", values["hostname"],
            "--ip", "%s/%d" % (values["ip"], ipaddress.IPv4Network("0.0.0.0/%s" % values["netmask"]).prefixlen),
            "--gateway", values["gateway"],
            "--nameserver", values["nameservers"],
            "--sshkey", values["sshkey_file"]]
    for ntp in [part.strip() for part in values["ntp"].split(",") if part.strip()]:
        args += ["--ntp-server", ntp]
    args += ["--join-domain", values["domain"], "--join-user", values["join_user"]]
    if values["add_rc4"] == "yes":
        args.append("--add-rc4")
    if values.get("orgnr"):
        args += ["--organization", values["orgnr"]]
    if values.get("name"):
        args += ["--org-name", values["name"]]
    args += ["--org-mail", values["org_mail"], "--account-pattern", values["account_pattern"], "--public-name", values["ldap_hostname"]]
    if values.get("acme_server"):
        args += ["--acme-server", values["acme_server"], "--acme-eab-kid", values["acme_eab_kid"]]
        # The key file keeps the HMAC key off the command line.
        if values.get("acme_eab_hmac_file"):
            args += ["--acme-eab-hmac-key-file", values["acme_eab_hmac_file"]]
        else:
            args += ["--acme-eab-hmac-key", values["acme_eab_hmac"]]
    if values.get("affiliation", FEIDE_REGISTRATION_DEFAULT_AFFILIATION) != FEIDE_REGISTRATION_DEFAULT_AFFILIATION:
        args += ["--affiliation", values["affiliation"]]
    if values.get("repo", FEIDE_REGISTRATION_DEFAULT_REPO) != FEIDE_REGISTRATION_DEFAULT_REPO:
        args += ["--repo", values["repo"]]
    if values.get("branch", FEIDE_REGISTRATION_DEFAULT_BRANCH) not in ("", FEIDE_REGISTRATION_DEFAULT_BRANCH):
        args += ["--branch", values["branch"]]
    if values["sikt_account"] != "feide":
        args += ["--sikt-account", values["sikt_account"]]
    if values.get("smtp_host"):
        args += ["--smtp-host", values["smtp_host"]]
    if values.get("two_factor", "yes") == "no":
        args += ["--two-factor", "off"]
    if values.get("ad_allow_weak_key") == "yes":
        args.append("--allow-weak-dc-key")
    if values["debug"] == "yes":
        args.append("--debug")
    return " ".join(shlex.quote(arg) for arg in args)


def feide_registration_virt_install_command(values: Dict[str, str]) -> str:
    """Takes the form values; returns the virt-install command on one line
    that creates the VM and boots it from the ISO, as in the comment of
    config/feide.ks.template: 4096 MB, 2 CPUs, a 10 GB qcow2 disk in the
    default pool, UEFI, bridge br0 and the installer on the serial console
    of the terminal it runs in. When this machine offers AMD SEV the
    command also encrypts the memory of the VM."""
    args = ["sudo", "/usr/bin/virt-install",
            "--name", values["hostname"],
            "--memory", "4096",
            "--vcpus", "2",
            "--disk", "pool=default,size=10,format=qcow2",
            "--cdrom", feide_registration_iso(values),
            "--os-variant", "almalinux9",
            "--boot", "uefi",
            "--network", "bridge=br0,model=e1000",
            "--graphics", "none",
            "--console", "pty,target_type=serial",
            "--wait=-1"]
    if feide_registration_sev() == "on":
        args += FEIDE_REGISTRATION_SEV_OPTIONS
    return " ".join(shlex.quote(arg) for arg in args)


def feide_registration_powercli_commands(values: Dict[str, str]) -> List[str]:
    """Takes the form values; returns the PowerCLI commands, one per
    line, that create the VM on vSphere or ESXi with the characteristics
    of the virt-install command (4 GB, 2 CPUs, a 10 GB disk, UEFI) and
    boot it from the ISO. They run in a PowerCLI session that is already
    connected (Connect-VIServer). <vmhost>, <datacenter>, <datastore> and
    <network> stand for names of the site, which the form does not ask
    for. Not tested against a vSphere yet."""
    name = values["hostname"]
    iso = feide_registration_iso(values)
    return [
        "Copy-DatastoreItem -Item '%s' -Destination 'vmstore:\\<datacenter>\\<datastore>\\iso\\'" % iso,
        "$vm = New-VM -Name '%s' -VMHost '<vmhost>' -Datastore '<datastore>' -NumCpu 2 -MemoryGB 4 -DiskGB 10 -DiskStorageFormat Thin -NetworkName '<network>' -GuestId rhel9_64Guest" % name,
        "$spec = New-Object VMware.Vim.VirtualMachineConfigSpec",
        "$spec.Firmware = [VMware.Vim.GuestOsDescriptorFirmwareType]::efi",
        "$vm.ExtensionData.ReconfigVM($spec)",
        "New-CDDrive -VM $vm -IsoPath '[<datastore>] iso/%s' -StartConnected" % os.path.basename(iso),
        "Start-VM -VM $vm",
    ]


def feide_registration_vboxmanage_commands(values: Dict[str, str]) -> List[str]:
    """Takes the form values; returns the VBoxManage commands, one per
    line, that create the VM in VirtualBox with the characteristics of
    the virt-install command (4096 MB, 2 CPUs, a 10 GB disk, UEFI, a
    bridged network card) and boot it from the ISO. The installer talks
    on the serial console, which the VM offers on TCP port 2023 of the
    machine that runs VirtualBox. <interface> stands for the network
    interface the VM bridges to, which the form does not ask for. Not
    tested against a VirtualBox yet."""
    name = shlex.quote(values["hostname"])
    disk = shlex.quote(values["hostname"] + ".vdi")
    iso = shlex.quote(feide_registration_iso(values))
    return [
        "VBoxManage createvm --name %s --ostype RedHat_64 --register" % name,
        "VBoxManage modifyvm %s --memory 4096 --cpus 2 --firmware efi --nic1 bridged --bridgeadapter1 '<interface>' --uart1 0x3F8 4 --uartmode1 tcpserver 2023" % name,
        "VBoxManage createmedium disk --filename %s --size 10240 --format VDI" % disk,
        "VBoxManage storagectl %s --name SATA --add sata" % name,
        "VBoxManage storageattach %s --storagectl SATA --port 0 --device 0 --type hdd --medium %s" % (name, disk),
        "VBoxManage storageattach %s --storagectl SATA --port 1 --device 0 --type dvddrive --medium %s" % (name, iso),
        "VBoxManage startvm %s --type headless" % name,
    ]


def feide_registration_boot_commands(values: Dict[str, str]) -> List[str]:
    """Takes the form values; returns the commands that create the host
    and boot it from the ISO, one per line, for the value of the "Boot
    from" field. host is a physical machine: no command."""
    boot_from = values.get("boot_from", FEIDE_REGISTRATION_DEFAULT_BOOT_FROM)
    if boot_from == "KVM/QEMU":
        return [feide_registration_virt_install_command(values)]
    if boot_from == "VMware":
        return feide_registration_powercli_commands(values)
    if boot_from == "VirtualBox":
        return feide_registration_vboxmanage_commands(values)
    return []


def feide_registration_boot_heading(values: Dict[str, str]) -> str:
    """Takes the form values; returns the line a front end shows above
    the commands of feide_registration_boot_commands, or an empty string
    when there are none. With libvirt it says first what this machine
    does about AMD SEV: that the command encrypts the memory of the
    host, or how to switch that on."""
    boot_from = values.get("boot_from", FEIDE_REGISTRATION_DEFAULT_BOOT_FROM)
    if boot_from == "KVM/QEMU":
        paste = "If you use libvirt, copy and paste the following command to create the host:"
        sev = feide_registration_sev()
        if sev == "on":
            return "This hypervisor has AMD SEV switched on, so the command encrypts the memory of the host. %s" % paste
        if sev == "off":
            return "This hypervisor has an AMD EPYC processor with memory encryption switched off. To hide the memory of the host from the hypervisor, switch on Secure Memory Encryption in its BIOS and run this form again. %s" % paste
        return paste
    if boot_from == "VMware":
        return "In a PowerCLI session connected to your vCenter or ESXi, run the following commands to create the host. Replace the names in < > with yours:"
    if boot_from == "VirtualBox":
        return "Run the following commands to create the host in VirtualBox. Replace <interface> with the network interface the host bridges to. The installer is on TCP port 2023 of this machine:"
    return ""


# What feide_registration_pool found, per directory, so libvirt is asked
# once and the heading and the commands name the same pool.
FEIDE_REGISTRATION_POOLS: Dict[str, str] = {}


def feide_registration_discover_pool(directory: str) -> str:
    """Takes a directory; returns the name of the libvirt storage pool of
    this machine whose target path is that directory. Returns an empty
    string when there is none or libvirt cannot be asked. The connection
    is read-only, which needs no root."""
    virsh = ["/usr/bin/virsh", "--readonly", "--connect", "qemu:///system"]
    names = feide_registration_run(virsh + ["pool-list", "--all", "--name"])
    for name in (names or "").split():
        described = feide_registration_run(virsh + ["pool-dumpxml", name])
        if not described:
            continue
        try:
            path = xml.etree.ElementTree.fromstring(described).findtext("target/path") or ""
        except xml.etree.ElementTree.ParseError:
            continue
        if path and os.path.normpath(path) == os.path.normpath(directory):
            return name
    return ""


def feide_registration_pool() -> str:
    """Returns the libvirt storage pool of the directory the ISO is
    written to, or an empty string. Asks libvirt the first time only."""
    if FEIDE_REGISTRATION_ISO_DIR not in FEIDE_REGISTRATION_POOLS:
        FEIDE_REGISTRATION_POOLS[FEIDE_REGISTRATION_ISO_DIR] = feide_registration_discover_pool(FEIDE_REGISTRATION_ISO_DIR)
    return FEIDE_REGISTRATION_POOLS[FEIDE_REGISTRATION_ISO_DIR]


def feide_registration_cleanup_heading(values: Dict[str, str]) -> str:
    """Takes the form values; returns the line a front end shows above
    the commands of feide_registration_cleanup_commands. With libvirt it
    names the pool of the ISO when this machine has one."""
    why = "The ISO can hold the join password and the EAB HMAC key in plain text:"
    if values.get("boot_from", FEIDE_REGISTRATION_DEFAULT_BOOT_FROM) == "KVM/QEMU":
        pool = feide_registration_pool()
        if pool:
            return "The ISO %s belongs to the libvirt storage pool '%s'. Once the host is up, remove the ISO and refresh the pool. %s" % (feide_registration_iso(values), pool, why)
        return "When the host is up, remove the ISO and refresh the pool. Replace <pool> with the pool of %s. %s" % (FEIDE_REGISTRATION_ISO_DIR, why)
    return "When the host is up, remove the ISO. %s" % why


def feide_registration_cleanup_commands(values: Dict[str, str]) -> List[str]:
    """Takes the form values; returns the commands that remove the ISO
    once the host is built, one per line. With libvirt the pool that
    holds the ISO is refreshed after it, by name when this machine has
    it and as <pool> otherwise; virt-install has emptied the
    CD drive of the host by then, so nothing is ejected."""
    commands = ["sudo /usr/bin/rm %s" % shlex.quote(feide_registration_iso(values))]
    if values.get("boot_from", FEIDE_REGISTRATION_DEFAULT_BOOT_FROM) == "KVM/QEMU":
        pool = feide_registration_pool()
        commands.append("sudo virsh pool-refresh %s" % (shlex.quote(pool) if pool else "<pool>"))
    return commands


def feide_registration_base_dn(domain: str) -> str:
    return ",".join("dc=" + label for label in domain.split("."))


def feide_registration_summary(fields: List[Field]) -> str:
    """Takes the fields; returns one line per field with its label and
    value. A secret value is never in it, and neither is a field of
    feide_registration_unused."""
    unused = feide_registration_unused(fields)
    fields = [field for field in fields if field.key not in unused]
    width = max(len(field.label) for field in fields) + 1
    lines = []
    for field in fields:
        value = field.value.strip()
        if field.kind == "secret" and value:
            value = "(hidden)"
        lines.append("  %s %s" % ((field.label + ":").ljust(width), value))
    return "\n".join(lines)


def feide_registration_opening(fields: List[Field], style: Optional[Style] = None) -> str:
    """Takes the fields and a Style; returns the opening of the output:
    the greeting, the values and the heading of the next steps."""
    style = style or Style()
    lines = [
        "Dear user: Congrats on configuring \"feide-in-a-box\" for the first time. Here are your values:",
        "",
        feide_registration_summary(fields),
        "",
        "If you think something is amiss, you can re-run the same script.",
        "",
        style.heading("HERE IS WHAT TO DO NEXT:"),
    ]
    return "\n".join(lines)


def feide_registration_send_step(style: Optional[Style] = None) -> str:
    """Takes a Style; returns step 1, sending the email, which a front end
    shows with the email."""
    style = style or Style()
    return "%s Send this registration email:" % style.number("1.")


def feide_registration_saved_step(path: str) -> str:
    """Takes the path of the .eml file; returns the lines a front end
    shows after the email."""
    lines = [
        "I have saved the above message as an eml file, ready to be emailed, at this path:",
        "",
        "    %s" % path,
        "",
        "Before you send it, fill in the line \"Contact national ID\" with the national identity number of the contact person. Sikt requires it.",
    ]
    return "\n".join(lines)


def feide_registration_boot_step(style: Optional[Style] = None) -> str:
    """Takes a Style; returns the last lines of the output, which a front
    end shows after the boot commands."""
    style = style or Style()
    return "Boot the iso to install %s. Since this is your first time using the software, you will have to remain at the console to enter the join password. Once you are more familiar, you will be able to automate this part." % style.emphasis("feide-in-a-box")


def feide_registration_instructions(values: Dict[str, str], style: Optional[Style] = None) -> str:
    """Takes the form values and a Style; returns what the operator does
    after sending the email, from step 2 on. The build_iso.py and
    virt-install commands are not in it: a front end shows the build
    command right under the last step."""
    style = style or Style()
    public = values["ldap_hostname"]
    addresses = feide_registration_discover_sikt_addresses()
    ipv4 = [address for address in addresses if ":" not in address]
    ipv6 = [address for address in addresses if ":" in address]
    # The commands that put a certificate in place by hand: the first two
    # are what the certbot deploy hook of the kickstart runs, so both
    # paths leave the files in the same place.
    manual = [
        "       sudo install -o root -g root -m 0644 <certificate> /etc/pki/tls/certs/feide.crt",
        "       sudo install -o ldap -g ldap -m 0400 <key> /etc/pki/tls/private/feide.key",
        "   Only when orchestrator.sh could not fetch the certificate of your AD certificate authority:",
        "       sudo install -o root -g root -m 0644 <AD CA certificate> /etc/pki/tls/certs/ad-ca.crt",
        "   Then restart the container:",
    ]
    if feide_registration_is_container(values):
        certificates = [
            "%s Apply your certificates manually on the host. Replace the names in < > with your files:" % style.number("4."),
        ] + manual + [
            "       sudo docker compose restart",
        ]
    elif values.get("acme_eab_hmac"):
        certificates = [
            "%s We have tried to automate the certificates with the HMAC you provided." % style.number("4."),
            "   If this does not work, you will have to",
            "       ssh %s@%s" % (FEIDE_REGISTRATION_SSH_ACCOUNT, values["hostname"]),
            "   and apply your certificates manually.",
        ]
    else:
        certificates = [
            "%s You provided no HMAC, so the certificates are not automated. You will have to" % style.number("4."),
            "       ssh %s@%s" % (FEIDE_REGISTRATION_SSH_ACCOUNT, values["hostname"]),
            "   and apply your certificates manually. Replace the names in < > with your files:",
        ] + manual + [
            "       sudo systemctl restart feide-start.service",
        ]
    lines = [
        "%s Create the account %s in your Active Directory." % (style.number("2."), style.account(values["sikt_account"])),
        "   WARNING: Do not email the password for the %s account. When Sikt replies, agree with them on a secure way to share it." % style.account(values["sikt_account"]),
        "   Tip: Give the domain controllers certificates with keys of 2048 bits or more. AlmaLinux 9 refuses weaker keys by default. If the key is weak, the connection will fail with \"EE certificate key too weak\" and you will have to run the installation again.",
        "",
        "%s DNS and the firewall:" % style.number("3."),
        "   - In your public-facing DNS, create an A record for %s with your chosen IPv4 address." % public,
        "     Example:",
        "       %s.  3600  IN  A  %s" % (public, values["ip"].split("/", 1)[0].strip()),
        "   - let the Sikt addresses reach port 636 on your %s host:" % values["hostname"],
        "       IPv4:",
    ]
    lines += ["         " + address for address in ipv4]
    lines += ["       IPv6:"]
    lines += ["         " + address for address in ipv6]
    if feide_registration_is_container(values):
        last = [
            "%s Join the host to Active Directory. You will be asked for the password of %s:" % (style.number("5."), style.account(values["join_user"])),
            "    " + feide_registration_join_command(values),
            "",
            "%s Here is the command you can use to write /etc/feide/env on the host:" % style.number("6."),
        ]
    else:
        last = ["%s Here is the command you can use to build the iso:" % style.number("5.")]
    lines += [""] + certificates + [""] + last
    return "\n".join(lines)


def feide_registration_email(values: Dict[str, str]) -> email.message.EmailMessage:
    """Takes the form values; returns the registration email to Sikt, with
    what Sikt asks of a host organisation (ticket #551520): the LDAPS
    server, the search base, the bind DN of the system user, the
    organisation and a contact. The password of the system user and the
    certificate values (ACME, EAB) are never in it. The line for the
    national identity number of the contact person is left empty: the
    form never asks for that number, the operator types it into the email."""
    base_dn = feide_registration_base_dn(values["domain"])
    message = email.message.EmailMessage()
    message["To"] = FEIDE_REGISTRATION_SIKT_TO
    message["From"] = feide_registration_mail_list(values["org_mail"])[0]
    message["Subject"] = FEIDE_REGISTRATION_SUBJECT
    message["Date"] = email.utils.formatdate(localtime=True)
    body = "\n".join([
        "Greetings,",
        "",
        "%s would like to register as a FEIDE host organisation." % values["name"],
        "",
        "Here are the details you will need:",
        "",
        "Organisation name:       %s" % values["name"],
        "Organisation number:     %s" % values["orgnr"],
        "LDAPS server:            %s, port 636" % values["ldap_hostname"],
        "Search base:             %s" % base_dn,
        "Bind DN:                 uid=%s,ou=people,%s" % (values["sikt_account"], base_dn),
        "Password:                sent to you separately",
        "Point of contact:        %s" % ", ".join(feide_registration_mail_list(values["org_mail"])),
        "Contact person:          %s" % values["contact_person"],
        "Contact email:           %s" % values["contact_email"],
        "Contact national ID:     ",
        "",
        "Let us know what else you need.",
        "",
        "Mhv,",
        values["name"],
        "",
    ])
    message.set_content(body)
    return message
