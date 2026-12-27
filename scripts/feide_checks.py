# scripts/feide_checks.py
#
# The checks of FEIDE-in-a-box values, in one place: host names, IPv4
# addresses, netmasks, organisation numbers, mail addresses, regular
# expressions, SSH public keys and so on. The registration form
# (feide_registration.py) imports them, and so does every other Python
# front end, so one value has one rule and one message.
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
#   - a check takes one value and returns None when the value is good, or
#     one sentence that says what to insert
#   - nothing is printed and no file is written; a check of an SSH key
#     file reads that file and nothing else
#   - the code runs on the Python of the system (3.9 on AlmaLinux 9)
#
# The shell scripts (prefill_env.sh, orchestrator.sh, entrypoint.sh) and
# feide_people.py and feide_scanner.py still hold their own copies of some
# of these rules.
#
# Use:
#   import feide_checks
#   error = feide_checks.feide_checks_hostname( "feide.example.no" )
#   ... error is None, or the sentence to show ...

import ipaddress
import os
import re
from typing import List, Optional, Tuple

FEIDE_CHECKS_MINIMUM_MINOR       = 8
FEIDE_CHECKS_DEFAULT_AFFILIATION = "member employee"
FEIDE_CHECKS_DEFAULT_REPO        = "https://github.com/georgemarselis-nvi/feide"
FEIDE_CHECKS_DEFAULT_BRANCH      = "main"
FEIDE_CHECKS_BOOT_FROM           = ("host", "KVM/QEMU", "VMware", "VirtualBox", "container")
FEIDE_CHECKS_KEY_TYPES           = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
FEIDE_CHECKS_EXAMPLE_PUBLIC      = "203.0.113.10"
FEIDE_CHECKS_EXAMPLE_PREFIX      = FEIDE_CHECKS_EXAMPLE_PUBLIC + "/24"
FEIDE_CHECKS_HOSTNAME            = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"


########################################################################
# feide_checks_key_type
########################################################################

def feide_checks_key_type( line: str ) -> Optional[str]:
    """
    Takes one line; returns its key type when it is an OpenSSH public
    key. Returns None otherwise.
    """
    parts = line.split( )
    if len( parts ) >= 2 and parts[0] in FEIDE_CHECKS_KEY_TYPES and re.fullmatch( r"[A-Za-z0-9+/]+={0,3}", parts[1] ):
        return parts[0]
    return None


########################################################################
# feide_checks_read_key
########################################################################

def feide_checks_read_key( path: str ) -> str:
    """
    Takes a path; returns the first line of the file. Returns an empty string
    when it cannot be read or is larger than a public key file can be.
    """
    try:
        path = os.path.expanduser( path )
        if not os.path.isfile( path ) or os.path.getsize( path ) > 16384:
            return ""
        with open( path, encoding = "utf-8", errors = "replace" ) as key:
            return key.readline( ).strip( )
    except OSError:
        return ""


########################################################################
# feide_checks_key_found
########################################################################

def feide_checks_key_found( value: str ) -> bool:
    """
    Takes the value of the SSH key field; returns True when it is a key
    file that holds an OpenSSH public key.
    """
    return feide_checks_key_type( feide_checks_read_key( value ) ) is not None


########################################################################
# feide_checks_name
########################################################################

def feide_checks_name( value: str ) -> Optional[str]:
    if len( value ) < 2 or not any( character.isalpha( ) for character in value ) or not value.isprintable( ):
        return "Insert the legal name of your organisation"
    return None


########################################################################
# feide_checks_hostname
########################################################################

def feide_checks_hostname( value: str ) -> Optional[str]:
    if not re.fullmatch( FEIDE_CHECKS_HOSTNAME, value ):
        return "Insert a full host name, e.g. feide.example.no"
    return None


########################################################################
# feide_checks_ipv4
########################################################################

def feide_checks_ipv4( value: str ) -> Optional[str]:
    try:
        ipaddress.IPv4Address( value )
    except ValueError:
        return "Insert a valid IPv4 address"
    return None


########################################################################
# feide_checks_ipv4_or_cidr
########################################################################

def feide_checks_ipv4_or_cidr( value: str ) -> Optional[str]:
    try:
        ipaddress.IPv4Interface( value )
    except ValueError:
        return "Currently, the host must use IPv4. You can use a prefix, such as %s" % FEIDE_CHECKS_EXAMPLE_PREFIX
    return None


########################################################################
# feide_checks_netmask
########################################################################

def feide_checks_netmask( value: str ) -> Optional[str]:
    try:
        ipaddress.IPv4Network( "0.0.0.0/" + value )
    except ValueError:
        return "Insert a valid netmask"
    return None


########################################################################
# feide_checks_ipv4_list
########################################################################

def feide_checks_ipv4_list( value: str ) -> Optional[str]:
    for part in value.split( "," ):
        if feide_checks_ipv4( part.strip( ) ) is not None:
            return "Insert valid IPv4 addresses. Comma-separated list."
    return None


########################################################################
# feide_checks_hosts
########################################################################

def feide_checks_hosts( value: str ) -> Optional[str]:
    for part in value.split( "," ):
        part = part.strip( )
        if part and not re.fullmatch( r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*", part ):
            return "Insert the NTP host names or their IPv4 addresses. Comma-separated list."
    return None


########################################################################
# feide_checks_smtp_host
########################################################################

def feide_checks_smtp_host( value: str ) -> Optional[str]:
    """
    Takes the SMTP host; accepts a host name or an IPv4 address, alone
    or followed by :port with a port from 1 to 65535. The same rule is in
    build_iso.py, prefill_env.sh and feide_scanner.py.
    """
    match = re.fullmatch( r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:([0-9]{1,5}))?", value )
    if match is None or ( match.group( 5 ) and not 1 <= int( match.group( 5 ) ) <= 65535 ):
        return "Insert host or host:port, e.g. smtp.example.no or smtp.example.no:587"
    return None


########################################################################
# feide_checks_orgnr
########################################################################

def feide_checks_orgnr( value: str ) -> Optional[str]:
    if not re.fullmatch( r"[0-9]{9}", value ):
        return "An organisation number has nine digits"
    return None


########################################################################
# feide_checks_mail
########################################################################

def feide_checks_mail( value: str ) -> Optional[str]:
    for part in value.split( "," ):
        if not re.fullmatch( r"[^@\s,]+@[a-z0-9.-]+\.[a-z]{2,}", part.strip( ) ):
            return "Insert a valid email address. For more than one, use a comma-separated list."
    return None


########################################################################
# feide_checks_person
########################################################################

def feide_checks_person( value: str ) -> Optional[str]:
    if len( value ) < 2 or not any( character.isalpha( ) for character in value ) or not value.isprintable( ):
        return "Insert the full name of the contact person"
    return None


########################################################################
# feide_checks_single_mail
########################################################################

def feide_checks_single_mail( value: str ) -> Optional[str]:
    if "," in value:
        return "Insert one email address, not a list"
    if not re.fullmatch( r"[^@\s,]+@[a-z0-9.-]+\.[a-z]{2,}", value.strip( ) ):
        return "Insert a valid email address"
    return None


########################################################################
# feide_checks_split_patterns
########################################################################

def feide_checks_split_patterns( value: str ) -> List[str]:
    """
    Takes a comma separated list of regular expressions; returns the
    entries with the spaces around them removed. A comma splits only
    outside [...], {...} and (...) and when no backslash stands before it,
    so vi[0-9]{2,4} stays one entry. The same rule is in feide_people.py and in
    feide_scanner.py.
    """
    entries: List[str] = []
    current            = ""
    depth              = 0
    in_class           = False
    position           = 0
    while position < len( value ):
        character = value[position]
        if character == "\\":
            current  += value[position:position + 2]
            position += 2
            continue
        if in_class:
            if character == "]":
                in_class = False
        elif character == "[":
            in_class  = True
            current  += character
            position += 1
            # A ] right after [ or [^ is a literal one.
            if value[position:position + 1] == "^":
                current  += "^"
                position += 1
            if value[position:position + 1] == "]":
                current  += "]"
                position += 1
            continue
        elif character in "({":
            depth += 1
        elif character in ")}":
            depth = max( 0, depth - 1 )
        elif character == "," and depth == 0:
            entries.append( current.strip( ) )
            current   = ""
            position += 1
            continue
        current  += character
        position += 1
    entries.append( current.strip( ) )
    return entries


########################################################################
# feide_checks_brace_fault
########################################################################

def feide_checks_brace_fault( value: str ) -> Optional[Tuple[str, int]]:
    """
    Takes a regular expression; returns None when every brace in it is a
    whole repeat count, a brace written as \\{ or a brace inside [...].
    Otherwise returns the first fault and its position, counted from 1:
    ( "open", position ) for a { that is not a whole repeat count and
    ( "close", position ) for a } with no opening {.
    Python compiles an unclosed { as a literal brace, so "vi[0-9]{" and
    "vi[0-9]{4" pass re.compile and then match no account.
    """
    position = 0
    in_class = False
    while position < len( value ):
        character = value[position]
        if character == "\\":
            # \N{NAME} carries braces of its own.
            named     = re.match( r"\\N\{[^}]*\}", value[position:] )
            position += len( named.group( 0 ) ) if named else 2
            continue
        if in_class:
            if character == "]":
                in_class = False
            position += 1
            continue
        if character == "[":
            in_class  = True
            position += 1
            # A ] right after [ or [^ is a literal one.
            if value[position:position + 1] == "^":
                position += 1
            if value[position:position + 1] == "]":
                position += 1
            continue
        if character == "{":
            count = re.match( r"\{(\d+(,\d*)?|,\d+)\}", value[position:] )
            if count is None:
                return ( "open", position + 1 )
            position += len( count.group( 0 ) )
            continue
        if character == "}":
            return ( "close", position + 1 )
        position += 1
    return None


########################################################################
# feide_checks_regex_braces
########################################################################

def feide_checks_regex_braces( value: str ) -> Optional[str]:
    """
    Takes a regular expression that compiles; returns a sentence when
    it holds a brace that is not a whole repeat count, None otherwise.
    A brace written as \\{ or inside [...] is a literal one and is allowed.
    """
    fault = feide_checks_brace_fault( value )
    if fault is None:
        return None
    if fault[0] == "open":
        return "Unfinished { at position %d. Write {4}, {2,}, {2,4} or {,4}. Write \\{ for a literal brace" % fault[1]
    return "The } at position %d has no opening {. Write \\} for a literal brace" % fault[1]


########################################################################
# feide_checks_regex
########################################################################

def feide_checks_regex( value: str ) -> Optional[str]:
    for pattern in feide_checks_split_patterns( value ):
        if not pattern:
            return "There is an empty entry between the commas"
        try:
            re.compile( pattern )
        except re.error as error:
            return "This is not a valid regular expression: '%s': %s" % ( pattern, error )
        braces = feide_checks_regex_braces( pattern )
        if braces is not None:
            return "'%s': %s" % ( pattern, braces )
    return None


########################################################################
# feide_checks_affiliation
########################################################################

def feide_checks_affiliation( value: str ) -> Optional[str]:
    if not re.fullmatch( r"[a-z][a-z-]*( +[a-z][a-z-]*)*", value.strip( ) ):
        return "This is not a list of affiliations in lower case with spaces between them, e.g. %s" % FEIDE_CHECKS_DEFAULT_AFFILIATION
    return None


########################################################################
# feide_checks_repo
########################################################################

def feide_checks_repo( value: str ) -> Optional[str]:
    # The same rule is in build_iso.py.
    if not re.fullmatch( r"https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9._~/-]+", value.strip( ) ):
        return "This is not an https URL with no spaces or quotes, e.g. %s" % FEIDE_CHECKS_DEFAULT_REPO
    return None


########################################################################
# feide_checks_branch
########################################################################

def feide_checks_branch( value: str ) -> Optional[str]:
    # The same rule is in build_iso.py.
    if not re.fullmatch( r"[A-Za-z0-9][A-Za-z0-9._/-]*", value ):
        return "A branch name holds only letters, digits, dot, dash, underscore and slash"
    return None


########################################################################
# feide_checks_sshkey
########################################################################

def feide_checks_sshkey( value: str ) -> Optional[str]:
    if feide_checks_key_type( value ) is not None:
        return None
    if not os.path.isfile( os.path.expanduser( value ) ):
        return "This is neither a file nor an OpenSSH public key"
    if not feide_checks_key_found( value ):
        return "This file holds no OpenSSH public key"
    return None


########################################################################
# feide_checks_release
########################################################################

def feide_checks_release( value: str ) -> Optional[str]:
    if not re.fullmatch( r"9\.[0-9]+", value ) or int( value.split( "." )[1] ) < FEIDE_CHECKS_MINIMUM_MINOR:
        return "Currently we are supporting AlmaLinux 9.%d, minimum." % FEIDE_CHECKS_MINIMUM_MINOR
    return None


########################################################################
# feide_checks_acme_url
########################################################################

def feide_checks_acme_url( value: str ) -> Optional[str]:
    if not re.fullmatch( r"https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?", value ):
        return "Insert an https address such as https://acme.example.com/directory"
    return None


########################################################################
# feide_checks_eab
########################################################################

def feide_checks_eab( value: str ) -> Optional[str]:
    if not re.fullmatch( r"[A-Za-z0-9+/_=.-]+", value ):
        return "Insert the value your certificate authority gave you. It holds only letters, digits and + / _ = . -"
    return None


########################################################################
# feide_checks_account
########################################################################

def feide_checks_account( value: str ) -> Optional[str]:
    if not re.fullmatch( r"[A-Za-z0-9._-]+", value ):
        return "An account name holds only letters, digits, dot, underscore and hyphen"
    return None


########################################################################
# feide_checks_on_off
########################################################################

def feide_checks_on_off( value: str ) -> Optional[str]:
    if value not in ("on", "off"):
        return "Insert on or off"
    return None


########################################################################
# feide_checks_prefix
########################################################################

def feide_checks_prefix( value: str ) -> Optional[str]:
    """
    Takes the prefix length of an IPv4 address, the 23 of 192.0.2.10/23.
    """
    if not re.fullmatch( r"[0-9]{1,2}", value ) or not 1 <= int( value ) <= 32:
        return "Insert a prefix from 1 to 32"
    return None


########################################################################
# feide_checks_netmask_from_prefix
########################################################################

def feide_checks_netmask_from_prefix( prefix: int ) -> str:
    """
    Takes a prefix length from 1 to 32; returns its netmask, such as
    255.255.254.0 for 23.
    """
    bits = ( 0xFFFFFFFF << ( 32 - prefix ) ) & 0xFFFFFFFF
    return "%d.%d.%d.%d" % ( bits >> 24 & 255, bits >> 16 & 255, bits >> 8 & 255, bits & 255 )


########################################################################
# feide_checks_seconds
########################################################################

def feide_checks_seconds( value: str ) -> Optional[str]:
    if not re.fullmatch( r"[0-9]+", value ):
        return "Insert a number of seconds, 0 or more"
    return None


########################################################################
# feide_checks_connection_limit
########################################################################

def feide_checks_connection_limit( value: str ) -> Optional[str]:
    if not re.fullmatch( r"[1-9][0-9]*", value ):
        return "Insert a number of connections, 1 or more"
    return None


########################################################################
# feide_checks_contact
########################################################################

def feide_checks_contact( value: str ) -> Optional[str]:
    """
    Takes a contact; accepts a full name followed by one address in angle
    brackets.
    """
    if not re.fullmatch( r"[^<>@ \t\n\v\f\r][^<>@]* <[^<>@ \t\n\v\f\r]+@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+>", value ):
        return "Insert the contact as \"Full Name <address@org>\""
    return None


########################################################################
# feide_checks_ignore_blank
########################################################################

def feide_checks_ignore_blank( line: str ) -> bool:
    """
    Takes one line of an ignore file; returns True for an empty line and
    for a comment, which hold no rule.
    """
    return re.fullmatch( r"[ \t\n\v\f\r]*(#.*)?", line, re.DOTALL ) is not None


########################################################################
# feide_checks_ignore_rule
########################################################################

def feide_checks_ignore_rule( line: str ) -> Optional[str]:
    """
    Takes one line of an ignore file that is not blank; accepts
    attribute:pattern. The proxy reads the same lines in feide_people.py.
    """
    if not re.match( r"[ \t\n\v\f\r]*[A-Za-z][A-Za-z0-9-]*[ \t\n\v\f\r]*:[ \t\n\v\f\r]*[^ \t\n\v\f\r]", line ):
        return "This line is not attribute:pattern"
    return None


########################################################################
# feide_checks_yes_no
########################################################################

def feide_checks_yes_no( value: str ) -> Optional[str]:
    if value not in ("yes", "no"):
        return "Insert yes or no"
    return None


########################################################################
# feide_checks_boot_from
########################################################################

def feide_checks_boot_from( value: str ) -> Optional[str]:
    if value not in FEIDE_CHECKS_BOOT_FROM:
        return "Insert one of: %s" % ", ".join( FEIDE_CHECKS_BOOT_FROM )
    return None
