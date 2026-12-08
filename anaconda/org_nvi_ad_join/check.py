# anaconda/org_nvi_ad_join/check.py
# Tests the join password in the installer, before the installation
# starts, so a wrong password can be typed again. A password typed in the
# spoke and a password that came with the ISO (build_iso.sh
# --join-password) go through the same test. adcli is laid out in the
# installer by anaconda/build_iso.sh.
#
# The test changes nothing in Active Directory: adcli info finds a domain
# controller without logging in, then adcli show-computer logs in as the
# join user and reads the computer object of that domain controller.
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
# along with this program. If not, see <https://www.gnu.org/licenses/>.

import subprocess

AD_JOIN_ADCLI = "/usr/sbin/adcli"
AD_JOIN_TIMEOUT = 60
# For the check of a password that came with the ISO. The spoke waits for
# that check over D-Bus, and a D-Bus call gives up after 25 seconds; the
# check runs adcli twice, so 10 seconds each keeps it inside that.
AD_JOIN_KICKSTART_TIMEOUT = 10


# adcli prints this when Active Directory refuses the user or the password
# (KRB5KDC_ERR_PREAUTH_FAILED or KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN in
# library/adconn.c). Any other failure is the network, DNS or the domain
# controller, not the password.
AD_JOIN_REFUSED = "Couldn't authenticate as: "


def ad_join_reason(output, returncode):
    """Takes the output of adcli and its exit code; returns the line that
    says what went wrong. adcli ends its errors with a help link
    ("Please check ... to get help for common issues."), so the last line
    is not the error: its error line starts with "adcli: ", and its
    verbose failure lines start with "!"."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("adcli: "):
            return line[len("adcli: "):]
    for line in reversed(lines):
        if line.startswith("!"):
            return line[1:].strip()
    return "adcli exit code %d" % returncode


def ad_join_check(domain, user, password, timeout=AD_JOIN_TIMEOUT):
    """Takes the domain, the join user, the password and the seconds each
    adcli command may take; returns (accepted, reason, refused):
    (True, "", False) when Active Directory accepts the login,
    (False, reason, True) when it refuses the user or the password, and
    (False, reason, False) when the login could not be tried at all."""
    try:
        info = subprocess.run([AD_JOIN_ADCLI, "info", domain], capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, "adcli info %s failed: %s" % (domain, error), False
    controller = ""
    for line in info.stdout.splitlines():
        name, _, value = line.partition("=")
        if name.strip() == "domain-controller":
            controller = value.strip()
    if info.returncode != 0 or not controller:
        return False, "no domain controller found for %s (check DNS and the network)" % domain, False
    computer = controller.split(".")[0]
    try:
        show = subprocess.run([AD_JOIN_ADCLI, "show-computer", "--domain=" + domain, "--domain-controller=" + controller, "--login-user=" + user, "--stdin-password", computer], input=password + "\n", capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, "adcli show-computer failed: %s" % error, False
    if show.returncode == 0:
        return True, "", False
    output = show.stderr + show.stdout
    return False, ad_join_reason(output, show.returncode), AD_JOIN_REFUSED in output
