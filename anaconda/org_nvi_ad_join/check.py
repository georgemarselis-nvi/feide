# anaconda/org_nvi_ad_join/check.py
# Tests the join password in the installer, before the installation
# starts, so a wrong password can be typed again. adcli comes from the
# updates image (anaconda/Makefile puts it in /usr/sbin).
#
# The test changes nothing in Active Directory: adcli info finds a domain
# controller without logging in, then adcli show-computer logs in as the
# join user and reads the computer object of that domain controller.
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
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

import subprocess

AD_JOIN_ADCLI = "/usr/sbin/adcli"
AD_JOIN_TIMEOUT = 60


def ad_join_check(domain, user, password):
    """Takes the domain, the join user and the password; returns (True, "")
    when Active Directory accepts the login, or (False, reason)."""
    try:
        info = subprocess.run([AD_JOIN_ADCLI, "info", domain], capture_output=True, text=True, timeout=AD_JOIN_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, "adcli info %s failed: %s" % (domain, error)
    controller = ""
    for line in info.stdout.splitlines():
        name, _, value = line.partition("=")
        if name.strip() == "domain-controller":
            controller = value.strip()
    if info.returncode != 0 or not controller:
        return False, "no domain controller found for %s" % domain
    computer = controller.split(".")[0]
    try:
        show = subprocess.run([AD_JOIN_ADCLI, "show-computer", "--domain=" + domain, "--domain-controller=" + controller, "--login-user=" + user, "--stdin-password", computer], input=password + "\n", capture_output=True, text=True, timeout=AD_JOIN_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, "adcli show-computer failed: %s" % error
    if show.returncode == 0:
        return True, ""
    lines = [line for line in (show.stderr + show.stdout).splitlines() if line.strip()]
    return False, lines[-1] if lines else "adcli exit code %d" % show.returncode
