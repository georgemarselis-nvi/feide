# anaconda/org_nvi_ad_join/service/installation.py
# The task that joins the installed machine to Active Directory at the
# end of the installation, so it has a machine keytab at /etc/krb5.keytab.
#
# adcli runs inside the installed system and reads the password on its
# standard input, so the password is never on a command line, in a file
# or in a log. No sssd configuration is written: the machine joins only
# for the keytab, and without sssd no Active Directory user can log in.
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

import logging
import os
import shutil
import subprocess

from pyanaconda.core.util import startProgram
from pyanaconda.modules.common.errors.installation import InstallationError
from pyanaconda.modules.common.task import Task

from org_nvi_ad_join.constants import AD_JOIN_KEYTAB

log = logging.getLogger(__name__)


class AdJoinInstallationTask(Task):
    """Runs adcli join in the installed system with the typed password."""

    def __init__(self, sysroot, domain, user, password):
        super().__init__()
        self._sysroot = sysroot
        self._domain = domain
        self._user = user
        self._password = password

    @property
    def name(self):
        return "Join Active Directory"

    def run(self):
        """Joins the domain; raises InstallationError when the join fails,
        which stops the installation: a machine without a keytab is no use."""
        if not self._domain or not self._user or not self._password:
            raise InstallationError("Active Directory join skipped: domain, user or password missing")
        # adcli finds the domain controllers through DNS. The installed
        # system may not have a resolv.conf yet, so the one of the
        # installer is copied in for the join and removed afterwards.
        resolv = os.path.join(self._sysroot, "etc/resolv.conf")
        copied = False
        if not os.path.exists(resolv) and os.path.exists("/etc/resolv.conf"):
            shutil.copy2("/etc/resolv.conf", resolv)
            copied = True
        try:
            proc = startProgram(["adcli", "join", "--domain=" + self._domain, "--login-user=" + self._user, "--stdin-password", "--host-keytab=" + AD_JOIN_KEYTAB, "--verbose"], root=self._sysroot, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            output, _ = proc.communicate((self._password + "\n").encode("utf-8"))
        finally:
            self._password = ""
            if copied:
                os.unlink(resolv)
        for line in output.decode("utf-8", "replace").splitlines():
            log.info("adcli: %s", line)
        if proc.returncode != 0:
            raise InstallationError("Active Directory join of %s as %s failed (adcli exit code %d); the machine has no keytab" % (self._domain, self._user, proc.returncode))
        log.info("Joined %s; keytab at %s", self._domain, AD_JOIN_KEYTAB)
