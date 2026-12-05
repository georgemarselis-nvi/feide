# anaconda/org_nvi_ad_join/service/installation.py
# The task that joins the installed machine to Active Directory at the
# end of the installation, so it has a machine keytab at /etc/krb5.keytab.
#
# adcli runs inside the installed system and reads the password on its
# standard input, so the password is never on a command line, in a file
# or in a log. No sssd configuration is written: the machine joins only
# for the keytab, and without sssd no Active Directory user can log in.
#
# The computer account is named after the host name of the installed
# system (/etc/hostname, from the kickstart network line), passed to adcli
# as --host-fqdn. Without it adcli takes the name from the host name of
# the installer or from reverse DNS, which can be another machine's.
#
# With --add-rc4 the installed system gets the RC4 crypto policy for the
# join only and its own policy back afterwards, whether the join worked or
# not: only the login of the join user needs RC4, and adcli gives the new
# computer account its own password and AES keys.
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

import logging
import os
import shutil
import subprocess

from pyanaconda.core.util import startProgram
from pyanaconda.modules.common.errors.installation import InstallationError
from pyanaconda.modules.common.task import Task

from org_nvi_ad_join.check import ad_join_reason
from org_nvi_ad_join.constants import AD_JOIN_KEYTAB, AD_JOIN_RC4_POLICY, AD_JOIN_UPDATE_CRYPTO_POLICIES

log = logging.getLogger(__name__)


def ad_join_text(value):
    """Takes the output of a program as startProgram returned it, bytes or
    text depending on the anaconda version; returns it as text."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value or ""


class AdJoinInstallationTask(Task):
    """Runs adcli join in the installed system with the typed password."""

    def __init__(self, sysroot, domain, user, password, add_rc4=False):
        super().__init__()
        self._sysroot = sysroot
        self._domain = domain
        self._user = user
        self._password = password
        self._add_rc4 = add_rc4

    @property
    def name(self):
        return "Join Active Directory"

    def _crypto_policy(self, *args):
        """Runs update-crypto-policies in the installed system with the
        arguments; returns its exit code and its output without the
        trailing line break."""
        proc = startProgram([AD_JOIN_UPDATE_CRYPTO_POLICIES, *args], root=self._sysroot, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output, _ = proc.communicate()
        return proc.returncode, ad_join_text(output).strip()

    def _host_fqdn(self):
        """Returns the full host name of the installed system from its
        /etc/hostname; raises InstallationError when there is none or it
        has no domain part."""
        path = os.path.join(self._sysroot, "etc/hostname")
        try:
            with open(path, encoding="utf-8") as hostname_file:
                fqdn = hostname_file.read().strip()
        except OSError as error:
            raise InstallationError("Active Directory join needs the host name of the installed system, but %s cannot be read: %s" % (path, error)) from error
        if "." not in fqdn:
            raise InstallationError("Active Directory join needs a full host name, such as feide.example.no, in %s; found '%s' (set --hostname on the kickstart network line)" % (path, fqdn))
        return fqdn

    def run(self):
        """Joins the domain; raises InstallationError when the join fails,
        which stops the installation: a machine without a keytab is no use."""
        if not self._domain or not self._user or not self._password:
            raise InstallationError("Active Directory join skipped: domain, user or password missing")
        fqdn = self._host_fqdn()
        # adcli finds the domain controllers through DNS. The installed
        # system may not have a resolv.conf yet, so the one of the
        # installer is copied in for the join and removed afterwards.
        resolv = os.path.join(self._sysroot, "etc/resolv.conf")
        copied = False
        policy = ""
        if self._add_rc4:
            if not os.path.exists(os.path.join(self._sysroot, AD_JOIN_UPDATE_CRYPTO_POLICIES.lstrip("/"))):
                raise InstallationError("Active Directory join needs RC4 (--add-rc4) but the installed system has no %s (package crypto-policies-scripts)" % AD_JOIN_UPDATE_CRYPTO_POLICIES)
            code, policy = self._crypto_policy("--show")
            if code != 0 or not policy:
                raise InstallationError("cannot read the crypto policy of the installed system: %s" % policy)
            code, policy_output = self._crypto_policy("--set", AD_JOIN_RC4_POLICY)
            if code != 0:
                raise InstallationError("cannot set the crypto policy %s for the join: %s" % (AD_JOIN_RC4_POLICY, policy_output))
            log.info("Crypto policy %s set for the join, was %s", AD_JOIN_RC4_POLICY, policy)
        if not os.path.exists(resolv) and os.path.exists("/etc/resolv.conf"):
            shutil.copy2("/etc/resolv.conf", resolv)
            copied = True
        try:
            log.info("Joining %s as %s for host %s", self._domain, self._user, fqdn)
            proc = startProgram(["adcli", "join", "--domain=" + self._domain, "--login-user=" + self._user, "--stdin-password", "--host-fqdn=" + fqdn, "--host-keytab=" + AD_JOIN_KEYTAB, "--verbose"], root=self._sysroot, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            secret = self._password + "\n"
            output, _ = proc.communicate(secret if proc.text_mode else secret.encode("utf-8"))
            secret = ""
        finally:
            self._password = ""
            if copied:
                os.unlink(resolv)
            if policy:
                code, policy_output = self._crypto_policy("--set", policy)
                if code != 0:
                    raise InstallationError("cannot set the crypto policy of the installed system back to %s: %s" % (policy, policy_output))
                log.info("Crypto policy set back to %s", policy)
        text = ad_join_text(output)
        for line in text.splitlines():
            log.info("adcli: %s", line)
        if proc.returncode != 0:
            raise InstallationError("Active Directory join of %s as %s failed: %s; the machine has no keytab" % (fqdn, self._user, ad_join_reason(text, proc.returncode)))
        log.info("Joined %s to %s; keytab at %s", fqdn, self._domain, AD_JOIN_KEYTAB)
