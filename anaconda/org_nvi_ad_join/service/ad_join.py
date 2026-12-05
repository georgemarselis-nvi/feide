# anaconda/org_nvi_ad_join/service/ad_join.py
# The D-Bus service of the addon: holds the domain, the join user and the
# password the spoke sends, and hands them to the join task at the end of
# the installation.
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

from pyanaconda.core.configuration.anaconda import conf
from pyanaconda.core.dbus import DBus
from pyanaconda.core.signal import Signal
from pyanaconda.modules.common.base import KickstartService
from pyanaconda.modules.common.containers import TaskContainer

from org_nvi_ad_join.constants import AD_JOIN
from org_nvi_ad_join.service.ad_join_interface import AdJoinInterface
from org_nvi_ad_join.service.installation import AdJoinInstallationTask
from org_nvi_ad_join.service.kickstart import AdJoinKickstartSpecification

log = logging.getLogger(__name__)


class AdJoin(KickstartService):
    """Holds the join settings; all three live only in memory."""

    def __init__(self):
        super().__init__()
        self._seen = False
        self._domain = ""
        self._user = ""
        self._password = ""
        self._add_rc4 = False
        self.domain_changed = Signal()
        self.user_changed = Signal()
        self.password_set_changed = Signal()

    def publish(self):
        """Puts the service on the bus."""
        TaskContainer.set_namespace(AD_JOIN.namespace)
        DBus.publish_object(AD_JOIN.object_path, AdJoinInterface(self))
        DBus.register_service(AD_JOIN.service_name)

    @property
    def kickstart_specification(self):
        return AdJoinKickstartSpecification

    def process_kickstart(self, data):
        """Takes the parsed kickstart; notes whether the section is there
        and keeps the domain, user and password it gives, if any."""
        section = data.addons.org_nvi_ad_join
        self._seen = section.seen
        self._domain = section.domain
        self._user = section.user
        self._password = section.password
        self._add_rc4 = section.add_rc4
        if not self._seen:
            log.info("Active Directory join not requested")
            return
        log.info("Active Directory join requested; domain %s, user %s, password %s, RC4 %s", repr(self._domain) if self._domain else "asked", repr(self._user) if self._user else "asked", "from the kickstart" if self._password else "asked", "allowed" if self._add_rc4 else "not allowed")

    def setup_kickstart(self, data):
        """Writes the bare section back for /root/anaconda-ks.cfg."""
        data.addons.org_nvi_ad_join.seen = self._seen
        data.addons.org_nvi_ad_join.add_rc4 = self._add_rc4

    @property
    def requested(self):
        """True when the kickstart holds the %addon org_nvi_ad_join section."""
        return self._seen

    @property
    def add_rc4(self):
        """True when the kickstart lets Kerberos use RC4 for the join."""
        return self._add_rc4

    @property
    def domain(self):
        return self._domain

    @property
    def user(self):
        return self._user

    def set_domain(self, domain):
        """A new domain makes the accepted password void."""
        self._domain = domain.strip()
        self._password = ""
        self.domain_changed.emit()
        self.password_set_changed.emit()
        log.info("Active Directory join domain set to %r", self._domain)

    def set_user(self, user):
        """A new user makes the accepted password void."""
        self._user = user.strip()
        self._password = ""
        self.user_changed.emit()
        self.password_set_changed.emit()
        log.info("Active Directory join user set to %r", self._user)

    @property
    def password_set(self):
        """True once the spoke has sent a password; the password itself is never read back."""
        return bool(self._password)

    def set_password(self, password):
        self._password = password
        self.password_set_changed.emit()
        log.info("Active Directory join password set")

    def install_with_tasks(self):
        """Returns the join task, run at the end of the installation; no
        task when the kickstart did not ask for the join."""
        if not self._seen:
            return []
        task = AdJoinInstallationTask(conf.target.system_root, self._domain, self._user, self._password, self._add_rc4)
        self._password = ""
        return [task]
