# anaconda/org_nvi_ad_join/service/ad_join.py
# The D-Bus service of the addon: holds the domain and user from the
# kickstart and the password the spoke sends, and hands them to the
# join task at the end of the installation.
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
    """Holds the join settings; the password lives only in memory."""

    def __init__(self):
        super().__init__()
        self._domain = ""
        self._user = ""
        self._password = ""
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
        """Takes the parsed kickstart; keeps domain and user."""
        self._domain = data.addons.org_nvi_ad_join.domain
        self._user = data.addons.org_nvi_ad_join.user
        log.info("Active Directory join: domain %r, user %r", self._domain, self._user)

    def setup_kickstart(self, data):
        """Writes domain and user back for /root/anaconda-ks.cfg; never the password."""
        data.addons.org_nvi_ad_join.domain = self._domain
        data.addons.org_nvi_ad_join.user = self._user

    @property
    def domain(self):
        return self._domain

    @property
    def user(self):
        return self._user

    @property
    def password_set(self):
        """True once the spoke has sent a password; the password itself is never read back."""
        return bool(self._password)

    def set_password(self, password):
        self._password = password
        self.password_set_changed.emit()
        log.info("Active Directory join password set")

    def install_with_tasks(self):
        """Returns the join task, run at the end of the installation."""
        task = AdJoinInstallationTask(conf.target.system_root, self._domain, self._user, self._password)
        self._password = ""
        return [task]
