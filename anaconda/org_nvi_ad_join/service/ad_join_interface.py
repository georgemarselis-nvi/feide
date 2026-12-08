# anaconda/org_nvi_ad_join/service/ad_join_interface.py
# What the spoke may ask the service over D-Bus: read and set the domain
# and the user, see whether a password is set, set the password, have the
# password from the kickstart tested and see whether RC4 is allowed. There
# is no way to read the password back.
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

from dasbus.server.interface import dbus_interface
from dasbus.server.property import emits_properties_changed
from dasbus.typing import *  # pylint: disable=wildcard-import,unused-wildcard-import

from pyanaconda.modules.common.base import KickstartModuleInterface

from org_nvi_ad_join.constants import AD_JOIN


@dbus_interface(AD_JOIN.interface_name)
class AdJoinInterface(KickstartModuleInterface):
    """D-Bus interface of the AdJoin service."""

    def connect_signals(self):
        super().connect_signals()
        self.watch_property("Domain", self.implementation.domain_changed)
        self.watch_property("User", self.implementation.user_changed)
        self.watch_property("PasswordSet", self.implementation.password_set_changed)

    @property
    def Requested(self) -> Bool:
        return self.implementation.requested

    @property
    def AddRc4(self) -> Bool:
        return self.implementation.add_rc4

    @property
    def Domain(self) -> Str:
        return self.implementation.domain

    @property
    def User(self) -> Str:
        return self.implementation.user

    @property
    def PasswordSet(self) -> Bool:
        return self.implementation.password_set

    @property
    def KickstartPasswordPending(self) -> Bool:
        return self.implementation.kickstart_password_pending

    @emits_properties_changed
    def CheckKickstartPassword(self) -> Str:
        return self.implementation.check_kickstart_password()

    @emits_properties_changed
    def SetDomain(self, domain: Str):
        self.implementation.set_domain(domain)

    @emits_properties_changed
    def SetUser(self, user: Str):
        self.implementation.set_user(user)

    @emits_properties_changed
    def SetPassword(self, password: Str):
        self.implementation.set_password(password)
