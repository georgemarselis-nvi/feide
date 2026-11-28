# anaconda/org_nvi_ad_join/tui/spokes/ad_join.py
# The text-mode spoke: one masked field, "Enter Active Directory join
# password". The password is tested against Active Directory as soon as
# it is typed, with 3 tries. The spoke stays incomplete until a password
# passes, so Anaconda stops at its hub and waits even when a kickstart
# drives the rest of the installation. After 3 failed tries the field is
# locked and the installation cannot continue.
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

from simpleline.render.adv_widgets import GetPasswordInputScreen
from simpleline.render.containers import ListColumnContainer
from simpleline.render.screen import InputState
from simpleline.render.screen_handler import ScreenHandler
from simpleline.render.widgets import EntryWidget, TextWidget

from pyanaconda.ui.categories.system import SystemCategory
from pyanaconda.ui.tui.spokes import NormalTUISpoke

from org_nvi_ad_join.check import ad_join_check
from org_nvi_ad_join.constants import AD_JOIN

__all__ = ["AdJoinSpoke"]

# How many times the password may be typed wrong.
AD_JOIN_TRIES = 3


class AdJoinSpoke(NormalTUISpoke):
    """Asks for the Active Directory join password and tests it."""

    category = SystemCategory

    def __init__(self, data, storage, payload):
        NormalTUISpoke.__init__(self, data, storage, payload)
        self.title = "Active Directory join"
        self._container = None
        self._ad_join = AD_JOIN.get_proxy()
        self._failed = 0
        self._message = ""

    def refresh(self, args=None):
        super().refresh(args)
        self.window.add_with_separator(TextWidget("Domain: %s\nUser: %s" % (self._ad_join.Domain, self._ad_join.User)))
        if self._message:
            self.window.add_with_separator(TextWidget(self._message))
        self._container = ListColumnContainer(columns=1)
        self.window.add(self._container)
        if self._failed < AD_JOIN_TRIES:
            self._container.add(EntryWidget(title="Enter Active Directory join password", value="accepted" if self._ad_join.PasswordSet else ""), callback=self._ask_password)
        self.window.add_separator()

    def _ask_password(self, data):  # pylint: disable=unused-argument
        """Asks for the password with hidden input, tests it and sends it to
        the service only when Active Directory accepts it."""
        screen = GetPasswordInputScreen("Enter Active Directory join password")
        ScreenHandler.push_screen_modal(screen)
        password = screen.value
        if not password:
            return
        accepted, reason = ad_join_check(self._ad_join.Domain, self._ad_join.User, password)
        if accepted:
            self._ad_join.SetPassword(password)
            self._message = "Password accepted by Active Directory."
            return
        self._failed += 1
        self._message = "Try %d of %d failed: %s" % (self._failed, AD_JOIN_TRIES, reason)
        if self._failed >= AD_JOIN_TRIES:
            self._message += "\nNo tries left. The installation cannot continue; reboot to start again."

    def input(self, args, key):
        if self._container.process_user_input(key):
            return InputState.PROCESSED_AND_REDRAW
        return super().input(args=args, key=key)

    def apply(self):
        """The password goes to the service as soon as it passes; nothing left to apply."""
        return

    @property
    def completed(self):
        return self._ad_join.PasswordSet

    @property
    def status(self):
        if self._ad_join.PasswordSet:
            return "Password accepted for %s" % self._ad_join.User
        if self._failed >= AD_JOIN_TRIES:
            return "No tries left"
        return "Password required"
