# anaconda/org_nvi_ad_join/tui/spokes/ad_join.py
# The text-mode spoke: three fields, "Enter Active Directory domain",
# "Enter Active Directory join user" and the masked "Enter Active Directory
# join password". The password is tested against Active Directory, with
# the domain and user given, as soon as it is typed. Only a refused user
# or password uses up one of the 3 tries; a check that cannot reach Active
# Directory (DNS, network) is reported and costs no try. The spoke stays incomplete until a password
# passes, so Anaconda stops at its hub and waits even when a kickstart
# drives the rest of the installation. After 3 failed tries the field is
# locked and the installation cannot continue.
#
# A password that came with the ISO (build_iso.sh --join-password) is
# tested the same way, once, before Anaconda decides whether the spoke is
# complete. When Active Directory accepts it the installation runs
# without a keypress. When it is refused, or the test cannot run, the
# spoke is incomplete and shows the reason; a refused value from the ISO
# uses none of the 3 tries. A test that could not run can be repeated
# from the spoke.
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

from simpleline.render.adv_widgets import GetInputScreen, GetPasswordInputScreen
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
    """Asks for the Active Directory domain, join user and password, and
    tests them together."""

    category = SystemCategory

    def __init__(self, data, storage, payload):
        NormalTUISpoke.__init__(self, data, storage, payload)
        self.title = "Active Directory join"
        self._container = None
        self._ad_join = AD_JOIN.get_proxy()
        self._failed = 0
        self._message = ""
        self._kickstart_checked = False

    def _check_kickstart_password(self):
        """Has the service test the password from the kickstart and keeps
        the reason, if any, as the message of the spoke."""
        try:
            reason = self._ad_join.CheckKickstartPassword()
        except Exception as error:  # pylint: disable=broad-except
            reason = "Could not check the join password from the ISO: %s" % error
        self._message = reason or "Password from the ISO accepted by Active Directory."

    def _check_kickstart_password_once(self):
        """Runs the test the first time Anaconda asks about the spoke."""
        if self._kickstart_checked or not self._ad_join.Requested:
            return
        self._kickstart_checked = True
        if self._ad_join.KickstartPasswordPending:
            self._check_kickstart_password()

    def _check_again(self, data):  # pylint: disable=unused-argument
        """Repeats a test that could not run."""
        self._check_kickstart_password()

    def refresh(self, args=None):
        super().refresh(args)
        self._check_kickstart_password_once()
        self.window.add_with_separator(TextWidget("This machine joins Active Directory to get its keytab. Enter 1, 2 and 3 in turn; the password is checked against Active Directory, then 'c' returns to the main menu."))
        if self._message:
            self.window.add_with_separator(TextWidget(self._message))
        self._container = ListColumnContainer(columns=1)
        self.window.add(self._container)
        self._container.add(EntryWidget(title="Enter Active Directory domain", value=self._ad_join.Domain), callback=self._ask_domain)
        self._container.add(EntryWidget(title="Enter Active Directory join user", value=self._ad_join.User), callback=self._ask_user)
        if self._failed < AD_JOIN_TRIES:
            self._container.add(EntryWidget(title="Enter Active Directory join password", value="accepted" if self._ad_join.PasswordSet else ""), callback=self._ask_password)
        if self._ad_join.KickstartPasswordPending:
            self._container.add(EntryWidget(title="Check the join password from the ISO again", value=""), callback=self._check_again)
        self.window.add_separator()

    def _ask_domain(self, data):  # pylint: disable=unused-argument
        """Asks for the domain; a new domain voids an accepted password."""
        screen = GetInputScreen("Enter Active Directory domain")
        ScreenHandler.push_screen_modal(screen)
        if screen.value:
            self._ad_join.SetDomain(screen.value)
            self._message = ""

    def _ask_user(self, data):  # pylint: disable=unused-argument
        """Asks for the join user; a new user voids an accepted password."""
        screen = GetInputScreen("Enter Active Directory join user")
        ScreenHandler.push_screen_modal(screen)
        if screen.value:
            self._ad_join.SetUser(screen.value)
            self._message = ""

    def _ask_password(self, data):  # pylint: disable=unused-argument
        """Asks for the password with hidden input, tests it with the domain
        and user and sends it to the service only when Active Directory
        accepts it."""
        if not self._ad_join.Domain or not self._ad_join.User:
            self._message = "Enter the domain and the join user first."
            return
        screen = GetPasswordInputScreen("Enter Active Directory join password")
        ScreenHandler.push_screen_modal(screen)
        password = screen.value
        if not password:
            return
        accepted, reason, refused = ad_join_check(self._ad_join.Domain, self._ad_join.User, password)
        if accepted:
            self._ad_join.SetPassword(password)
            self._message = "Password accepted by Active Directory."
            return
        if not refused:
            self._message = "Could not check the password, no try used: %s" % reason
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
        """Every value goes to the service as soon as it is typed; nothing left to apply."""
        return

    @property
    def showable(self):
        """Shown only when the kickstart holds the %addon org_nvi_ad_join section."""
        return self._ad_join.Requested

    @property
    def completed(self):
        self._check_kickstart_password_once()
        return not self._ad_join.Requested or self._ad_join.PasswordSet

    @property
    def status(self):
        self._check_kickstart_password_once()
        if self._ad_join.PasswordSet:
            return "Password accepted for %s in %s" % (self._ad_join.User, self._ad_join.Domain)
        if self._failed >= AD_JOIN_TRIES:
            return "No tries left"
        if self._ad_join.KickstartPasswordPending:
            return "Required: the join password from the ISO could not be checked; select this entry"
        return "Required: select this entry and enter the AD domain, join user and password"
