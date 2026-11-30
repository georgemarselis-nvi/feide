# anaconda/org_nvi_ad_join/service/kickstart.py
# The %addon org_nvi_ad_join section of the kickstart. It takes no
# options: its presence turns the AD join on, and the text-mode spoke asks
# for the domain, the join user and the password at install time, so none
# of them is ever in the kickstart.
#
#   %addon org_nvi_ad_join
#   %end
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

from pykickstart.options import KSOptionParser

from pyanaconda.core.kickstart import VERSION, KickstartSpecification
from pyanaconda.core.kickstart.addon import AddonData


class AdJoinData(AddonData):
    """The %addon org_nvi_ad_join section: present or not."""

    def __init__(self):
        super().__init__()
        self.seen = False

    def handle_header(self, args, line_number=None):
        """Takes the arguments on the %addon line; there are none, so any
        argument is refused."""
        op = KSOptionParser(prog="%addon org_nvi_ad_join", version=VERSION, description="Join the machine to Active Directory for its keytab; domain, user and password are asked at install time.")
        op.parse_args(args=args, lineno=line_number)
        self.seen = True

    def handle_line(self, line, line_number=None):  # pylint: disable=unused-argument
        """The section holds no lines; anything inside it is ignored."""
        return

    def __str__(self):
        """The section as it is written to /root/anaconda-ks.cfg: the bare
        section, never the domain, the user or the password."""
        if not self.seen:
            return ""
        return "\n%addon org_nvi_ad_join\n%end\n"


class AdJoinKickstartSpecification(KickstartSpecification):
    """Registers the %addon org_nvi_ad_join section."""

    version = VERSION
    addons = {
        "org_nvi_ad_join": AdJoinData
    }
