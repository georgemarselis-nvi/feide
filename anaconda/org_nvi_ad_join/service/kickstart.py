# anaconda/org_nvi_ad_join/service/kickstart.py
# The %addon org_nvi_ad_join section of the kickstart: the domain and the
# Active Directory user that joins the machine. The password is never in
# the kickstart; the text-mode spoke asks for it.
#
#   %addon org_nvi_ad_join --domain=vetinst.no --user=joinuser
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
    """The %addon org_nvi_ad_join section: domain and join user."""

    def __init__(self):
        super().__init__()
        self.domain = ""
        self.user = ""

    def handle_header(self, args, line_number=None):
        """Takes the arguments on the %addon line; stores --domain and --user."""
        op = KSOptionParser(prog="%addon org_nvi_ad_join", version=VERSION, description="Join the machine to Active Directory for its keytab.")
        op.add_argument("--domain", required=True, version=VERSION, dest="domain", help="The Active Directory domain, for example vetinst.no.")
        op.add_argument("--user", required=True, version=VERSION, dest="user", help="The Active Directory user allowed to join machines.")
        ns = op.parse_args(args=args, lineno=line_number)
        self.domain = ns.domain
        self.user = ns.user

    def handle_line(self, line, line_number=None):  # pylint: disable=unused-argument
        """The section holds no lines; anything inside it is ignored."""
        return

    def __str__(self):
        """The section as it is written to /root/anaconda-ks.cfg: domain and
        user only, never the password."""
        if not self.domain:
            return ""
        return "\n%%addon org_nvi_ad_join --domain=%s --user=%s\n%%end\n" % (self.domain, self.user)


class AdJoinKickstartSpecification(KickstartSpecification):
    """Registers the %addon org_nvi_ad_join section."""

    version = VERSION
    addons = {
        "org_nvi_ad_join": AdJoinData
    }
