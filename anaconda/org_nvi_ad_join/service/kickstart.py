# anaconda/org_nvi_ad_join/service/kickstart.py
# The %addon org_nvi_ad_join section of the kickstart. Its presence turns
# the AD join on. The text-mode spoke asks at install time for whatever
# the section does not give: --domain, --user and --password are optional
# and are normally left out, so none of them is in the repository.
# anaconda/build_iso.sh writes them in when it is given --join-domain,
# --join-user or --join-password.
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
    """The %addon org_nvi_ad_join section: present or not, plus the
    optional domain, user and password."""

    def __init__(self):
        super().__init__()
        self.seen = False
        self.domain = ""
        self.user = ""
        self.password = ""

    def handle_header(self, args, line_number=None):
        """Takes the arguments on the %addon line: the optional --domain,
        --user and --password."""
        op = KSOptionParser(prog="%addon org_nvi_ad_join", version=VERSION, description="Join the machine to Active Directory for its keytab; what is not given here is asked at install time.")
        op.add_argument("--domain", version=VERSION, dest="domain", default="", help="The Active Directory domain, for example vetinst.no.")
        op.add_argument("--user", version=VERSION, dest="user", default="", help="The Active Directory user allowed to join machines.")
        op.add_argument("--password", version=VERSION, dest="password", default="", help="The password of that user, in plain text.")
        ns = op.parse_args(args=args, lineno=line_number)
        self.seen = True
        self.domain = ns.domain
        self.user = ns.user
        self.password = ns.password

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
