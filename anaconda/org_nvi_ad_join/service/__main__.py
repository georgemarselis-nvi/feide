# anaconda/org_nvi_ad_join/service/__main__.py
# Starts the D-Bus service; anaconda/data/org.fedoraproject.Anaconda.Addons.AdJoin.service
# runs it.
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

from pyanaconda.modules.common import init
init()  # must run before the service code is imported

# pylint: disable=wrong-import-position
from org_nvi_ad_join.service.ad_join import AdJoin
service = AdJoin()
service.run()
