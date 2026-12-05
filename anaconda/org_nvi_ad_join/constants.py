# anaconda/org_nvi_ad_join/constants.py
# Names the text-mode spoke and the D-Bus service of the addon share.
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

from dasbus.identifier import DBusServiceIdentifier
from pyanaconda.core.dbus import DBus
from pyanaconda.modules.common.constants.namespaces import ADDONS_NAMESPACE

# org.fedoraproject.Anaconda.Addons.AdJoin on the bus; the files in
# anaconda/data use the same name.
AD_JOIN = DBusServiceIdentifier(
    namespace=(*ADDONS_NAMESPACE, "AdJoin"),
    message_bus=DBus
)

# The keytab adcli writes, inside the installed system.
AD_JOIN_KEYTAB = "/etc/krb5.keytab"

# The crypto policy that lets Kerberos use RC4, for a join user that has
# no AES keys in Active Directory (%addon org_nvi_ad_join --add-rc4).
AD_JOIN_RC4_POLICY = "DEFAULT:AD-SUPPORT-LEGACY"
AD_JOIN_UPDATE_CRYPTO_POLICIES = "/usr/bin/update-crypto-policies"
