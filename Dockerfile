# Dockerfile
#
# OpenLDAP proxy for FEIDE: presents Active Directory to Sikt with the
# norEdu schema, holds no user data and no secrets of its own.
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
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Start it with docker compose up: compose.yaml builds this image and
# mounts what the container needs from the host at run time, read-only:
#
#   /etc/feide/env                   filled by scripts/orchestrator.sh on the host
#   /var/lib/gssproxy/feide          directory with the socket of the gssproxy
#                                    of the host (config/gssproxy.conf)
#   /etc/pki/tls/certs/feide.crt     LDAPS certificate with its chain
#   /etc/pki/tls/private/feide.key   its key
#   /etc/pki/tls/certs/ad-ca.crt     CA of the Active Directory LDAPS certificate
#   /dev/log                         syslog socket of the host
#
# The ignore file (config/ignore, the rules of NVI) is built into the image
# at /etc/feide/ignore, owned by root; another organisation gives its own
# to build_iso.py --ignore-account-file, which mounts it over this one.
#
# compose.yaml leaves root three capabilities, NET_ADMIN, SETUID and
# SETGID: the entrypoint starts as root, loads the rate limit on 636
# (config/ratelimit.nft, at most 100 new connections a second), starts
# feide_people.py as the feide-in-a-box user and then runs slapd as the
# ldap user.
#
# The entrypoint reads the env file, fills the slapd.conf template, prints the
# settings it is running with, starts feide_people.py (which answers the
# organisation entry and ou=people over back-sock) and starts slapd on
# LDAPS only.
#
# AlmaLinux 9 does not ship openldap-servers in its own repositories; it
# comes from EPEL 9, which is why EPEL is enabled below. The epel-release
# package that enables it comes from the AlmaLinux extras repository.

# First stage: python-ldap has no package for Python 3.14, so it is
# compiled here. Only the result is copied into the image below; the
# compiler and headers stay behind in this stage.
FROM docker.io/library/almalinux:9 AS python-ldap

RUN /usr/bin/dnf install -y dnf-plugins-core
RUN /usr/bin/dnf config-manager --set-enabled crb
RUN /usr/bin/dnf install -y gcc python3.14 python3.14-devel python3.14-pip openldap-devel cyrus-sasl-devel
COPY config/python-requirements.txt /tmp/python-requirements.txt
RUN /usr/bin/python3.14 -m pip install --no-cache-dir --require-hashes --target /opt/python-ldap -r /tmp/python-requirements.txt

# Second stage: the image itself.
FROM docker.io/library/almalinux:9

LABEL org.opencontainers.image.title="feide-in-a-box"
LABEL org.opencontainers.image.description="OpenLDAP proxy presenting Active Directory to FEIDE with the norEdu schema"
LABEL org.opencontainers.image.source="https://github.com/georgemarselis-nvi/feide"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"

RUN /usr/bin/dnf install -y epel-release
RUN /usr/bin/dnf install -y openldap-servers openldap-clients cyrus-sasl-gssapi krb5-workstation gssproxy gnutls-utils gettext python3.14 nftables util-linux && /usr/bin/dnf clean all

# python-ldap and its pyasn1 dependencies, compiled for Python 3.14 in the
# first stage.
COPY --from=python-ldap /opt/python-ldap /usr/lib64/python3.14/site-packages/

# Kerberos: feide_people.py runs as the feide-in-a-box user and binds to
# Active Directory over SASL GSSAPI as the machine account. The keytab of
# the host is not in the container. gssproxy runs on the host
# (config/gssproxy.conf), reads the keytab there, fetches the ticket and
# renews it (no kinit), and does the Kerberos work for the user number
# of feide-in-a-box alone. compose.yaml mounts the directory of its
# socket at /run/feide-gssproxy. The entrypoint sets GSS_USE_PROXY=yes
# and GSSPROXY_SOCKET for feide_people.py, which sends its Kerberos calls
# through that socket. The gssproxy package is installed here for the
# library that does the sending; gssproxy itself does not run in the
# container.
RUN /usr/bin/mkdir -p /run/feide-gssproxy

# slapd worker threads. The entrypoint writes this value into the threads
# line of slapd.conf. Each request to back-sock holds one worker thread
# until feide_people.py has asked Active Directory and answered, so this
# caps how many requests, and so how many Active Directory connections,
# run at once. slapd defaults to 16, too few for Sikt's crawler and FEIDE
# logins at the same time. To change it, set SLAPD_THREADS under
# environment in compose.yaml.
ENV SLAPD_THREADS=500

# eduPerson and SCHAC come from REFEDS at build time, pinned to a commit
# and checked against a SHA-256 sum, so a changed upstream file stops the
# build instead of slipping in. OpenLDAP ships neither.
ARG EDUPERSON_URL=https://raw.githubusercontent.com/REFEDS/eduperson/c672bc4be5e081cba95013b1ac1f7e18fd247ca1/schema/openldap/eduperson.schema
ARG EDUPERSON_SHA256=c6247977be7f1ac89fcac18cb640be87dfdb149cdad6eb94cd10bbfa7614e891
ARG SCHAC_URL=https://raw.githubusercontent.com/REFEDS/SCHAC/9858cc3cea51fb2bba09d8ba5bde1ef14f2d193d/schema/schac.schema
ARG SCHAC_SHA256=0311da58d6824b7cae52411acfd88e8d5cdd3da7ec094f13a6ff1b6b22b68219
RUN /usr/bin/curl -fsSL -o /etc/openldap/schema/eduperson.schema "$EDUPERSON_URL"
RUN /usr/bin/echo "$EDUPERSON_SHA256  /etc/openldap/schema/eduperson.schema" | /usr/bin/sha256sum -c -
RUN /usr/bin/curl -fsSL -o /etc/openldap/schema/schac.schema "$SCHAC_URL"
RUN /usr/bin/echo "$SCHAC_SHA256  /etc/openldap/schema/schac.schema" | /usr/bin/sha256sum -c -

# eduOrg schema (from the public puppet ldap module of Stanford, since REFEDS
# publishes none), the norEdu schema converted from the LDIF Sikt
# delivered, plus the templates the entrypoint fills.
COPY schema/eduorg.schema /etc/openldap/schema/eduorg.schema
COPY schema/52-noredu.ldif /etc/openldap/schema/52-noredu.ldif
COPY schema/noredu.schema /etc/openldap/schema/noredu.schema
COPY config/slapd.conf.template /etc/openldap/slapd.conf.template
COPY config/ratelimit.nft /etc/nftables/feide-ratelimit.nft
COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY scripts/feide_people.py /usr/local/bin/feide_people.py
COPY config/ignore /etc/feide/ignore

# The distro unit starts slapd with cn=config; this image uses a
# generated slapd.conf instead, so the default config tree is removed
# to make sure it is never picked up by mistake.
RUN /usr/bin/rm -rf /etc/openldap/slapd.d
RUN /usr/bin/mkdir -p /etc/feide /run/openldap
RUN /usr/bin/chown -R ldap:ldap /etc/openldap /run/openldap
# Two users: slapd runs as ldap and holds the LDAPS key; feide_people.py
# runs as feide-in-a-box and is the only user gssproxy serves. The
# gssproxy of the host knows that user by its number alone, so the
# number is fixed: 636, the same in config/gssproxy.conf (euid).
# With the certificate method feide_people.py reads the client key
# straight from the mount, which on the host belongs to the same number.
# /run/feide-in-a-box holds the socket. ldap joins the feide-in-a-box
# group for the socket alone: the directory gives the group no write.
RUN /usr/sbin/groupadd -r -g 636 feide-in-a-box
RUN /usr/sbin/useradd -r -u 636 -g feide-in-a-box -d /run/feide-in-a-box -s /sbin/nologin -c "FEIDE-in-a-box proxy" feide-in-a-box
RUN /usr/sbin/usermod -aG feide-in-a-box ldap
RUN /usr/bin/mkdir -p /run/feide-in-a-box
RUN /usr/bin/chown feide-in-a-box:feide-in-a-box /run/feide-in-a-box
RUN /usr/bin/chmod 0750 /run/feide-in-a-box
RUN /usr/bin/chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/feide_people.py
RUN /usr/bin/chown root:root /etc/feide/ignore
RUN /usr/bin/chmod 0644 /etc/feide/ignore

EXPOSE 636

# No USER line: the entrypoint starts as root to load the rate limit and
# starts feide_people.py as feide-in-a-box and slapd as ldap itself.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
