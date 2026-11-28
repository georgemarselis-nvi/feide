# anaconda/Makefile
# Builds anaconda/ad_join_updates.img, the Anaconda updates image that
# carries the AD join addon and adcli. Serve it over HTTP and boot the
# installer with inst.updates=http://<host>/ad_join_updates.img
#
#   make -C anaconda RELEASE=9.8
#   make -C anaconda clean
#
# RELEASE must match the AlmaLinux release of the installer: adcli is
# taken from that release, so it fits the libraries of that installer.
# Rebuild the image when the installer moves to a new release.
#
# The image is a gzip-compressed cpio archive whose files are laid over
# the installer: the addon under /usr/share/anaconda/addons, its D-Bus
# files under /usr/share/anaconda/dbus and adcli in /usr/sbin. Only
# adcli is added from the package; nothing the installer already has is
# replaced. EXTRA_FILES lists more paths to take from the downloaded
# packages, for a library the installer turns out to lack.
#
# All work happens in anaconda/build. Each build starts by removing it,
# so a failed build leaves nothing behind that the next one picks up.
# make clean (or make distclean) removes anaconda/build and the image.

RELEASE ?= 9.8
REPO := https://repo.almalinux.org/almalinux/$(RELEASE)/BaseOS/x86_64/os/
KEY := https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-9
PACKAGES := adcli
EXTRA_PACKAGES ?=
EXTRA_FILES ?=
STAGE := $(CURDIR)/build
OUT := $(CURDIR)/ad_join_updates.img

all:
	rm -rf $(STAGE)
	mkdir -p $(STAGE)/rpms $(STAGE)/rpmdb $(STAGE)/extract $(STAGE)/root/usr/share/anaconda/addons $(STAGE)/root/usr/share/anaconda/dbus/services $(STAGE)/root/usr/share/anaconda/dbus/confs $(STAGE)/root/usr/sbin
	dnf download --repofrompath=almabase,$(REPO) --repo=almabase --destdir=$(STAGE)/rpms $(PACKAGES) $(EXTRA_PACKAGES)
	curl -fsSL -o $(STAGE)/key $(KEY)
	rpmkeys --dbpath=$(STAGE)/rpmdb --import $(STAGE)/key
	rpmkeys --dbpath=$(STAGE)/rpmdb --checksig $(STAGE)/rpms/*.rpm
	cd $(STAGE)/extract && for rpm in $(STAGE)/rpms/*.rpm; do rpm2cpio $$rpm | cpio -idm --quiet; done
	cp -p $(STAGE)/extract/usr/sbin/adcli $(STAGE)/root/usr/sbin/adcli
	for path in $(EXTRA_FILES); do mkdir -p $(STAGE)/root/$$(dirname $$path); cp -pP $(STAGE)/extract/$$path $(STAGE)/root/$$path; done
	cp -pr org_nvi_ad_join $(STAGE)/root/usr/share/anaconda/addons/
	find $(STAGE)/root -name __pycache__ -prune -exec rm -rf {} +
	cp -p data/org.fedoraproject.Anaconda.Addons.AdJoin.service $(STAGE)/root/usr/share/anaconda/dbus/services/
	cp -p data/org.fedoraproject.Anaconda.Addons.AdJoin.conf $(STAGE)/root/usr/share/anaconda/dbus/confs/
	cd $(STAGE)/root && find . | cpio -c -o --quiet | gzip -9 > $(OUT)
	rm -rf $(STAGE)

clean:
	rm -rf $(STAGE) $(OUT)

distclean: clean

.PHONY: all clean distclean
