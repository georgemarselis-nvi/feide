# Version: 0.1
# Host: feide.marsel.is
# Purpose: the regular test machine for FEIDE-in-a-box, on AlmaLinux 9.8.
# Build the ISO (this kickstart goes inside it), from molly:
# sudo /home/gmarselis/src/feide/anaconda/build_iso.sh --release=9.8 --kickstart=/home/gmarselis/src/feide/config/feide.marsel.is.ks
# Tear down, from molly:
# virsh destroy feide.marsel.is; virsh undefine feide.marsel.is --nvram --remove-all-storage
# After roll, from molly:
# ssh -o StrictHostKeyChecking=accept-new alma@feide.marsel.is
# Roll, from molly:
# /usr/bin/time /usr/bin/virt-install --name feide.marsel.is --memory 4096 --vcpus 2 --disk pool=default,size=40,format=qcow2 --location /var/lib/libvirt/iso/AlmaLinux-9.8-feide-x86_64-boot.iso --os-variant almalinux9 --boot uefi --network bridge=br-eno2,model=e1000 --graphics none --console pty,target_type=serial --extra-args="console=ttyS0,115200n8 inst.text inst.stage2=hd:LABEL=AlmaLinux-9-8-x86_64-dvd inst.ks=hd:LABEL=AlmaLinux-9-8-x86_64-dvd:/feide.marsel.is.ks ip=10.0.0.135::10.0.0.138:255.255.255.0:feide.marsel.is:ens1:none nameserver=1.1.1.1 rd.neednet=1" --wait=-1

text
reboot

# Locale
lang en_US.UTF-8
keyboard us

# Clock
timezone Europe/Oslo --utc

# Network
network --bootproto=static --ip=10.0.0.135 --netmask=255.255.255.0 --gateway=10.0.0.138 --nameserver=1.1.1.1 --hostname=feide.marsel.is

# Mirror
url --url=https://repo.almalinux.org/almalinux/9.8/BaseOS/x86_64/os/
repo --name=AppStream --baseurl=https://repo.almalinux.org/almalinux/9.8/AppStream/x86_64/os/

# Partitioning
bootloader --timeout=1 --append="console=ttyS0,115200n8"
zerombr
clearpart --all --initlabel --disklabel=gpt
part /boot/efi --fstype=efi --size=512
part /boot --fstype=ext4 --size=1024
part swap --size=4096
part / --fstype=xfs --grow

# Root account disabled
rootpw --lock

# User
user --name=alma --groups=wheel --password=! --iscrypted
sshkey --username=alma "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL5G39vHZAQFo6BuFfJtIFUR/4DyQtf9KIIy4jJlcBQt gmarselis@molly.vetinst.no"
sshkey --username=alma "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDFEXqWvm+k3k+UNq+c66di1Dav5bOact+DzstO8vrjX gmarselis@3jane.vetinst.no"

# Packages
%packages
@^minimal-environment
## add
xauth
vim-enhanced
ca-certificates
curl
gnupg2
parted
nmap
dnf-plugins-core
gnutls-utils
openldap-clients
# audit2allow
policycoreutils-python-utils
# join_domain.sh: AD domain join for the machine keytab
realmd
sssd-ad
sssd-tools
adcli
# orchestrator.sh: dig and jq
bind-utils
jq
## remove
# polkit stays: realmd requires it
-polkit-pkla-compat
# if you are treating the vm as cattle, you do not need qemu-guest-agent
-qemu-guest-agent
-cockpit
-cockpit-bridge
-cockpit-system
-cockpit-ws
%end

%addon com_redhat_kdump --disable
%end

# AD join: the installer asks for the domain, the join user and the
# password, and joins the machine for its keytab (anaconda/org_nvi_ad_join,
# built into the ISO)
%addon org_nvi_ad_join
%end

# Post-install
%post --log=/root/ks-post.log
echo "%wheel ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/alma
/usr/bin/chmod 440 /etc/sudoers.d/alma
# make sure the machine is named before anything else
/usr/bin/hostnamectl --static feide.marsel.is
/usr/bin/hostnamectl --pretty feide
# disable services
/usr/bin/systemctl disable fwupd.service
/usr/bin/systemctl mask fwupd.service
/usr/bin/dnf remove -y iwl100-firmware iwl1000-firmware iwl105-firmware iwl135-firmware iwl2000-firmware iwl2030-firmware iwl3160-firmware iwl5000-firmware iwl5150-firmware iwl6000g2a-firmware iwl6050-firmware iwl7260-firmware
# anaconda does not know about epel-release. If you need it, put it here
# declaring it in %packages will hang the installation.
# Needed for several of the packages that follow it.
/usr/bin/dnf install -y epel-release

## firewall
# firewall-cmd goes through the daemon, but the environment
# is chrooted. /usr/bin/firewall-offline-cmd edits the xml directly
#
# the cockpit package leaves a hole in the firewall
/usr/bin/firewall-offline-cmd --remove-service=cockpit
# no DHCPv6 on the segment
/usr/bin/firewall-offline-cmd --remove-service=dhcpv6-client

## cleanup
# /root/original-ks.cfg gets written way past %end, so it will remain even if we remove it here.
# anaconda leaves /var/log/anaconda after install, we do not need it
/usr/bin/cat > /etc/systemd/system/cleanup-install.service << 'EOF'
[Unit]
Description=Remove anaconda installation artifacts
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/usr/bin/rm -rf /var/log/anaconda
ExecStart=/usr/bin/rm -f /root/anaconda-ks.cfg /root/original-ks.cfg
ExecStartPost=/usr/bin/systemctl disable cleanup-install.service
ExecStartPost=/usr/bin/rm -f /etc/systemd/system/cleanup-install.service

[Install]
WantedBy=multi-user.target
EOF

/usr/bin/systemctl enable cleanup-install.service

###################################################################################################
# Configuration
#   This eventually will run in Ansible
###################################################################################################
#
# SSHd: allow logins exclusively by openssh public key
/usr/bin/sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/'      /etc/ssh/sshd_config    # disable password   auth
/usr/bin/sed -i 's/^#*PubkeyAuthentication.*/PubkeyAuthentication yes/'         /etc/ssh/sshd_config    # enable  public key auth
/usr/bin/sed -i 's/^#*AuthenticationMethods.*/AuthenticationMethods publickey/' /etc/ssh/sshd_config    # enable  public key auth only
/usr/bin/sed -i 's/^#*GSSAPIAuthentication.*/GSSAPIAuthentication no/'          /etc/ssh/sshd_config    # disable kerberos   auth

#
# Docker CE: not in AlmaLinux, comes from download.docker.com
/usr/bin/dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
/usr/bin/dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
/usr/bin/systemctl enable docker.service
/usr/sbin/usermod -aG docker alma

#
# FEIDE proxy: the container's slapd runs as ldap (uid and gid 55) and
# reads the LDAPS key straight from the mount, so the host gets the same
# ldap user and the key is owned by it. The key is a self-signed test
# certificate for ldap.vetinst.no; Sikt will not accept it.
/usr/sbin/groupadd -r -g 55 ldap
/usr/sbin/useradd -r -u 55 -g 55 -d /var/lib/ldap -s /sbin/nologin -c "LDAP User" ldap
/usr/bin/certtool --generate-privkey --outfile /etc/pki/tls/private/feide.key
/usr/bin/printf 'organization = "Veterinærinstituttet"\nunit = "VI"\nlocality = "Ås"\nstate = "Akershus"\ncountry = NO\ncn = "ldap.vetinst.no"\nemail = "feide@vetinst.no"\ndns_name = "ldap.vetinst.no"\nexpiration_days = 30\ntls_www_server\nsigning_key\nencryption_key\n' > /root/feide.template
/usr/bin/certtool --generate-self-signed --load-privkey /etc/pki/tls/private/feide.key --outfile /etc/pki/tls/certs/feide.crt --template /root/feide.template
/usr/bin/rm -f /root/feide.template
/usr/bin/chown ldap:ldap /etc/pki/tls/private/feide.key
/usr/bin/chmod 0400 /etc/pki/tls/private/feide.key
/usr/bin/mkdir -p /etc/feide

#
# Journal forwarding, off by default. Everything on this host, slapd and
# the container included, lands in the journal, so shipping the journal
# ships all of it. To turn it on, uncomment the block below, set URL to
# your receiver (systemd-journal-remote, or anything that speaks its
# HTTP) and point the three certificate lines at files the receiver
# trusts. systemd-journal-remote is in AlmaLinux AppStream.
#
# /usr/bin/dnf install -y systemd-journal-remote
# /usr/bin/cat > /etc/systemd/journal-upload.conf << 'EOF_JOURNAL'
# [Upload]
# URL=https://logs.example.no:19532
# ServerKeyFile=/etc/pki/tls/private/journal-upload.key
# ServerCertificateFile=/etc/pki/tls/certs/journal-upload.crt
# TrustedCertificateFile=/etc/pki/tls/certs/journal-ca.crt
# NetworkTimeoutSec=5min
# EOF_JOURNAL
# /usr/bin/systemctl enable systemd-journal-upload.service

#
# The Last Upgrade
/usr/bin/dnf upgrade -y --refresh

# install epel-release packages that could not be installed before the repo was configured
/usr/bin/dnf install -y etckeeper fail2ban fail2ban-firewalld

# fail2ban: enables no jail by default; turn on the sshd jail.
# fail2ban-firewalld makes the bans go through firewalld.
/usr/bin/cat > /etc/fail2ban/jail.d/sshd.local << 'EOF'
[sshd]
enabled = true
EOF
/usr/bin/systemctl enable fail2ban.service

# etckeeper: init now, first commit after first boot
/usr/bin/etckeeper init
/usr/bin/cat > /etc/systemd/system/etckeeper-initial-commit.service << 'EOF'
[Unit]
Description=etckeeper initial commit
After=network.target
ConditionPathExists=!/etc/.git/refs/heads/master

[Service]
Type=oneshot
ExecStart=/usr/bin/etckeeper commit "Initial post-install commit"
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

/usr/bin/systemctl enable etckeeper-initial-commit.service

# The very last upgrade, after everything above has been installed
/usr/bin/dnf upgrade -y --refresh

%end
