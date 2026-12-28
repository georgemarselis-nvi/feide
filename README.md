# FEIDE-in-a-box

FEIDE-in-a-box is proxy software to [FEIDE](https://www.feide.no), the SSO login
service for Norwegian education and research: It has a prêt-à-porter mentality
which allows you to connect your organisation to FEIDE in 15 minutes or less,
barring paperwork. It sits between FEIDE and the directory of the organisation.
FEIDE forwards requests from various services to your host, which in turn
answers from your Active Directory, in the format FEIDE requires (the norEdu
schema). It stores no user data of its own.

This software is for system administrators whose organisation has Active Directory
and wants its people to have FEIDE access and does not care to build a whole user
management system to integrate the two.

Note: This software does not make services you publish to FEIDE available; it is
used only for authentication of your users to FEIDE.

## Prerequisites
You need one Linux machine of the Red Hat family on the network of your host
organisation. The first time you install, you will use the form
(`scripts/register_org_with_sikt.py`) to fill in the rest of the details.

FEIDE, ready to bake, takes 15 minutes, makes one host. Ingredients:

- `git`, to get the code
- `python3`, for the form
- `dig` (bind-utils), the form does some lookups
- `sudo` or root, for `build_iso.py`
- `curl`, `gnupg2`, `cpio`, `mtools`, `xorriso`, `squashfs-tools`, `rpm`, `dnf` and `lorax` (for `mkksiso`)
- `virt-install` with libvirt, to boot the ISO on KVM

`build_iso.py` checks these itself and prints the `dnf install` line for what is missing.

## Install

```
git clone https://github.com/georgemarselis-nvi/feide-in-a-box && cd feide-in-a-box
```
Then, run `scripts/register_org_with_sikt.py` and answer the form. It performs
some lookups on your organisation and asks you only for what it could not find.
You will need to fill in: the contact person, the IPv4 address of the host with
its prefix or netmask, the gateway and the name of the account you use to join
computers in your domain. The form does its best to discover your NTP servers
and the SSH key you use, but please do check the results or fill the fields in
if they come up empty.

Press `Control+D` or `F10` once you are done filling in the form. You will
receive instructions on what to do afterwards:
   * Registration email to use with Sikt
   * Accounts and changes you may need in Active Directory
   * A public DNS record to create
   * Firewall ports to open
   * Whether your certificates are automated or you apply them by hand
   * A command that will build your installer ISO
   * The virt-install command that boots said ISO
   * The commands that remove the ISO afterwards

Use the text to copy-and-paste, as needed.

Finally, boot the ISO. The first time you run `virt-install`, you will need to
type the password of your join account, when the installer pauses for it[^1].

Afterwards, grab a coffee: the host installs itself, joins Active Directory,
builds the container and starts answering requests from FEIDE, once you tell
Sikt to activate the service on their side.

[^1]: `scripts/build_iso.py` has a `--help` option for more advanced handling. Reading
through it will allow you to fully automate the installation.

## The scanner

FEIDE-in-a-box includes [an account scanner](docs/feide_scanner.md) you can
use: It scans your Active Directory to ensure the accounts you connect
follow [the rules FEIDE sets](docs/feide_scanner_rules.md).

## The rest

Everything else is in [docs/](docs/): Good idea to go through them. Requirements and
operation are in [docs/reference.md](docs/reference.md).
