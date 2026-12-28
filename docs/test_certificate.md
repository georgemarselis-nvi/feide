# Test certificate

A self-signed certificate for feide.vetinst.no, for testing the container
before the real certificate is issued. FEIDE will not accept it; it is
only for starting and testing the proxy locally.

A host installed from the ISO without the ACME options creates this
certificate by itself. The steps below are for a host you set up yourself.

The certificate and key go where AlmaLinux keeps them, and the
container expects them there:

    /etc/pki/tls/private/feide.key
    /etc/pki/tls/certs/feide.crt

## Steps

Create the key:

    sudo certtool --generate-privkey --outfile /etc/pki/tls/private/feide.key

Create the ldap user, which the container's slapd runs as, if the host
does not have it yet:

    sudo groupadd -r -g 55 ldap

    sudo useradd -r -u 55 -g 55 -d /var/lib/ldap -s /sbin/nologin -c "LDAP User" ldap

Give the key to it:

    sudo chown ldap:ldap /etc/pki/tls/private/feide.key

    sudo chmod 0400 /etc/pki/tls/private/feide.key

Write the certificate template. It answers certtool's questions, so
nothing is asked interactively. feide.template is in .gitignore:

    printf 'organization = "Veterinærinstituttet"\nunit = "VI"\nlocality = "Ås"\nstate = "Akershus"\ncountry = NO\ncn = "feide.vetinst.no"\nemail = "feide@vetinst.no"\ndns_name = "feide.vetinst.no"\nexpiration_days = 30\ntls_www_server\nsigning_key\nencryption_key\n' > feide.template

Create the certificate from the key and the template:

    sudo certtool --generate-self-signed --load-privkey /etc/pki/tls/private/feide.key --outfile /etc/pki/tls/certs/feide.crt --template feide.template

The certificate is valid for 30 days.

## Notes

- The template is a file in the current directory, not a process
  substitution: sudo closes extra file descriptors, so certtool would not
  see it.
- Change the organisation details, feide.vetinst.no (in cn and dns_name)
  and the e-mail address for another host.
