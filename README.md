# feide
FEIDE integration README for the Norwegian Veterinary Institute.

## Prerequisites

What an organisation needs before the proxy can run. Nothing here is
created by the proxy; it is what the proxy assumes exists.

- Active Directory, reachable from the virtual machine on LDAPS (636),
  which contains the domain users.
- A join account with the right to add a computer object, used once by
  join-domain.sh and not stored.
- DNS: the domain of the organisation should resolve, the domain
  controllers are published in the _ldap._tcp.dc._msdcs SRV record
  and the egress address of the virtual machine has a PTR record; or
  the resolver has a resolvable name.
- An organisational unit in Active Directory whose name is the
  organisation's acronym (norEduOrgAcronym).
- The organisation registered in Brønnøysundregisteret with its web
  address (hjemmeside) filled in, so the organisation number can be found.
- A publicly trusted certificate for the LDAPS hostname, renewed
  automatically (ACME) or by hand.
- The CA certificate that issued the domain controllers' LDAPS
  certificates, obtained from the Active Directory administrators, not
  from the domain controllers over the network.
- A KVM host, or a hypervisor that imports a qcow2 image, to run one
  virtual machine: a network address the domain controllers can reach,
  outbound internet to brreg and the egress-IP services, inbound port 636
  open to the Sikt servers below:
  - 13.49.2.131
  - 13.49.86.217
  - 13.49.194.146
  - 18.192.97.158
  - 18.193.183.248
  - 18.198.58.80
  - 2a05:d016:15b:5a00::/56 (IPv6)
  - 2a05:d014:909:ad00::/56 (IPv6)
- Someone with the FEIDE administrator role in the FEIDE customer portal
  to point FEIDE at the new catalog.

## Requirements

This list has two halves:
- Sikt constraints
- Active Directory constraints

### Sikt constraints

- FEIDE expects the NVI LDAP proxy to be reachable over LDAPS. The certificate must
  be issued from a public CA.
- TLS 1.2 must stay enabled. TLS 1.3 alongside it is fine. Sikt will try to use TLS
  1.3, but some apps require TLS 1.2, so it is used as a common denominator. A TLS
  1.3-only server is unsupported by Sikt and fails testing on ssltest.feide.no.
- Cipher suites: FEIDE lists twelve acceptable suites and requires support for at
  least one of them. We will use the four strongest and ease towards the full list
  if Sikt fails to connect.

  Starting set:

  - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xc02c)
  - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384   (0xc030)
  - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xc02b)
  - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   (0xc02f)

  The remaining eight, in descending order of strength:

  - TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA    (0xc00a)
  - TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA      (0xc014)
  - TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA    (0xc009)
  - TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA      (0xc013)
  - TLS_RSA_WITH_AES_256_GCM_SHA384         (0x009d)
  - TLS_RSA_WITH_AES_128_GCM_SHA256         (0x009c)
  - TLS_RSA_WITH_AES_256_CBC_SHA            (0x0035)
  - TLS_RSA_WITH_AES_128_CBC_SHA            (0x002f)

- TLSProtocolMin 3.3 (TLS 1.2), per the requirement above.
- The norEdu schema is loaded as delivered by Sikt (schema/52-noredu.ldif)
- The directory carries one organisation entry (norEduOrg) with the organisation
  number, the legal name, the acronym and the schema version. The proxy builds it
  from the env file at startup; nothing is stored.
- The organisation number must match Brønnøysundregisteret exactly. A mismatch
  breaks service activation for individual units. NVI is 970955623.
- Sikt has an LDAP crawler which reads the whole subtree under the base DN every 12
  hours, with every attribute, to find faults. It binds as a system user which NVI
  creates and whose credentials NVI gives to Sikt; Sikt has no service account of
  its own. At login, FEIDE also binds as the user to check the password. LDAP ACLs
  must permit both.
- The NVI FEIDE proxy exposes only the minimal attribute set: the mandatory attributes
  plus displayName, mail, mobile, eduPersonAffiliation and eduPersonScopedAffiliation.
  We operate on an allowlist, not a denylist. Anything beyond it is added when a
  specific service requires it.
- Attribute hygiene enforced by the FEIDE validator:
  - eduPersonPrincipalName contains no uppercase characters.
  - uid contains no non-ASCII characters.
  - schacHomeOrganization equals the realm part of eduPersonPrincipalName.
  - No leading, trailing or doubled whitespace in
    - cn
    - displayName
    - givenName
    - mail
    - norEduPersonLegalName
    - sn
    - postalAddress.
  - mobile holds a valid phone number in international format. A number with
    +47, or with no country code, must be a valid Norwegian number (+47 and
    eight digits); a number with another country code only needs at least
    three digits (Sikt, 15.10.2026).
- Browser access: any client network that filters outbound web traffic by
  allowlist must permit
  - idp.feide.no
  - auth.dataporten.no
  - api.dataporten.no
  - groups-api.dataporten.no
  FEIDE login in the browser cannot complete otherwise.

### Active Directory constraints

The FEIDE proxy holds no user data of its own. Every user attribute is read live from
Active Directory, so the rules below are Active Directory rules, not proxy rules.

- Linux services authenticate through PAM and NSS which need LDAP and Kerberos.
  Entra ID speaks Graph, OIDC and SAML and none of those use LDAP or Kerberos,
  so Entra ID cannot answer what Linux asks. A local Active Directory node is
  therefore required, on the Windows side.
- Usernames can never be reused. A VI number must belong to one person forever. 
  FEIDE identities depend on the username. A reused username silently grants a new
  person the old person's access. The four-digit VI pool holds 10000 numbers and
  about 3000 are consumed. The pool will have to be widened before the number scheme
  runs out.
- Only people reach FEIDE. An account is a person when its sAMAccountName
  matches FEIDE_PEOPLE_ACCOUNT_PATTERN and is not on
  FEIDE_PEOPLE_ACCOUNT_BLOCKLIST; shared mailboxes, rooms, instruments, admin
  and service accounts do not.
- These accounts must not appear in FEIDE either, even when they are people:
  - disabled accounts. Otherwise, disabling an account stops the person from
    logging in at NVI but leaves them logging in to FEIDE services with the
    same credentials;
  - accounts whose info (Notes) field contains "skjulmeg" ("hide me"). The
    Active Directory administrator keeps the marker on purpose;
  - accounts whose description contains "Ekstern bruker". External users must
    not log in to FEIDE;
  - accounts whose accountExpires date has passed but which are still enabled;
  - accounts whose mobile or telephoneNumber holds the placeholder
    +4700000000, which Support puts on hidden and disabled accounts that have
    no real number.

  The proxy leaves them out of every reply. A bind as one of them is refused
  with invalid credentials, as if the account did not exist, and the real
  reason is logged on a FILTERED line.
- The mail attribute in Active Directory is the authoritative source for an
  email address of a person. NVI runs hybrid Exchange and the sync only goes one
  way, local to Entra ID. The consequence is that an address added in the cloud
  never reaches Active Directory. Since FEIDE utilizes whatever Active Directory
  outputs, employees will have to use their viXXXX@vetinst.no address, unless
  there is a way to mirror aliases. For example, under the current setup, 
  george.marselis@vetinst.no could not be used as a FEIDE sign-in address.
- The mobile and telephoneNumber attributes are both filled in when an account
  is created, in international format with no spaces: +47 and eight digits for
  a Norwegian number, + and the country code for a foreign one. Secondary
  numbers go in otherMobile, in the same format.
- When the validator rules above are broken, we fix the data in Active Directory.
  We should not have workarounds in the proxy.
- Active Directory carries no eduPerson or inetOrgPerson classes. In NVI AD, cn 
  holds the username and displayName is surname-first ("Marselis, George"). FEIDE
  requires displayName and cn to hold the name as first name then last name, e.g.
  "George Marselis". OpenLDAP's rwm overlay can rename attributes but cannot
  change their values, so slapd hands every request under ou=people to a small
  Python program (scripts/feide_people.py, over OpenLDAP's back-sock) which
  reads Active Directory and builds the eduPerson and inetOrgPerson entry.
  The same program lowercases eduPersonPrincipalName and turns "å", "æ", "ø"
  and "ö" in uid and mail into "a", "ae", "o" and "o", since FEIDE takes those
  two in ASCII only.

### Implementation

- The public certificates for NVI come from TrustZone over ACME, issued by GlobalSign. 
- Two-factor authentication is considered mandatory for this stage of the project.
- Some attributes have no source in Active Directory. eduPersonAffiliation is one:
  every NVI employee carries the same two values, member and employee, so nothing
  per user needs storing. Values like this are given to the container as
  environment variables and written into the configuration template at startup.
- The norEdu schema file states no version of its own, so norEduOrgSchemaVersion
  is set by hand in the env file (NOREDUORGSCHEMAVERSION, currently 2.0) and used for the
  organisation entry at startup.
- No text from a request reaches Active Directory. The proxy fetches people with
  a fixed filter and evaluates Sikt's filter itself. An account name taken from a
  request (a uid in a filter, a search base or a bind DN) is accepted only when it
  holds letters, digits, ".", "-" and "_" and matches the account pattern; it is
  then rebuilt from the program's own character list, and only the rebuilt name
  is sent to Active Directory. The bind password is the one value passed on as
  sent, since Active Directory has to check it.


## Operation

The virtual machine is (mostly) immutable. There is no interactive login.
The logs for slapd are sent off the machine at build time; changing its
destination or level, like any other change, means rebuilding the machine from
the repository and replacing it. Nothing is edited in place. The certificate is
issued fresh at every build, so the machine is rebuilt before it expires.

The container holds no configuration of its own. At start it reads these
files from the virtual machine, mounted into it one by one:

- /etc/feide/env: the settings orchestrator.sh discovered and wrote on the
  virtual machine (domain, organisation number, Active Directory server, Sikt
  addresses and the rest). The entrypoint refuses to start if any value is
  missing.
- /etc/krb5.keytab: the machine keytab from join-domain.sh, used for the
  Kerberos bind to Active Directory.
- /etc/pki/tls/certs/feide.crt and /etc/pki/tls/private/feide.key: the
  public certificate, with its chain, and the key for the LDAPS name.
- /etc/pki/tls/certs/ad-ca.crt: the CA that signed the Active Directory
  LDAPS certificate.

On the machine that runs the scanner, /etc/feide is also where it looks for
its exceptions file, scanner-exceptions.tsv.
