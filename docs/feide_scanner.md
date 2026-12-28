# feide_scanner.py

The scanner checks the user entries of a directory against the rules
the FEIDE validator applies, so problems are found and fixed before the
FEIDE customer portal reports them. Against Active Directory it also
works as a general health check of the user data: leavers, inactive
accounts, missing phone numbers and names that disagree between fields.

It only reads. It never changes the directory.

## Requirements

- python3 and python3-ldap.
- A Kerberos ticket (kinit) for an account that may read the
  directory. The scanner binds with SASL GSSAPI only.
- Write access to /var/lib/feide for the state file, or --state
  pointing somewhere writable.
- Read access to /etc/feide/scanner-exceptions.tsv when exceptions are
  used, or --exceptions pointing at the file.

## Running it

Every account, from the repository root:

    scripts/feide_scanner.py --uri ldap://dc01.example.no

One account:

    scripts/feide_scanner.py --uri ldap://dc01.example.no --account ab1234

Only accounts that are people, leaving out one shared account:

    scripts/feide_scanner.py --uri ldap://dc01.example.no --account-pattern 'ab[0-9]{4}' --blocklist ab0001

Only the findings for some attributes, comma separated:

    scripts/feide_scanner.py --uri ldap://dc01.example.no --only mail,mobile

--only takes the attribute names in the third column of the output;
an unknown name stops the scanner with the list of valid ones. Tab
completion for them, installed once:

    cp scripts/feide_scanner.bash-completion /etc/bash_completion.d/feide_scanner

Every account except some, comma separated:

    scripts/feide_scanner.py --uri ldap://dc01.example.no --exclude ab1234,ab5678

--blocklist (space separated) and --exclude (comma separated) are
shortcuts for the ignore file: each name becomes a rule for this run
that matches the whole uid, case ignored, and the scanner prints a
warning for it on standard error:

    scripts/feide_scanner.py: internal ignore rule used, adding --exclude to rule: sAMAccountName:^ab1234$

Like a rule of the file, it leaves the account out of the scan and the
state file and gets its own IGNORED line. An account that is always left
out belongs in the ignore file.

--realm (example.no) and --base (DC=EXAMPLE,DC=NO) are derived from
the host in --uri; pass them to override. --help lists every option.

## Active Directory or OpenLDAP

The scanner reads the root DSE of the server. When supportedCapabilities
lists 1.2.840.113556.1.4.800 the server is Active Directory, otherwise
it is OpenLDAP. --server ad or --server openldap skips the detection.
The server type picks the defaults:

|                | Active Directory                              | OpenLDAP                                 |
|----------------|-----------------------------------------------|------------------------------------------|
| people         | (objectCategory=person)(objectClass=user)     | (objectClass=norEduPerson)               |
| disabled       | left out unless --include-disabled            | not applicable                           |
| uid            | sAMAccountName                                | uid                                      |
| ePPN           | userPrincipalName                             | eduPersonPrincipalName                   |
| AD checks      | yes                                           | no                                       |
| state file     | /var/lib/feide/scanner-last-ad.tsv            | /var/lib/feide/scanner-last-openldap.tsv |

--uid-attr, --eppn-attr, --filter and --state override the defaults.

## What it checks

The rules and where each comes from are in feide_scanner_rules.md.
--account-pattern leaves out accounts that are not people (shared
mailboxes, rooms, admin and service accounts) on either server type.
The pattern must match the whole uid, case ignored.

## The ignore file

The scanner reads the same ignore file as feide_people.py,
/etc/feide/ignore (or --ignore); the repository holds the rules of NVI
in config/ignore. One rule per line, attribute:pattern: an account is
left out when any value of that attribute contains the pattern, a
regular expression, with case ignored. An account that matches the
account pattern but is not a person goes in as sAMAccountName:^<name>$.

An account the file matches is not checked and not written to the state
file, because it never reaches FEIDE. The totals end with one IGNORED
line per rule with the number of accounts it left out, 0 included, so a
rule that hides nobody shows.

For a pattern that is plain text, such as skjulmeg, the scanner also
reports values that are close to it but do not contain it, such as
"skulmeg" or "Skjul meg": feide_people.py does not match those, so the
account reaches FEIDE. A pattern written as a regular expression, such
as ^\+4700000000$, is not checked this way; writing a short pattern as
a regular expression, for example ^ab$, keeps it out of the check.

The file must exist, be owned by root and be writable by root alone, or
the scanner stops. A bad line is printed as an ALARM on standard error
and left out.

## Output

One line per finding, then one TOTAL line per message with the number
of accounts it applies to:

    <status>	<DN>	<attribute>	<message>	<value>
    TOTAL	<count>	<message>
    IGNORED	<count>	<ignore file> line <n>, --blocklist or --exclude: <attribute>:<pattern>

The status is empty for an open finding, EXCEPTED (followed by the
reason after the value), INFO (information, not a failure: it does not
count in the exit code and is not written to the state file) or NEW. Every column is padded with spaces to
its widest value and followed by a tab, so the columns line up on screen
and the output still splits on tabs; the finding lines and the TOTAL
lines are each aligned on their own. Strip the padding when reading a
field.

## Exceptions

Findings a person has accepted, for example while waiting on someone's
reply, go in /etc/feide/scanner-exceptions.tsv (or --exceptions), one
per line, tab separated:

    <uid>	<attribute or *>	<until YYYY-MM-DD>	<reason>

For example:

    ab1234	mobile	2026-11-30	foreign number, waiting on the user

A finding for that uid and attribute (* for every attribute of the
account) prints on an EXCEPTED line with the reason and stays out of
the totals, the state file and the exit code. From the day after the
until date the finding comes back, so no exception lasts for ever
without someone renewing it. Lines starting with # and empty lines are
ignored; a missing file means no exceptions. A malformed line stops the
scanner with the file name and line number.

## Changes since the previous scan

Every full scan saves its findings to the state file and compares them
with the scan before it. A finding the previous scan did not have is
printed again on a NEW line; the totals end with the number of new and
fixed findings. The first scan has nothing to compare with. Scans
narrowed with --account or --filter neither read nor save the state
file, so a check of one account never replaces the baseline.

## Mailing the report

With --mail-relay and --mail-to the report is printed as usual and the
same text goes out as one plain-text mail through the relay, with no
authentication. --mail-relay takes host or host:port, such as
smtp.example.no:587; without a port it uses port 25:

    scripts/feide_scanner.py --uri ldap://dc01.example.no --mail-relay smtp.example.no --mail-to it@example.no

The sender defaults to feide-scanner@<host of --uri>; --mail-from
overrides it. The three options are also read from the environment as
FEIDE_CHECK_MAIL_RELAY, FEIDE_CHECK_MAIL_TO and FEIDE_CHECK_MAIL_FROM,
for cron. Without --mail-relay nothing is mailed.

The relay is checked (connect, EHLO, QUIT) before the directory is
read, so a dead relay stops the scanner at once with exit code 2
instead of after the whole scan. A relay that refuses the finished
report also gives exit code 2; the report is still on stdout.

## Exit codes

- 0: no findings, or only excepted ones.
- 1: findings.
- 2: an LDAP error, the state file could not be saved, or the mail relay
  did not answer or did not accept the report.

## Limits

- The scanner binds with SASL GSSAPI only. The proxy in this repository
  lets only the Sikt system user search, so the scanner cannot read the
  proxy until it is given a way in.
- Searches are paged, since Active Directory stops an unpaged search at
  1000 entries. The proxy does not page. A search with the paging control
  returns every entry in one reply, and a search that marks the control as
  critical is refused with "Critical extension is unavailable" (12).
