# Scanner rules

The rules scripts/feide_scanner.py checks, and where each one comes from.
How to run the scanner is in feide_scanner.md.

## FEIDE validator rules

From the error list of NVI in the FEIDE customer portal, retrieved
20.09.2026 22:01, with the answer of Sikt on phone numbers of 15.10.2026.
Checked on Active Directory and OpenLDAP.

1. eduPersonPrincipalName: lower case only. Not checked on Active
   Directory, since the proxy lowercases userPrincipalName on its way to
   FEIDE.
2. uid: ASCII only.
3. schacHomeOrganization must equal the realm part of
   eduPersonPrincipalName.
4. No leading, trailing or doubled whitespace in cn, displayName,
   givenName, mail, norEduPersonLegalName, sn or postalAddress.
5. mobile must be a valid phone number in international format. A
   number with +47, or with no country code, must be a valid Norwegian
   number: +47 and eight digits (+4792345678). A number with another
   country code only needs at least three digits (+43123456789).

## Schema rules

From the eduPerson and norEdu schema definitions. Checked on Active
Directory and OpenLDAP.

6. displayName, givenName, sn and eduPersonPrincipalName hold one value
   each.
7. No control characters in cn, displayName, givenName, mail, sn or
   postalAddress.
8. mail: ASCII only.
9. cn, sn, givenName, displayName, mail and eduPersonPrincipalName must
   be present. These are the mandatory attributes of FEIDE that come
   from Active Directory data; norEduPersonLegalName is built from
   givenName and sn. The others are hardwired in the proxy.
10. No two accounts share a uid or an eduPersonPrincipalName, since
    FEIDE would see them as one person.
11. eduPersonOrgUnitDN and eduPersonPrimaryOrgUnitDN must resolve to
    entries, and the primary unit must be among the units. These only
    produce results against the proxy, since Active Directory holds no
    eduPerson attributes.

## Active Directory rules

The rules NVI set for the data in Active Directory. Checked on Active
Directory only.

12. Disabled accounts are not checked unless --include-disabled, since
    they never reach FEIDE.
13. An account the ignore file matches does not reach FEIDE, so it is
    not checked; it is counted on the IGNORED line of its rule. For NVI
    that covers "skjulmeg" ("hide me") in info (Notes), "Ekstern bruker"
    in description and the placeholder +4700000000 in mobile or
    telephoneNumber (feide_scanner.md, The ignore file).
14. No longer used: "Ekstern bruker" is a rule of the ignore file
    (rule 13).
15. mobile and telephoneNumber are both filled in when an account is
    created; a missing one is reported.
16. telephoneNumber and otherMobile follow the same format as mobile
    (rule 5). Secondary numbers go in otherMobile, without spaces.
17. displayName is "Surname, Given", with the same names as sn and
    givenName.
18. An account never logged on, or with no logon in --stale-days
    (default 180), is reported. People who only use Microsoft 365 in
    the cloud show up here too, so check before disabling anyone.
19. An enabled account whose accountExpires date has passed is
    reported, since it still reaches FEIDE. An account whose date is
    still in the future is printed as INFO with the date: information,
    not a failure. INFO lines do not count in the exit code and are not
    written to the state file; once the date passes, the account is
    reported under this rule.
20. A value that does not contain a plain-text pattern of the ignore
    file but holds something close to it is reported, since
    feide_people.py does not match it and the account reaches FEIDE. Close means at most two letter changes away, after
    lower-casing and dropping everything but letters, for a word, two
    neighbouring words joined, or the whole value: "skulmeg", "skjul
    meg", "Skjul-Meg" for skjulmeg. These findings are printed last. A
    word that is close by chance goes in the exceptions file. Checked
    on either server type.

## Exceptions

A finding a person has accepted can be listed in the exceptions file
with a reason and an until date; see feide_scanner.md. It is then
reported as EXCEPTED instead of as a finding, until that date.

## Which accounts are people

On either server type, --account-pattern (a regular expression the
whole uid must match, case ignored) leaves out shared mailboxes, rooms,
admin and service accounts. A single account that matches the pattern
but is not a person goes in the ignore file as sAMAccountName:^<name>$,
or for one run in --blocklist or --exclude.
