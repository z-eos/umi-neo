# Which uid must be unique

1. The uid of a root account is unique among root accounts, and so is its
   `uidNumber`.
2. The uid of a service account is unique among the accounts of the same
   `SERVICE@DOMAIN`. In another service or domain the same uid is allowed.
3. A service account may have the uid of its own root account, but not that of
   another one. Only an admin can create such an account.

The overlay slapo-unique on the master checks 1 and 2. It limits admins too.
Number 3 is a rule in [access.conf](access.md), because slapo-unique can not
compare an entry with the one above it.

slapo-unique answers with the LDAP error 19, `constraintViolation`, and the
access rule with 50, `insufficientAccessRights`. Duplicates from before the
overlay stay as they are, but can not be made again.

## unique.conf

The rules are in `unique.conf` on the master, which its `slapd.conf` includes:
[example](../examples/unique.conf). slapo-unique can not take the domain from
the entry, so the service decides how many lines it needs:

| Service | Lines | A new domain |
|---|---|---|
| each uid ends in `@DOMAIN`, as mail | one, with `authorizedService=SERVICE@*` | needs nothing |
| the uid has no domain, as ssh-acc | one for each domain | needs a line, without it nothing is checked there |

A line for one domain:

    unique_uri ldap:///ou=People,dc=foobar?uid?sub?(&(authorizedService=SERVICE@DOMAIN)(!(uid=SERVICE@*_*)))

`(!(uid=SERVICE@*_*))` leaves out the service branches, whose uid is
`SERVICE@DOMAIN_LOGIN`.

Then [check and restart](../README.md#changing-the-configuration-of-slapd)
slapd.
