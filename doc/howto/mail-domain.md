# Mail domains: add, remove, move

For a domain on an MTA that exists. A new MTA comes first: [mta.md](mta.md),
where you also see [the objects in the tree](mta.md#the-objects-of-an-mta).
The names and how to apply LDIF: [README](../README.md#names-used-here).

A domain is two objects in the branch of the MTA, and its accounts.

## In short

**1. [Add a mail domain](#add-a-mail-domain)**

1.1. create the object `sendmailMTAKey=To:NEW-MAIL-DOMAIN` in the map `access`  
1.2. create the object `sendmailMTAKey=NEW-MAIL-DOMAIN` in the map `mailer`  
1.3. only if they name mail domains: add a record to `unique.conf` on the master and to `slapd.conf` on the MTA  
1.4. if Umi does not offer the domain yet: user menu, "Purge Cache"  
1.5. create the mail accounts in Umi; if they existed before 1.2, load the replica anew instead

**2. [Remove a mail domain](#remove-a-mail-domain)**

2.1. delete its mail accounts in Umi  
2.2. delete its objects from the maps `mailer` and `access`  
2.3. delete it from its project, and from the files of 1.3 if it is there

**3. [Move a mail domain to another MTA](#move-a-mail-domain-to-another-mta)**

3.1. create its two objects in the maps of the new MTA  
3.2. load the replica of the new MTA anew  
3.3. send the mail of the domain to the new MTA (MX, routes)  
3.4. delete its two objects from the maps of the old MTA  
3.5. load the replica of the old MTA anew

**The order matters.** Adding: first the objects, then the accounts. Removing:
first the accounts, then the objects. In another order the replica
[misses the change](../ldap/replication.md#when-a-change-does-not-arrive).

## Add a mail domain

`x.x.x.x` is the host that the mail goes to.

```ldif
dn: sendmailMTAKey=To:NEW-MAIL-DOMAIN,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: we allow entire NEW-MAIL-DOMAIN domain
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: To:NEW-MAIL-DOMAIN
sendmailMTAMapName: access
sendmailMTAMapValue: RELAY

dn: sendmailMTAKey=NEW-MAIL-DOMAIN,sendmailMTAMapName=mailer,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: NEW-MAIL-DOMAIN
sendmailMTAMapName: mailer
sendmailMTAMapValue: esmtp:[x.x.x.x]
```

`access` lets the mail for the domain in. `mailer` says where it goes, and
[gives the replica the accounts](../ldap/replication.md#what-a-replica-receives).

**Configuration of slapd.** Nothing to change, with two exceptions:

| File | Exception |
|---|---|
| `unique.conf` on the master | if it has one line for each mail domain instead of one with `mail@*`, [add a line](../ldap/unique.md#uniqueconf) |
| `slapd.conf` on the MTA | if it names mail domains, add the new one in the same way |

[Check and restart](../README.md#changing-the-configuration-of-slapd) slapd
where you changed something.

**Accounts.** Create them in Umi. It offers the domains of the map `mailer`, if
`umi.yml` has `ldap.object.mta.base`, and those that it finds in projects,
machines, netgroups, existing accounts and DNS. The list is cached: if the new
domain is not in it yet, choose "Purge Cache" in the user menu.

If the accounts existed before the two objects,
[load the replica anew](../ldap/replication.md#loading-a-replica-anew).

**Check** on the MTA: `getent passwd LOGIN` shows an account of the domain, and
a message to it arrives.

## Remove a mail domain

1. Delete the mail accounts of the domain in Umi, with their service branches
   `authorizedService=mail@NEW-MAIL-DOMAIN`.
2. Delete its two objects:

```ldif
dn: sendmailMTAKey=NEW-MAIL-DOMAIN,sendmailMTAMapName=mailer,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAKey=To:NEW-MAIL-DOMAIN,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete
```

3. Delete it from `associatedDomain` of its project, and from `unique.conf`
   and `slapd.conf` if it is named there.

## Move a mail domain to another MTA

1. Create the two objects of ["Add a mail domain"](#add-a-mail-domain) in the
   branch of the new MTA.
2. [Load the new MTA anew](../ldap/replication.md#loading-a-replica-anew), since
   the accounts exist already. Check it.
3. Send the mail of the domain there (MX, routes).
4. Delete the two objects from the branch of the old MTA, as in
   ["Remove a mail domain"](#remove-a-mail-domain).
5. Load the old MTA anew. Without this it keeps the accounts with their
   password hashes.
