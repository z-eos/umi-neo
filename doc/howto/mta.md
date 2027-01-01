# MTAs: add, remove

The names and how to apply LDIF: [README](../README.md#names-used-here).

## In short

**1. [Add an MTA](#add-an-mta)**

1.1. create the object `uid=repl-MTA-ID-XXX` in ou=repl,ou=system  
1.2. create the object `ou=MTA-ID-XXX` in ou=Sendmail  
1.3. create in it the objects `ou=aliases`, `sendmailMTAMapName=access` and `sendmailMTAMapName=mailer`  
1.4. create in the map `access` the objects of the hosts that may send mail through this MTA  
1.5. add each of its [mail domains](mail-domain.md#add-a-mail-domain)  
1.6. on the new host, copy `slapd.conf` and the directory `schema` from an MTA that works, and start slapd

**2. [Remove an MTA](#remove-an-mta)**

2.1. remove or move each of its [mail domains](mail-domain.md)  
2.2. on the host, stop and disable slapd, and delete its database  
2.3. delete the objects of its branch in ou=Sendmail  
2.4. delete the object `uid=repl-MTA-ID-XXX`

## The objects of an MTA

```
dc=foobar
|- ou=system
|  `- ou=repl
|     `- uid=repl-MTA-ID-XXX                         login of the replica
|           seeAlso: ou=MTA-ID-XXX,ou=Sendmail,...      it reads this branch
|           seeAlso: sendmailMTAMapName=mailer,ou=...   and the mail accounts of the
|                                                       domains in this map
|           seeAlso: ou=mailfromd,ou=Sendmail,...       and this branch
|- ou=Sendmail
|  |- ou=mailfromd                                   common to all MTAs
|  `- ou=MTA-ID-XXX
|     |- ou=aliases
|     |- sendmailMTAMapName=access
|     |  |- sendmailMTAKey=Connect:IP, ClientConn:IP, ClientRate:IP
|     |  `- sendmailMTAKey=To:NEW-MAIL-DOMAIN        <- one for each domain
|     `- sendmailMTAMapName=mailer
|        `- sendmailMTAKey=NEW-MAIL-DOMAIN           <- one for each domain
`- ou=People
   `- uid=USER
      `- authorizedService=mail@NEW-MAIL-DOMAIN      made by Umi
         `- uid=LOGIN                                made by Umi
```

MTA-ID-XXX is the name of the replica without `repl-`. The branch may have
another name, as that of a cluster: then `seeAlso` and `sendmailMTACluster`
have that name.

What each `seeAlso` brings: [replication.md](../ldap/replication.md#what-a-replica-receives).

## Add an MTA

Create all objects before slapd starts on the new host. The first start then
loads everything.

**The login of the replica.** `slappasswd` makes the hash:

```ldif
dn: uid=repl-MTA-ID-XXX,ou=repl,ou=system,dc=foobar
changetype: add
objectClass: top
objectClass: account
objectClass: simpleSecurityObject
objectClass: authorizedServiceObject
description: MTA-ID-XXX SyncRepl account
ou: system
uid: repl-MTA-ID-XXX
userPassword: {SSHA}HASH-FROM-SLAPPASSWD
seeAlso: ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
seeAlso: sendmailMTAMapName=mailer,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
seeAlso: ou=mailfromd,ou=Sendmail,dc=foobar
```

If the UNIX groups of the host come from LDAP (`group:` in `/etc/nsswitch.conf`
has `ldap`), add one more value: `seeAlso: ou=group,dc=foobar`.

**Its branch.** 2.3.4.5 stands for a host and 1.2.3 for a network that may send
mail through this MTA: repeat these objects for each one, or leave them out.

```ldif
dn: ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: organizationalUnit
ou: MTA-ID-XXX

dn: ou=aliases,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: organizationalUnit
ou: aliases

dn: sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
sendmailMTACluster: MTA-ID-XXX
sendmailMTAMapName: access

dn: sendmailMTAMapName=mailer,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
sendmailMTACluster: MTA-ID-XXX
sendmailMTAMapName: mailer

dn: sendmailMTAKey=Connect:127.0.0.1,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: connections
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: Connect:127.0.0.1
sendmailMTAMapName: access
sendmailMTAMapValue: RELAY

dn: sendmailMTAKey=ClientConn:127.0.0.1,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: unlimited number of connections per ConnectionRateWindowSize
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: ClientConn:127.0.0.1
sendmailMTAMapName: access
sendmailMTAMapValue: 0

dn: sendmailMTAKey=ClientRate:127.0.0.1,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: unlimited number of connections per ConnectionRateWindowSize
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: ClientRate:127.0.0.1
sendmailMTAMapName: access
sendmailMTAMapValue: 0

dn: sendmailMTAKey=Connect:2.3.4.5,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: connections
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: Connect:2.3.4.5
sendmailMTAMapName: access
sendmailMTAMapValue: RELAY

dn: sendmailMTAKey=ClientConn:2.3.4.5,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: unlimited number of connections per ConnectionRateWindowSize
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: ClientConn:2.3.4.5
sendmailMTAMapName: access
sendmailMTAMapValue: 0

dn: sendmailMTAKey=ClientRate:2.3.4.5,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: unlimited number of connections per ConnectionRateWindowSize
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: ClientRate:2.3.4.5
sendmailMTAMapName: access
sendmailMTAMapValue: 0

dn: sendmailMTAKey=1.2.3,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: add
objectClass: top
objectClass: sendmailMTA
objectClass: sendmailMTAMap
objectClass: sendmailMTAMapObject
description: all 1.2.3 network
sendmailMTACluster: MTA-ID-XXX
sendmailMTAKey: 1.2.3
sendmailMTAMapName: access
sendmailMTAMapValue: RELAY
```

**Its domains.** The two objects of each one, as in
["Add a mail domain"](mail-domain.md#add-a-mail-domain).

**slapd on the master.** Nothing to change: the rules apply to every object in
ou=repl,ou=system.

**slapd on the new host.** Copy `slapd.conf` and the whole directory `schema`
from an MTA that works: the schema files of the package are not enough. Without
such an MTA start with the [example](../examples/slapd.conf.mta). Change
`binddn`, `credentials` and the name of the old MTA wherever it occurs.

| What | Must be |
|---|---|
| /usr/local/etc/openldap/slapd.conf | owner root:ldap, mode 640 |
| /usr/local/etc/openldap/slapd.d | must not exist |
| `directory` of slapd.conf | empty, owner ldap:ldap, mode 700 |
| /etc/rc.conf | `slapd_enable="YES"`, `slapd_cn_config="NO"`, and `slapd_flags` as on the old MTA |

Then `service slapd start`, and check as in
["Add a mail domain"](mail-domain.md#add-a-mail-domain).

## Remove an MTA

1. Remove or move each of its domains: [mail-domain.md](mail-domain.md). When
   moving, the old MTA need not be loaded anew.
2. On the host: stop slapd, set `slapd_enable="NO"`, and delete its database
   directory and the `.old` one, if there is one. They hold password hashes.
3. On the master, delete its branch and then its login. Anything else in the
   branch has to be deleted before the object above it:

```ldif
dn: sendmailMTAKey=1.2.3,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAKey=ClientRate:2.3.4.5,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAKey=ClientConn:2.3.4.5,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAKey=Connect:2.3.4.5,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAKey=ClientRate:127.0.0.1,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAKey=ClientConn:127.0.0.1,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAKey=Connect:127.0.0.1,sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAMapName=mailer,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: sendmailMTAMapName=access,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: ou=aliases,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
changetype: delete

dn: uid=repl-MTA-ID-XXX,ou=repl,ou=system,dc=foobar
changetype: delete
```
