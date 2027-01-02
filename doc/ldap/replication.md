# Replicas

A replica is not a full copy of the master. slapd on the replica logs in to
the master as `uid=repl-XXX,ou=repl,ou=system,dc=foobar` (`binddn` of
`syncrepl`) and asks for everything below `dc=foobar`. The master sends only
what this object allows.

The password and the data, hashes included, cross the network in clear text,
unless `syncrepl` has `starttls=critical` and the master has a certificate.

## What a replica receives

| Value in the object repl-XXX | What the replica receives |
|---|---|
| `seeAlso: ou=XXX,dc=foobar` or `ou=YYY,ou=XXX,dc=foobar` | this branch with all below it |
| `seeAlso: sendmailMTAMapName=mailer,ou=YYY,ou=Sendmail,dc=foobar` | the mail accounts of **each domain that is a `sendmailMTAKey` in this map** |
| `authorizedService: SERVICE@DOMAIN` | the accounts of this service in this domain |
| `authorizedService: SERVICE` | the accounts of this service in all domains |
| `authorizedService: dot1x-eap` | the accounts of all services `dot1x-eap-...` |

`authorizedService` needs the object class `authorizedServiceObject`. Accounts
come with their password hashes.

An MTA needs no `authorizedService`, the map is enough:

```
uid=repl-MTA-ID-XXX,ou=repl,ou=system,dc=foobar
   seeAlso: sendmailMTAMapName=mailer,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
      |
      v   the map has the key foo.bar
sendmailMTAKey=foo.bar,sendmailMTAMapName=mailer,ou=MTA-ID-XXX,ou=Sendmail,dc=foobar
      |
      v   so these come
authorizedService=mail@foo.bar,uid=USER,ou=People,dc=foobar
uid=LOGIN,authorizedService=mail@foo.bar,uid=USER,ou=People,dc=foobar
```

What does not come:
- the root accounts. `uid=USER,ou=People,dc=foobar` is on the replica only as
  an empty entry that holds the tree together, and searches do not show it
- accounts of other services and other domains
- any other branch, ou=system and the access log included

**A key in the map `mailer` has two meanings:** sendmail routes the mail of
the domain by it, and the replica gets the accounts of the domain. So do not
put a route there for a domain whose mailboxes are on another host: its
accounts would come to this MTA too.

## When a change does not arrive

The master sends only the changed entries that the replica may read. If only
the right to read an entry has changed, the entry itself has not, and the
master does not send it. For a mail domain this means:

| Order | What the master sends |
|---|---|
| domain to the map, then account | both |
| account, then domain to the map | only the map: **the account is missing** |
| account deleted, then domain from the map | both deletions |
| domain from the map, then account deleted | only the map: **the account stays** |

The same goes for a change of `seeAlso` or `authorizedService` in the object
repl-XXX, and of `access.conf`. A plain restart of slapd does not help: the
replica has to be loaded anew.

## Loading a replica anew

The replica then asks for everything that it may read, and deletes what it may
not read any more. The old data stays in use meanwhile.

On the host of the replica, never on the master, as root:

1. Find the number of the replica, the `rid` of `syncrepl`:

       grep -o 'rid=[0-9]*' /usr/local/etc/openldap/slapd.conf

2. Restart slapd once with the option `-c`, with that number for `001`:

       sh -c '. /etc/rc.conf; flags="$slapd_flags -c rid=001,csn=20000101000000.000000Z#000000#000#000000" /usr/local/etc/rc.d/slapd restart'

3. Check the service that uses the replica, on an MTA with
   `getent passwd LOGIN` and a message.

`csn` is the time of the last change that the replica has. With one from the
year 2000 the master sends all. Do not leave it out: then the new entries
come, but the old ones stay.

`flags` replaces `slapd_flags` of `/etc/rc.conf` for this start only, the next
restart is a plain one. If the load is interrupted, do step 2 again.

## A damaged database

If slapd does not start with its database any more, replace it with
[reload-replica.sh](../examples/reload-replica.sh):

    sh reload-replica.sh dc=foobar          # an empty database, loaded anew
    sh reload-replica.sh -back dc=foobar    # the old database back

The old database stays in `DIRECTORY.old`. It holds password hashes: delete it
when all works.
