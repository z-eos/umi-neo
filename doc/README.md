# Documentation of Umi

What a single module or script does is in its POD: `perldoc lib/Umi/Ldap.pm`.
The keys of `umi.yml` are described by `script/umi-config help`. Here is what
does not belong to one module.

| File | What is in it |
|---|---|
| **ldap/** | **how the LDAP server is set up, and why** |
| [ldap/access.md](ldap/access.md) | who may read and change what |
| [ldap/replication.md](ldap/replication.md) | what a replica receives, and how to load it anew |
| [ldap/unique.md](ldap/unique.md) | which uid must be unique |
| **howto/** | **steps, with the full LDIF** |
| [howto/mail-domain.md](howto/mail-domain.md) | add, remove, move a mail domain |
| [howto/mta.md](howto/mta.md) | add, remove an MTA |
| **examples/** | **files to copy and adapt** |
| [examples/slapd.conf.master](examples/slapd.conf.master) | slapd.conf of the master |
| [examples/access.conf](examples/access.conf) | its access rules |
| [examples/unique.conf](examples/unique.conf) | its rules for slapo-unique |
| [examples/slapd.conf.mta](examples/slapd.conf.mta) | slapd.conf of an MTA |
| [examples/reload-replica.sh](examples/reload-replica.sh) | replaces a damaged database of a replica |
| **others** | |
| [model-ldap-objects.gv](model-ldap-objects.gv) | graph of the LDAP objects; `sh do` makes a PDF of it |
| [nonadmin-ui.yml](nonadmin-ui.yml) | draft of a page for users who are not admins |

## Names used here

| Name | Stands for |
|---|---|
| `dc=foobar` | the suffix |
| `MASTER` | the host of the LDAP server that Umi writes to |
| replica | another slapd, which copies a part of the master |
| `MTA-ID-XXX` | the name of an MTA, a mail host with a replica |
| `NEW-MAIL-DOMAIN` | a mail domain |
| `SERVICE@DOMAIN` | a service in a domain, as `mail@foo.bar` |
| root account | `uid=USER,ou=People,dc=foobar` |
| service branch | `authorizedService=SERVICE@DOMAIN,uid=USER,ou=People,dc=foobar` |
| service account | `uid=LOGIN,authorizedService=SERVICE@DOMAIN,uid=USER,ou=People,dc=foobar` |

Domains, hosts and addresses in the examples are made up.

## Applying LDIF

On the master, as admin:

    ldapmodify -x -D "cn=admin,dc=foobar" -W -f FILE.ldif

## Changing the configuration of slapd

Edit the file, then check it and restart slapd:

    slaptest -u -f /usr/local/etc/openldap/slapd.conf && service slapd restart

The directory `slapd.d` must not exist beside `slapd.conf`: slapd would use it
instead.

## Adding to this documentation

- `ldap/` explains, `howto/` gives steps, `examples/` has real files.
- Each fact stands in one file, the others link to it.
- Only made-up names and addresses, no passwords or hashes: git keeps them
  for ever.
- A new file gets a line in the table above.
