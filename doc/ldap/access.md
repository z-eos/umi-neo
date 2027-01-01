# Who may read and change what

The rules are in `access.conf` on the master, which its `slapd.conf` includes:
[example](../examples/access.conf). How to change it:
["Changing the configuration of slapd"](../README.md#changing-the-configuration-of-slapd).

## Roles

A role is the value `memberUid: USER` in one of these objects:

    cn=admin,ou=roles,ou=group,ou=system,dc=foobar
    cn=coadmin,ou=roles,ou=group,ou=system,dc=foobar
    cn=hr,ou=roles,ou=group,ou=system,dc=foobar

The branch is `ldap.object.system_role.base` in `umi.yml`. A user has one role
only. It counts for the root account, never for a service account with the
same uid. No other group gives rights in LDAP.

"Via Umi" means: from the address of the Umi host. slapd can not see which
program is connected, so every program on that host counts as Umi.

| | admin | coadmin | hr | user |
|---|---|---|---|---|
| Admins and their service accounts | everything | read, no hashes | read, no hashes | [other people](#other-people) |
| Coadmins and theirs | everything | change | read, no hashes | [other people](#other-people) |
| Everybody else in ou=People | everything | change | read, hashes too; via Umi: change | [other people](#other-people) |
| Roles, groups in ou=group,ou=system | everything | read | read | read |
| The rest of ou=system | everything | read, no hashes | nothing | nothing |
| Projects | everything | change | read; via Umi: change | read |
| Groups, organizations | everything | change | read | read |
| PGP keys | everything | change | read; via Umi: change | read; via Umi: change |
| Map `mailer` of an MTA | everything | read | read | nothing |
| DHCP, RADIUS, machines, netgroups, OpenVPN servers, the rest of Sendmail, all other branches | everything | change | read | nothing |
| Access log, cn=monitor | everything | nothing | nothing | nothing |

"Change" includes create and delete. "Hashes" are `userPassword`, and
`umiUserBackup`, which has them in it.

- No other rule limits an admin, from any address. [slapo-unique](unique.md)
  does.
- Only an admin changes the map `mailer`, because it decides
  [whose accounts a replica gets](replication.md#what-a-replica-receives).
- Without a login nothing can be read, from localhost neither.
- The configuration of slapd is a file. No role can change it through LDAP.

## The own account

A user:
- reads it and the own service accounts, but not `umiUserBackup`
- via Umi: changes the password of the root account and of the own service
  accounts, the SSH and GPG keys and the photo
- via Umi: creates own service accounts, but can not delete them

A service account changes its own password via Umi or from the Roundcube hosts.

802.1X accounts (`dot1x-eap-*`) are an exception: their owner can neither
create them nor change their passwords. hr, via Umi, can change and block
them, but not create or delete them. Only admins and coadmins can do all.

Nobody but an admin can create a service account with the uid of the root
account of somebody else.

## Other people

A user finds and reads of everybody else:

| Entry | Attributes |
|---|---|
| root account | `uid`, `cn`, `sn`, `givenName`, `displayName`, `mail`, `telephoneNumber`, `mobile`, `title`, `jpegPhoto` |
| mail, xmpp and matrix accounts | `uid`, `authorizedService` |
| other service accounts | nothing |

## Replicas

A replica reads what its own object in ou=repl,ou=system names, with password
hashes, and nothing else: see [replication.md](replication.md).
