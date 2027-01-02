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

| | admin | coadmin | hr, writes via Umi only | user |
|---|---|---|---|---|
| Admins and their service accounts | everything | read, no hashes | read, no hashes | [other people](#other-people) |
| Coadmins and theirs | everything | change | read, no hashes | [other people](#other-people) |
| Everybody else: root accounts | everything | change | read, no hashes; [add, modify](#hr) | [other people](#other-people) |
| Everybody else: service accounts | everything | change | read, no hashes | [other people](#other-people) |
| Roles, groups in ou=group,ou=system | everything | read | read | read |
| The rest of ou=system | everything | read, no hashes | nothing | nothing |
| Projects | everything | change | read, add, modify | read |
| Groups, organizations | everything | change | read | read |
| PGP keys | everything | change | change | read; via Umi: change |
| Map `mailer` of an MTA | everything | read | read | nothing |
| DHCP, RADIUS, machines, netgroups, OpenVPN servers, the rest of Sendmail, all other branches | everything | change | read | nothing |
| Access log, cn=monitor | everything | nothing | nothing | nothing |

"Change" is add, modify, rename and delete. "Hashes" are `userPassword`, and
`umiUserBackup`, which has them in it.

- No other rule limits an admin, from any address. [slapo-unique](unique.md)
  does.
- Only an admin changes the map `mailer`, because it decides
  [whose accounts a replica gets](replication.md#what-a-replica-receives).
- Without a login nothing can be read, from localhost neither.
- The configuration of slapd is a file. No role can change it through LDAP.

## hr

hr adds and modifies root accounts and projects. What hr may read, it reads
without secrets: `userPassword`, `umiUserBackup`, `userPKCS12` and those of
DHCP, RADIUS and Asterisk. For its own account hr is a [user](#the-own-account).

hr can not:
- delete or rename a person or a project
- add or modify service accounts of others
- set a password or an SSH key (`sshPublicKey`, `grayPublicKey`) in the account
  of another person: with it hr could log in as that person. An admin or a
  coadmin does it

slapd checks single attributes only when an entry is modified. So hr can still
add a new root account with a password or a key in it.

## The own account

A user:
- reads it and the own service accounts, but not `umiUserBackup`
- via Umi: changes the password of the root account and of the own service
  accounts, the SSH and GPG keys and the photo
- via Umi: creates own service accounts, but can not delete them

A service account changes its own password via Umi or from the Roundcube hosts.

802.1X accounts (`dot1x-eap-*`) are an exception: their owner can neither
create them nor change their passwords. Only admins and coadmins can.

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
