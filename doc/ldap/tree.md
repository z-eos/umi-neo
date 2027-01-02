# The LDAP tree

Names in capitals stand for a value, see the table of names in
[README.md](../README.md). The names of the branches are examples: Umi takes
them from `ldap.object` in `umi.yml`.

## What is where

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="tree-dark.svg">
  <img alt="The branches below dc=foobar and the entries in them" src="tree.svg">
</picture>

Only the attributes that matter most are shown. An account of a user is
everything below its `uid=USER`: one service branch for each service and
domain, with the service accounts below it.

## What names what

An arrow goes from an attribute to the entry it names. slapd does not check
these references: after a delete or a rename an attribute can name an entry
that is not there any more.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="references-dark.svg">
  <img alt="Attributes whose value names another entry" src="references.svg">
</picture>

| How the entry is named | Attributes |
|---|---|
| by its DN | `o`, `radiusGroupName`, `member`, `seeAlso` |
| by the uid of the root account | `memberUid`, `uid` of a DHCP host, `sudoUser`, `sargonUser`, the user in `nisNetgroupTriple` |
| by the name of a group | `sudoUser` as `%GROUP`, `sargonUser` as `+GROUP` |
| by a number | `gidNumber` of a root account |
| by the name of a machine | `sudoHost`, `sargonHost`, the host and domain in `nisNetgroupTriple` |
| by the name of a project | `grayAssociatedProject` as `PROJECT:ENV` or `PROJECT` |
| by the service and domain | `authorizedService` of a replica and of an OpenVPN server |
| by the domain | `sendmailMTAKey` in the map `mailer` |

More about them: roles in [access.md](access.md), replicas in
[replication.md](replication.md), the entries of an MTA in
[mta.md](../howto/mta.md).

## Changing the diagrams

Edit [tree.gv](tree.gv) or [references.gv](references.gv), then make the
pictures again. `dot` is in the package graphviz, the font is DejaVu Sans.

    cd doc/ldap
    for i in tree references; do
        dot -Tsvg $i.gv -o $i.svg
        sed -f dark.sed $i.gv | dot -Tsvg -o $i-dark.svg
    done

A PNG, for example to send it to somebody:

    dot -Tpng -Gdpi=150 tree.gv -o tree.png
    sed -f dark.sed tree.gv | dot -Tpng -Gdpi=150 -o tree-dark.png

A new colour needs a line in [dark.sed](dark.sed).
