package Test::Umi::Dir;

# -*- mode: cperl; eval: (follow-mode 1); -*-

use Mojo::Base -strict, -signatures;

use Exporter qw( import );
use Storable qw( dclone );

our @EXPORT_OK = qw( directory );

=head1 NAME

Test::Umi::Dir - a small directory for the fake LDAP's directory mode

=head1 SYNOPSIS

  use Test::Umi::Dir qw( directory );
  my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });

=head1 DESCRIPTION

C<directory($S)> returns DN =E<gt> attributes for: the base entry, the
root accounts of the fake users, service branches and service accounts
(with userPassword), groups, netgroups, machines, PGP keys and project
groups. Searches at or above these entries are then answered from it
with real scope and filter matching (see L<Test::Umi/STATE>).

  root account   service branch / service account
  jdoe           mail@example.org: jdoe@example.org
                 ssh-acc@example.org: jdoe_ssh
                 xmpp@example.org: (none, so not listed)
  boss           mail@example.org: boss@example.org
  noname         (no givenName)

  groups     admins: jdoe boss; devs: jdoe
  netgroups  ng1: (host1,jdoe,example.org) (host2,boss,example.org)
             ng2: (host3,jdoe,example.org)
  machines   host1.example.org host3.example.org (host2 is absent)
  pgp        "John Doe <jdoe@example.org>", "Big Boss <boss@example.org>",
             "Noname Person <noname@example.org>"
  projects   web_dev: jdoe; ops_core: jdoe boss

=cut

sub directory ($S) {
  my $D = 'dc=example,dc=org';
  my $P = "ou=People,$D";
  my %d = ( $D => { objectClass => [ 'top', 'dcObject', 'organization' ], dc => 'example', o => 'Example',
		    %{ $S->{base}->{$D} // {} } } );

  # root accounts: the fake users, so that login still works
  $d{$_} = dclone($S->{users}->{$_}->{attrs}) foreach keys %{$S->{users}};
  $d{"uid=boss,$P"}->{mail} = 'boss@example.org';
  $d{"uid=boss,$P"}->{givenName} = 'Big';
  $d{"uid=boss,$P"}->{sn} = 'Boss';
  $d{"uid=noname,$P"} = { %{ dclone($d{"uid=plain,$P"}) }, uid => 'noname', cn => 'Noname',
			  sn => 'Person', mail => 'noname@example.org' };
  delete $d{"uid=noname,$P"}->{givenName};

  my $svc = sub ($root, $svc, $rdn, %a) {
    my $b = "authorizedService=$svc,uid=$root,$P";
    $d{$b} //= { objectClass => [ 'account', 'authorizedServiceObject' ],
		 authorizedService => $svc, uid => "${svc}_$root" };
    $d{"$rdn,$b"} = { objectClass => [ 'authorizedServiceObject', 'posixAccount' ],
		      authorizedService => $svc, userPassword => '{SSHA}secret-hash', %a } if $rdn;
  };
  $svc->('jdoe', 'mail@example.org', 'uid=jdoe@example.org',
	 uid => 'jdoe@example.org', cn => 'jdoe@example.org', uidNumber => 20001, gidNumber => 26);
  $svc->('jdoe', 'ssh-acc@example.org', 'uid=jdoe_ssh',
	 uid => 'jdoe_ssh', cn => 'jdoe_ssh', uidNumber => 30001, gidNumber => 11102);
  $svc->('jdoe', 'xmpp@example.org', undef);
  $svc->('boss', 'mail@example.org', 'uid=boss@example.org',
	 uid => 'boss@example.org', cn => 'boss@example.org', uidNumber => 20002, gidNumber => 26);

  $d{"ou=group,$D"} = { objectClass => 'organizationalUnit', ou => 'group' };
  $d{"cn=admins,ou=group,$D"} = { objectClass => 'posixGroup', cn => 'admins', gidNumber => 10001,
				   memberUid => [ 'jdoe', 'boss' ] };
  $d{"cn=devs,ou=group,$D"}   = { objectClass => 'posixGroup', cn => 'devs', gidNumber => 10002,
				   memberUid => [ 'jdoe' ] };

  my $N = "ou=access,ou=Netgroups,$D";
  $d{$N} = { objectClass => 'organizationalUnit', ou => 'access' };
  $d{"cn=ng1,$N"} = { objectClass => 'nisNetgroup', cn => 'ng1',
		      nisNetgroupTriple => [ '(host1,jdoe,example.org)', '(host2,boss,example.org)' ] };
  $d{"cn=ng2,$N"} = { objectClass => 'nisNetgroup', cn => 'ng2',
		      nisNetgroupTriple => [ '(host3,jdoe,example.org)' ] };

  my $M = "ou=machines,$D";
  $d{$M} = { objectClass => 'organizationalUnit', ou => 'machines' };
  $d{"cn=$_,$M"} = { objectClass => 'device', cn => $_ } foreach qw( host1.example.org host3.example.org );

  my $K = "ou=Keys,ou=PGP,$D";
  $d{$K} = { objectClass => 'organizationalUnit', ou => 'Keys' };
  my $i = 0;
  foreach ( [ 'John Doe <jdoe@example.org>', 'AAAA1111' ], [ 'Big Boss <boss@example.org>', 'BBBB2222' ],
	    [ 'Noname Person <noname@example.org>', 'CCCC3333' ] ) {
    $d{'pgpCertID=' . ++$i . ",$K"} = { objectClass => 'pgpKeyInfo', pgpCertID => $i,
					 pgpUserID => $_->[0], pgpKeyID => $_->[1],
					 pgpKey => "-----BEGIN PGP PUBLIC KEY BLOCK-----\n$_->[1]\n" };
  }

  my $G = "ou=group,ou=Project,$D";
  $d{$G} = { objectClass => 'organizationalUnit', ou => 'group' };
  $d{"cn=web_dev,$G"}  = { objectClass => 'posixGroup', cn => 'web_dev', gidNumber => 10101, memberUid => 'jdoe' };
  $d{"cn=ops_core,$G"} = { objectClass => 'posixGroup', cn => 'ops_core', gidNumber => 10102,
			   memberUid => [ 'jdoe', 'boss' ] };
  return \%d;
}

1;
