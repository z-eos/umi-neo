# -*- mode: cperl; eval: (follow-mode 1); -*-

package Test::Umi;

use Mojo::Base -strict, -signatures;

use CPAN::Meta::YAML;
use Exporter qw( import );
use Mojo::File qw( curfile );
use Net::LDAP;
use Net::LDAP::Constant qw( LDAP_COMPARE_TRUE LDAP_COMPARE_FALSE );
use Storable qw( dclone );
use Test::Mojo;

our @EXPORT_OK = qw( fake_ldap test_config );

my $CONF = curfile->dirname->dirname->dirname->child('conf', 'umi.yml');
my $YAML;

sub test_config () {
  $YAML //= CPAN::Meta::YAML->read("$CONF")
    or die "Test::Umi: cannot read $CONF: " . CPAN::Meta::YAML->errstr;
  return dclone $YAML->[0];
}

sub new ($class, %o) {
  my $cfg = test_config();
  $o{config}->($cfg) if $o{config};
  Test::Umi::FakeLDAP->reset;
  $o{ldap}->(\%Test::Umi::FakeLDAP::S) if $o{ldap};
  my $t = Test::Mojo->new('Umi', $cfg);
  $Test::Umi::FakeLDAP::S{calls} = [];	# tests see only their own calls
  return $t;
}

sub fake_ldap () { 'Test::Umi::FakeLDAP' }

package Test::Umi::FakeLDAP;

use Mojo::Base -strict, -signatures;

our %S;

# what every root account carries in a real directory
sub _root_attrs ($uid, $n, $p) {
  return ( objectClass     => [ qw( top person organizationalPerson inetOrgPerson posixAccount ) ],
	   uidNumber       => 10000 + $n,
	   gidNumber       => 10012,
	   gecos           => ucfirst($uid) . ' Test',
	   homeDirectory   => '/nonexistent',
	   createTimestamp => '20260101000000Z',
	   modifyTimestamp => '20261201000000Z',
	   creatorsName    => "uid=jdoe,$p",
	   modifiersName   => "uid=jdoe,$p" );
}

sub reset ($class) {
  my $p = 'ou=People,dc=example,dc=org';
  my $n = 0;
  %S = (
	users => {
		  "uid=jdoe,$p" => { pwd   => 'secret',
				     attrs => { uid => 'jdoe', givenName => 'John', sn => 'Doe',
						cn  => 'John Doe', mail => 'jdoe@example.org',
						_root_attrs('jdoe', ++$n, $p) } },
		  'cn=umi-ro,ou=bind,ou=system,dc=example,dc=org' => { pwd => 'test-bind-pw', attrs => {} },
		  map { ("uid=$_,$p" => { pwd => 'secret', attrs => { uid => $_, givenName => ucfirst, sn => 'Test',
								      cn => ucfirst($_) . ' Test',
								      _root_attrs($_, ++$n, $p) } }) }
		  qw( boss co hr1 op plain twin odd ),
		 },
	roles    => { jdoe => 'admin', boss => 'admin', co => 'coadmin', hr1 => 'hr', op => 'operator',
		      twin => [qw( hr coadmin )], odd => 'auditor' },
	fail     => undef,  # qr// on search base: that search returns an error
	fail_code => 1,    # ... with this result code
	tree     => {},     # base => [ [ dn, attrs ], ... ]: answered on scope one/sub
	dir      => undef,  # dn => attrs: a directory searched for real (Test::Umi::Dir)
	add_fail => undef,  # qr// on DN: that add fails
	unique   => 0,      # 1: add and delete as slapd with slapo-unique (with dir)
	mod_fail => undef,  # qr// on DN: that modify fails
	no_such  => undef,  # qr// on search base: noSuchObject unless in dir
	base     => {       # dn => attrs: answered on scope => base
		      'dc=example,dc=org' => { dc => 'example', contextCSN => '20261217120000.000000Z#000000#000#000000' },
		     },
	privs    => { jdoe => ['ldap-all'] },
	hidden   => {},     # uid => 1: own entry not readable after bind
	down     => 0,      # 1: Net::LDAP->new fails
	tls      => 0,      # STARTTLS result code, or 'die'
	compare  => 1,      # healthcheck compare result
	calls    => [],     # [ method, args... ]
	schema   => {       # what $ldap->schema answers (a small standard core)
		      objectclasses => [
			{ name => 'top',          must => [ 'objectClass' ] },
			{ name => 'account',      sup => [ 'top' ], must => [ 'uid' ] },
			{ name => 'person',       sup => [ 'top' ], must => [ 'sn', 'cn' ] },
			{ name => 'organizationalPerson', sup => [ 'person' ] },
			{ name => 'inetOrgPerson',        sup => [ 'organizationalPerson' ] },
			{ name => 'posixAccount', sup => [ 'top' ],
			  must => [ qw( cn uid uidNumber gidNumber homeDirectory ) ] },
			{ name => 'shadowAccount', sup => [ 'top' ], must => [ 'uid' ] },
			{ name => 'posixGroup',   sup => [ 'top' ], must => [ 'cn', 'gidNumber' ] },
		      ],
		     },
       );
  return $class;
}

sub calls ($class, $method = undef) {
  return [ grep { ! defined $method || $_->[0] eq $method } @{$S{calls}} ];
}

sub _new ($class, $host, %o) {
  push @{$S{calls}}, [ new => $host ];
  if ( $S{down} ) { $@ = 'connection refused (fake)'; return undef }
  return bless { bound => undef }, 'Test::Umi::FakeLDAP::Conn';
}

{
  no warnings qw( redefine );
  *Net::LDAP::new = sub { Test::Umi::FakeLDAP->_new(@_[1..$#_]) };
}

package Test::Umi::FakeLDAP::Conn;

use Mojo::Base -strict, -signatures;
use parent -norequire, q(Net::LDAP);
use Net::LDAP::Constant qw( LDAP_COMPARE_TRUE LDAP_COMPARE_FALSE );
use Net::LDAP::Entry;
use Net::LDAP::FilterMatch;	# Net::LDAP::Filter::match, for the directory mode

sub start_tls ($self, %o) {
  push @{$Test::Umi::FakeLDAP::S{calls}}, [ start_tls => \%o ];
  my $r = $Test::Umi::FakeLDAP::S{tls};
  die "SSL connect attempt failed (fake)\n" if $r eq 'die';
  return Test::Umi::FakeLDAP::Msg->new($r, 'TLS negotiation failure (fake)');
}

sub bind ($self, $dn, %o) {
  push @{$Test::Umi::FakeLDAP::S{calls}}, [ bind => $dn, $o{password} ];
  my $u = $Test::Umi::FakeLDAP::S{users}->{$dn};
  return Test::Umi::FakeLDAP::Msg->new(49, 'invalid credentials (fake)')
    unless $u && defined $o{password} && length $o{password} && $o{password} eq $u->{pwd};
  $self->{bound} = $dn;
  return Test::Umi::FakeLDAP::Msg->new(0);
}

sub add    ($self, $dn, %o) {
  push @{$Test::Umi::FakeLDAP::S{calls}}, [ add => $dn, \%o ];
  my $f = $Test::Umi::FakeLDAP::S{add_fail};
  return Test::Umi::FakeLDAP::Msg->new(50, 'insufficient access (fake)') if $f && $dn =~ $f;
  if ( $Test::Umi::FakeLDAP::S{unique} && ( my $dir = $Test::Umi::FakeLDAP::S{dir} ) ) {
    return Test::Umi::FakeLDAP::Msg->new(68) if grep { lc eq lc $dn } keys %$dir;
    # slapo-unique: a uid once in each service and domain, not the uid of a branch
    my %a = @{ $o{attrs} // [] };
    return Test::Umi::FakeLDAP::Msg->new(19, '', "non-unique attributes found with (&(&(authorizedService=$a{authorizedService})(!(uid=x\@*_*)))(|(uid=$a{uid})))")
      if $dn !~ /^authorizedService=/ && defined $a{uid} && defined $a{authorizedService}
      && grep { ! /^authorizedService=/ && lc($dir->{$_}->{authorizedService} // '') eq lc $a{authorizedService} && lc($dir->{$_}->{uid} // '') eq lc $a{uid} } keys %$dir;
  }
  # in directory mode the entry is there for later searches
  $Test::Umi::FakeLDAP::S{dir}->{$dn} = { @{ $o{attrs} // [] } } if $Test::Umi::FakeLDAP::S{dir};
  Test::Umi::FakeLDAP::Msg->new(0);
}
sub modify ($self, $dn, %o) {
  push @{$Test::Umi::FakeLDAP::S{calls}}, [ modify => $dn, \%o ];
  my $f = $Test::Umi::FakeLDAP::S{mod_fail};
  return Test::Umi::FakeLDAP::Msg->new( $f && $dn =~ $f ? ( 50, 'insufficient access (fake)' ) : 0 );
}
sub delete ($self, $dn, %o) {
  push @{$Test::Umi::FakeLDAP::S{calls}}, [ delete => $dn ];
  my $dir = $Test::Umi::FakeLDAP::S{unique} ? $Test::Umi::FakeLDAP::S{dir} : undef;
  return Test::Umi::FakeLDAP::Msg->new(66) if $dir && grep { /,\Q$dn\E\z/i } keys %$dir;
  delete $dir->{$dn} if $dir;
  Test::Umi::FakeLDAP::Msg->new(0);
}
sub moddn  ($self, $dn, %o) { push @{$Test::Umi::FakeLDAP::S{calls}}, [ moddn  => $dn, \%o ]; Test::Umi::FakeLDAP::Msg->new(0) }

# ([entries]) when $dir holds entries at or under the base, else ()
sub _dir_search ($dir, %o) {
  return () unless $dir && defined $o{base};
  my $base = lc $o{base};
  my $under = sub ($dn) { my $d = lc $dn; $d eq $base || $d =~ /,\Q$base\E\z/ };
  my @in = grep { $under->($_) } sort keys %$dir;
  return () unless @in;
  my $scope  = $o{scope} // 'sub';
  my $filter = Net::LDAP::Filter->new($o{filter} // '(objectClass=*)')
    or die "fake LDAP: bad filter $o{filter}";
  # requested attributes; none, or "*" among them, means all
  my @attrs = @{ $o{attrs} // [] };
  my %want = ( grep { $_ eq '*' } @attrs ) ? () : map { lc($_) => 1 } @attrs;
  my @e;
  foreach my $dn (@in) {
    my $depth = () = lc($dn) =~ /(?<!\\),/g;
    my $bdepth = () = $base =~ /(?<!\\),/g;
    next if $scope eq 'base'     && lc $dn ne $base;
    next if $scope eq 'one'      && $depth != $bdepth + 1;
    next if $scope eq 'children' && lc $dn eq $base;
    my $a = $dir->{$dn};
    next unless $filter->match(Net::LDAP::Entry->new($dn, map { ($_ => $a->{$_}) } keys %$a));
    my %sel = %want ? map { ($_ => $a->{$_}) } grep { $want{lc $_} } keys %$a : %$a;
    # operational attribute: only when asked for
    $sel{hasSubordinates} //= ( grep { /,\Q$dn\E\z/i } keys %$dir ) ? 'TRUE' : 'FALSE'
      if $want{hassubordinates};
    push @e, Test::Umi::FakeLDAP::Entry->new($dn, \%sel);
  }
  return ([ @e ]);
}

sub schema ($self) { bless { %{ $Test::Umi::FakeLDAP::S{schema} // {} } }, 'Test::Umi::FakeLDAP::Schema' }

sub disconnect ($self) { push @{$Test::Umi::FakeLDAP::S{calls}}, [ 'disconnect' ]; 1 }
sub unbind     ($self) { $self->disconnect }

sub compare ($self, $dn, %o) {
  push @{$Test::Umi::FakeLDAP::S{calls}}, [ compare => $dn, $o{attr}, $o{value} ];
  return Test::Umi::FakeLDAP::Msg->new($Test::Umi::FakeLDAP::S{compare}
				       ? LDAP_COMPARE_TRUE : LDAP_COMPARE_FALSE);
}

sub search ($self, %o) {
  my $S = \%Test::Umi::FakeLDAP::S;
  push @{$S->{calls}}, [ search => $o{base}, $o{filter}, $o{scope} ];
  # Net::LDAP answers a wrong filter itself, without asking the server
  return Test::Umi::FakeLDAP::Msg->new(89, 'Bad filter (fake)')
    if defined $o{filter} && ! Net::LDAP::Filter->new($o{filter});
  return Test::Umi::FakeLDAP::Msg->new($S->{fail_code} // 1, 'search error (fake)')
    if $S->{fail} && $o{base} =~ $S->{fail};
  return Test::Umi::FakeLDAP::Msg->new(32, 'no such object (fake)')
    if $S->{no_such} && $o{base} =~ $S->{no_such} && ! exists $S->{dir}->{$o{base}};
  # a test-defined directory, searched for real (scope, filter, attrs)
  # when the base is one of its entries or above one
  if ( my @e = _dir_search($S->{dir}, %o) ) {
    my @found = @{$e[0]};
    my $over  = $o{sizelimit} && @found > $o{sizelimit};
    my $found = Test::Umi::FakeLDAP::Search->new( $over ? @found[ 0 .. $o{sizelimit} - 1 ] : @found );
    $found->{code} = 4 if $over;	# LDAP_SIZELIMIT_EXCEEDED, with entries
    return $found;
  }
  my @e;
  # scope base on a known entry; user entries are known by their DN too
  if ( ($o{scope} // '') eq 'base' ) {
    my $a = $S->{base}->{$o{base}} // ($S->{users}->{$o{base}} // {})->{attrs};
    @e = Test::Umi::FakeLDAP::Entry->new($o{base}, $a) if $a;
  }
  # a test-defined subtree: every entry under it, whatever the filter
  elsif ( my $l = $S->{tree}->{$o{base}} ) {
    @e = map { Test::Umi::FakeLDAP::Entry->new(@$_) } @$l;
  }
  # (uid=X), or an OR-filter with an exact (uid=X) term (profile lookup)
  elsif ( $o{filter} =~ /^\(uid=([^)]*)\)$/ || $o{filter} =~ /^\(\|.*\(uid=([^)*]+)\)/ ) {
    my $uid = ($1 // $2) =~ s/\\([0-9a-fA-F]{2})/chr hex $1/ger;	# RFC 4515 escapes
    @e = map  { Test::Umi::FakeLDAP::Entry->new($_, $S->{users}->{$_}->{attrs}) }
         grep { ($S->{users}->{$_}->{attrs}->{uid} // '') eq $uid && ! $S->{hidden}->{$uid} }
         sort keys %{$S->{users}};
  } elsif ( $o{filter} =~ /^\(memberUid=([^)]*)\)$/ ) {
    my $uid = $1 =~ s/\\([0-9a-fA-F]{2})/chr hex $1/ger;
    my @cn = $o{base} =~ /^ou=roles,/      ? grep { defined } map { ref ? @$_ : $_ } $S->{roles}->{$uid}
           : $o{base} =~ /^ou=privileges,/ ? @{$S->{privs}->{$uid} // []}
           : ();
    @e = map { Test::Umi::FakeLDAP::Entry->new("cn=$_,$o{base}", { cn => $_ }) } @cn;
  }
  return Test::Umi::FakeLDAP::Search->new(@e);
}

package Test::Umi::FakeLDAP::Schema;

use Mojo::Base -strict, -signatures;

sub all_objectclasses ($self) { @{ $self->{objectclasses} // [] } }
sub objectclass       ($self, $n) { ( grep { lc $_->{name} eq lc $n } $self->all_objectclasses )[0] }
sub all_attributes    ($self) { @{ $self->{attributes}    // [] } }
sub attribute         ($self, $n) { ( grep { lc $_->{name} eq lc $n } $self->all_attributes )[0] }
sub matchingrule_for_attribute ($self, $n, $type) { ( $self->attribute($n) // {} )->{$type} }
sub all_syntaxes      ($self) { @{ $self->{syntaxes}      // [] } }

package Test::Umi::FakeLDAP::Msg;

use Mojo::Base -strict, -signatures;

sub new ($class, $code, $text = '', $server = '') { bless { code => $code, text => $text, server_error => $server }, $class }
sub code       ($self) { $self->{code} }
sub is_error   ($self) { $self->{code} != 0 }
sub error      ($self) { $self->{text} }
sub error_name ($self) { $self->{code} ? 'LDAP_FAKE_ERROR' : 'LDAP_SUCCESS' }
sub error_text ($self) { $self->{text} }
sub error_desc ($self) { $self->{text} }
sub server_error ($self) { $self->{server_error} // '' }
# a failed search has no entries
sub count      ($self) { 0 }
sub entries    ($self) { () }
sub entry      ($self, $i = 0) { undef }
sub sorted     ($self, @a) { () }

package Test::Umi::FakeLDAP::Search;

use Mojo::Base 'Test::Umi::FakeLDAP::Msg', -signatures;

sub new ($class, @e) { my $s = $class->SUPER::new(0); $s->{entries} = \@e; $s }
sub count   ($self) { scalar @{$self->{entries}} }
sub entries ($self) { @{$self->{entries}} }
sub entry   ($self, $i = 0) { $self->{entries}->[$i] }
sub sorted  ($self, @a) { $self->entries }
sub as_struct ($self) {
  return { map { my $e = $_;
		 ($e->dn => { map { lc($_) => $e->get_value($_, asref => 1) } $e->attributes }) }
	   $self->entries };
}

package Test::Umi::FakeLDAP::Entry;

use Mojo::Base -strict, -signatures;

sub new ($class, $dn, $attrs) { bless { dn => $dn, attrs => { %$attrs } }, $class }
sub dn         ($self) { $self->{dn} }
sub attributes ($self) { my @a = sort keys %{$self->{attrs}}; @a }	# a count in scalar context
# attribute names are case-insensitive, as in LDAP
sub _attr      ($self, $a) { ( grep { lc $_ eq lc $a } keys %{$self->{attrs}} )[0] }
sub exists     ($self, $a) { defined $self->_attr($a) }
sub get_value  ($self, $a, %o) {
  my $k = $self->_attr($a);
  return undef unless defined $k;
  my $v = $self->{attrs}->{$k};
  return $o{asref} ? [ ref $v ? @$v : $v ] : ref $v ? $v->[0] : $v;
}
sub ldif       ($self, %o) { Net::LDAP::Entry->new($self->{dn}, %{$self->{attrs}})->ldif(%o) }

1;

__END__

=head1 NAME

Test::Umi - test harness: Umi app on t/conf/umi.yml and a fake LDAP

=head1 SYNOPSIS

  use lib 't/lib';
  use Test::Umi qw( fake_ldap test_config );

  my $t = Test::Umi->new;                      # Test::Mojo for Umi
  my $t = Test::Umi->new(config => sub ($cfg) {
    $cfg->{ldap}->{conn}->{start_tls} = { verify => 'require' };
  });
  my $t = Test::Umi->new(ldap => sub ($S) {    # directory state before startup
    $S->{down} = 1;
  });

  fake_ldap->calls('bind');                    # [ [bind => $dn, $pwd], ... ]
  $Test::Umi::FakeLDAP::S{tls} = 52;           # make STARTTLS fail

=head1 DESCRIPTION

Loading this module replaces C<Net::LDAP-E<gt>new> with an in-memory
directory, so no LDAP server and no F<conf/umi.yml> are needed.

C<new> builds the app from a fresh copy of F<t/conf/umi.yml>, passed
to L<Test::Mojo> as a config override, and resets the directory. The
app binds at startup (L<Umi::Ldap/check_services>), so a test that
changes the directory for startup does it in the C<ldap> callback.

The directory knows these root accounts, all with password C<secret>
and the attributes a real one carries (posixAccount, uidNumber,
gidNumber, create/modify timestamps and names):

  jdoe, boss   admin
  co           coadmin
  hr1          hr
  op           operator
  plain        no role
  twin         hr and coadmin
  odd          auditor (not in UMIAUTH)

and the management bind DN from the test config. It answers only what
the login path asks: C<(uid=X)>, C<(memberUid=X)>, and C<compare>.
Everything else returns an empty result. C<add>, C<modify>, C<delete>
and C<moddn> succeed and are only recorded in C<calls>; an C<add> of a
DN matching C<add_fail> (a regexp) fails with code 50. So does a modify
with C<mod_fail>. A search base matching C<no_such> and not in C<dir>
is answered with code 32. In directory
mode an added entry goes into C<dir>.

=head1 STATE

C<%Test::Umi::FakeLDAP::S> keys: C<users>, C<roles>, C<privs>,
C<hidden> (uid whose own entry is unreadable), C<down> (connect fails),
C<tls> (STARTTLS result code or C<die>), C<compare>, C<fail> (regexp:
searches with a matching base return error C<fail_code>, default 1),
C<tree> (base =E<gt> [ [ dn, attrs ], ... ]: all of them returned for a
search on that base), C<schema> ({ objectclasses, attributes, syntaxes }:
lists returned by C<$ldap-E<gt>schema>; by default a few standard
objectClasses: top, account, person, inetOrgPerson, posixAccount,
shadowAccount, posixGroup), C<dir> (DN =E<gt> attributes, see
L<Test::Umi::Dir>: a search at or above one of these entries is answered
from them with real scope, filter and attribute selection; other
searches fall back to the behaviour above), C<calls> (cleared once the
app is built).

=cut
