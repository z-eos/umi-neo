# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# uid/gid numbering per service and for groups; the startup check of
# services against the LDAP schema

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use Umi::Ldap;

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $D = 'dc=example,dc=org';
my $t = Test::Umi->new;

sub ldap () { fake_ldap->reset; Umi::Ldap->new($t->app, 'jdoe', 'secret') }

sub tree ($base, $attr, @v) {
  my $i = 0;
  $S->{tree}->{$base} = [ map { [ 'cn=e' . $i++ . ",$base", { $attr => $_ } ] } @v ];
}

sub last_search () { fake_ldap->calls('search')->[-1] }

subtest 'service: one uidNumber sequence per service' => sub {
  my $l = ldap();
  tree($P, uidNumber => 11700, 5);
  is_deeply $l->next_svc_uid('mail'), [ 20000, undef ], 'all below uidNumberShift: uidNumberShift (20000)';
  is_deeply last_search(), [ search => $P, '(&(authorizedService=mail@*)(uidNumber=*))', 'sub' ],
    '... searched among mail service accounts only';

  tree($P, uidNumber => 20000, 20004);
  is_deeply $l->next_svc_uid('mail'), [ 20005, undef ], 'last + 1';

  tree($P, uidNumber => 40002);
  is_deeply $l->next_svc_uid('xmpp'), [ 40003, undef ], 'xmpp: its uidNumberShift';
  like last_search()->[2], qr/^\(&\(authorizedService=xmpp@\*\)/, '... and its service accounts';

  tree($P, 'uidNumber');
  is_deeply $l->next_svc_uid('ssh-acc'), [ 30000, undef ], 'ssh-acc: no service accounts yet: uidNumberShift (30000)';
  is last_search()->[2], '(&(uid=*)(authorizedService=ssh-acc@*))', '... last_num_filter used when set';
};

subtest 'service: no uidNumberShift' => sub {
  my $l = ldap();
  tree($P, uidNumber => 10875);
  is_deeply $l->next_svc_uid('matrix'), [ 50000, undef ], 'matrix: its uidNumberShift (disabled, but configured)';

  fake_ldap->reset;
  delete local $t->app->cfg->{ldap}->{authorizedService}->{matrix}->{uidNumberShift};
  my ($n, $err) = @{ $l->next_svc_uid('matrix') };
  ok !defined $n, 'no number';
  like $err, qr/service matrix: uidNumberShift is not set in ldap\.authorizedService\.matrix/, '... and says why';
  is scalar @{fake_ldap->calls('search')}, 0, '... without searching';
};

subtest 'groups: one sequence' => sub {
  my $l = ldap();
  tree($D, gidNumber => 10106, 26, 11102);
  is_deeply $l->next_gid, [ 11103, undef ], 'after the largest gidNumber of any posixGroup';
  is_deeply last_search(), [ search => $D, '(&(objectClass=posixGroup)(gidNumber=*))', 'sub' ],
    '... under ldap.base.dc';

  tree($D, gidNumber => 26);
  is_deeply $l->next_gid, [ 10000, undef ], 'all below gidNumberShift: ldap.defaults.gidNumberShift';
};

subtest 'must_attrs' => sub {
  my $l = ldap();
  push @{$S->{schema}->{objectclasses}},
    { name => 'myAccount', sup => [ 'posixAccount' ], must => [ 'mail' ] };
  my %m = $l->must_attrs($l->schema, 'myAccount', 'nosuchClass');
  is_deeply [ sort keys %m ], [ qw( cn gidnumber homedirectory mail objectclass uid uidnumber ) ],
    'own, inherited (posixAccount, top), lowercased; unknown class adds nothing';
};

# start the app; returns the startup error ('' when it started) and,
# in list context, what it logged (kept off the terminal)
sub startup (%o) {
  my $log = '';
  my $t = do {
    local *STDERR;
    open STDERR, '>', \$log or die $!;
    eval { Test::Umi->new(%o) };
  };
  return wantarray ? ($t ? '' : $@, $log) : $t ? '' : $@;
}

subtest 'startup check' => sub {
  is startup(), '', 'test config: starts';

  my ($err, $log) = startup(config => sub ($c) {
    delete $c->{ldap}->{authorizedService}->{$_}->{uidNumberShift} for qw( mail xmpp );
  });
  like $err, qr/refusing to start/, 'service without uidNumberShift: refuses to start';
  like $err, qr/ldap\.authorizedService\.mail: .*require uidNumber, but uidNumberShift is not set/, '... names mail';
  like $err, qr/ldap\.authorizedService\.xmpp: /, '... and every other one';
  like $log, qr/\[fatal\] ldap\.authorizedService\.mail: .*\n.*\[fatal\] ldap\.authorizedService\.xmpp: /,
    '... each one logged at fatal';

  $err = startup(config => sub ($c) { delete $c->{ldap}->{authorizedService}->{mail}->{attr}->{gidNumber} });
  like $err, qr/ldap\.authorizedService\.mail: .*require gidNumber, but attr\.gidNumber is not set/,
    'service without attr.gidNumber: refuses to start';

  is startup(config => sub ($c) {
    my $m = $c->{ldap}->{authorizedService}->{matrix};
    $m->{disabled} = 1;
    delete $m->{uidNumberShift};
  }), '', 'disabled service: not checked';

  $err = startup(config => sub ($c) {
    $c->{ldap}->{authorizedService}->{web}->{attr}->{objectClass} = [ 'myAccount' ];
  }, ldap => sub ($S) {
    push @{$S->{schema}->{objectclasses}}, { name => 'myAccount', sup => [ 'posixAccount' ] };
  });
  like $err, qr/ldap\.authorizedService\.web: .*require uidNumber/, 'requirement inherited from a superior class';

  like startup(ldap => sub ($S) { $S->{down} = 1 }),
    qr/LDAP: connect or bind as cn=umi-ro,ou=bind,ou=system,dc=example,dc=org failed/, 'LDAP down: refuses to start';
  like startup(config => sub ($c) { $c->{ldap}->{conn}->{management}->{bindpw} = 'wrong' }),
    qr/LDAP: connect or bind .* failed/, 'management bind fails: refuses to start';
};

done_testing;
