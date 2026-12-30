# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# profile lists: built from a few searches, nothing shared between users

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $P = 'ou=People,dc=example,dc=org';
my $S = \%Test::Umi::FakeLDAP::S;

sub app_as ($uid, %extra) {
  my $t = Test::Umi->new(ldap => sub ($S) {
    $S->{dir} = directory($S);
    $S->{dir}->{"uid=x$_,$P"} = { objectClass => 'posixAccount', uid => "x$_", sn => "X$_" } for 1 .. ($extra{more} // 0);
  });
  $t->post_ok('/login' => form => { username => $uid, password => 'secret' })->status_is(302);
  return $t;
}

sub json ($t, $url) {
  $S->{calls} = [];
  $t->get_ok($url . ($url =~ /\?/ ? '&' : '?') . 'as_json=yes')->status_is(200);
  return $t->tx->res->json;
}

my ($jdoe, $boss, $noname) = map { "uid=$_,$P" } qw( jdoe boss noname );

subtest 'all profiles' => sub {
  my $j = json(app_as('jdoe'), '/profile/all');

  ok exists $j->{profiled_user}->{$noname}, 'root accounts listed';
  is_deeply [ sort keys %{$j->{services}->{$jdoe}} ], [ 'mail@example.org', 'ssh-acc@example.org' ],
    'service branches with service accounts (the empty xmpp branch is left out)';
  my $acc = $j->{services}->{$jdoe}->{'mail@example.org'}->{obj}->{"uid=jdoe\@example.org,authorizedService=mail\@example.org,$jdoe"};
  is $acc->{uidNumber}->[0], 20001, 'service account attributes';
  ok !( grep { exists $_->{userPassword} } map { values %{$_->{obj}} } map { values %$_ } values %{$j->{services}} ),
    'no userPassword anywhere';

  is_deeply [ sort @{$j->{groups}->{$jdoe}} ], [ 'admins', 'devs' ], 'groups';
  is_deeply $j->{servers}->{$jdoe}, [ map { "host$_.example.org" } 1 .. 3 ], 'servers from netgroups';
  is_deeply $j->{servers}->{$boss}, [ 'host1.example.org', 'host2.example.org' ], '... all hosts of the netgroup';
  is_deeply $j->{server_alive}->{$boss}, { 'host1.example.org' => 1, 'host2.example.org' => 0 },
    '... and which exist under ldap.object.machines.base';

  is $j->{pgp}->{$jdoe}->{'John Doe <jdoe@example.org>'}->{keyid}, 'AAAA1111', 'PGP key by givenName and sn';
  is $j->{pgp}->{$boss}->{'Big Boss <boss@example.org>'}->{keyid}, 'BBBB2222', 'PGP key by name or mail';
  is $j->{pgp}->{$noname}->{'Noname Person <noname@example.org>'}->{keyid}, 'CCCC3333',
    'no givenName: PGP key by mail';
  ok !exists $j->{pgp}->{"uid=plain,$P"}, 'no PGP key for an account that matches none';

  is_deeply $j->{projects}->{$jdoe}, [ 'horns-n-hooves:pm', 'web:back' ], 'projects: project:role from ou=teams';
  is_deeply $j->{projects}->{$boss}, [ 'horns-n-hooves:qa', 'web:front', 'webshop:pm' ],
    '... legacy ou=group,ou=Project ignored';
  is_deeply $j->{modifiersname}->{$boss}, { gecos => [ 'Jdoe Test' ], uid => [ 'jdoe' ] }, 'modifiersName';
  ok !exists $j->{profiled_user}->{$noname}->{givenname}, 'missing attributes stay missing';
};

subtest 'one profile: same data as in the list' => sub {
  my $t   = app_as('jdoe');
  my $all = json($t, '/profile/all');
  my $one = json($t, '/profile/boss');
  is_deeply $one->{$_}->{$boss}, $all->{$_}->{$boss}, "$_ for boss"
    for qw( profiled_user services groups servers server_alive pgp projects modifiersname );
};

subtest 'searches do not grow with the number of root accounts' => sub {
  my $t1 = app_as('jdoe');
  $t1->app->chi('fs')->clear;
  json($t1, '/profile/all');
  my $few = @{fake_ldap->calls('search')};
  my $t2 = app_as('jdoe', more => 30);
  $t2->app->chi('fs')->clear;
  json($t2, '/profile/all');
  is scalar @{fake_ldap->calls('search')}, $few, "$few searches with 30 more root accounts too";
};

subtest 'profile lists are for every employee' => sub {
  my $t = app_as('op');		# not admin, coadmin or hr
  $t->get_ok('/profile/all')->status_is(200);
  $t->get_ok('/profile/boss')->status_is(200)->content_like(qr/Boss/);
};

subtest 'nothing shared between users' => sub {
  my $admin = json(app_as('jdoe'), '/profile/all');
  ok $admin->{groups}->{$jdoe}, 'admin: groups shown';

  my $t = app_as('op');		# not admin, coadmin or hr
  $t->get_ok('/profile')->status_is(200);
  my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $t->post_ok('/profile' => form => { uid => 'all', as_json => 'yes', csrf_token => $tok })->status_is(200);
  my $op = $t->tx->res->json;
  ok exists $op->{profiled_user}->{$jdoe}, 'operator: list built';
  ok !$op->{groups} && !$op->{servers}, "operator: no groups or servers, not the admin's view";
};

done_testing;
