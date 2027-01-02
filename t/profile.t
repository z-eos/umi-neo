# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# profile lists: built from a few searches, nothing shared between users;
# pages (S36)

use Mojo::Base -strict, -signatures;
use utf8;

use Storable qw( dclone );
use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Umi::Page qw( page by_text );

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

subtest 'Umi::Page' => sub {
  my $p = sub (@a) { [ @{ page(@a) }{qw( page pages from to first last )} ] };
  is_deeply $p->(45, 20, undef), [ 1, 3, 1, 20, 0, 19 ],   'the first page';
  is_deeply $p->(45, 20, 3),     [ 3, 3, 41, 45, 40, 44 ], 'the last one is short';
  is_deeply $p->(40, 20, 99),    [ 2, 2, 21, 40, 20, 39 ], 'after the last one: the last one';
  is_deeply $p->(45, 20, $_),    [ 1, 3, 1, 20, 0, 19 ],   "not a page: $_" foreach '0', '-1', '1x', "2\n", '';
  is_deeply $p->(0, 20, 1),      [ 1, 1, 1, 0, 0, -1 ],    'an empty list';
  my @n = ( [ 'Яременко', 'Ян' ], [ undef, 'Zoe' ], [ 'Іваненко', 'Юрій' ], [ 'іваненко', 'Анна' ], [ 'Жук', 'Іван' ], [ 'lee', 'Ann' ],
	    [ 'Їжак', 'Іван' ], [ 'Лис', undef ], [ 'Лис', 'Адам' ], [ 'Kent', 'Bob' ], [ 'Євтушенко', 'Ада' ], [ 'Єва', 'Ада' ] );
  is_deeply [ map { join ' ', grep { defined } @$_ } by_text( sub ($e) { @$e }, @n ) ],
    [ 'Kent Bob', 'lee Ann', 'Єва Ада', 'Євтушенко Ада', 'Жук Іван', 'іваненко Анна', 'Іваненко Юрій', 'Їжак Іван',
      'Лис Адам', 'Лис', 'Яременко Ян', 'Zoe' ], 'order of names';
};

subtest 'pages' => sub {
  my $t = Test::Umi->new(ldap => sub ($S) {
    my $d = $S->{dir} = directory($S);
    $d->{"uid=u$_,$P"} = { objectClass => 'posixAccount', uid => "u$_", sn => sprintf('Many%02d', 60 - $_), givenName => 'Ann',
			   gidNumber => $_ % 10 ? 10012 : 10198, modifiersName => $jdoe, modifyTimestamp => '20261201000000Z' } for 11 .. 55;
  });
  $t->app->cfg->{ui}->{page}->{profile}->{pagination_size} = 10;
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  my $names = sub { $t->tx->res->dom->find('h4.card-title')->map( sub { $_->all_text =~ s/^\s+|\s+$//gr } )->to_array };
  my $links = sub { $t->tx->res->dom->find('nav')->grep( sub { ( $_->{'aria-label'} // '' ) =~ /profiles/ } )
		      ->map( sub { $_->find('a.page-link')->map( attr => 'href' )->to_array } )->to_array };

  $t->get_ok('/profile/Ann')->status_is(200)->text_like( '#profile-page', qr/^1 to 10, page 1 of 5$/ );
  is_deeply $names->(), [ map { sprintf 'Ann Many%02d', $_ } 5 .. 14 ], 'by last name';
  is_deeply $links->(), [ ( [ map { "/profile/Ann?page=$_" } 1, 2, 3, 2, 5 ] ) x 2 ], 'links above and below';
  $t->content_like( qr/<!-- see 'umi-config help ui\.page\.profile\.pagination_size' for page size -->\s*<nav aria-label="pages of the profiles">/, 'a comment names the option' );
  $t->get_ok( $links->()->[0]->[-1] )->status_is(200)->text_like( '#profile-page', qr/^41 to 45, page 5 of 5$/ );
  is_deeply $names->(), [ map { sprintf 'Ann Many%02d', $_ } 45 .. 49 ], 'the last page';

  $S->{calls} = [];
  $t->get_ok('/profile/all?page=2')->status_is(200);
  is scalar @{ $names->() }, 10, 'all: ten on a page';
  my @calls = map { +{ base => $_->[1], filter => $_->[2] } } @{ fake_ldap->calls('search') };
  my %read  = map { $_->{base} => 1 } grep { $_->{base} =~ /^uid=u\d+,/ } @calls;
  cmp_ok scalar keys %read, '<=', 10, 'only the entries of the page are read';
  ok !( grep { ( $_->{filter} // '' ) eq '(authorizedService=*)' && $_->{base} eq $P } @calls ), '... and only their services';

  $t->get_ok('/profile/disabled')->status_is(200)->element_exists_not('#profile-page');
  is_deeply $names->(), [ map { "Ann Many$_" } 10, 20, 30, 40 ], 'one page: no links';
  is_deeply $links->(), [], '... and no numbers';

  my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $t->post_ok( '/profile' => form => { uid => 'An*', csrf_token => $tok } )->status_is(200);
  is $links->()->[0]->[1], '/profile/An*?page=2', 'the search field: its pages have an address';
  $t->get_ok('/profile/An*?page=2')->status_is(200)->text_like( '#profile-page', qr/page 2 of 5/ );

  $t->app->cfg->{ui}->{sidebar}->{new}->{sudo} = 0;
  $t->get_ok('/profile/Ann')->element_exists_not('a[href="/sudo/new"]')
    ->content_like( qr/umi-config help ui\.sidebar\.new\.sudo'/, 'a hidden item of the sidebar keeps its comment' );

  is scalar keys %{ json( $t, '/profile/Ann?page=2' )->{profiled_user} }, 45, 'JSON has all';
};

subtest 'a page has the same data as JSON' => sub {
  my $t = app_as('jdoe');
  delete $S->{dir}->{$noname};
  $_->{modifyTimestamp} = '20261201000000Z' foreach map { $S->{dir}->{$_} } grep { /^uid=[^,]+,\Q$P\E$/ } keys %{$S->{dir}};
  my @k = qw( profiled_user services groups servers server_alive pgp projects modifiersname );
  my $page;			# a copy: the template adds empty hashes
  $t->app->hook( before_render => sub ($c, $args) {
    $page = dclone({ map { $_ => $c->stash($_) } @k }) if ( $args->{template} // '' ) eq 'protected/profile';
  });
  my $all = json($t, '/profile/all');
  $t->get_ok('/profile/all')->status_is(200);
  # groups have no order, the page sorts them
  @$_ = sort @$_ foreach map { values %{ $_->{groups} } } $page, $all;
  is_deeply $page, { map { $_ => $all->{$_} } @k }, 'the same';
};

done_testing;
