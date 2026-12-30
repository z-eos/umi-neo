# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# project page: layout cn=PROJ,ou=Project with ou=teams; a fixed number
# of searches; machines by grayAssociatedProject PROJ[:ENV]

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $D = 'dc=example,dc=org';
my $R = "ou=Project,$D";
my $S = \%Test::Umi::FakeLDAP::S;

sub app_as ($uid, %extra) {
  my $t = Test::Umi->new(ldap => sub ($S) {
    $S->{dir} = directory($S);
    for my $n (1 .. ($extra{more} // 0)) {
      $S->{dir}->{"cn=extra$n,$R"} = { objectClass => 'organizationalRole', cn => "extra$n",
				       createTimestamp => '20260101000000Z', modifyTimestamp => '20260101000000Z',
				       creatorsName => "uid=jdoe,ou=People,$D", modifiersName => "uid=jdoe,ou=People,$D" };
      $S->{dir}->{"ou=teams,cn=extra$n,$R"} = { objectClass => 'organizationalUnit', ou => 'teams' };
      $S->{dir}->{"cn=pm,ou=teams,cn=extra$n,$R"} = { objectClass => 'posixGroup', cn => 'pm',
						       gidNumber => 11000 + $n, memberUid => 'jdoe' };
    }
  });
  $t->post_ok('/login' => form => { username => $uid, password => 'secret' })->status_is(302);
  return $t;
}


# the stash of the last request, through a hook
sub data ($t, $url) {
  my $got;
  $t->app->hook(after_dispatch => sub ($c) { $got = $c->stash->{entries} if $c->stash->{entries} });
  $S->{calls} = [];
  $t->get_ok($url)->status_is(200);
  return $got;
}

subtest 'all projects (admin)' => sub {
  my $e = data(app_as('jdoe'), '/project');

  is_deeply [ sort keys %$e ], [ 'horns-n-hooves', 'web', 'webshop' ], 'projects';

  my $h = $e->{'horns-n-hooves'};
  ok exists $h->{"cn=horns-n-hooves,$R"}, 'project entry';
  ok exists $h->{"cn=repository,cn=horns-n-hooves,$R"}, 'its subtree (repository)';
  is_deeply [ sort keys %{$h->{group}} ],
    [ map { "cn=$_,ou=teams,cn=horns-n-hooves,$R" } qw( cs pm qa ) ], 'teams from ou=teams';
  is_deeply [ sort keys %{$h->{team}} ], [ "uid=boss,ou=People,$D", "uid=jdoe,ou=People,$D" ],
    'team members';
  is $h->{team}->{"uid=jdoe,ou=People,$D"}->{givenname}->[0], 'John', '... with their details';

  is_deeply [ sort keys %{$e->{web}->{group}} ], [ map { "cn=$_,ou=teams,cn=web,$R" } qw( back front ) ],
    'web: its own teams only (not webshop\'s, not legacy ou=group)';
  is_deeply [ sort map { $_->{uid}->[0] } values %{$e->{web}->{team}} ], [ qw( boss jdoe plain ) ],
    'web: its own members only';

  is_deeply [ sort keys %{$h->{machines}} ],
    [ map { "cn=$_,ou=machines,$D" } qw( host1.example.org host5.example.org ) ], 'machines: PROJ:ENV';
  is_deeply $e->{web}->{machine_env},
    { "cn=host1.example.org,ou=machines,$D" => { prod => 1, stage => 1 },
      "cn=host4.example.org,ou=machines,$D" => { '' => 1 } },
    'environments per machine and project';
  is_deeply [ sort keys %{$e->{web}->{machines}} ],
    [ map { "cn=$_,ou=machines,$D" } qw( host1.example.org host4.example.org ) ],
    'machines: PROJ without :ENV too, and several projects per machine';
  is_deeply [ sort keys %{$e->{webshop}->{machines}} ], [ "cn=host3.example.org,ou=machines,$D" ],
    'machines: web does not get webshop\'s, nor the other way round';
};

subtest 'one project: same data as in the list' => sub {
  my $t   = app_as('jdoe');
  my $all = data($t, '/project');
  my $one = data($t, '/project/web');
  is_deeply [ keys %$one ], [ 'web' ], 'only web';
  is_deeply $one->{web}, $all->{web}, 'same as in the list';
};

subtest 'not admin or coadmin: no machines' => sub {
  my $e = data(app_as('hr1'), '/project');
  ok !exists $e->{web}->{machines}, 'no machines';
  ok %{$e->{web}->{group}}, 'teams still shown';
};

subtest 'page' => sub {
  my $t = app_as('jdoe');
  $t->get_ok('/project')->status_is(200)
    ->content_unlike(qr/cache on/)
    ->content_like(qr/title="Project Managers"/, 'team role icon from ldap.object.project.role')
    ->content_like(qr/host4\.example\.org/, 'machine listed')
    ->content_like(qr{https://git\.example\.org/web}, 'repository link');
};

subtest 'machines grouped by environment, then name' => sub {
  my $t = app_as('jdoe');
  my $list = sub ($url) {
    $t->get_ok($url)->status_is(200);
    return [ map { join ' ', grep { length } map { $_->all_text =~ s/^\s+|\s+$//gr } $_->find('span')->each }
	     $t->tx->res->dom->find('details > summary')->each ];
  };
  is_deeply $list->('/project/web'),
    [ 'host1.example.org prod', 'host1.example.org stage', 'host4.example.org' ],
    'web: prod, stage, then the machine without an environment';
  is_deeply $list->('/project/horns-n-hooves'), [ 'host1.example.org dev', 'host5.example.org prod' ],
    'horns-n-hooves: dev before prod';
};

subtest 'searches do not grow with the number of projects' => sub {
  data(my $t1 = app_as('jdoe'), '/project');
  my $few = @{fake_ldap->calls('search')};
  data(my $t2 = app_as('jdoe', more => 20), '/project');
  is scalar @{fake_ldap->calls('search')}, $few, "$few searches with 20 more projects too";
};

done_testing;
