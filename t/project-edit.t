# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# creating and editing projects in the layout cn=PROJ,ou=Project with
# ou=teams; the legacy ou=group,ou=Project is never written

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $D = 'dc=example,dc=org';
my $R = "ou=Project,$D";
my $S = \%Test::Umi::FakeLDAP::S;
my @ROLES = qw( back cs devops front pm qa tl );	# ldap.object.project.role in t/conf/umi.yml

sub app (%o) {
  my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{add_fail} = $o{add_fail} });
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  $t->get_ok('/project/new')->status_is(200);
  return ($t, $t->tx->res->dom->at('meta[name="csrf-token"]')->{content});
}

sub calls ($what) { [ grep { $_->[0] eq $what } @{fake_ldap->calls} ] }
sub attrs ($call) { +{ @{ $call->[2]->{attrs} } } }
sub legacy_writes () {
  [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ && $_->[1] =~ /ou=group,\Q$R\E$/i } @{fake_ldap->calls} ]
}

subtest 'create' => sub {
  my ($t, $tok) = app();
  $S->{calls} = [];
  $t->post_ok('/project/new' => form => { cn => 'NewProj', description => 'a new one', csrf_token => $tok,
					  pm => 'jdoe', back => [ 'boss', 'plain' ] })->status_is(200);
  my $P = "cn=newproj,$R";
  my %add = map { ($_->[1] => attrs($_)) } @{calls('add')};

  is_deeply [ sort keys %add ],
    [ sort $P, map( { "$_,$P" } 'ou=teams', 'ou=hosts', 'ou=domains', 'cn=repository' ),
      map { "cn=$_,ou=teams,$P" } @ROLES ], 'project, its subtree and one team per role';
  is $add{$P}->{cn}, 'newproj', 'name in lower case';
  is $add{$P}->{associatedDomain}, 'unknown', 'associatedDomain placeholder';
  is $add{"cn=repository,$P"}->{sn}, 'repo_newproj', 'repository entry';
  is_deeply $add{"cn=pm,ou=teams,$P"}->{memberUid}, [ 'jdoe' ], 'members per role';
  is_deeply $add{"cn=back,ou=teams,$P"}->{memberUid}, [ 'boss', 'plain' ], '... several';
  ok !exists $add{"cn=cs,ou=teams,$P"}->{memberUid}, 'a team without members';
  my @gid = map { $add{"cn=$_,ou=teams,$P"}->{gidNumber} } @ROLES;
  is scalar(keys %{{ map { ($_ => 1) } @gid }}), scalar @ROLES, 'gidNumbers all different';
  ok !( grep { $_ <= 10226 } @gid ), '... and above the existing ones';
  is_deeply legacy_writes(), [], 'nothing written under ou=group,ou=Project';
};

subtest 'create refused' => sub {
  my ($t, $tok) = app();
  $S->{calls} = [];
  $t->post_ok('/project/new' => form => { cn => 'web', csrf_token => $tok })
    ->status_is(200)->content_like(qr/Project with such name exists/);
  $t->post_ok('/project/new' => form => { cn => 'a/b', csrf_token => $tok })
    ->status_is(200)->content_like(qr/Must be 2-50 characters/);
  is_deeply calls('add'), [], 'existing or bad name: nothing added';

  ($t, $tok) = app(add_fail => qr/^cn=failproj,/);
  $S->{calls} = [];
  $t->post_ok('/project/new' => form => { cn => 'failproj', pm => 'jdoe', csrf_token => $tok })->status_is(200);
  is_deeply [ map { $_->[1] } @{calls('add')} ], [ "cn=failproj,$R" ], 'project add failed: nothing else added';
};

subtest 'edit form' => sub {
  my ($t) = app();
  $t->get_ok('/project/modify/web')->status_is(200)
    ->element_exists('input[name="cn"][readonly]', 'name read-only')
    ->element_exists('select[name="back"] option[value="jdoe"][selected]', 'back: jdoe')
    ->element_exists('select[name="front"] option[value="plain"][selected]', 'front: plain');
};

subtest 'edit' => sub {
  my ($t, $tok) = app();
  $S->{calls} = [];
  $t->post_ok('/project/modify' => form => { proj_to_modify => 'web', cn => 'web', csrf_token => $tok,
					     description => 'changed', back => [ 'jdoe', 'op' ],
					     front => 'boss', pm => 'boss' })->status_is(200);
  my $P = "cn=web,$R";
  my %mod = map { ($_->[1] => $_->[2]->{changes}) } @{calls('modify')};
  is_deeply $mod{$P}, [ replace => [ description => 'changed' ] ], 'description';
  is_deeply $mod{"cn=back,ou=teams,$P"}, [ add => [ memberUid => [ 'op' ] ] ], 'added member only';
  is_deeply $mod{"cn=front,ou=teams,$P"}, [ delete => [ memberUid => [ 'plain' ] ] ],
    'removed member only: the others stay';
  my %add = map { ($_->[1] => attrs($_)) } @{calls('add')};
  is_deeply [ sort keys %add ], [ map { "cn=$_,ou=teams,$P" } qw( cs devops pm qa tl ) ],
    'roles without a team get one';
  is_deeply $add{"cn=pm,ou=teams,$P"}->{memberUid}, [ 'boss' ], '... with its members';
  is_deeply legacy_writes(), [], 'nothing written under ou=group,ou=Project';

  $S->{calls} = [];
  $t->post_ok('/project/modify' => form => { proj_to_modify => 'web', cn => 'web', csrf_token => $tok,
					     description => 'web project', back => 'jdoe',
					     front => [ 'boss', 'plain' ], pm => 'boss' })->status_is(200);
  # (the fake applies adds, not modifies: the directory still has the
  # original web teams, plus the pm team added above)
  is_deeply calls('modify'), [], 'nothing changed: nothing modified';
};

done_testing;
