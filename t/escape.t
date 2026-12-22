# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# values from users, URLs and API requests are escaped before they go
# into an LDAP filter or DN (S9); search boxes are kept as typed

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Mojo::Util qw( b64_encode );

use Umi::Ldap;

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $M = 'ou=machines,dc=example,dc=org';

sub filters () { [ map { $_->[2] } @{fake_ldap->calls('search')} ] }
sub app_as ($uid) {
  my $t = Test::Umi->new;
  $t->post_ok('/login' => form => { username => $uid, password => 'secret' })->status_is(302);
  $t->get_ok('/tool/modify')->status_is(200);
  $S->{calls} = [];
  return ($t, $t->tx->res->dom->at('meta[name="csrf-token"]')->{content});
}

subtest 'bind DN' => sub {
  my $t = Test::Umi->new;
  Umi::Ldap->new($t->app, 'a,b', 'x');
  is fake_ldap->calls('bind')->[-1]->[1], "uid=a\\,b,$P", 'uid escaped in the bind DN';
};

subtest 'login' => sub {
  my $t = Test::Umi->new;
  $S->{users}->{"uid=j\\,doe,$P"} = { pwd => 'secret', attrs => {} };
  $t->post_ok('/login' => form => { username => 'j,doe', password => 'secret' });
  is fake_ldap->calls('bind')->[0]->[1], "uid=j\\,doe,$P", 'bind DN escaped';
  $S->{calls} = [];
  $S->{users}->{"uid=a*b,$P"} = { pwd => 'secret', attrs => { uid => 'a*b', givenName => 'A', sn => 'B' } };
  $t->post_ok('/login' => form => { username => 'a*b', password => 'secret' });
  ok( ( grep { defined && $_ eq '(uid=a\2ab)' } @{filters()} ), '* in a login name is not a wildcard' );
  ok( ( grep { defined && $_ eq '(memberUid=a\2ab)' } @{filters()} ), '... nor in the role lookup' );
};

subtest 'rdn value' => sub {
  my $c = Test::Umi->new->app->build_controller;
  is $c->h_get_rdn_val("uid=a\\,b,$P"), 'a,b', 'escaped comma';
  is $c->h_get_rdn_val("cn=x(y),$P"), 'x(y)', 'parentheses';
  is $c->h_get_rdn_val("uid=jdoe,$P"), 'jdoe', 'plain';
};

subtest 'group membership' => sub {
  my ($t) = app_as('jdoe');
  $t->get_ok('/profile/groups' => form => { dn_to_group => "uid=x(y)\\,z,$P" })->status_is(200);
  ok( ( grep { defined && $_ eq '(memberUid=x\28y\29,z)' } @{filters()} ), 'member value from the DN, escaped' );
};

subtest 'machines API' => sub {
  my $t = Test::Umi->new;
  my $auth = { Authorization => 'Basic ' . b64_encode("uid=jdoe,$P:secret", '') };
  $t->post_ok('/public/machines' => $auth => json => { hostname => 'h*,1', ipaddr => '10.0.0.5' })->status_is(200);
  ok( ( grep { defined && $_ eq '(cn=h\2a,1)' } @{filters()} ), 'hostname escaped in the filter' );
  is fake_ldap->calls('add')->[0]->[1], "cn=h*\\,1,$M", '... and in the DN';
};

subtest 'GPG keys audit' => sub {
  my ($t) = app_as('jdoe');
  $t->get_ok('/audit/gpg/a)(b')->status_is(200);
  ok( ( grep { defined && $_ eq '(pgpUserID=*a\29\28b*)' } @{filters()} ), 'key from the URL escaped' );
};

subtest 'search boxes kept as typed' => sub {
  my ($t, $tok) = app_as('jdoe');
  $t->post_ok('/profile' => form => { uid => 'jo*', csrf_token => $tok })->status_is(200);
  ok( ( grep { defined && $_ eq '(|(uid=jo*)(givenName=jo*)(sn=jo*))' } @{filters()} ), 'HR search bar: user' );
  $S->{calls} = [];
  $t->post_ok('/project' => form => { proj => 'we*', csrf_token => $tok })->status_is(200);
  ok( ( grep { defined && $_ eq '(cn=we*)' } @{filters()} ), 'HR search bar: project' );
};

done_testing;
