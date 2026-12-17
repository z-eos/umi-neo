# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# h_is_authorized: role ranking (UMIAUTH) of acting user vs object owner

use Mojo::Base -strict;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use Umi::Ldap;

my $S = \%Test::Umi::FakeLDAP::S;
my $t = Test::Umi->new;
my $P = 'ou=People,dc=example,dc=org';

sub can_touch {
  my ($role, $dn, $ldap) = @_;
  my $c = $t->app->build_controller;
  $c->session(uid => 'jdoe', pwd => 'secret', role => $role);
  return $c->h_is_authorized($dn, $ldap);
}

subtest 'rank matrix' => sub {
  my @case = (
    # acting role   owner    expected
    [ admin    => boss  => 1 ],
    [ admin    => co    => 1 ],
    [ coadmin  => boss  => 0 ],
    [ coadmin  => co    => 1 ],
    [ coadmin  => hr1   => 1 ],
    [ hr       => boss  => 0 ],
    [ hr       => co    => 0 ],
    [ hr       => hr1   => 1 ],
    [ hr       => op    => 1 ],
    [ operator => hr1   => 0 ],
    [ operator => plain => 1 ],
    [ coadmin  => odd   => 1 ],   # role not in UMIAUTH ranks lowest
    [ missing  => co    => 0 ],   # acting user without a ranked role
    [ missing  => plain => 1 ],
    [ auditor  => hr1   => 0 ],
  );
  for (@case) {
    my ($role, $owner, $want) = @$_;
    fake_ldap->reset;
    is can_touch($role, "uid=$owner,$P"), $want, sprintf('%-8s on %-5s: %s', $role, $owner, $want ? 'allowed' : 'denied');
  }
};

subtest 'owner of a DN' => sub {
  fake_ldap->reset;
  is can_touch(coadmin => "authorizedService=mail\@example.org,uid=boss,$P"), 0, 'object under an admin root';
  is can_touch(coadmin => "UID=boss,OU=People,DC=example,DC=org"),           0, 'DN case does not matter';
  is can_touch(coadmin => 'cn=devs,ou=group,dc=example,dc=org'),             1, 'outside any user subtree';
  is can_touch(coadmin => undef),                                            1, 'undef DN';
  is scalar @{fake_ldap->calls('search')}, 2, 'role looked up only for user subtrees';
};

subtest 'fail closed' => sub {
  fake_ldap->reset;
  is can_touch(admin => "uid=twin,$P"), 0, 'owner in several roles';

  fake_ldap->reset;
  $S->{fail} = qr/^ou=roles,/;
  is can_touch(admin => "uid=plain,$P"), 0, 'role lookup error';

  fake_ldap->reset;
  $S->{down} = 1;
  is can_touch(admin => "uid=plain,$P"), 0, 'no LDAP connection';
};

subtest 'filter escaping and connection reuse' => sub {
  fake_ldap->reset;
  is can_touch(coadmin => "uid=*,$P"), 1, 'uid "*": no role, not "every role"';
  is fake_ldap->calls('search')->[0]->[2], '(memberUid=\2a)', 'uid escaped in filter';

  fake_ldap->reset;
  my $ldap = Umi::Ldap->new($t->app, 'jdoe', 'secret');
  fake_ldap->reset;
  can_touch(admin => "uid=co,$P", $ldap);
  is scalar @{fake_ldap->calls('new')}, 0, 'given connection reused';
};

subtest 'get_role' => sub {
  fake_ldap->reset;
  my $ldap = Umi::Ldap->new($t->app, 'jdoe', 'secret');
  is_deeply $ldap->get_role('co'),    [ 'coadmin', undef ], 'one role';
  is_deeply $ldap->get_role('plain'), [ undef, undef ],     'no role';
  is_deeply $ldap->get_role(undef),   [ undef, undef ],     'undef uid';
  my $r = $ldap->get_role('twin');
  ok !defined $r->[0] && $r->[1] =~ /2 roles/, 'several roles: error';
};

sub login {
  my $t = Test::Umi->new;
  $t->post_ok('/login' => form => { username => shift, password => 'secret' })->status_is(302);
  $t->get_ok('/tool/pwdgen')->status_is(200);
  return ($t, $t->tx->res->dom->at('meta[name="csrf-token"]')->{content});
}

subtest 'routes' => sub {
  my ($t, $tok) = login('co');

  $t->post_ok('/delete' => form => { delete_dn => "uid=boss,$P", csrf_token => $tok })
    ->status_is(403)->content_like(qr/not allowed/, 'coadmin cannot delete an admin')
    ->content_unlike(qr/form has expired/);
  $t->get_ok('/tool/modify' => form => { dn_to_modify => "uid=boss,$P" })
    ->status_is(403)->content_like(qr/not allowed/, 'coadmin cannot modify an admin');

  ($t, $tok) = login('hr1');
  $t->post_ok('/tool/modify' => form => { dn_to_modify => "uid=co,$P", sn => 'X', givenName => 'Y', csrf_token => $tok })
    ->status_is(403)->content_like(qr/not allowed/, 'hr cannot modify a coadmin')
    ->content_unlike(qr/form has expired/);
};

done_testing;
