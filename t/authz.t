# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# h_is_authorized: role ranking (UMIAUTH) of acting user vs object owner;
# each action on an account asks it (S31)

use Mojo::Base -strict;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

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
  is can_touch(missing => "uid=jdoe,$P"), 1, 'own account';
  is can_touch(coadmin => "UID=boss,OU=People,DC=example,DC=org"),           0, 'DN case does not matter';
  is can_touch(coadmin => 'cn=devs,ou=group,dc=example,dc=org'),             1, 'outside any user subtree';
  is can_touch(coadmin => undef),                                            1, 'undef DN';
  is scalar @{fake_ldap->calls('search')}, 4, 'role looked up only for user subtrees';

  # slapd takes all of these for uid=boss
  is can_touch(coadmin => $_), 0, $_
    foreach "uid=boss, ou=People, dc=example, dc=org", "uid = boss ,$P", "uid=bo\\73s,$P", "userid=boss,$P", "uid=BOSS,$P",
      "0.9.2342.19200300.100.1.1=boss,$P", 'uid=boss,2.5.4.11=People,dc=example,dc=org', "cn=x+uid=boss,$P";
  # memberUid is case sensitive, a DN is not
  local $S->{base}->{"uid=mixed,$P"} = { uid => 'Mixed' };
  local $S->{roles}->{Mixed} = 'admin';
  is can_touch(coadmin => "uid=MIXED,$P"), 0, 'the role is looked up by the uid as it is stored';

  is can_touch(admin => $_), 0, "$_: can not be parsed" foreach 'boss', "uid=#0404626f7373,$P";
};

subtest 'entries above accounts and roles' => sub {
  my $R = 'ou=roles,ou=group,ou=system,dc=example,dc=org';
  fake_ldap->reset;
  my $tree = sub { my ($role, $dn) = @_;
		   my $c = $t->app->build_controller;
		   $c->session(uid => 'jdoe', pwd => 'secret', role => $role);
		   $c->h_is_authorized($dn, undef, 1) };
  foreach ( $P, 'dc=example,dc=org', $R, 'ou=system,dc=example,dc=org' ) {
    is $tree->(coadmin => $_), 0, "with all below: $_, coadmin";
    is $tree->(admin   => $_), 1, '... admin';
    is can_touch(coadmin => $_), 1, '... the entry alone, coadmin';
  }
  is $tree->(coadmin => 'ou=group,dc=example,dc=org'), 1, 'no accounts and roles below';

  is can_touch(coadmin => "cn=admin,$R"),   0, 'coadmin can not make an admin';
  is can_touch(coadmin => "cn=coadmin,$R"), 1, '... can make a coadmin';
  is can_touch(hr      => "cn=coadmin,$R"), 0, 'hr can not';
  is can_touch(admin   => "cn=admin,$R"),   1, 'admin can make an admin';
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
  is fake_ldap->calls('search')->[1]->[2], '(memberUid=\2a)', 'uid escaped in filter';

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

# jdoe of the directory is an admin
subtest 'actions on an account' => sub {
  my $A   = "uid=jdoe,$P";
  my $svc = "authorizedService=mail\@example.org,$A";
  my @f = ( [ '/block',          block_dn => $A ],
	    [ '/block',          block_dn => $svc ],
	    [ '/fire',           fire_dn => $A ],
	    [ '/delete',         delete_dn => $A, delete_recursive => 'on' ],
	    [ '/delete',         delete_dn => $P, delete_recursive => 'on' ],
	    [ '/tool/moddn',     src_dn => $A, newrdn => 'uid=x' ],
	    [ '/tool/moddn',     src_dn => $P, newrdn => 'ou=x' ],
	    [ '/tool/moddn',     src_dn => "authorizedService=mail\@example.org,uid=op,$P", newrdn => 'cn=x', newsuperior => $A ],
	    [ '/tool/modify',    dn_to_modify => $A, title => 'x' ],
	    [ '/tool/modify',    dn_to_modify => 'cn=admin,ou=roles,ou=group,ou=system,dc=example,dc=org', memberUid => 'co' ],
	    [ '/tool/pwdgen',    pwd_chg_dn => $A, pwd_alg => 'alg-xkcd', xk_num_words => 5 ],
	    [ '/profile/groups', dn_to_group => $A, group => 'web_dev' ],
	    [ '/profile/newsvc', dn_to_new_svc => $A ],
	    [ '/profile/modify', uid_to_modify => 'jdoe' ] );

  my $t = Test::Umi->new(ldap => sub { $_[0]->{dir} = directory($_[0]) });
  $t->app->log->level('fatal');
  $t->post_ok('/login' => form => { username => 'co', password => 'secret' })->status_is(302);
  my $tok = $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  my $writes = sub { scalar grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } };
  foreach ( @f ) {
    my ($path, %f) = @$_;
    $S->{calls} = [];
    $t->post_ok($path => form => { %f, csrf_token => $tok })->status_is(403)
      ->content_like(qr/not allowed/, "coadmin: $path $f{$_->[1]}");
    is $writes->(), 0, '... nothing written';
  }

  my $ldif = "dn: cn=n,ou=group,dc=example,dc=org\nchangetype: add\nobjectClass: device\ncn: n\n\n";
  foreach ( "dn: $A\nchangetype: delete\n",
	    "dn: uid=op,$P\nchangetype: modrdn\nnewrdn: uid=op\ndeleteoldrdn: 1\nnewsuperior: $A\n" ) {
    $S->{calls} = [];
    $t->post_ok('/tool/ldif-import' => form => { ldif => $ldif . $_, csrf_token => $tok })->status_is(200)
      ->content_like(qr/not allowed to change <mark>\Q$A\E/, 'LDIF: the entry is named');
    is $writes->(), 0, '... nothing written, the allowed record too';
  }
  $S->{calls} = [];
  $t->post_ok('/tool/ldif-import' => form => { ldif => $ldif, csrf_token => $tok })->status_is(200);
  is $writes->(), 1, 'LDIF of allowed records is written';

  $S->{calls} = [];
  $t->post_ok('/tool/pwdgen' => form => { pwd_chg_dn => "uid=co,$P", pwd_alg => 'alg-xkcd', xk_num_words => 5, csrf_token => $tok })
    ->status_isnt(403);
};

done_testing;
