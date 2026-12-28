# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# LDAP tree of the sidebar: one level for each request, the whole branch
# on demand, LDAP errors reported (B77, B78, B79, S29, R14)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $D = 'dc=example,dc=org';
my $P = "ou=People,$D";
my $COMMA = "cn=Smith\\, John,ou=group,$D";
my $ODD   = "cn=R&D #1\\+x,ou=group,$D";

my $t;
sub login ($user) {
  $t = Test::Umi->new(ldap => sub ($S) {
    $S->{dir} = directory($S);
    # the fake directory has no entries for these containers
    $S->{dir}->{$_} //= { objectClass => 'organizationalUnit' } foreach $P, "ou=PGP,$D", "ou=Netgroups,$D";
    $S->{dir}->{$_} = { objectClass => 'device' } foreach $COMMA, $ODD;
  });
  $t->post_ok('/login' => form => { username => $user, password => 'secret' })->status_is(302);
  $S->{calls} = [];
}
sub tree (%q) { $t->get_ok('/tool/ldap-tree' => form => \%q); $t->tx->res->json }
sub kid ($n, $name) { ( grep { $_->{name} eq $name } @{ $n->{children} } )[0] }
sub searches () { [ map { [ @$_[1,3] ] } @{ fake_ldap->calls('search') } ] }

subtest 'roles' => sub {
  foreach ( [ jdoe => 200 ], [ co => 200 ], [ hr1 => 404 ], [ plain => 404 ] ) {
    login($_->[0]);
    $t->get_ok('/tool/ldap-tree')->status_is($_->[1], $_->[0]);
  }
};

login('jdoe');

subtest 'top level' => sub {
  my $n = tree();
  $t->status_is(200);
  is_deeply [ @$n{qw( name dn )} ], [ $D, $D ], 'top node';
  is_deeply [ map { $_->{name} } @{$n->{children}} ],
    [ qw( ou=group ou=machines ou=Netgroups ou=People ou=PGP ou=Project ) ], 'next level only, sorted';
  is_deeply kid($n, 'ou=People'), { name => 'ou=People', dn => $P, folder => Mojo::JSON->true }, 'not read further';
  is_deeply searches()->[-1], [ $D, 'one' ], 'one search, scope one';
};

subtest 'one branch' => sub {
  my $n = tree(base => $P);
  is kid($n, 'uid=jdoe')->{folder},  1, 'service branches below';
  is kid($n, 'uid=plain')->{folder}, 0, 'nothing below';
  is_deeply tree(base => "uid=plain,$P")->{children}, [], 'empty branch';
};

subtest 'whole branch' => sub {
  my $n = tree(base => "uid=jdoe,$P", scope => 'sub');
  is_deeply searches()->[-1], [ "uid=jdoe,$P", 'children' ], 'one search';
  my $b = kid($n, 'authorizedService=mail@example.org');
  is $b->{dn}, "authorizedService=mail\@example.org,uid=jdoe,$P", 'service branch';
  is_deeply $b->{children},
    [ { name => 'uid=jdoe@example.org', dn => "uid=jdoe\@example.org,$b->{dn}", folder => Mojo::JSON->false } ],
    'service account in it';
};

subtest 'special characters in a DN' => sub {
  my $n = tree(base => "ou=group,$D");
  is kid($n, 'cn=Smith\\, John')->{dn}, $COMMA, 'escaped comma: one level';
  is kid($n, 'cn=R&D #1\\+x')->{dn}, $ODD, '& # +';
  is kid(tree(scope => 'sub'), 'ou=group')->{children}->[-1]->{dn}, $COMMA, 'the same in a whole branch';
  is_deeply tree(base => $ODD)->{children}, [], 'opened by its DN';
};

subtest 'unreadable parent' => sub {
  delete local $S->{dir}->{"authorizedService=mail\@example.org,uid=jdoe,$P"};
  my $n = tree(base => "uid=jdoe,$P", scope => 'sub');
  ok kid($n, 'uid=jdoe@example.org,authorizedService=mail@example.org'), 'shown under the nearest one';
};

subtest 'errors' => sub {
  local $S->{fail} = qr/^ou=People/;
  my $n = tree(base => $P);
  $t->status_is(502);
  like $n->{error}, qr/^ou=People,dc=example,dc=org: \S/, 'reason';
  ok ! exists $n->{children}, 'no children, so nothing is replaced';
  local $S->{fail_code} = 32;
  tree(base => $P);
  $t->status_is(404);
};

subtest 'page' => sub {
  $t->get_ok('/tool/pwdgen')->element_exists('#aside [data-uid="jdoe"]')
    ->element_exists('#ldap-tree button[\@click]')->element_exists('#ipam-tree button[\@click]')
    ->element_exists(qq{script[src="/assets/js/ldap-tree/ldap-tree.js?v=$Umi::VERSION"]});
  $t->get_ok("/assets/js/ldap-tree/$_")->status_is(200) foreach qw( ldap-tree.js ipam-tree.js tree-common.js );
  $t->get_ok('/logout');
  $t->get_ok('/')->element_exists_not('#aside');
};

done_testing;
