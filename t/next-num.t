# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# uidNumber/gidNumber for new entries: Umi::Ldap last_num and next_num

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use Umi::Ldap;

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $G = 'ou=group,dc=example,dc=org';
my $D = 'dc=example,dc=org';
my $t = Test::Umi->new;

sub ldap () { fake_ldap->reset; Umi::Ldap->new($t->app, 'jdoe', 'secret') }

sub tree ($base, $attr, @v) {
  my $i = 0;
  $S->{tree}->{$base} = [ map { [ 'cn=e' . $i++ . ",$base", { $attr => $_ } ] } @v ];
}

subtest 'last_num' => sub {
  my $l = ldap();
  tree($P, uidNumber => 9999, 10001, 2);
  is_deeply $l->last_num, [ 10001, undef ], 'compared as numbers, not strings';

  tree($P, uidNumber => 'abc', '', undef, '12x', 7);
  is_deeply $l->last_num, [ 7, undef ], 'non-numeric values skipped';

  tree($P, uidNumber => [ 5, 20000 ], 300);
  is_deeply $l->last_num, [ 20000, undef ], 'all values of a multi-valued attribute';

  tree($G, gidNumber => 10, 100);
  is_deeply $l->last_num($G, '(cn=*)', 'gidNumber'), [ 100, undef ], 'base, filter, attr';

  tree($P, 'uidNumber');
  is_deeply $l->last_num, [ undef, undef ], 'nothing found: undef, no error';
};

subtest 'last_num errors' => sub {
  my $l = ldap();
  tree($P, uidNumber => 10001);
  $S->{fail} = qr/^ou=People,/;
  my ($n, $err) = @{$l->last_num};
  ok !defined $n, 'search error: no number';
  like $err, qr/can not find the last uidNumber under \Q$P\E\n/, '... and an error';

  $S->{fail_code} = 4;
  ($n, $err) = @{$l->last_num};
  ok !defined $n, 'size limit: no number from a partial result';
  like $err, qr/server size limit reached/, '... and says so';
};

subtest 'next_num' => sub {
  my $l = ldap();
  tree($P, uidNumber => 9999, 10001);
  is_deeply $l->next_num, [ 10002, undef ], 'last + 1';

  tree($P, uidNumber => 500);
  is_deeply $l->next_num, [ 10000, undef ], 'below uidNumberShift: ldap.defaults.uidNumberShift';

  tree($P, 'uidNumber');
  is_deeply $l->next_num, [ 10000, undef ], 'nothing found: uidNumberShift';

  tree($P, uidNumber => 20005);
  is_deeply $l->next_num(undef, undef, undef, undef, 30000), [ 30000, undef ], 'shift argument (a service uidNumberShift)';
  is_deeply $l->next_num(undef, undef, undef, undef, 100),   [ 20006, undef ], 'shift argument below last';

  my $d = $t->app->{cfg}->{ldap}->{defaults};
  local $d->{gidNumberShift} = 50000;
  tree($G, gidNumber => 10);
  is_deeply $l->next_num($G, '(cn=*)', 'gidNumber'), [ 50000, undef ], 'gidNumber: ldap.defaults.gidNumberShift';

  delete local $d->{uidNumberShift};
  tree($P, uidNumber => 3);
  is_deeply $l->next_num, [ 10000, undef ], 'not configured: 10000';

  $S->{fail} = qr/^ou=People,/;
  my ($n, $err) = @{$l->next_num};
  ok !defined $n && $err =~ /can not find/, 'error passed on, no number';
};

subtest 'new group' => sub {
  my $t = Test::Umi->new;
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  $t->get_ok('/group/new')->status_is(200);
  my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

  fake_ldap->reset;
  tree($D, gidNumber => 9999, 10001);	# every posixGroup under ldap.base.dc
  $t->post_ok('/group/new' => form => { cn => 'devs', csrf_token => $tok })->status_is(200);
  my $add = fake_ldap->calls('add');
  is scalar @$add, 1, 'added';
  is $add->[0]->[1], "cn=devs,$G", '... the group';
  my %a = @{ $add->[0]->[2]->{attrs} };
  is $a{gidNumber}, 10002, '... with gidNumber last + 1';

  fake_ldap->reset;
  $S->{fail} = qr/^dc=example,dc=org$/;
  $S->{fail_code} = 4;
  $t->post_ok('/group/new' => form => { cn => 'devs', csrf_token => $tok })
    ->status_is(200)->content_like(qr/server size limit reached/);
  is scalar @{fake_ldap->calls('add')}, 0, 'number not found: nothing added';
};

done_testing;
