# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# Umi::Ldap all_hosts: one cache for both formats, errors not cached

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use Umi::Ldap;

my $S = \%Test::Umi::FakeLDAP::S;
my $t = Test::Umi->new;
$t->app->helper(h_dns_rr => sub { { success => { 'z.example.org' => {} } } });
my $chi = $t->app->chi('fs');

sub ldap () {
  fake_ldap->reset;
  $S->{tree} = {
    'ou=machines,dc=example,dc=org' => [
      [ 'cn=h1,ou=machines,dc=example,dc=org', { cn => 'h1', associatedDomain => [ 'example.org' ] } ],
      [ 'cn=h2,ou=machines,dc=example,dc=org', { cn => 'h2', associatedDomain => 'unknown' } ] ],
    'ou=access,ou=Netgroups,dc=example,dc=org' => [
      [ 'cn=n1,ou=access,ou=Netgroups,dc=example,dc=org', { cn => 'n1', nisNetgroupTriple => [ '(h3,,example.org)' ] } ] ],
    'ou=Project,dc=example,dc=org' => [
      [ 'cn=p1,ou=Project,dc=example,dc=org', { associatedDomain => [ 'example.org', 'b.org' ] } ] ],
    'ou=People,dc=example,dc=org' => [
      [ 'uid=s,ou=People,dc=example,dc=org', { associatedDomain => [ 'b.org' ] } ] ],
  };
  return Umi::Ldap->new($t->app, 'jdoe', 'secret');
}

my $list = [ qw( b.org example.org h1 h2 h3.example.org z.example.org ) ];
my $freq = { 'b.org' => 2, 'example.org' => 2, h1 => 1, h2 => 1, 'h3.example.org' => 1, 'z.example.org' => 1 };

subtest 'list first, then frequencies' => sub {
  $chi->remove('all_hosts');
  my ($l, $err) = ldap()->all_hosts;
  is_deeply $l, $list, 'list: most used first, then alphabetically';
  ok !$err, 'no error';
  $S->{tree} = {};		# from here on, only the cache can answer
  is_deeply scalar ldap()->all_hosts('frequencies')->[0], $freq, 'frequencies from the cache';
  is_deeply scalar ldap()->all_hosts->[0], $list, 'list from the cache';
};

subtest 'frequencies first, then list' => sub {
  $chi->remove('all_hosts');
  is_deeply scalar ldap()->all_hosts('frequencies')->[0], $freq, 'frequencies';
  $S->{tree} = {};
  is_deeply scalar ldap()->all_hosts->[0], $list, 'list from the cache';
};

subtest 'errors are not cached' => sub {
  $chi->remove('all_hosts');
  my $l = ldap();
  $S->{fail} = qr/^ou=Project,/;
  my ($hosts, $err) = $l->all_hosts;
  ok $err && @$err, 'error reported';
  ok !defined $chi->get('all_hosts'), 'partial result not cached';
};

subtest 'old cache format' => sub {
  $chi->set(all_hosts => [ 'stale' ]);
  is_deeply scalar ldap()->all_hosts('frequencies')->[0], $freq, 'a cached list is rebuilt';
  is ref $chi->get('all_hosts'), 'HASH', '... and replaced with counts';
};

done_testing;
