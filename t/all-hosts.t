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

subtest 'mail domains from the map mailer (B126)' => sub {
  my $M   = 'ou=Sendmail,dc=example,dc=org';
  my $cfg = $t->app->cfg->{ldap}->{object};
  my $hosts = sub (%o) {
    $chi->remove('all_hosts');
    my $l = ldap();
    $S->{$_} = $o{$_} foreach grep { $_ ne 'map' } keys %o;
    $S->{tree}->{$M} = $o{map} if $o{map};
    my ($h, $err) = $l->all_hosts;
    return ( $h, $err );
  };
  my $key = sub ($mta, @k) { [ "sendmailMTAKey=$k[0],sendmailMTAMapName=mailer,ou=$mta,$M", { sendmailMTAKey => @k > 1 ? [ @k ] : $k[0] } ] };

  my ($h, $err) = $hosts->( map => [ $key->('a', 'Mail.org'), $key->('b', 'mail.org'), $key->('b', 'two.org', 'three.org'), $key->('b', '.sub.org'), $key->('b', 'local') ] );
  is_deeply $h, [ qw( b.org example.org mail.org h1 h2 h3.example.org three.org two.org z.example.org ) ], 'of every MTA; only names of domains';
  ok ! $err, 'no error';
  my ($s) = grep { $_->[0] eq 'search' && $_->[1] eq $M } @{$S->{calls}};
  is_deeply [ @$s[2, 3] ], [ '(&(sendmailMTAMapName=mailer)(sendmailMTAKey=*))', 'sub' ], 'the keys of the maps mailer only';

  # nothing there: the list as without it, no error, and cached
  foreach ( [ 'no map, or an empty one' ], [ 'no ou=Sendmail', no_such => qr/^ou=Sendmail,/ ] ) {
    my ($what, %o) = @$_;
    ($h, $err) = $hosts->(%o);
    is_deeply [ $h, $err ], [ $list, undef ], $what;
    ok $chi->get('all_hosts'), '... cached';
  }
  foreach my $mta ( undef, {}, { base => '' } ) {
    local $cfg->{mta} = $mta;
    ($h, $err) = $hosts->();
    is_deeply [ $h, $err ], [ $list, undef ], 'no ldap.object.mta.base';
    ok ! ( grep { $_->[0] eq 'search' && ( $_->[1] // '' ) =~ /Sendmail/ } @{$S->{calls}} ), '... not searched';
  }
  ($h, $err) = $hosts->( fail => qr/^ou=Sendmail,/ );
  is scalar @{ $err // [] }, 1, 'another error is reported';
  ok ! $chi->get('all_hosts'), '... and not cached';
};

subtest 'old cache format' => sub {
  $chi->set(all_hosts => [ 'stale' ]);
  is_deeply scalar ldap()->all_hosts('frequencies')->[0], $freq, 'a cached list is rebuilt';
  is ref $chi->get('all_hosts'), 'HASH', '... and replaced with counts';
};

done_testing;
