# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# POST /public/machines: each field lands in its own attribute

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Mojo::Util qw( b64_encode );

my $S    = \%Test::Umi::FakeLDAP::S;
my $M    = 'ou=machines,dc=example,dc=org';
my $auth = { Authorization => 'Basic ' . b64_encode('uid=jdoe,ou=People,dc=example,dc=org:secret', '') };
my $host = { hostname => 'h1', ipaddr => '10.0.0.5', cpu_count => 4, ram_size => 8192 };

sub attrs ($call) {		# add: { attrs => {...} or [...] }
  my $a = $call->[2]->{attrs};
  return ref $a eq 'HASH' ? $a : { @$a };
}

subtest 'new machine' => sub {
  my $t = Test::Umi->new;
  $t->post_ok('/public/machines' => $auth => json => $host)->status_is(200);
  my $add = fake_ldap->calls('add');
  is scalar @$add, 1, 'added';
  my $a = attrs($add->[0]);
  is $a->{ipHostNumber}, '10.0.0.5', 'ipaddr -> ipHostNumber';
  is $a->{grayCPUCount}, '4', 'cpu_count -> grayCPUCount';
  is $a->{grayRAMSize}, '8192', 'ram_size -> grayRAMSize';
};

subtest 'IP address overwritten earlier is repaired' => sub {
  my $t = Test::Umi->new;
  $S->{tree}->{$M} = [ [ "cn=h1,$M", { cn => 'h1', ipHostNumber => '4', grayRAMSize => '8192' } ] ];
  $t->post_ok('/public/machines' => $auth => json => $host)->status_is(200);
  my $mod = fake_ldap->calls('modify');
  is scalar @$mod, 1, 'modified';
  my %ch = @{ $mod->[0]->[2]->{changes} // [] };
  is_deeply { @{ $ch{replace} // [] } }->{ipHostNumber}, '10.0.0.5', 'ipHostNumber replaced with the address'
    or diag explain $mod;
  is_deeply { @{ $ch{add} // [] } }->{grayCPUCount}, '4', 'grayCPUCount added';
};

done_testing;
