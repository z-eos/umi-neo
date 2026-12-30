# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# Umi::Ldap->new: bind and STARTTLS outcomes

use Mojo::Base -strict;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use Umi::Ldap;

my $S   = \%Test::Umi::FakeLDAP::S;
my $app = Test::Umi->new->app;
my $tls = Test::Umi->new(config => sub {
			   $_[0]->{ldap}->{conn}->{start_tls} = { verify => 'require',
								  cafile => 't/conf/none.pem' };
			 })->app;

sub fresh { fake_ldap->reset }

subtest 'ldap.conn.options' => sub {
  my @args;
  no warnings 'redefine';
  my $new = \&Net::LDAP::new;
  local *Net::LDAP::new = sub { @args = @_; goto &$new };
  local $app->cfg->{ldap}->{conn}->{options} = { timeout => 7, keepalive => 1 };
  fresh;
  isa_ok( Umi::Ldap->new($app, 'jdoe', 'secret'), 'Umi::Ldap' );
  my %o = @args[2 .. $#args];
  is_deeply [ @o{qw( timeout keepalive async )} ], [ 7, 1, 1 ], 'given to Net::LDAP';
  ok ! exists $o{debug}, '... only those that are set';
};

subtest 'bind' => sub {
  fresh;
  my $l = Umi::Ldap->new($app, 'jdoe', 'secret');
  isa_ok $l, 'Umi::Ldap', 'good password';
  is $l->ldap->{bound}, 'uid=jdoe,ou=People,dc=example,dc=org', 'bound as the user DN';

  fresh;
  is( Umi::Ldap->new($app, 'jdoe', 'wrong'), undef, 'wrong password: undef' );
  is scalar @{fake_ldap->calls('disconnect')}, 1, 'connection closed';

  fresh;
  is( Umi::Ldap->new($app, 'nobody', 'secret'), undef, 'unknown user: undef' );

  fresh;
  is( Umi::Ldap->new($app, '*', 'secret'), undef, 'uid "*": undef' );

  fresh;
  isa_ok( Umi::Ldap->new($app, 'cn=umi-ro,ou=bind,ou=system,dc=example,dc=org', 'test-bind-pw', 1),
    'Umi::Ldap', 'full DN with uid_is_dn' );
};

subtest 'empty credentials never reach the server' => sub {
  for my $c (['jdoe', ''], ['jdoe', undef], ['', 'secret'], [undef, 'secret']) {
    fresh;
    my $label = join '/', map { defined $_ ? "'$_'" : 'undef' } @$c;
    is( Umi::Ldap->new($app, @$c), undef, "$label: undef" );
    is scalar @{fake_ldap->calls('new')}, 0, "$label: no connection";
  }
};

subtest 'connect failure' => sub {
  fresh;
  $S->{down} = 1;
  is( Umi::Ldap->new($app, 'jdoe', 'secret'), undef, 'undef' );
};

subtest 'no start_tls in config: cleartext bind' => sub {
  fresh;
  isa_ok( Umi::Ldap->new($app, 'jdoe', 'secret'), 'Umi::Ldap' );
  is scalar @{fake_ldap->calls('start_tls')}, 0, 'STARTTLS not attempted';
};

subtest 'start_tls in config' => sub {
  fresh;
  isa_ok( Umi::Ldap->new($tls, 'jdoe', 'secret'), 'Umi::Ldap', 'STARTTLS ok: bound' );
  is fake_ldap->calls('start_tls')->[0]->[1]->{verify}, 'require', 'config passed to start_tls';

  fresh;
  $S->{tls} = 52;
  is( Umi::Ldap->new($tls, 'jdoe', 'secret'), undef, 'STARTTLS error: undef' );
  is scalar @{fake_ldap->calls('bind')}, 0, 'no cleartext bind';
  is scalar @{fake_ldap->calls('disconnect')}, 1, 'connection closed';

  fresh;
  $S->{tls} = 'die';
  is( Umi::Ldap->new($tls, 'jdoe', 'secret'), undef, 'STARTTLS exception: undef' );
  is scalar @{fake_ldap->calls('bind')}, 0, 'no cleartext bind';
};

done_testing;
