# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# login, protected-route guard, Basic auth, healthcheck

use Mojo::Base -strict, -signatures;

use Mojo::Util qw( b64_encode );
use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

my $S = \%Test::Umi::FakeLDAP::S;

sub login { $_[0]->post_ok('/login' => form => { username => $_[1], password => $_[2] }) }

sub denied {
  my ($t, $label) = @_;
  $t->status_is(302, "$label: redirected")->header_is(Location => '/public', "$label: to /public");
  $t->get_ok('/')->status_is(302)->header_is(Location => '/public', "$label: protected root still closed");
}

subtest 'login' => sub {
  my $t = Test::Umi->new;
  $t->get_ok('/')->status_is(302)->header_is(Location => '/public', 'anonymous bounced');
  $t->get_ok('/public')->status_is(200)->content_like(qr/Login/i);

  login($t, 'jdoe', 'wrong');   denied($t, 'wrong password');
  login($t, 'nobody', 'x');     denied($t, 'unknown user');
  login($t, '*', 'x');          denied($t, 'uid "*"');

  fake_ldap->reset;
  login($t, 'jdoe', '');        denied($t, 'empty password');
  is scalar @{fake_ldap->calls('bind')}, 0, 'empty password: no bind sent';

  login($t, 'jdoe', 'secret')->status_is(302)->header_is(Location => '/', 'good password');
  $t->get_ok('/')->status_is(200, 'protected root open');
};

subtest 'own entry not readable after bind' => sub {
  my $t = Test::Umi->new;
  $S->{hidden}->{jdoe} = 1;
  login($t, 'jdoe', 'secret');
  denied($t, 'hidden entry');
};

subtest 'one role per user (B23)' => sub {
  my $t = Test::Umi->new;
  my $log = '';
  $t->app->log->level('warn');
  $t->app->log->unsubscribe('message')->on(message => sub ($l, $level, @m) { $log .= "$level @m\n" });
  login($t, 'twin', 'secret')->status_is(302)->header_is(Location => '/public', 'two roles: refused');
  $t->get_ok('/public')->content_like(qr/more than one role, ask an administrator/, '... told why');
  $t->get_ok('/')->status_is(302, '... protected root still closed');
  like $log, qr/warn .*user twin refused, more than one role: coadmin, hr/, '... user and roles in the log';

  foreach ( [ co => 'one role' ], [ plain => 'no role' ] ) {
    login(Test::Umi->new, $_->[0], 'secret')->header_is(Location => '/', "$_->[1]: logged in")->get_ok('/')->status_is(200);
  }
};

subtest 'session credentials rejected later' => sub {
  my $t = Test::Umi->new;
  login($t, 'jdoe', 'secret');
  $t->get_ok('/')->status_is(200);

  $S->{users}->{'uid=jdoe,ou=People,dc=example,dc=org'}->{pwd} = 'changed';
  $t->get_ok('/')->status_is(302)->header_is(Location => '/public', 'password changed: bounced');

  $S->{users}->{'uid=jdoe,ou=People,dc=example,dc=org'}->{pwd} = 'secret';
  $t->get_ok('/')->status_is(302, 'session was closed, not just refused once');
};

subtest 'start_tls configured and failing' => sub {
  my $t = Test::Umi->new(config => sub { $_[0]->{ldap}->{conn}->{start_tls} = { verify => 'require' } });
  $S->{tls} = 52;
  login($t, 'jdoe', 'secret');
  denied($t, 'STARTTLS failure');
  is scalar @{fake_ldap->calls('bind')}, 0, 'no cleartext bind';
};

subtest 'Basic auth (/public/gpg)' => sub {
  my $t   = Test::Umi->new;
  my $dn  = 'uid=jdoe,ou=People,dc=example,dc=org';
  my $url = '/public/gpg/jdoe/valid';
  my $hdr = sub { { Authorization => 'Basic ' . b64_encode(shift, '') } };

  $t->get_ok($url)->status_is(401, 'no credentials');
  $t->get_ok($url => $hdr->("$dn:wrong"))->status_is(401, 'wrong password');
  $t->get_ok($url => $hdr->("$dn:"))->status_is(401, 'empty password');
  $t->get_ok($url => $hdr->("$dn:secret"))->status_is(200, 'good password')->json_is({});
};

subtest 'healthcheck' => sub {
  my $t = Test::Umi->new;
  $t->get_ok('/healthcheck')->status_is(200)->content_is('OK');

  $S->{users}->{'cn=umi-ro,ou=bind,ou=system,dc=example,dc=org'}->{pwd} = 'rotated';
  $t->get_ok('/healthcheck')->status_is(500)->content_like(qr/bind failed/);

  fake_ldap->reset;
  $S->{down} = 1;
  $t->get_ok('/healthcheck')->status_is(500, 'LDAP down');
};

done_testing;
