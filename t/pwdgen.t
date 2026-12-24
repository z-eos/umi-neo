# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# password generator: a failure is tried again; if it lasts, a message
# and nothing written (B55)

use Mojo::Base -strict, -signatures;

use Test::More;
use Crypt::HSXKPasswd;
use File::Which qw( which );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';

my ($t, $tok);
sub login ($user) {
  $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{no_such} = qr/^authorizedService=/ });
  $t->post_ok('/login' => form => { username => $user, password => 'secret' })->status_is(302);
  $t->get_ok('/tool/pwdgen')->status_is(200);
  $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
}
sub writes () { [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } ] }
sub submit ($path, %f) { $t->post_ok($path => form => { %f, csrf_token => $tok })->status_is(200) }

# the generator dies $fails times, then works
my ($fails, $tries);
my $password = \&Crypt::HSXKPasswd::password;
{
  no warnings 'redefine';
  *Crypt::HSXKPasswd::password = sub {
    $tries++;
    die "random function returned and invalid value (9.0e-05)\n" if $fails-- > 0;
    goto &$password;
  };
}

my %change = ( pwd_alg => 'alg-xkcd', xk_num_words => 5, pwd_chg_dn => "uid=boss,$P" );
login('jdoe');

subtest 'one failure: tried again' => sub {
  ($fails, $tries) = (1, 0);
  submit('/tool/pwdgen', %change)->content_like(qr/new password: /);
  is $tries, 2, 'two tries';
  is scalar @{ writes() }, 1, 'the password is changed';
};

subtest 'it fails every time' => sub {
  ($fails, $tries) = (1000, 0);
  $S->{calls} = [];
  submit('/tool/pwdgen', %change)->content_like(qr/Password generation failure/);
  is_deeply writes(), [], 'password form: nothing written';
  is_deeply $t->app->h_pwdgen({}), { error => 'Password generation failure.' }, 'no password, no hash';

  submit('/profile/newsvc', dn_to_new_svc => "uid=plain,$P", authorizedService => 'web', associatedDomain => 'example.org')
    ->content_like(qr/is not created: Password generation failure/);
  is scalar( grep { $_->[1] =~ /^uid=/ } @{ writes() } ), 0, 'new service: no account';
};

subtest 'onboarding' => sub {
  plan skip_all => 'needs gpg and ssh-keygen' unless which('gpg') && which('ssh-keygen');
  login('plain');
  $fails = 1000;
  submit('/onboarding')->content_like(qr/Nothing is changed/)->content_unlike(qr/BEGIN/);
  is_deeply writes(), [], 'nothing written';
};

done_testing;
