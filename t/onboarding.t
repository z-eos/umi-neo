# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# onboarding: only for the logged in user (S14), keys before any change
# (B49), the page shows what was done (B50) and is not cached (S20)

use Mojo::Base -strict, -signatures;

use Test::More;
use File::Temp qw( tempdir );
use File::Which qw( which );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

plan skip_all => 'needs gpg and ssh-keygen' unless which('gpg') && which('ssh-keygen');

my $S  = \%Test::Umi::FakeLDAP::S;
my $P  = 'ou=People,dc=example,dc=org';
my $ME = "uid=plain,$P";

my ($t, $tok);
# a new session of an employee without service accounts; onboarding ends it
sub login () {
  $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{no_such} = qr/^authorizedService=/ });
  $t->post_ok('/login' => form => { username => 'plain', password => 'secret' })->status_is(302);
  $t->get_ok('/onboarding')->status_is(200)->element_exists('form[action="/onboarding"]')
    ->element_exists_not('[name="dn_to_onboard"]', 'the form names no account');
  $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
}
sub writes () { [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } ] }
sub onboard (%f) { $t->post_ok('/onboarding' => form => { %f, csrf_token => $tok })->status_is(200) }

subtest 'the logged in user' => sub {
  login();
  onboard()->content_like(qr/Complete successfully/);
  my @dn = map { $_->[1] } @{ writes() };
  is_deeply [ sort grep { /^uid=plain,auth/ } @dn ],
    [ map { "uid=plain,authorizedService=$_,$ME" }
      qw( gitlab@gitlab.example.org ssh-acc@.example.org web@jenkins.example.org web@tools.example.org ) ],
    'service accounts created';
  is scalar( grep { $_ eq $ME } @dn ), 1, 'password of the root account changed';
  is scalar( grep { /^pgpCertID=/ } @dn ), 1, 'GPG key added';
};

subtest 'what the form says is ignored' => sub {
  login();
  onboard( dn_to_onboard => "uid=boss,$P", login => 'root', homeDirectory => '/root', password2 => 'known' );
  my @w = @{ writes() };
  is scalar( grep { $_->[1] =~ /uid=boss/ } @w ), 0, 'nothing under another root account';
  my %a = map { ( $_->[1] => { @{ $_->[2]->{attrs} } } ) } grep { $_->[0] eq 'add' } @w;
  my $ssh = $a{"uid=plain,authorizedService=ssh-acc\@.example.org,$ME"};
  is $ssh->{uid}, 'plain', 'own login';
  is $ssh->{homeDirectory}, '/usr/local/home/plain', 'own home directory';
  my %pwd = map { ( $_->{userPassword} => 1 ) } grep { $_->{userPassword} } values %a;
  is scalar( keys %pwd ), 4, 'a password of its own for each account';
};

subtest 'GET only shows the form' => sub {
  login();
  $t->get_ok('/onboarding?x=1')->status_is(200)->element_exists('form[action="/onboarding"]')
    ->content_unlike(qr/BEGIN PGP/);
  is_deeply writes(), [], 'nothing written';
};

subtest 'all done' => sub {
  login();
  onboard()->content_like(qr/Complete successfully/)->content_like(qr/password has been changed/)
    ->header_is('Cache-Control' => 'no-store');
  is scalar( () = $t->tx->res->body =~ /BEGIN PGP MESSAGE/g ), 5, 'passwords: root account and four services';
  is writes()->[-1]->[1], $ME, 'password of the root account is changed last';
  $t->get_ok('/profile')->status_is(302, 'the session is over');
};

subtest 'keys can not be made: nothing changed' => sub {
  my $dir = tempdir(CLEANUP => 1);
  foreach my $have ( [ 'ssh-keygen' ], [ 'gpg' ] ) {
    login();
    symlink which($_), "$dir/$_" foreach @$have;
    {
      local $ENV{PATH} = $dir;
      onboard()->content_like(qr/Nothing is changed/, "only @$have there")->content_unlike(qr/BEGIN/);
    }
    unlink "$dir/$_" foreach @$have;
    is_deeply writes(), [], '... nothing written';
    $t->get_ok('/profile')->status_is(200, '... still logged in');
  }
};

subtest 'root account password refused' => sub {
  login();
  $S->{mod_fail} = qr/^\Q$ME\E$/;
  onboard()->content_unlike(qr/Complete successfully/)->content_unlike(qr/password has been changed/)
    ->content_like(qr/Completed with errors/)->content_like(qr/not changed, the old one is still valid/);
  is scalar( () = $t->tx->res->body =~ /BEGIN PGP MESSAGE/g ), 4, 'only the passwords in use are shown';
  $t->get_ok('/profile')->status_is(200, 'still logged in');
};

subtest 'service account refused' => sub {
  login();
  $S->{add_fail} = qr/^uid=plain,authorizedService=gitlab/;
  onboard()->content_like(qr/Completed with errors/)->content_like(qr/no account was created/);
  is scalar( () = $t->tx->res->body =~ /BEGIN PGP MESSAGE/g ), 4, 'no password for it';
};

done_testing;
