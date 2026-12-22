# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# debug messages kept for the next page reach only the session that
# made them (S11): h_flash_debug, templates/message.html.ep

use Mojo::Base -strict, -signatures;

use Test::More;
use Test::Mojo;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use MIME::Base64 qw( decode_base64 );

my $P   = 'ou=People,dc=example,dc=org';
my $SVC = "uid=host-00,authorizedService=dot1x-eap-tls\@example.org,uid=plain,$P";

# self-signed, CN=host-01, valid until 2126
my $CRT = decode_base64(<<'EOT');
MIIBezCCASGgAwIBAgIUK3CI8qX9nsKPv0jyjHdcc2CGOHAwCgYIKoZIzj0EAwIwEjEQMA4GA1UE
AwwHaG9zdC0wMTAgFw0yNjEyMjIxNzUwMzZaGA8yMTI2MTEyODE3NTAzNlowEjEQMA4GA1UEAwwH
aG9zdC0wMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNDDYLSFyRGQXZ+DYIGrO4LNUIyQuvHc
4cLLv7Grp2DuzqEmUdmdPQq5hMLOsJpUynAM5GK2ZOt6cFAYw2jfW5ejUzBRMB0GA1UdDgQWBBQI
CAVFcDuvuaf3qULRPy2fM1odPDAfBgNVHSMEGDAWgBQICAVFcDuvuaf3qULRPy2fM1odPDAPBgNV
HRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQCCAqc5jgp3IqA9rLR5WG5KXCdLoXd55jyp
YwAJqWkxPAIgW8F68RMbyjn1tqUOwSXbcvDYaFoh9zZaOtTT86RJlbk=
EOT

my $t = Test::Umi->new(ldap => sub ($S) {
  ( my $new = $SVC ) =~ s/host-00/host-01/;
  $S->{base}->{$_} = { objectClass => [ qw( top account simpleSecurityObject ) ], userPassword => 'x' } for $SVC, $new;
});
my $app = $t->app;

# a page of the session's own: its token, and the messages it shows
sub page ($u) {
  $u->get_ok('/tool/modify')->status_is(200);
  return $u->tx->res->dom->at('meta[name="csrf-token"]')->{content};
}
sub login ($u, $uid) { $u->post_ok('/login' => form => { username => $uid, password => 'secret' })->status_is(302) }
sub debug_keys () { [ grep { /debug/ } $app->chi('fs')->get_keys ] }

my $a = $t;                     login($a, 'jdoe');
my $b = Test::Mojo->new($app);  login($b, 'boss');

subtest 'large message after a redirect' => sub {
  my $tok = page($a);
  page($b);
  $a->ua->max_redirects(0);
  $a->post_ok('/tool/modify' => form => { dn_to_modify => $SVC, authorizedService => 'dot1x-eap-tls@example.org',
					  csrf_token => $tok,
					  userCertificate_binary => { content => $CRT, filename => 'c.der' } })
    ->status_is(302);
  is scalar @{fake_ldap->calls('moddn')}, 1, 'certificate change done';
  is scalar @{debug_keys()}, 1, 'message kept in the cache';
  ok !grep( { $_ eq 'debug' } @{debug_keys()} ), '... not under the shared key "debug"';

  $b->get_ok('/tool/modify')->status_is(200)->content_unlike(qr/umiUserCertificateSn/, 'another user does not see it');
  is scalar @{debug_keys()}, 1, '... and it is still kept';

  $a->get_ok($a->tx->res->headers->location)->status_is(200)->content_like(qr/umiUserCertificateSn/, 'the user who made it sees it');
  is_deeply debug_keys(), [], '... once: then it is removed';
  $a->get_ok('/tool/modify')->content_unlike(qr/umiUserCertificateSn/, 'not shown again');
};

subtest 'small message after a redirect' => sub {
  my $r = $app->routes;
  $r->get('/t/flash-debug')->to(cb => sub ($c) {
    $c->h_flash_debug({ ok => [ 'small message ' . $c->session('uid') ] });
    $c->redirect_to('/tool/modify');
  });
  unshift @{$r->children}, pop @{$r->children};	# before any catch-all
  $r->cache->max_keys(0);
  $a->get_ok('/t/flash-debug')->status_is(302);
  is_deeply debug_keys(), [], 'kept in the flash, not in the cache';
  $b->get_ok('/tool/modify')->content_unlike(qr/small message/, 'another user does not see it');
  $a->get_ok('/tool/modify')->content_like(qr/small message jdoe/, 'it survives the redirect');
  $a->get_ok('/tool/modify')->content_unlike(qr/small message/, 'not shown again');
};

subtest 'leftover shared entry' => sub {
  $app->chi('fs')->set(debug => { ok => [ 'left over' ] });
  $a->get_ok('/tool/modify')->content_unlike(qr/left over/, 'the shared key "debug" is not read');
  $app->chi('fs')->remove('debug');
};

done_testing;
