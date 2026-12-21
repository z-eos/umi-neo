# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# request forgery: a change needs a POST carrying the session's CSRF
# token; a GET never reaches the directory with a write

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use Umi::Ldap;

my $LDIF = "dn: cn=x,ou=People,dc=example,dc=org\nobjectClass: top\nobjectClass: device\ncn: x\n";

sub admin {
  my $t = Test::Umi->new;
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  return $t;
}

# the token from the page's meta tag (or, with $field, from its form);
# since Mojolicious 9.48 each is a differently masked form of the
# session token, all of them valid
sub token ($t, $field = 0) {
  $t->get_ok('/tool/ldif-import')->status_is(200);
  my $dom = $t->tx->res->dom;
  return $field ? $dom->at('form[method="POST"] input[name="csrf_token"]')->{value}
		: $dom->at('meta[name="csrf-token"]')->{content};
}

sub writes () { [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{fake_ldap->calls} ] }

subtest 'pages carry the token' => sub {
  my $t   = admin();
  my $tok = token($t);
  ok length $tok, 'meta csrf-token in the layout';
  ok length($t->tx->res->dom->at('form[method="POST"] input[name="csrf_token"]')->{value} // ''),
    'csrf_field in the form';
};

subtest 'POST without a valid token' => sub {
  my $t = admin();
  fake_ldap->reset;
  $t->post_ok('/tool/ldif-import' => form => { ldif => $LDIF })
    ->status_is(403)->content_like(qr/form has expired/);
  $t->post_ok('/tool/ldif-import' => form => { ldif => $LDIF, csrf_token => 'forged' })->status_is(403);
  $t->post_ok('/tool/ldif-import' => { 'X-CSRF-Token' => 'forged' } => form => { ldif => $LDIF })
    ->status_is(403);
  is_deeply writes(), [], 'nothing written';
};

subtest 'POST with the token' => sub {
  my $t   = admin();
  my $tok = token($t);
  fake_ldap->reset;
  $t->post_ok('/tool/ldif-import' => form => { ldif => $LDIF, csrf_token => $tok })
    ->status_is(200)->content_like(qr/successfully added/);
  is scalar @{fake_ldap->calls('add')}, 1, 'form field: written';

  fake_ldap->reset;
  $t->post_ok('/tool/ldif-import' => { 'X-CSRF-Token' => $tok } => form => { ldif => $LDIF })
    ->status_is(200);
  is scalar @{fake_ldap->calls('add')}, 1, 'X-CSRF-Token header: written';

  my $field = token($t, 1);
  fake_ldap->reset;
  $t->post_ok('/tool/ldif-import' => form => { ldif => $LDIF, csrf_token => $field })
    ->status_is(200);
  is scalar @{fake_ldap->calls('add')}, 1, 'token from the form field: written';
};

subtest 'GET does not write' => sub {
  my $t = admin();
  fake_ldap->reset;
  $t->get_ok('/tool/ldif-import' => form => { ldif => $LDIF })
    ->status_is(200)->content_like(qr/LDIF import .*refused/s);
  is_deeply writes(), [], 'GET with write parameters: nothing written';
};

subtest 'Umi::Ldap read-only guard' => sub {
  my $t    = Test::Umi->new;
  my $ldap = Umi::Ldap->new($t->app, 'jdoe', 'secret');
  fake_ldap->reset;
  {
    local $Umi::Ldap::READ_ONLY = 1;
    is $ldap->add('cn=a,dc=example,dc=org', [ cn => 'a' ])->{status}, 'error', 'add refused';
    is $ldap->delete('cn=a,dc=example,dc=org')->{status},           'error', 'delete refused';
    is $ldap->moddn({ src_dn => 'cn=a,dc=example,dc=org', newrdn => 'cn=b' })->{status}, 'error', 'moddn refused';
    is $ldap->modify('cn=a,dc=example,dc=org', [ replace => [ cn => 'b' ] ])->{status}, 'error', 'modify refused';
    like $ldap->modify('cn=a,dc=example,dc=org', [])->{message}->{html}, qr/<mark>cn=a,dc=example,dc=org<\/mark>/,
      'message names the entry';
  }
  is_deeply writes(), [], 'nothing written';
  ok !$Umi::Ldap::READ_ONLY, 'writes allowed outside a safe request';
};

subtest 'cache purge' => sub {
  my $t   = admin();
  my $tok = token($t);
  $t->get_ok('/chi?command=remove')->status_is(404, 'GET is not routed');
  $t->post_ok('/chi' => form => { command => 'remove' })->status_is(403, 'POST without token');
  $t->post_ok('/chi' => form => { command => 'remove', csrf_token => $tok })->status_is(200);
};

subtest 'login is not affected' => sub {
  my $t = Test::Umi->new;
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
};

done_testing;
