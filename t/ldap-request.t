# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# R1: one LDAP connection per request ($c->ldap), closed at its end;
# one result shape for add, modify, delete and moddn (B6)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Mojo::Util qw( b64_encode );
use Umi::Ldap;

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $G = 'ou=Group,ou=DockerRegistry,dc=example,dc=org';

my $t = Test::Umi->new;
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);

sub token () {
  $t->get_ok('/tool/ldif-import')->status_is(200);
  return $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
}

# connections, binds and disconnects since the last call
sub traffic () {
  my %n = map { my $m = $_; ( $m => scalar @{fake_ldap->calls($m)} ) } qw( new bind disconnect );
  $S->{calls} = [];
  return \%n;
}
my $ONE = { new => 1, bind => 1, disconnect => 1 };

# the next writes of this kind end with this LDAP result code
sub failing ($method, $code, $sub) {
  no strict 'refs';
  no warnings 'redefine';
  local *{"Test::Umi::FakeLDAP::Conn::$method"} =
    sub { Test::Umi::FakeLDAP::Msg->new($code, "$method failed (fake)") };
  return $sub->();
}

subtest 'one connection per request' => sub {
  my $tok = token();
  $S->{base}->{"uid=plain,$P"} = { objectClass => [ 'top' ], uid => 'plain' };

  traffic();
  $t->get_ok('/tool/sysinfo')->status_is(200);
  is_deeply traffic(), $ONE, 'a page';

  $t->post_ok('/tool/modify' => form => { dn_to_modify => "uid=plain,$P", csrf_token => $tok })->status_is(200);
  is_deeply traffic(), $ONE, 'modify: guard, action and h_is_authorized share it';

  $t->get_ok('/tool/sysinfo')->status_is(200);
  is_deeply traffic(), $ONE, 'the next request has its own';
};

subtest 'closed when the action is not reached or dies' => sub {
  my $tok = token();
  traffic();
  $t->post_ok('/tool/moddn' => form => { src_dn => 'cn=a,dc=example,dc=org' })->status_is(403);
  is_deeply traffic(), $ONE, 'bad CSRF token';

  $t->get_ok('/no/such/page')->status_is(404);
  my $n = traffic();
  is $n->{disconnect}, $n->{new}, 'no such page';

  no warnings qw( redefine once );
  local *Umi::Controller::Protected::sysinfo = sub ($c) { $c->ldap; die "boom\n" };
  $t->get_ok('/tool/sysinfo')->status_is(500);
  is_deeply traffic(), $ONE, 'the action dies';
};

subtest 'credentials no longer valid' => sub {
  my $u = Test::Mojo->new($t->app);
  $u->post_ok('/login' => form => { username => 'boss', password => 'secret' })->status_is(302);
  traffic();
  local $S->{users}->{"uid=boss,$P"}->{pwd} = 'changed';
  $u->get_ok('/tool/sysinfo')->status_is(302);
  is_deeply fake_ldap->calls('search'), [], 'the action does not run';
  is_deeply traffic(), $ONE, 'one bind tried';
  $u->get_ok('/tool/sysinfo')->status_is(302);
  is traffic()->{bind}, 0, 'the session is closed';
};

subtest 'one result shape' => sub {
  my $l  = Umi::Ldap->new($t->app, 'jdoe', 'secret');
  my $dn = 'cn=<a>,dc=example,dc=org';
  my %op = ( add    => sub { $l->add($dn, { cn => 'a' }) },
	     modify => sub { $l->modify($dn, [ replace => [ cn => 'a' ] ]) },
	     delete => sub { $l->delete($dn) },
	     moddn  => sub { $l->moddn({ src_dn => $dn, newrdn => 'cn=b' }) } );
  my $check = sub ($r, $status, $code, $what) {
    is_deeply [ sort keys %$r ], [ qw( code message status text ) ], "$what: keys";
    unlike $r->{text}, qr/<(?!a>)|\n/, "$what: text is plain";
    is $r->{status}, $status, "$what: status";
    is $r->{code}, $code, "$what: code";
    isnt ref $r->{message}, 'HASH', "$what: message is not a hash";
    ok length "$r->{message}", "$what: message is not empty";
  };
  foreach my $m ( sort keys %op ) {
    $check->($op{$m}->(), 'ok', 0, $m);
    $check->(failing($m => 50, $op{$m}), 'error', 50, "$m, error");
    local $Umi::Ldap::READ_ONLY = 1;
    $check->($op{$m}->(), 'error', 53, "$m, refused");
  }
  $check->(failing(delete => 32, $op{delete}), 'warn', 32, 'delete, no such entry');

  $check->($l->delete("uid=nosvc,$P", 1, 'children'), 'ok', 0, 'recursive delete, nothing below');
  local $S->{fail} = qr/^uid=gone,/;
  local $S->{fail_code} = 32;
  $check->($l->delete("uid=gone,$P", 1), 'warn', 32, 'recursive delete, no such base');
  $S->{fail_code} = 50;
  $check->($l->delete("uid=gone,$P", 1), 'error', 50, 'recursive delete, search error');
};

subtest 'docker registry group: the result is shown' => sub {
  my $tok  = token();
  my %form = ( cn => 'grp1', members => 'jdoe', permissions => 'pull', csrf_token => $tok );
  $S->{calls} = [];
  $t->post_ok('/docker/registry/group/new' => form => \%form)
    ->status_is(200)->content_like(qr/<b>ADDED<\/b> <span[^>]*>cn=grp1,\Q$G\E</);
  is scalar @{fake_ldap->calls('add')}, 1, 'added once';

  failing(add => 50, sub {
    $t->post_ok('/docker/registry/group/new' => form => { %form, cn => 'grp2' })
      ->status_is(200)->content_like(qr/Insufficient access/, 'error shown');
  });
};

subtest 'rename: the result is shown' => sub {
  my $tok  = token();
  my %form = ( src_dn => "cn=a,$G", newrdn => 'cn=b', csrf_token => $tok );
  $t->post_ok('/tool/moddn' => form => \%form)->status_is(302);
  $t->get_ok('/tool/ldif-import')->content_like(qr/<b>RENAMED<\/b> <span[^>]*>cn=a,\Q$G\E<.*cn=b</s)
    ->content_unlike(qr/UNKNOWN DEBUG STATUS/);
  failing(moddn => 50, sub { $t->post_ok('/tool/moddn' => form => \%form)->status_is(302) });
  $t->get_ok('/tool/ldif-import')->content_like(qr/Insufficient access/, 'error shown')
    ->content_unlike(qr/UNKNOWN DEBUG STATUS/);
};

subtest 'machines: the reply' => sub {
  my $M    = 'ou=machines,dc=example,dc=org';
  my $auth = { Authorization => 'Basic ' . b64_encode("uid=jdoe,$P:secret", '') };
  my $post = sub ($ip) {
    $t->post_ok('/public/machines' => $auth => json => { hostname => 'h1', ipaddr => $ip })->status_is(200);
  };
  $post->('10.0.0.5');
  $t->json_is('/result/status' => 'ok')->json_is('/result/code' => 0)
    ->json_is('/result/message' => "DN: cn=h1,$M has been successfully added.", 'new host: text');

  $S->{tree}->{$M} = [ [ "cn=h1,$M", { cn => 'h1', grayHostName => 'h1', ipHostNumber => '10.0.0.5' } ] ];
  $post->('10.0.0.5');
  $t->json_is('/result/status' => 'ok')->json_is('/result/code' => 0)->json_like('/result/message' => qr/intact/);
  $post->('10.0.0.6');
  $t->json_is('/result/status' => 'ok')->json_is('/result/code' => 0)
    ->json_is('/result/message' => "DN: cn=h1,$M has been successfully modified.", 'updated host: text');
  failing(modify => 50, sub { $post->('10.0.0.6') });
  $t->json_is('/result/status' => 'error')->json_is('/result/code' => 50)->json_like('/result/message' => qr/Insufficient access/);
};

done_testing;
