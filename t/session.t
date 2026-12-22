# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# the session cookie (S2): secure flag, encryption

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi;

use Mojo::Util qw( b64_decode );

sub login ($t) {
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  my ($c) = grep { $_->name eq $t->app->sessions->cookie_name } @{ $t->tx->res->cookies };
  return $c;
}

subtest 'secure flag' => sub {
  my $t = Test::Umi->new(config => sub ($cfg) { delete $cfg->{session}->{secure} });
  ok login($t)->secure, 'on by default';
  $t = Test::Umi->new;
  ok !login($t)->secure, 'off with session.secure: 0';
  $t->get_ok('/tool/modify')->status_is(200, '... and the session works over plain HTTP');
};

subtest 'encrypted' => sub {
  my $t = Test::Umi->new;
  plan skip_all => 'needs Mojolicious 9.39+ and CryptX'
    unless $t->app->sessions->can('encrypted') && Mojo::Util->can('CRYPTX') && Mojo::Util->CRYPTX;
  ok $t->app->sessions->encrypted, 'encryption on';
  my $c = login($t);
  my $plain = join '', map { b64_decode($_ =~ tr/-_/+\//r) // '' } split /-+/, $c->value;
  unlike $c->value . $plain, qr/jdoe|secret|pwd/, 'nothing readable in the cookie';
  $t->get_ok('/tool/modify')->status_is(200, 'the session works');
};

done_testing;
