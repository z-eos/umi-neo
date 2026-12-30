# -*- mode: cperl; eval: (follow-mode 1); -*-
#

use Mojo::Base -strict;

use Test::More;
use File::Which ();
use lib q(t/lib);
use Test::Umi;

my $t = Test::Umi->new;

my $h = $t->app->h_compact({ empty => '', nonempty => '123'});
is exists $h->{empty} ? 1 : 0,                      0, '[h_compact]: empty element removed from hash';
my @a = $t->app->h_compact( qw('' '123') );
is scalar @a == 1 ? 1 : 0,                          1, '[h_compact]: empty element removed from array';

is $t->app->h_is_ip_pair('1.2.3.4 5.6.7.8'),        1, '[h_is_ip_pair]: string is     a pair of IP addresses';
is $t->app->h_is_ip_pair('1.2222.3.4 555.6.777.8'), 0, '[h_is_ip_pair]: string is not a pair of IP addresses';

is $t->app->h_is_ip('1.2.3.4'),                     1, '[h_is_ip]: string is     an IP address';
is $t->app->h_is_ip('1.2222.3.4'),                  0, '[h_is_ip]: string is not an IP address';

is $t->app->h_macnorm({ mac => '01:23:45:67:89:AB' })->{mac}, '0123456789ab', '[h_macnorm]: colon-delimited normalized';
is $t->app->h_macnorm({ mac => '01-23-45-67-89-ab' })->{mac}, '0123456789ab', '[h_macnorm]: dash-delimited normalized';
is $t->app->h_macnorm({ mac => '0123.4567.89AB' })->{mac},    '0123456789ab', '[h_macnorm]: Cisco-dotted normalized';
is $t->app->h_macnorm({ mac => '01:23:45:67:89:ab', dlm => '-' })->{mac}, '01-23-45-67-89-ab', '[h_macnorm]: re-delimited';
is $t->app->h_macnorm({ mac => 'not-a-mac' })->{mac},         undef,          '[h_macnorm]: invalid format';
ok $t->app->h_macnorm({ mac => 'not-a-mac' })->{error},                       '[h_macnorm]: invalid format: error set';
is $t->app->h_macnorm({ mac => '01:23:45:67:89' })->{mac},    undef,          '[h_macnorm]: too few octets';


my $r1 = $t->app->h_qrcode({ toqr => 'HelloWorld' });
is defined $r1->{qr},                                  1,              '[h_qrcode]: qr key defined for simple text';
is substr($r1->{qr}, 0, 5),                            'iVBOR',        '[h_qrcode]: qr payload starts "iVBOR"';
my $r2 = $t->app->h_qrcode({ toqr => 'Привіт' });
is defined $r2->{qr},                                  1,              '[h_qrcode]: qr key defined for UTF-8 text';
is substr($r2->{qr}, 0, 5),                            'iVBOR',        '[h_qrcode]: qr payload starts "iVBOR" for UTF-8';
{
  my @w;
  local $SIG{__WARN__} = sub { push @w, @_ };
  my $r3 = $t->app->h_qrcode({ toqr => 'x' x 40 });
  is substr($r3->{qr} // '', 0, 5),                    'iVBOR',        '[h_qrcode]: 40 characters (beyond version 1)';
  is_deeply \@w,                                       [],             '[h_qrcode]: ... no warning from GD::Barcode::QRcode';
}

is $t->app->h_get_rdn('uid=abc,ou=Defg,dc=ij'), 'uid', '[h_get_rdn]: RDN for uid=abc,ou=Defg,dc=ij is uid';
is $t->app->h_get_rdn_val('uid=abc,ou=Defg,dc=ij'), 'abc', '[h_get_rdn_val]: value of RDN for uid=abc,ou=Defg,dc=ij is abc';

my $k;
SKIP: {
  skip 'ssh-keygen not found', 1 unless File::Which::which('ssh-keygen');
  $k = $t->app->h_keygen_ssh;
  like $k->{public}, qr/^ssh-ed25519 /, '[h_keygen_ssh]: ' . $k->{public};
  local $t->app->cfg->{tool}->{ssh}->{key_type} = 'ECDSA256';
  like $t->app->h_keygen_ssh->{public}, qr/^ecdsa-sha2-nistp256 /, '[h_keygen_ssh]: tool.ssh.key_type';
  like $t->app->h_keygen_ssh({ key_type => 'Ed25519' })->{public}, qr/^ssh-ed25519 /, '... the argument counts more';
}

$k = $t->app->h_keygen_gpg;
like $k->{public}, qr/^-----BEGIN PGP PUBLIC KEY BLOCK-----/, '[h_keygen_gpg]: ' . $k->{public};

{
  my $b = $t->app->h_search_bases;
  is_deeply [ @$b{qw( people group )} ], [ 'ou=People,dc=example,dc=org', 'ou=group,dc=example,dc=org' ], '[h_search_bases]: buttons of the search menu';
  is_deeply [ grep { /^acc_|^dc$/ || ! defined $b->{$_} } keys %$b ], [], '... no acc_*, each has a DN';
}

my $hd = $t->app->h_hash_diff( { a => 'a', b => 'b', d => 'd'}, { b => 'B', c =>'c', d => 'd'});
is $hd->{added}->{c} eq 'c' && $hd->{changed}->{b}->{new} eq 'B' && $hd->{removed}->{a} eq 'a' && $hd->{unchanged}->{d} eq 'd' ? 1 : 0, 1, '[h_hash_diff]: added `c`, changed `b`, removed `a` and uchanged `d`';

my $ad = $t->app->h_array_diff( [ 'a', 'b', 'c' ], [ 'b', 'c', 'd' ] );
is $ad->{added}->[0] eq 'd' && $ad->{removed}->[0] eq 'a' && $ad->{unchanged}->[0] eq 'b' && $ad->{unchanged}->[1] eq 'c' ? 1 : 0, 1, '[h_array_diff]: added `d`, removed `a` and unchanged `b`, `c`';

is $t->app->h_ts_to_generalizedTime('1991-01-10'), '19910110000000Z', '[h_ts_to_generalizedTime]: `1991-01-10` -> `19910110000000Z`';

#$t->app->h_log($ad);

done_testing;
