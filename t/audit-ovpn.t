# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# AUDIT, service, OpenVPN (S35)

use Mojo::Base -strict, -signatures;
use utf8;

use Test::More;
use File::Temp qw( tempdir );
use Mojo::File qw( path );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $D   = 'dc=example,dc=org';
my $P   = "ou=People,$D";
my $day = 86400;

my $dir;
my $t = Test::Umi->new(ldap => sub ($S) { $dir = $S->{dir} = directory($S) });

# certificates of the test: "CN|CA|days since not before|days to not after"
my $real = $t->app->renderer->get_helper('h_cert_info');
$t->app->helper( h_cert_info => sub ($c, $args) {
  return $real->($c, $args) unless $args->{cert} =~ /^\w[\w-]*\|/a;
  my ($cn, $ca, $from, $to) = split /\|/, $args->{cert};
  return { CN => $cn, 'AKI keyid' => $ca, 'Not Before' => time - $from * $day, 'Not After' => time + $to * $day + 60, error => undef };
});

sub account ($uid, $server, $cn, %a) {
  my $b = "authorizedService=ovpn\@$server,uid=$uid,$P";
  $dir->{$b} //= { objectClass => 'account', authorizedService => "ovpn\@$server", uid => "ovpn_$uid" };
  $dir->{"cn=$cn,$b"} = { objectClass => 'umiOvpnCfg', cn => $cn, authorizedService => "ovpn\@$server", umiOvpnAddStatus => 'enabled', %a };
}
sub server ($name, $cert = undef) {
  $dir->{"cn=$name,ou=OpenVPN,$D"} = { objectClass => 'device', cn => $name, authorizedService => "ovpn\@$name",
					$cert ? ( 'userCertificate;binary' => $cert ) : () };
}
my $C = 'userCertificate;binary';

$dir->{"ou=OpenVPN,$D"} = { objectClass => 'organizationalUnit', ou => 'OpenVPN' };
$dir->{"uid=jdoe,$P"}->{$_->[0]} = $_->[1] foreach [ givenName => 'Іван' ], [ sn => 'Мельник' ];
$dir->{"uid=plain,$P"}->{gidNumber} = 10198;
server('vpn.example.org', 'srv|A|100|400');
server('old.example.org', 'srv|B|100|-1');
server('soon.example.org', 'srv|C|100|5');

account('jdoe', 'vpn.example.org', 'good', $C => 'good-cn|A|10|300', umiOvpnCfgIfconfigPush => '10.8.0.6 10.8.0.5',
	umiOvpnAddDevType => 'notebook', umiOvpnAddDevOS => 'unix');
account('jdoe', 'vpn.example.org', 'last', $C => 'last|A|10|30');
account('jdoe', 'vpn.example.org', 'soon', $C => 'soon|A|10|29');
account('jdoe', 'vpn.example.org', 'gone', $C => 'gone|A|10|-3');
account('jdoe', 'vpn.example.org', 'next', $C => 'next|A|-3|300');
account('jdoe', 'vpn.example.org', 'off',  $C => 'off|A|10|300', umiOvpnAddStatus => 'disabled');
account('jdoe', 'vpn.example.org', 'none');
account('jdoe', 'old.example.org', 'ca',   $C => 'ca|A|10|10');
account('jdoe', 'new.example.org', 'ask',  $C => 'ask|A|10|300');
account('plain', 'vpn.example.org', 'left', $C => 'left|A|10|300');

sub login ($who) {
  $t->get_ok('/logout');
  $t->post_ok('/login' => form => { username => $who, password => 'secret' })->status_is(302);
}
sub rows () {
  my %r;
  foreach my $tr ( $t->tx->res->dom->find('#dataTableToDraw tbody tr')->each ) {
    my ($dn) = $tr->{'data-dn'} =~ /^cn=([^,]+)/;
    my @td = $tr->find('td')->map( sub { $_->all_text =~ s/^\s+|\s+$//gr =~ s/\s+/ /gr } )->each;
    my %col = map { $_ => 1 } map { $_->{class} =~ /bg-(\w+)-subtle/ } $tr->find('td')->each;
    $r{$dn} = { color => join(' ', sort keys %col), ca => $tr->at('td:nth-child(7) i')->{title}, days => $td[7], states => $td[8], td => \@td };
  }
  return \%r;
}

login('boss');
$t->get_ok('/audit/service/ovpn')->status_is(200)->element_exists('#sidebar-left a[href="/audit/service/ovpn"]');
my $r = rows();
is_deeply { map { $_ => [ @{$r->{$_}}{qw( color ca days states )} ] } keys %$r },
  { good => [ 'success', 'ok', 300, '' ],
    last => [ 'success', 'ok', 30, '' ],
    soon => [ 'warning', 'ok', 29, '' ],
    gone => [ 'danger', 'ok', -3, 'expired' ],
    next => [ 'danger', 'ok', 300, 'not valid yet' ],
    off  => [ 'danger', 'ok', 300, 'disabled' ],
    none => [ 'danger', 'unknown', '', 'no certificate' ],
    ca   => [ 'danger', 'not ok', 10, 'wrong CA' ],
    ask  => [ 'success', 'unknown', 300, '' ],
    left => [ 'danger', 'ok', 300, 'account blocked' ] }, 'colour, CA, days left, state';
is_deeply [ @{$r->{good}->{td}}[ 1 .. 3, 9 .. 11 ] ],
  [ 'Іван', 'Мельник', 'good-cn', 'vpn.example.org', 'notebook, unix', '10.8.0.6' ], 'names, CN, server, device, address';
like $r->{good}->{td}->[$_], qr/^\d{4}-\d\d-\d\d$/, 'date' foreach 4, 5;
is $r->{none}->{td}->[3], 'none', 'no certificate: cn of the entry';

my $good = "cn=good,authorizedService=ovpn\@vpn.example.org,uid=jdoe,$P";
my $row  = $t->tx->res->dom->at(qq{tr[data-dn="$good"]});
is $row->at('td:nth-child(3) a')->{href}, '/profile/jdoe', 'the name leads to the profile';
is_deeply [ $t->tx->res->dom->find('#ovpn-servers > .border')->map( sub { $_->{class} =~ /bg-(\w+)-subtle/ && $1 . ' ' . $_->at('b')->text } )->each ],
  [ 'secondary new.example.org', 'danger old.example.org', 'warning soon.example.org', 'success vpn.example.org' ], 'certificates of the servers';
$t->get_ok( $row->at('td:nth-child(4) a')->{href} )->status_is(200);
is_deeply [ $t->tx->res->dom->find('#searchresult .card .user-select-all')->map('text')->grep( qr/authorizedService/ )->each ], [$good],
  'the CN leads to the entry';

{
  local $t->app->cfg->{ldap}->{object}->{ovpn}->{expire_soon} = 400;
  $t->get_ok('/audit/service/ovpn');
  is_deeply [ map { rows()->{$_}->{color} } qw( good ask off ) ], [qw( warning warning danger )], 'ldap.object.ovpn.expire_soon';
}

login('plain');
$t->get_ok('/audit/service/ovpn');
isnt $t->tx->res->code, 200, 'not for a user without a role';

subtest 'a real certificate' => sub {
  my $tmp = tempdir(CLEANUP => 1);
  system("openssl req -x509 -newkey rsa:2048 -nodes -days 100 -subj /CN=real-cn -keyout $tmp/k -outform DER -out $tmp/c 2>/dev/null") == 0
    or plan skip_all => 'needs openssl';
  account('jdoe', 'vpn.example.org', 'real', $C => path("$tmp/c")->slurp);
  login('boss');
  $t->get_ok('/audit/service/ovpn');
  my $r = rows()->{real};
  is $r->{td}->[3], 'real-cn', 'CN';
  ok $r->{days} == 99 || $r->{days} == 100, "days left: $r->{days}";
};

done_testing;
