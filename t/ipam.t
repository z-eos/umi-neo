# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# IPAM of the sidebar: used and free addresses in one tree, networks as
# rows, nothing offered after an LDAP error (B72 to B76, B80 to B82)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Umi::Ipam;

# "type name [used/free] [dhcp]" for each row
sub rows ($l) {
  return [ map { join ' ', @$_{qw( type name )}, defined $_->{used} ? join('/', grep { defined } @$_{qw( used free )}) : (),
		   $_->{dhcp} ? 'dhcp' : () } @$l ];
}
sub ipam (@e) { my $i = Umi::Ipam->new; $i->add(@$_) foreach @e; $i }
my $ANN = 'cn=nb,authorizedService=ovpn@example.org,uid=ann,ou=People,dc=foobar';

subtest 'one /24' => sub {
  my $i = ipam([ 'cn=gw,dc=foobar', ipHostNumber => '10.0.5.1' ], [ 'cn=pr,dc=foobar', dhcpStatements => 'fixed-address 10.0.5.9' ]);
  is_deeply rows($i->level('0.0.0.0/0')), [ 'block 10 2' ], 'top: no gaps';
  is_deeply rows($i->level('10.0.0.0/8')), [ 'block 10.0 2', 'gap 10.1.0.0 - 10.255.255.255' ], '/8';
  is_deeply rows($i->level('10.0.0.0/16')),
    [ 'gap 10.0.0.0 - 10.0.4.255', 'block 10.0.5 2/252', 'gap 10.0.6.0 - 10.0.255.255' ], '/16';
  my $l = $i->level('10.0.5.0/24');
  is_deeply rows($l), [ 'edge 10.0.5.0', 'addr 10.0.5.1', 'free 10.0.5.2 - .8', 'addr 10.0.5.9',
			'free 10.0.5.10 - .254', 'edge 10.0.5.255' ], '/24';
  is_deeply $l->[1]->{owners}, [ { dn => 'cn=gw,dc=foobar', attr => 'ipHostNumber', name => 'gw' } ], 'entry';
  is_deeply $l->[2], { type => 'free', name => '10.0.5.2 - .8', from => '10.0.5.2', to => '10.0.5.8' }, 'stretch';
  is_deeply rows($i->level('10.0.7.0/24')), [ 'edge 10.0.7.0', 'free 10.0.7.1 - .254', 'edge 10.0.7.255' ], 'empty /24';
  is $i->level($_), undef, "not a network: $_" foreach qw( junk 10.0.5 999.0.0.0/8 10.0.0.0/33 );
};

subtest 'iroute network with addresses in it (B72)' => sub {
  my $i = ipam([ $ANN, umiOvpnCfgIroute => '172.16.0.0 255.240.0.0' ],
	       [ 'cn=gw,dc=foobar', ipHostNumber => '172.20.5.1' ]);
  my $l = $i->level('172.0.0.0/8');
  is_deeply rows($l), [ 'net 172.16.0.0/12 1' ], 'its own row';
  is $l->[0]->{owners}->[0]->{name}, 'ann', 'whose it is';
  is_deeply rows($i->level('172.16.0.0/12')),
    [ 'gap 172.16.0.0 - 172.20.4.255', 'block 172.20.5 1/253', 'gap 172.20.6.0 - 172.31.255.255' ], 'below it';
};

subtest 'networks of all sizes' => sub {
  my $i = ipam([ $ANN, umiOvpnCfgIroute => '10.0.5.0 255.255.255.0', '10.0.6.64 255.255.255.240', '10.0.9.9', 'NA' ],
	       [ 'cn=srv,dc=foobar', umiOvpnCfgServer => '10.0.0.0 255.255.240.0' ],
	       [ 'cn=srv,dc=foobar', umiOvpnCfgRoute => '10.0.5.0 255.255.255.0', '0.0.0.0 0.0.0.0', 'remote_host 255.255.255.255' ],
	       [ 'cn=gw,dc=foobar', ipHostNumber => '10.0.6.65' ]);
  is_deeply rows($i->level('10.0.0.0/16')), [ 'net 10.0.0.0/20 2', 'gap 10.0.16.0 - 10.0.255.255' ], '/20 server';
  my $l = $i->level('10.0.0.0/20');
  is_deeply rows($l), [ 'gap 10.0.0.0 - 10.0.4.255', 'block 10.0.5 0/254', 'block 10.0.6 1/238', 'gap 10.0.7.0 - 10.0.8.255',
			'block 10.0.9 1/253', 'gap 10.0.10.0 - 10.0.15.255' ], 'nested';
  is_deeply [ map { $_->{attr} } @{$l->[1]->{owners}} ], [ qw( umiOvpnCfgIroute umiOvpnCfgRoute ) ], '/24: entries on the row itself';
  is_deeply rows($i->level('10.0.6.0/24')),
    [ 'edge 10.0.6.0', 'free 10.0.6.1 - .63', 'net 10.0.6.64/28 1', 'free 10.0.6.80 - .254', 'edge 10.0.6.255' ], '/28 in a /24';
  is_deeply rows($i->level('10.0.6.64/28')), [ 'free 10.0.6.64', 'addr 10.0.6.65', 'free 10.0.6.66 - .79' ], 'in the /28';
  is_deeply rows($i->level('10.0.9.0/24'))->[2], 'addr 10.0.9.9', 'no netmask: an address';
};

subtest 'iroute network: used, free only in the LAN of its client (B83)' => sub {
  my $i = ipam([ $ANN, umiOvpnCfgIroute => '172.16.0.0 255.240.0.0', '10.0.6.64 255.255.255.240' ],
	       [ 'cn=srv,dc=foobar', umiOvpnCfgServer => '10.0.7.0 255.255.255.0' ],
	       [ 'cn=gw,dc=foobar', ipHostNumber => '172.20.5.1', '10.0.6.65', '10.0.6.1' ]);
  my $lans = sub ($net) { [ map { $_->{lan} // '-' } @{ $i->level($net) } ] };
  is_deeply $lans->('172.16.0.0/12'), [ ('ann') x 3 ], 'rows in it';
  is_deeply $lans->('172.20.5.0/24'), [ '-', '-', 'ann', '-' ], 'free addresses, still shown';
  is_deeply $lans->('10.0.6.64/28'), [ 'ann', '-', 'ann' ], '/28';
  is_deeply $lans->('10.0.7.0/24'), [ ('-') x 3 ], 'server: free for all';
  my ($b) = grep { $_->{name} eq '10.0.6' } @{ $i->level('10.0.0.0/16') };
  is_deeply [ @$b{qw( used free lan )} ], [ 2, 254 - 1 - 16, undef ], '/24 around the /28: its addresses are not free';
};

subtest 'one address or network in several entries (B84)' => sub {
  my $BOB = $ANN =~ s/ann/bob/r;
  my $names = sub ($r, $what) { [ map { "$_->{name}" . ( $_->{net} ? " $_->{net}" : '' ) } @{ $r->{$what} // [] } ] };
  my $i = ipam([ $ANN, umiOvpnCfgIroute => '192.168.1.0 255.255.255.0' ], [ 'cn=pr,dc=foobar', dhcpStatements => 'fixed-address 192.168.1.9' ],
	       [ $ANN, umiOvpnCfgIfconfigPush => '192.168.1.9 192.168.1.1' ], [ 'cn=pool,dc=foobar', dhcpRange => '192.168.1.8 192.168.1.10' ],
	       [ $BOB, umiOvpnCfgIfconfigPush => '192.168.1.20 192.168.1.1' ]);
  my %r = map { ( $_->{name} => $_ ) } @{ $i->level('192.168.1.0/24') };
  is_deeply $names->($r{'192.168.1.9'}, 'owners'), [ 'pr', 'ann' ], 'OpenVPN and DHCP: both named';
  is_deeply [ grep { $_->{conflict} } values %r ], [], '... no conflict, neither is the shared other end';
  ok ! $i->level('192.168.0.0/16')->[1]->{conflict}, 'iroute and dhcpRange: no conflict';

  $i->add($_, ipHostNumber => '192.168.1.30') foreach 'cn=h1,dc=foobar', 'cn=h2,dc=foobar';
  ok ! ( grep { $_->{conflict} } @{ $i->level('192.168.1.0/24') } ), 'ipHostNumber of two entries: none';

  $i->add('cn=pr2,dc=foobar', dhcpStatements => 'fixed-address 192.168.1.9');
  $i->add($BOB, umiOvpnCfgIroute => '192.168.1.0 255.255.255.0', '192.168.1.64 255.255.255.192');
  %r = map { ( $_->{name} => $_ ) } @{ $i->level('192.168.1.0/24') };
  is_deeply $names->($r{'192.168.1.9'}, 'conflict'), [ 'pr 192.168.1.9', 'pr2 192.168.1.9' ], 'two DHCP hosts';
  is $r{'192.168.1.10'}->{lan}, 'ann, bob', 'free in the LAN of both';
  is_deeply $names->($r{'192.168.1.64/26'}, 'conflict'), [ 'ann 192.168.1.0/24', 'bob 192.168.1.0/24', 'bob 192.168.1.64/26' ], 'overlap';
  is_deeply $names->($i->level('192.168.0.0/16')->[1], 'conflict'),
    [ 'ann 192.168.1.0/24', 'bob 192.168.1.0/24', 'bob 192.168.1.64/26' ], 'two clients';

  my $own = ipam([ $ANN, umiOvpnCfgIroute => '192.168.1.0 255.255.255.0', '192.168.1.64 255.255.255.192' ]);
  ok ! $own->level('192.168.0.0/16')->[1]->{conflict}, 'overlap within one entry: none';
};

subtest 'ifconfig-push (B73)' => sub {
  my $used = sub ($v) { [ map { $_->{name} =~ s/.*\.//r } grep { $_->{type} eq 'addr' }
			  @{ ipam([ $ANN, umiOvpnCfgIfconfigPush => $v ])->level('10.0.5.0/24') } ] };
  is_deeply $used->('10.0.5.5 10.0.5.6'), [ 4 .. 7 ], 'pair';
  is_deeply $used->('10.0.5.6 10.0.5.5'), [ 4 .. 7 ], 'the other way round';
  is_deeply $used->('10.0.5.6 255.255.255.0'), [ 6 ], 'netmask';
  is_deeply $used->('10.0.5.6 10.0.5.1'), [ 1, 6 ], 'not a /30';
};

subtest 'other values (B76)' => sub {
  my $i = ipam([ 'cn=a,dc=foobar', ipHostNumber => '10.0.5.9/24', 'fe80::1' ],
	       [ 'cn=b,dc=foobar', dhcpStatements => 'fixed-address 10.0.5.11, 10.0.5.12, host.example.org', 'next-server 10.0.5.99' ],
	       [ 'cn=c,dc=foobar', dhcpRange => '10.0.5.10 10.0.5.20' ], [ 'cn=c,dc=foobar', dhcpRange => '10.0.5.100-10.0.5.101' ]);
  is_deeply rows($i->level('10.0.5.0/24')),
    [ 'edge 10.0.5.0', 'free 10.0.5.1 - .8', 'addr 10.0.5.9', 'free 10.0.5.10 dhcp', 'addr 10.0.5.11', 'addr 10.0.5.12',
      'free 10.0.5.13 - .20 dhcp', 'free 10.0.5.21 - .99', 'free 10.0.5.100 - .101 dhcp', 'free 10.0.5.102 - .254', 'edge 10.0.5.255' ],
    'mask, several addresses, dhcpRange offered and marked';
};

subtest 'public addresses: only what is in LDAP (B81)' => sub {
  my $i = ipam([ 'cn=dns,dc=foobar', ipHostNumber => '8.8.8.8' ], [ $ANN, umiOvpnCfgIroute => '203.0.113.64 255.255.255.248' ],
	       [ 'cn=gw,dc=foobar', ipHostNumber => '203.0.113.66' ], [ 'cn=pool,dc=foobar', dhcpRange => '198.51.100.1 198.51.100.9' ],
	       [ 'cn=h,dc=foobar', ipHostNumber => '172.20.5.1', '172.40.0.1', '192.168.1.1', '192.0.2.1' ]);
  $i->add('cn=vpn,dc=foobar', umiOvpnCfgRoute => '128.0.0.0 128.0.0.0', '198.18.0.0 255.254.0.0', '8.8.4.4');
  is_deeply rows($i->level('0.0.0.0/0')), [ 'block 8 2', 'block 172 2', 'block 192 2', 'block 203 1' ],
    'top: nothing for a network or a dhcpRange alone';
  is_deeply rows($i->level('8.0.0.0/8')), [ 'addr 8.8.4.4', 'addr 8.8.8.8' ], 'directly below the first byte (B82)';
  is_deeply rows($i->level('203.0.0.0/8')), [ 'addr 203.0.113.66' ], 'no row for the network';
  is_deeply rows($i->level('172.0.0.0/8')),
    [ 'gap 172.16.0.0 - 172.19.255.255', 'block 172.20 1', 'gap 172.21.0.0 - 172.31.255.255', 'addr 172.40.0.1' ], '172: both kinds';
  is_deeply rows($i->level('192.0.0.0/8')), [ 'addr 192.0.2.1', 'block 192.168 1' ], '192: the same';
  is_deeply [ map { $_->{name} } @{ $i->level('0.0.0.0/0', 24)->[0]->{children} } ], [ '8.8.4.4', '8.8.8.8' ], 'come with the first load';
};

subtest 'filter (B75, B80)' => sub {
  my $i = ipam([ $ANN, umiOvpnCfgIroute => '172.16.0.0 255.240.0.0' ], [ 'cn=a(1),dc=foobar', ipHostNumber => '172.20.5.1', '10.0.10.1' ]);
  my $f = $i->filter('172.20.5.0/24');
  like $f, qr/\(dhcpStatements=fixed-address 172\.20\.5\.\*\)/, 'ends in a dot';
  like $f, qr/\(ipHostNumber=172\.20\.5\.1\)/, 'ipHostNumber: whole address';
  unlike $f, qr/10\.0/, 'nothing else';
  is $i->filter('172.16.0.0/12'), "(|(entryDN=cn=a\\281\\29,dc=foobar)(entryDN=$ANN))", 'network: its entries';
  $i->add('cn=pool,dc=foobar', dhcpRange => '172.20.5.100 172.20.5.150');
  like $i->filter('172.16.0.0/12'), qr/\(entryDN=cn=pool,/, 'dhcpRange too';
  is $i->filter('10.0.1.0/24'), undef, '10.0.1 is not 10.0.10';
};

subtest 'big networks stay small' => sub {
  my $i = ipam([ $ANN, umiOvpnCfgIroute => '10.0.0.0 255.0.0.0' ], map { [ "cn=$_,dc=foobar", ipHostNumber => "10.$_.1.1" ] } 1 .. 200);
  is scalar @{ $i->level('10.0.0.0/8') }, 202, '/8: one row for each /16 in use, a gap on both sides';
  is $i->level('0.0.0.0/0', 32)->[0]->{children}->[1]->{children}->[1]->{children}->[1]->{name}, '10.1.1.1', 'whole branch';
};

my $S = \%Test::Umi::FakeLDAP::S;
my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);

subtest 'request' => sub {
  $S->{calls} = [];
  $t->get_ok('/tool/ipa-tree')->status_is(200)->json_is('/children/0/name' => '192')->json_is('/children/0/used' => 4)
    ->json_is('/children/0/children/0/name' => '192.0.2.1')->json_is('/children/0/children/0/owners/0/name' => 'host1.example.org');
  is scalar( grep { $_->[2] =~ /ipHostNumber=\*/ } @{ fake_ldap->calls('search') } ), 1, 'one search';
  $t->get_ok('/tool/ipa-tree?net=192.0.2.0/24')->json_is('/children/0/owners/0/name' => 'host1.example.org');
  $t->get_ok('/tool/ipa-tree?net=192.0.2.0/24&filter=1')->json_like('/filter' => qr/ipHostNumber=192\.0\.2\.5/);
  $t->get_ok('/tool/ipa-tree?net=10.0.0.0/8&filter=1')->status_is(404);
  local $S->{dir}->{'cn=gw,dc=example,dc=org'} = { objectClass => 'device', cn => 'gw', ipHostNumber => '10.0.5.1' };
  my $n24 = '/children/0/children/0/children/1';
  $t->get_ok('/tool/ipa-tree')->json_is("$n24/name" => '10.0.5')->json_hasnt("$n24/children");
  $t->get_ok('/tool/ipa-tree?deep=1')->json_is("$n24/children/1/name" => '10.0.5.1');
  $t->get_ok('/tool/ipa-tree?net=junk')->status_is(400)->json_has('/error');
};

subtest 'LDAP error (B74)' => sub {
  local $S->{fail} = qr/^dc=example/;
  local $S->{fail_code} = 4;
  $t->get_ok('/tool/ipa-tree?net=192.0.2.0/24')->status_is(502)->json_has('/error')->json_hasnt('/children');
};

done_testing;
