# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Ipam;

use Mojo::Base -strict, -signatures;

use Net::LDAP::Util qw( escape_filter_value ldap_explode_dn );
use Umi::Constants qw( RE );

=head1 NAME

Umi::Ipam - which IPv4 addresses are in LDAP and which are not

=head1 SYNOPSIS

  my $ipam = Umi::Ipam->new;
  $ipam->add($_->dn, 'ipHostNumber', $_->get_value('ipHostNumber'))
    foreach $search->entries;

  $c->render( json => $ipam->level('10.0.5.0/24') );

=head1 DESCRIPTION

Collects the addresses and networks of LDAP entries and shows them as a
tree, one level at a time. A stretch with nothing in it is one row,
however long, so a /12 costs no more than a /24.

=head2 Attributes

  ipHostNumber           address
  dhcpStatements         addresses of fixed-address
  umiOvpnCfgIfconfigPush address of the client and of the other end;
                         a pair in one /30 takes all four addresses
  umiOvpnCfgIroute       network, or address if there is no netmask
  umiOvpnCfgServer       network
  umiOvpnCfgRoute        network, or address if there is no netmask
  dhcpRange              addresses given out by the DHCP server; they
                         count as free, but are marked

Anything that is not an IPv4 address (a host name, C<NA>, IPv6) and the
default route are skipped.

=head2 Levels

  below               rows
  0.0.0.0/0           10, 172, ...                 (/8)
  /8                  10.0, 10.1, ...              (/16)
  /9 to /23           10.0.5, 10.0.6, ...          (/24)
  /24 to /31          10.0.5.1, 10.0.5.2, ...

A network which does not fit into one such row has a row of its own, in
the narrowest level that can hold it, and its addresses are below it.

These are the levels of private networks. Public addresses are listed
directly below their /8, without networks.

=head2 Private and public

What is free is told only of the private networks (RFC 1918): 10.0.0.0/8,
172.16.0.0/12 and 192.168.0.0/16. Of all others only the addresses in
LDAP are shown, since the rest belongs to somebody else.

=head2 Iroute networks

A network of C<umiOvpnCfgIroute> is given to a client as a whole: it is
used, and nobody else can have an address of it. In the LAN of that
client its addresses are used or free like any other. So they are shown,
with the client as C<lan>, but do not count as free outside of it.

=head2 Conflicts

An address in an OpenVPN and a DHCP entry is one used address with two
owners: an iroute network is the LAN of a client, often with DHCP. But
these can not be right, and are reported:

  the same or overlapping umiOvpnCfgIroute networks of two entries
  one fixed-address of dhcpStatements in two entries
  one address of umiOvpnCfgIfconfigPush in two entries, except for the
  other end, which clients may share

=head2 Rows

  type    net    network of LDAP entries
          block  part of the address space, see Levels
          gap    nothing of it is in LDAP, private networks only
          addr   address in use
          free   free addresses, private networks only
          edge   .0 or .255 of a /24, free but not to be offered
  name    what to show
  net     net and block: CIDR, to be given to level
  from    first and last address of a gap or free row
  to
  used    net and block: number of addresses in use
  free    private /24: number of free addresses, without those of smaller
          iroute networks in it
  owners  net, block and addr: the entries, [ { dn, attr, name }, ... ];
          name is the uid of the client for OpenVPN, else the RDN value;
          peer is 1 for the other end of umiOvpnCfgIfconfigPush
  conflict  net, block and addr: entries that must not share it, see
          Conflicts, [ { dn, name, net }, ... ]
  dhcp    free: 1 if within a dhcpRange
  lan     block, gap and free: name of the client, or clients, if within
          an iroute network

=cut

# attributes that hold addresses or networks
our @ATTRS = qw( ipHostNumber dhcpStatements dhcpRange umiOvpnCfgIfconfigPush
		 umiOvpnCfgIroute umiOvpnCfgServer umiOvpnCfgRoute );

my $IP = RE->{ip};

# first and last address of each private network
my @PRIVATE = map { [ _n($_->[0]), _n($_->[1]) ] } [qw( 10.0.0.0 10.255.255.255 )],
  [qw( 172.16.0.0 172.31.255.255 )], [qw( 192.168.0.0 192.168.255.255 )];

sub _n    ($ip) { unpack 'N', pack 'C4', split /\./, $ip }
sub _ip   ($n)  { join '.', unpack 'C4', pack 'N', $n }
sub _size ($p)  { 2 ** (32 - $p) }

# the parts of from .. to that are private
sub _private ($from, $to) {
  return map { [ $from > $_->[0] ? $from : $_->[0], $to < $_->[1] ? $to : $_->[1] ] }
         grep { $from <= $_->[1] && $to >= $_->[0] } @PRIVATE;
}

sub _is_private ($from, $to) { scalar grep { $from >= $_->[0] && $to <= $_->[1] } @PRIVATE }

# prefix length of a netmask, undef if it is not one
sub _prefix ($mask) {
  my $bits = unpack 'B32', pack 'N', _n($mask);
  return $bits =~ /^(1*)0*$/ ? length $1 : undef;
}

# (first address, prefix length) of a CIDR, () if it is not one
sub _cidr ($cidr) {
  my ($ip, $p) = ($cidr // '') =~ m{^($IP)/(\d{1,2})$} or return;
  return if $p > 32;
  my $n = _n($ip);
  return ( $n - $n % _size($p), $p );
}

# 10.0.5 for a whole /24, the same for /16 and /8; else first - last
sub _name ($from, $to) {
  foreach my $octets ( 1 .. 3 ) {
    my $size = _size(8 * $octets);
    return join '.', ( split /\./, _ip($from) )[ 0 .. $octets - 1 ]
      if $to - $from + 1 == $size && $from % $size == 0;
  }
  return _ip($from) if $from == $to;
  return _ip($from) . ' - ' . ( $from >> 8 == $to >> 8 ? '.' . $to % 256 : _ip($to) );
}

=head1 METHODS

=head2 new

  $ipam = Umi::Ipam->new;

=cut

sub new ($class) { bless { used => {}, nets => {}, ranges => [] }, $class }

=head2 add

  $ipam->add($dn, $attr, @values);

Add the values of one attribute of an entry.

=cut

sub add ($self, $dn, $attr, @values) {
  delete $self->{iroutes};
  return if ! @values;
  my $owner = { dn => $dn, attr => $attr };
  foreach my $v (@values) {
    if ( $attr eq 'dhcpStatements' ) {
      next if $v !~ /^\s*fixed-address\s+(.+)/i;
      $self->_used( $owner, grep { /^$IP$/ } split /[\s,;]+/, $1 );
    } elsif ( $attr eq 'ipHostNumber' ) {
      $self->_used( $owner, $v =~ m{^\s*($IP)(?:/\d+)?\s*$} );
    } elsif ( $attr eq 'dhcpRange' ) {
      my ($from, $to) = $v =~ /(?<![\d.])($IP)(?![\d.])/g or next;
      ( $from, $to ) = map { _n($_) } $from, $to // $from;
      push @{$self->{ranges}}, [ $from, $to, $owner ] if $from <= $to;
    } elsif ( $attr eq 'umiOvpnCfgIfconfigPush' ) {
      my ($l, $r) = grep { /^$IP$/ } split ' ', $v;
      next if ! defined $l;
      if ( defined $r && abs( _n($l) - _n($r) ) == 1 && _n($l) >> 2 == _n($r) >> 2 ) {
	my $first = _n($l) >> 2 << 2;
	$self->_used( $owner, map { _ip($first + $_) } 0 .. 3 );
      } else {
	# the second value is a netmask with "topology subnet"
	$self->_used($owner, $l);
	$self->_used({ %$owner, peer => 1 }, $r) if defined $r && ! _prefix($r);
      }
    } else {
      my ($ip, $mask) = split ' ', $v;
      next if ($ip // '') !~ /^$IP$/;
      my $p = ($mask // '') =~ /^$IP$/ ? _prefix($mask) : 32;
      next if ! $p;
      if ( $p == 32 ) { $self->_used($owner, $ip); next }
      my ($from) = _cidr("$ip/$p");
      my $net = $self->{nets}->{"$from/$p"} //= { from => $from, to => $from + _size($p) - 1, p => $p, owners => [] };
      push @{$net->{owners}}, $owner;
    }
  }
}

sub _used ($self, $owner, @ip) {
  delete $self->{sorted};
  push @{ $self->{used}->{ _n($_) } }, $owner foreach @ip;
}

# name of the entry, made only for rows that are shown: ann for the attributes
# of OpenVPN in cn=notebook,authorizedService=...,uid=ann,ou=People,...
sub _named ($owners) {
  $_->{name} //= _owner(@$_{qw( dn attr )}) foreach @$owners;
  return $owners;
}

sub _owner ($dn, $attr) {
  my $rdn = ldap_explode_dn( $dn, casefold => 'lower' ) || [];
  return $dn if ! @$rdn;
  my ($uid) = $attr =~ /^umiOvpn/ ? grep { defined } map { $_->{uid} } reverse @$rdn : ();
  return $uid // ( values %{$rdn->[0]} )[0];
}

# addresses in use from .. to, ascending
sub _used_in ($self, $from, $to) {
  my $u = $self->{sorted} //= [ sort { $a <=> $b } keys %{$self->{used}} ];
  my @edge = map {
    my ( $n, $lo, $hi ) = ( $_, 0, scalar @$u );
    while ( $lo < $hi ) { my $m = ($lo + $hi) >> 1; $u->[$m] < $n ? ( $lo = $m + 1 ) : ( $hi = $m ) }
    $lo;
  } $from, $to + 1;
  return @$u[ $edge[0] .. $edge[1] - 1 ];
}

=head2 level

  $rows = $ipam->level($cidr [, $deep]);

Rows directly below I<$cidr>, C<0.0.0.0/0> for the top. Networks wider
than a /I<$deep> among them have their own rows as C<children>, and so
on: 24 for all levels down to the /24 ones, 32 for everything that is in
LDAP.
Returns undef if I<$cidr> is not a network.

The top level has no gaps: only what is in LDAP is of interest there.

=cut

sub level ($self, $cidr, $deep = 0) {
  my ($first, $p) = _cidr($cidr) or return undef;
  my $last = $first + _size($p) - 1;
  my $step = $p < 8 ? 8 : $p == 8 ? 16 : $p < 24 ? 24 : 32;
  my $size = _size($step);

  # private networks in this one
  my @inside = sort { $a->{from} <=> $b->{from} || $a->{p} <=> $b->{p} }
               grep { $_->{p} > $p && $_->{from} >= $first && $_->{to} <= $last && _is_private(@$_{qw( from to )}) }
               values %{$self->{nets}};

  # those wider than one row of this level, the widest of nested ones
  my @nets;
  foreach ( grep { $_->{p} < $step } @inside ) {
    push @nets, $_ if ! @nets || $_->{from} > $nets[-1]->{to};
  }
  my $covered = sub ($n) { scalar grep { $_->{from} <= $n && $n <= $_->{to} } @nets };

  my @rows = map { $self->_row( net => $_->{from}, $_->{p} ) } @nets;

  # addresses: each one a row, or together in the row of their network
  my ( @addr, %block );
  foreach ( grep { ! $covered->($_) } $self->_used_in($first, $last) ) {
    if ( $step == 32 || ( $p >= 8 && ! _is_private($_, $_) ) ) { push @addr, $_ }
    else { $block{ int($_ / $size) } = 1 }
  }
  push @rows, map { { type => 'addr', name => _ip($_), from => $_, to => $_, owners => _named($self->{used}->{$_}),
		      $self->_addr_conflict($_) } } @addr;

  if ( $step < 32 ) {
    $block{ int($_->{from} / $size) } = 1 foreach grep { $_->{p} >= $step } @inside;
    foreach ( map { _private( @$_[0, 1] ) } @{$self->{ranges}} ) {
      my ( $from, $to ) = ( $_->[0] < $first ? $first : $_->[0], $_->[1] > $last ? $last : $_->[1] );
      $block{$_} = 1 foreach int($from / $size) .. ( $from <= $to ? int($to / $size) : -1 );
    }
    push @rows, map { $self->_row( block => $_, $step ) } grep { ! $covered->($_) } map { $_ * $size } keys %block;
  }

  # what is free between them
  my @all;
  my $next = $first;
  foreach my $row ( ( sort { $a->{from} <=> $b->{from} } @rows ), undef ) {
    my $to = $row ? $row->{from} - 1 : $last;
    push @all, map { $step == 32 ? $self->_free(@$_) : $self->_gap(@$_) } _private($next, $to) if $next <= $to && $p;
    last if ! $row;
    push @all, $row;
    $next = $row->{to} + 1;
  }

  foreach (@all) {
    $_->{children} = $self->level($_->{net}, $deep)
      if $deep && ( $_->{used} || @{ $_->{owners} // [] } ) && $_->{net} && ( split m{/}, $_->{net} )[1] < $deep;
    # addresses as text; only stretches need them
    my ($f, $t) = delete @$_{qw( from to )};
    @$_{qw( from to )} = ( _ip($f), _ip($t) ) if $_->{type} =~ /^(?:gap|free)$/;
  }
  return \@all;
}

# iroute networks
sub _iroutes ($self) {
  return @{ $self->{iroutes} //= [ grep { _clients($_) } values %{$self->{nets}} ] };
}

sub _clients ($net) { grep { $_->{attr} eq 'umiOvpnCfgIroute' } @{$net->{owners}} }

# ( conflict => entries ) if there are several
sub _conflict (@owners) {
  my %dn = map { ( $_->{dn} => 1 ) } @owners;
  return keys %dn > 1 ? ( conflict => \@owners ) : ();
}

sub _net_conflict ($self, $from, $to, $p) {
  my $net = $self->{nets}->{"$from/$p"};
  return if ! $net || ! _clients($net);
  return _conflict( map { my $n = $_; map { { dn => $_->{dn}, name => _owner(@$_{qw( dn attr )}), net => _ip($n->{from}) . "/$n->{p}" } } _clients($n) }
		    sort { $a->{from} <=> $b->{from} || $a->{p} <=> $b->{p} }
		    grep { $_->{from} <= $to && $_->{to} >= $from } $self->_iroutes );
}

sub _addr_conflict ($self, $n) {
  my %by;
  push @{$by{$_->{attr}}}, { dn => $_->{dn}, name => $_->{name}, net => _ip($n) }
    foreach grep { ! $_->{peer} && $_->{attr} =~ /^(?:dhcpStatements|umiOvpnCfgIfconfigPush)$/ } @{ _named($self->{used}->{$n}) };
  my @c = map { my %c = _conflict(@{$by{$_}}); @{ $c{conflict} // [] } } sort keys %by;
  return @c ? ( conflict => \@c ) : ();
}

# ( lan => client ) with the narrowest iroute network around from .. to
sub _lan ($self, $from, $to) {
  my ($net) = sort { $b->{p} <=> $a->{p} } grep { $_->{from} <= $from && $_->{to} >= $to } $self->_iroutes;
  return if ! $net;
  my %name = map { ( $_->{name} => 1 ) } @{ _named([ _clients($net) ]) };
  return ( lan => join ', ', sort keys %name );
}

# number of free addresses in a /24
sub _count_free ($self, $from, $to) {
  my @lans = grep { $_->{p} > 24 && $_->{from} >= $from && $_->{to} <= $to } $self->_iroutes;
  return scalar grep { my $n = $_; ! $self->{used}->{$n} && ! grep { $_->{from} <= $n && $n <= $_->{to} } @lans }
    $from + 1 .. $to - 1;
}

sub _row ($self, $type, $from, $p) {
  my $to   = $from + _size($p) - 1;
  my $used = () = $self->_used_in($from, $to);
  my $net  = _ip($from) . "/$p";
  my $own  = _named( ( $self->{nets}->{"$from/$p"} // {} )->{owners} // [] );
  return { type => $type, name => $type eq 'net' ? $net : _name($from, $to), net => $net,
	   from => $from, to => $to, used => $used, owners => $own,
	   $self->_lan($from, $to), $self->_net_conflict($from, $to, $p),
	   $p == 24 && _private($from, $to) ? ( free => $self->_count_free($from, $to) ) : () };
}

sub _gap ($self, $from, $to) {
  return $self->_row( block => $from, 24 ) if $to - $from == 255;
  return { type => 'gap', name => _name($from, $to), from => $from, to => $to, $self->_lan($from, $to) };
}

# free addresses of one /24, divided where a dhcpRange or .0, .255 begins
sub _free ($self, $from, $to) {
  my @rows;
  foreach my $n ( $from .. $to ) {
    my $type = $n % 256 == 0 || $n % 256 == 255 ? 'edge' : 'free';
    my $dhcp = grep { $_->[0] <= $n && $n <= $_->[1] } @{$self->{ranges}};
    if ( @rows && $type eq 'free' && $rows[-1]->{type} eq 'free' && !!$rows[-1]->{dhcp} eq !!$dhcp ) {
      $rows[-1]->{to} = $n;
    } else {
      push @rows, { type => $type, from => $n, to => $n, $dhcp && $type eq 'free' ? ( dhcp => 1 ) : () };
    }
  }
  my %lan = $self->_lan($from, $to);
  %$_ = ( %$_, name => _name($_->{from}, $_->{to}), $_->{type} eq 'free' ? %lan : () ) foreach @rows;
  return @rows;
}

=head2 filter

  $filter = $ipam->filter($cidr);

LDAP filter for all entries with an address or a network in I<$cidr>,
undef if there are none. C<ipHostNumber> cannot be searched by a part of
the value (it has no SUBSTR rule), so its addresses are listed one by
one.

=cut

sub filter ($self, $cidr) {
  my ($first, $p) = _cidr($cidr) or return undef;
  my $last = $first + _size($p) - 1;

  my %owner = map { ( "$_->{attr} $_->{dn}" => $_ ) }
    ( map { @{ $self->{used}->{$_} } } $self->_used_in($first, $last) ),
    ( map { @{ $_->{owners} } } grep { $_->{from} >= $first && $_->{to} <= $last } values %{$self->{nets}} ),
    ( map { $_->[2] } grep { $_->[0] <= $last && $_->[1] >= $first } @{$self->{ranges}} );
  return undef if ! %owner;

  # whole octets: by the beginning of the value
  if ( $p && $p % 8 == 0 && $p < 32 ) {
    my $o = join '.', ( split /\./, _ip($first) )[ 0 .. $p / 8 - 1 ];
    my @host = grep { grep { $_->{attr} eq 'ipHostNumber' } @{ $self->{used}->{$_} } } $self->_used_in($first, $last);
    return sprintf '(|%s)', join '',
      "(dhcpStatements=fixed-address $o.*)", ( map { "($_=$o.*)" } grep { /^(?:umi|dhcpRange)/ } @ATTRS ),
      map { sprintf '(ipHostNumber=%s)', _ip($_) } @host;
  }
  my %dn = map { ( $_->{dn} => 1 ) } values %owner;
  return sprintf '(|%s)', join '', map { sprintf '(entryDN=%s)', escape_filter_value($_) } sort keys %dn;
}

=head1 FUNCTIONS

=head2 overlap

  $bool = Umi::Ipam::overlap($value, $cidr);

Has I<$value> of C<umiOvpnCfgIroute>, a network with its netmask or an
address, any address of I<$cidr>? The default route has none.

=cut

sub overlap ($value, $cidr) {
  my ($ip, $mask) = split ' ', $value;
  return 0 if ($ip // '') !~ /^$IP$/;
  my $p = ($mask // '') =~ /^$IP$/ ? _prefix($mask) : 32;
  return 0 if ! $p;
  my ($from)      = _cidr("$ip/$p");
  my ($first, $q) = _cidr($cidr) or return 0;
  return $from < $first + _size($q) && $first < $from + _size($p) ? 1 : 0;
}

=head1 AUTHORS

Sergey Poznyakoff: idea and main code of Umi::Noder, the tree of LDAP
entries and addresses which this module replaces.

=head1 SEE ALSO

L<Umi::Controller::Ldaptree>, F<public/assets/js/ldap-tree/ipam-tree.js>

=cut

1;
