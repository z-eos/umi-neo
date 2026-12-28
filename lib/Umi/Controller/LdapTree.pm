# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Ldaptree;

use Mojo::Base 'Umi::Controller', -signatures;
use Mojo::Util qw( dumper );
use Net::LDAP::Constant qw( LDAP_NO_SUCH_OBJECT );
use Net::LDAP::Util qw( ldap_error_text );

use Umi::Noder;
use Umi::Constants qw(RE);

=head2 obj

  GET /tool/ldap-tree[?base=DN][&scope=sub]

Entries for the LDAP tree of the sidebar, as JSON. Without I<base> the
top of the directory. By default only the entries directly under
I<base> are read; with C<scope=sub> the whole branch.

  { name => 'ou=People', dn => 'ou=People,dc=foobar',
    children => [ { name => 'uid=ann', dn => '...', folder => \1 }, ... ] }

C<folder> tells that the entry has entries below it. C<children> is
there only if they were read. If LDAP reports an error, C<error> is its
text; C<children> then holds what was received before it, and is absent
if there was nothing (status 502, or 404 for no such entry).

=cut

sub obj ($self) {
  my $base  = $self->param('base') || $self->{app}->{cfg}->{ldap}->{base}->{dc};
  my $whole = ( $self->param('scope') // '' ) eq 'sub';

  my $search_arg = { base      => $base,
		     filter    => '(objectClass=*)',
		     scope     => $whole ? 'children' : 'one',
		     sizelimit => 0,
		     attrs     => [ 'hasSubordinates' ] };
  my $search  = $self->ldap->search($search_arg);
  my @entries = $search->entries;

  my $node = { name => $base, dn => $base };
  if ( $search->code ) {
    $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) );
    $node->{error} = sprintf('%s: %s', $base, ldap_error_text($search->code) =~ s/\s+/ /gr);
    return $self->render( json => $node, status => $search->code == LDAP_NO_SUCH_OBJECT ? 404 : 502 )
      if ! @entries;
  }

  # parents first: a DN is longer than the DN of its parent
  my %seen = ( lc $base => $node );
  $node->{children} = [];
  foreach my $e ( sort { length $a->dn <=> length $b->dn } @entries ) {
    my ( $dn, $rdn, $up ) = ( $e->dn, '', $e->dn );
    # cut RDNs off until a known entry is left; a parent may be unreadable
    while ( ! $seen{lc $up} && $up =~ s/^((?:\\.|[^\\,])+),//s ) { $rdn .= $rdn eq '' ? $1 : ",$1" }
    my $parent = $seen{lc $up} // $node;
    # unless LDAP says there is nothing below, let it be opened
    my $folder = lc( $e->get_value('hasSubordinates') // 'true' ) ne 'false';
    my $n = { name => $rdn, dn => $dn, folder => $folder ? \1 : \0 };
    push @{$parent->{children}}, $n;
    $seen{lc $dn} = $n;
  }
  $_->{children} = [ sort { lc $a->{name} cmp lc $b->{name} } @{$_->{children}} ]
    foreach grep { $_->{children} } values %seen;

  $self->render( json => $node );
}

=head2 ipa

method to retieve IP addresses used and unused

if option naddr is passed, then unused addresses are returned (naddr
is expected to be first 3 bytes of one single /24 network)

=cut

sub ipa ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log( $p );

  # my $re = {
  # 	     ip    => '(?:(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-5][0-9])',
  # 	     net3b => '(?:(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){2}',
  # 	     net2b => '(?:(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){1}',
  # 	    };

  my $re = RE; # defined in Umi::Constants;

  my $arg = { svc    => $p->{svc}    // 'ovpn',
              naddr  => $p->{naddr}  // '',
              fqdn   => $p->{fqdn}   // '*',
              base   => $p->{base}   // $self->{app}->{cfg}->{ldap}->{base}->{ovpn},
              filter => $p->{filter} // '(&(objectClass=umiOvpnCfg)(cn=*))',
              scope  => $p->{scope}  // 'base',
              attrs  => $p->{attrs}  // [ 'cn', 'umiOvpnCfgServer', 'umiOvpnCfgRoute' ],
            };
  my $return;
  $return->{arg} = $arg;

  my ( $key, $val, $k, $v, $l, $r, $f, $tmp, $entry_svc, $entry_dhcp, $entry_ovpn, $ipspace, $ip_used );
  my $ipa = Net::CIDR::Set->new;
  my $ldap = $self->ldap;

  if ( $arg->{naddr} =~ /$re->{net2b}/ || $arg->{naddr} =~ /$re->{net3b}/ ) {
    $f = sprintf('(|(umiOvpnCfgIfconfigPush=*%s.*)(umiOvpnCfgIroute=%s.*)(dhcpStatements=fixed-address %s.*)(ipHostNumber=%s.*))',
                 $arg->{naddr},
                 $arg->{naddr},
                 $arg->{naddr},
                 $arg->{naddr},
                 $arg->{fqdn});
  } else {
    $f = sprintf('(|(&(authorizedService=ovpn@%s)(cn=*))(dhcpStatements=fixed-address *)(ipHostNumber=*))',
                 $arg->{fqdn});
  }

  my $search_arg = { base      => $self->{app}->{cfg}->{ldap}->{base}->{dc},
		     sizelimit => 0,
		     filter    => $f,
		     attrs     => [ qw( umiOvpnCfgIfconfigPush
					umiOvpnCfgIroute
					ipHostNumber
					dhcpStatements ) ], };
  my $search = $ldap->search($search_arg);
  $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  # $self->h_log($search_arg);

  $val = $search->as_struct;
  # $self->h_log($val);
  foreach $key (keys ( %{$val} )) {
    undef $l;
    undef $r;

    # log_debug { np($key) };
    # log_debug { np($val->{$key}) };

    if ( exists $val->{$key}->{umiovpncfgifconfigpush} ) {
      ###############################################################
      # OpenVPN option --ifconfig-push local remote-netmask [alias] #
      ###############################################################
      foreach ( @{$val->{$key}->{umiovpncfgifconfigpush}} ) {
	# log_debug { np($_) };
	($l, $r, $tmp) = split(/ /, $_);
	next if ! $self->h_is_ip($l);
	if ( $self->h_ipam_ip2dec($r) - $self->h_ipam_ip2dec($l) == 1 ) {
	  $ipa->add($l . '/30');
	} else {
	  $ipa->add($l);
	}
      }
      undef $tmp;
    }
    # $self->h_log(@{[$ipa->as_address_array]});

    # # OpenVPN option  --iroute network [netmask]
    # # Generate an internal route to a specific client.
    # # The netmask parameter, if omitted, defaults to 255.255.255.255.
    # if ( exists $val->{$key}->{umiovpncfgiroute} ) {
    #   foreach ( @{$val->{$key}->{umiovpncfgiroute}} ) {
    #     next if $_ eq 'NA';
    #     # log_debug { np($_) };
    #     ($l, $r) = split(/ /, $_);
    #     if ( length($r) == 0 ) {
    #       $ipa->add($l);
    #     } else {
    #       $ipa->add($l . '/' . $self->ipam_msk_ip2dec($r));
    #     }
    #   }
    # }

    # ISC DHCP Manual Pages - dhcpd.conf
    # The fixed-address declaration `fixed-address address [, address ... ];`
    # The fixed-address declaration is used to assign one or more fixed IP addresses to a client.
    # BUT WE EXPECT ONE SINGLE IP ADDRESS
    if ( exists $val->{$key}->{dhcpstatements} ) {
      foreach ( @{$val->{$key}->{dhcpstatements}} ) {
	next if $_ !~ /^fixed-address/;
	# log_debug { np($_) };
	($l, $r) = split(/ /, $_);
	next if ! $self->h_is_ip($r);
	$ipa->add($r);
      }
    }
    # $self->h_log(@{[$ipa->as_address_array]});

    if ( exists $val->{$key}->{iphostnumber} ) {
      foreach ( @{$val->{$key}->{iphostnumber}} ) {
	next if ! $self->h_is_ip($_);
	# $self->h_log($_ . ' --- ' . $self->h_is_ip($_));
	$ipa->add($_);
      }
    }

  }

  # log_debug { np(@{[$ipa->as_address_array]}) };
  # log_debug { np($arg) };

  if ( length($arg->{naddr}) > 0 ) {
    ###########################################################
    # calculation of a single /24 network unused ip addresses #
    # (click on aa.bb.cc item of ipam tree in aside tab IPAM) #
    ###########################################################
    my $re_net3b = $re->{net3b};
    my $net_sufix;
    if ( $arg->{naddr} =~ /$re->{net3b}/ ) {
      $net_sufix = '.0/24';
    } elsif ( $arg->{naddr} =~ /$re->{net2b}/ ) {
      $net_sufix = '.0.0/16';
    }
    $self->h_log( $arg->{naddr} . ' - ' . $net_sufix );
    my $ipa_this = Net::CIDR::Set->new;
    $ipa_this->add($arg->{naddr} . $net_sufix);
    my $xset = $ipa_this->diff($ipa);
    $self->h_log(@{[$xset->as_address_array]});
    $ipa = $xset;
    $self->h_log($ipa->as_address_array);
  }

  my $ipa_tree = Umi::Noder->new();
  foreach ( @{[ $ipa->as_address_array ]} ) {
    $tmp = join(',', reverse split(/\./, $_));
    # log_debug{ np($tmp) };
    $key = $ipa_tree->insert($tmp);
    # log_debug{ np($key->dn) };
  }
  # my $as_str = $ipa_tree->as_string;
  # log_debug { np($as_str) };
  my $as_hash = $ipa_tree->as_json_ipa(1);
  # log_debug { np($as_hash) };
  $return->{ipa} = length($arg->{naddr}) > 0 ? $as_hash->{children}->[0]->{children}->[0]->{children}->[0] : $as_hash;
  $return->{ipa} = {} if ! defined $return->{ipa};

  # $self->h_log($return->{ipa});
  $self->render(json => $return->{ipa});
}

1;
