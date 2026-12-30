# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Audit;

use Mojo::Base 'Mojolicious::Controller', -signatures;

use Net::LDAP::Constant qw( LDAP_NO_SUCH_OBJECT );
use POSIX qw( floor strftime );
use Umi::SearchLook;

=head1 NAME

Umi::Controller::Audit - reports on services

=head1 service_ovpn

  GET /audit/service/ovpn

A table of the OpenVPN accounts of all users, and the certificates of the
OpenVPN servers (ldap.object.ovpn.base). Any role that can open it sees
what the LDAP ACLs allow it. In the stash:

  servers   [ { name, not_after, days, color }, ... ]
  accounts  [ { uid, dn, color, states, ca, ... }, ... ], by not_after
  problem   text, if not all entries could be read

The colour of an account is

  danger    there is a state: one of L<Umi::SearchLook>, no certificate,
            or one that is not valid yet
  warning   none, but the certificate expires within
            ldap.object.ovpn.expire_soon days
  success   the rest

I<ca> is ok, not ok, or unknown, if there is no certificate of the server
to compare with.

=cut

sub service_ovpn ($self) {
  my $cf   = $self->{app}->{cfg}->{ldap};
  my $obj  = $cf->{object};
  my $now  = time;
  my $soon = $now + 86400 * $obj->{ovpn}->{expire_soon};
  my $problem;
  my $search = sub (%arg) {
    my $m = $self->ldap->search(\%arg);
    return $m->entries unless $m->code;
    $self->h_log( $self->{app}->h_ldap_err($m, \%arg) );
    $problem = 'Not all entries could be read: some rows or names may be missing.' if $m->code != LDAP_NO_SUCH_OBJECT;
    return $m->entries;
  };

  # certificate of an entry with times in seconds, undef if there is none
  # or it can not be read
  my $cert = sub ($e) {
    my $c = $e->get_value('userCertificate;binary') // return undef;
    my $i = $self->h_cert_info({ cert => $c, ts => '%s' });
    return $i->{error} ? undef : $i;
  };
  my $dates = sub ($c) {
    return map { ( $_->[0] => $c ? strftime('%F', localtime $c->{$_->[1]}) : '' ) } [ not_before => 'Not Before' ], [ not_after => 'Not After' ];
  };
  my $days = sub ($c) { $c ? floor( ( $c->{'Not After'} - $now ) / 86400 ) : undef };

  ### SERVERS: authorizedService => certificate, of its first entry
  my (%server, @servers);	# undef: no certificate
  if ( $obj->{ovpn}->{base} ) {
    foreach my $e ( $search->( base => $obj->{ovpn}->{base}, scope => 'sub', filter => '(authorizedService=*)',
			       attrs => [ 'authorizedService', 'userCertificate;binary' ] ) ) {
      foreach my $svc ( grep { /^ovpn@/i } $e->get_value('authorizedService') ) {
	$server{lc $svc} = $cert->($e) unless exists $server{lc $svc};
      }
    }
  }

  ### ROOT ACCOUNTS
  my %root = map { ( lc $_->dn => $_ ) }
    $search->( base => $obj->{acc_root}->{base}, scope => 'one', filter => '(uid=*)', attrs => [qw( uid givenName sn gidNumber )] );
  my $blocked_gid = $obj->{acc_root}->{group}->{blocked}->{gidnumber};

  ### ACCOUNTS
  my @accounts;
  foreach my $e ( $search->( base => $obj->{acc_root}->{base}, scope => 'sub',
			     filter => '(|(objectClass=umiOvpnCfg)(umiOvpnAddStatus=*)(umiOvpnCfgIfconfigPush=*))',
			     attrs => [ 'cn', 'uid', 'umiOvpnCfgIfconfigPush', 'umiOvpnAddDevType', 'umiOvpnAddDevOS', Umi::SearchLook::attrs() ] ) ) {
    my ($svc) = $e->dn =~ /^(?:[^,\\]|\\.)+,authorizedService=(ovpn@[^,]+),/i or next;
    my $root  = $root{ lc( $self->h_get_root_dn($e->dn) // '' ) };
    my $of    = sub ($n) { $root ? $root->get_value($n) // '' : '' };
    $server{lc $svc} //= undef;	# to tell of a server without a certificate

    my $c     = $cert->($e);
    my $other = Umi::SearchLook::other_ca($server{lc $svc}, $c);
    my @states = @{ Umi::SearchLook::look($e, { people => $obj->{acc_root}->{base}, accesslog => $cf->{accesslog},
						blocked_gid => $blocked_gid, blocked => $of->('gidNumber') eq $blocked_gid,
						now => strftime('%Y%m%d%H%M%S', gmtime $now), wrong_ca => sub ($v) { $other } })->{states} };
    if ( ! $c ) {
      push @states, { text => 'no certificate', icon => 'fa-file-circle-question' };
    } elsif ( $c->{'Not After'} < $now ) {
      push @states, { text => 'expired', icon => 'fa-hourglass-end' } unless grep { $_->{text} eq 'expired' } @states;
    } elsif ( $c->{'Not Before'} > $now ) {
      push @states, { text => 'not valid yet', icon => 'fa-hourglass-start' };
    }

    push @accounts, { dn     => $e->dn,
		      uid    => $of->('uid') || $self->h_get_root_uid_val($e->dn),
		      fname  => $of->('givenName'),
		      lname  => $of->('sn'),
		      cn     => ( $c && $c->{CN} ) // $e->get_value('cn') // $e->get_value('uid') // '',
		      $dates->($c),
		      days   => $days->($c),
		      ca     => ! defined $other ? 'unknown' : $other ? 'not ok' : 'ok',
		      color  => @states ? 'danger' : $c->{'Not After'} <= $soon ? 'warning' : 'success',
		      states => \@states,
		      server => $svc =~ s/^ovpn@//ir,
		      device => join(', ', grep { length } map { $e->get_value($_) // '' } qw( umiOvpnAddDevType umiOvpnAddDevOS )),
		      ip     => ( split ' ', $e->get_value('umiOvpnCfgIfconfigPush') // '' )[0] // '' };
  }

  foreach my $svc ( sort keys %server ) {
    my $c = $server{$svc};
    push @servers, { name  => $svc =~ s/^ovpn@//r,
		     $dates->($c),
		     days  => $days->($c),
		     color => ! $c ? 'secondary' : $c->{'Not After'} < $now ? 'danger' : $c->{'Not After'} <= $soon ? 'warning' : 'success' };
  }

  return $self->render( template => 'protected/audit/service_ovpn',
			problem  => $problem,
			servers  => \@servers,
			accounts => [ sort { $a->{not_after} cmp $b->{not_after} || $a->{dn} cmp $b->{dn} } @accounts ] );
}

1;
