# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Ldaptree;

use Mojo::Base 'Umi::Controller', -signatures;
use Net::LDAP::Constant qw( LDAP_NO_SUCH_OBJECT );
use Net::LDAP::Util qw( ldap_error_text );

use Umi::Ipam;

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

  GET /tool/ipa-tree[?net=CIDR][&deep=1]
  GET /tool/ipa-tree?net=CIDR&filter=1

Rows of the IPAM tree below a network, as JSON, see L<Umi::Ipam/Rows>.
Without I<net> the top of the tree. They come with all levels down to
the /24 networks, since LDAP has to be searched for the whole of it
anyway; the addresses in a /24 only when it is asked for, or with
C<deep=1>.

  { children => [ { type => 'block', name => '10', ... }, ... ] }

With C<filter=1> the LDAP filter for the entries in that network:

  { filter => '(|(dhcpStatements=fixed-address 10.0.5.*)...)' }

LDAP is searched once for each request. If it reports an error, the
answer is only C<error>, with the status 502: of a part of the entries
it can not be told which addresses are unused.

=cut

sub ipa ($self) {
  my $net  = $self->param('net') || '0.0.0.0/0';
  my $ipam = Umi::Ipam->new;

  # ipHostNumber has no SUBSTR rule, so ask for all and compare here
  my $search_arg = { base      => $self->{app}->{cfg}->{ldap}->{base}->{dc},
		     filter    => sprintf('(|%s)', join '', map { "($_=*)" } @Umi::Ipam::ATTRS),
		     sizelimit => 0,
		     attrs     => [ @Umi::Ipam::ATTRS ] };
  my $search  = $self->ldap->search($search_arg);
  my @entries = $search->entries;
  if ( $search->code ) {
    $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) );
    return $self->render( json => { error => ldap_error_text($search->code) =~ s/\s+/ /gr }, status => 502 );
  }
  foreach my $e (@entries) {
    $ipam->add( $e->dn, $_, @{ $e->get_value($_, asref => 1) // [] } ) foreach @Umi::Ipam::ATTRS;
  }

  if ( $self->param('filter') ) {
    my $filter = $ipam->filter($net);
    return $self->render( json => $filter ? { filter => $filter } : { error => "$net: no entries in LDAP" },
			  status => $filter ? 200 : 404 );
  }
  my $rows = $ipam->level( $net, $self->param('deep') ? 32 : 24 );
  return $self->render( json => { error => "$net: not a network" }, status => 400 ) if ! $rows;
  $self->render( json => { children => $rows } );
}

1;
