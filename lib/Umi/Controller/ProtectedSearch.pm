# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Search;

use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util qw(b64_encode dumper);

use Net::LDAP::Constant qw( LDAP_NO_SUCH_OBJECT LDAP_SIZELIMIT_EXCEEDED LDAP_TIMELIMIT_EXCEEDED LDAP_ADMIN_LIMIT_EXCEEDED );
use Net::LDAP::Filter;
use Net::LDAP::Util qw( escape_dn_value escape_filter_value );
use Umi::Helpers::SearchResult;
use Umi::Constants qw( RE );
use Umi::Html;
use Umi::Ipam;
use Umi::SearchLook;

use Encode qw(decode_utf8);
use POSIX qw(strftime);

# why the result $search is empty or not complete, for the search page:
# { status, text }, or undef if it is neither
sub _search_problem ($self, $ldap, $search, $search_arg) {
  my $code = $search->code or return undef;
  my ($base, $filter) = @$search_arg{qw( base filter )};
  return $self->_not_a_filter($filter) unless Net::LDAP::Filter->new($filter);
  my %limit = map { $_ => 1 } LDAP_SIZELIMIT_EXCEEDED, LDAP_TIMELIMIT_EXCEEDED, LDAP_ADMIN_LIMIT_EXCEEDED;
  return { status => 'info',
	   text => Umi::Html->fmt('The list is not complete: no more than %s entries were asked for.', $search_arg->{sizelimit}) }
    if $code == LDAP_SIZELIMIT_EXCEEDED && $search_arg->{sizelimit} && $search->count >= $search_arg->{sizelimit};
  return { status => 'warning',
	   text => 'The list is not complete: the LDAP server stopped at its limit. Please narrow the search.' }
    if $limit{$code};
  return { status => 'warning',
	   text => Umi::Html->fmt('No entry <mark>%s</mark> to search in: it does not exist, or you are not allowed to read it.', $base // '') }
    if $code == LDAP_NO_SUCH_OBJECT;
  return { status => 'danger', text => $ldap->err($search, 0, $base)->{html} };
}

# what is wrong with a filter typed in the search field, undef if nothing
sub _filter_problem ($self, $filter) {
  return undef if $filter =~ /^\s*\(/ && Net::LDAP::Filter->new($filter);
  my $problem = $self->_not_a_filter($filter);
  $problem->{text} = Umi::Html->fmt('%s Did you mean <mark>(%s)</mark>?', $problem->{text}, $filter)
    if $filter !~ /^\s*\(/ && Net::LDAP::Filter->new("($filter)");
  return $problem;
}

sub _not_a_filter ($self, $filter) {
  return { status => 'danger',
	   text => Umi::Html->fmt('<mark>%s</mark> is not an LDAP filter, nothing is searched.', $filter) };
}

# the filter of "by ip", without its outer parentheses, for
#   10.0.1.1                  an address: its entries, and the iroute
#                             networks it is in
#   10.0.1, 10.0.1., 10.0.1.* a network of whole octets: the same for all
#                             its addresses
# anything else (IPv6, a host name) is a value to compare with. And what
# went wrong when LDAP was asked, see _search_problem
sub _by_ip ($self, $value) {
  my ($net) = $value =~ /^((?:\d{1,3}\.){0,2}\d{1,3})(?:\.\*?)?$/;
  my $n = $net ? split /\./, $net : 4;
  my $ip = join '.', $net // $value, (0) x (4 - $n);
  return "|(dhcpStatements=fixed-address $value)(ipHostNumber=$value)" if $ip !~ /^${\ RE->{ip}}$/;

  # a netmask can only be compared here, and ipHostNumber has no SUBSTR
  # rule: get the values and ask for those that match
  my @attrs = ( 'umiOvpnCfgIroute', $net ? 'ipHostNumber' : () );
  my $arg = { base => $self->{app}->{cfg}->{ldap}->{dc}, attrs => \@attrs,
	      filter => sprintf('(|%s)', join '', map { "($_=*)" } @attrs) };
  my $ldap   = $self->ldap;
  my $search = $ldap->search($arg);
  $self->h_log( $self->{app}->h_ldap_err($search, $arg) ) if $search->code;
  my %match;
  foreach my $e ($search->entries) {
    foreach my $attr (@attrs) {
      $match{ sprintf '(%s=%s)', $attr, escape_filter_value($_) } = 1
	foreach grep { Umi::Ipam::overlap( $attr eq 'ipHostNumber' ? s{/.*}{}r : $_, "$ip/" . 8 * $n ) }
	        @{ $e->get_value($attr, asref => 1) // [] };
    }
  }
  # umiOvpnCfgIfconfigPush: address of the client and of the other end
  my @value = $net
    ? map { "($_)" } "dhcpStatements=fixed-address $net.*", "umiOvpnCfgIfconfigPush=$net.*", "umiOvpnCfgIfconfigPush=* $net.*"
    : map { "($_)" } "dhcpStatements=fixed-address $ip", "ipHostNumber=$ip",
                     map { "umiOvpnCfgIfconfigPush=$_" } $ip, "$ip *", "* $ip";
  return ( '|' . join('', @value, sort keys %match), $self->_search_problem($ldap, $search, $arg) );
}

=head1 search_common

  GET|POST /search/common

Search and show the entries found. I<search_base_case> tells what
I<search_filter> is:

  search_by_*     a value to look for, * allowed, but for:
    search_by_ip    an IPv4 address, or a network as 10.0.1 or 10.0.1.*;
                    finds the iroute networks they are in too
    search_by_mac   a whole MAC address
  search_global   an LDAP filter (RFC 4515) with its parentheses,
                  searched from ldap.dc
  a DN            the same, searched from this DN; without a
                  search_filter all entries are shown

or, instead of the two:

  ldap_subtree    DN, show it and everything below it
  dn_to_history   DN, show its changes from the access log

The result is shown in pages of ui.page.search.pagination_size entries,
100 by default; I<page> is the number of the one to show. The access log
starts with the newest entry.

I<search_scope> is C<sub> by default. With I<no_layout> only the result
is rendered. A wrong filter or MAC address is not searched; it, an LDAP error and an
incomplete result are reported above the list.

=cut

sub search_common  ($self) {
  my (
      $base,
      $filter,
      $filter4search,
      $filter_armor,
      $filter_meta,
      $filter_translitall,
      $ldap,
      $p,
      $problem,
      $scope,
      $search,
      $search_arg,
      $sizelimit,
      $sort_order,
      $trouble,		# of a search made for the filter
     );

  # $self->h_log($self->req->params->pairs);
  $p = $self->req->params->to_hash;
  $self->h_log($p);

  my $v = $self->validation;
  return $self->render( template => 'protected/home' )
    unless ( exists $p->{search_filter} && $p->{search_filter} ne '')
    || exists $p->{no_layout}
    || length( $p->{ldap_subtree}  // '' )
    || length( $p->{dn_to_history} // '' )
    # a DN alone: the entry itself, e.g. the server buttons of a profile
    || ( ! exists $p->{search_filter} && ( $p->{search_base_case} // '' ) =~ /=/ );

  if ($self->session('debug')) {
    $self->stash( debug => $self->session('debug') );
    $self->h_log($self->session('debug'));
    delete $self->session->{debug};
  }

  $sort_order = 'reverse';
  $filter_armor = '';

  if ( defined $p->{search_base_case} &&
       ( $p->{search_base_case} eq 'search_by_name'  ||
	 $p->{search_base_case} eq 'search_by_email' ||
	 $p->{search_base_case} eq 'search_by_jid'   ||
	 $p->{search_base_case} eq 'search_by_telephone' )) {
    $base = $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base};
  } elsif ( defined $p->{'ldap_subtree'} && $p->{'ldap_subtree'} ne '' ) {
    $base = $p->{'ldap_subtree'};
    $sizelimit = 0;
  } else {
    $base = $p->{search_base_case};
  }

  $filter_meta = exists $p->{search_filter} && $p->{search_filter} eq ''
    ? '*' : $p->{search_filter};

  if ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_global' ) {
    $base = $self->{app}->{cfg}->{ldap}->{dc};
    $filter = $filter_meta;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_email' ) {
    $filter = sprintf("|(mail=%s)(&(uid=%s)(authorizedService=mail@*))",
		      $filter_meta, $filter_meta );
    $base   = $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_jid' ) {
    $filter = sprintf("&(authorizedService=xmpp@*)(uid=%s)", $filter_meta =~ /\*/ ? $filter_meta : "*$filter_meta*");
    $base   = $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_ip' ) {
    ($filter, $trouble) = $self->_by_ip($filter_meta);
    $base   = $self->{app}->{cfg}->{ldap}->{dc};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_pgp' ) {
    $filter = sprintf("|(pgpCertID=%s)(pgpKeyID=%s)(pgpUserID=%s)",
		      $filter_meta, $filter_meta, $filter_meta);
    $base   = $self->{app}->{cfg}->{ldap}->{object}->{pgp}->{base};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_mac' ) {
    my $mac = $self->h_macnorm({ mac => $filter_meta });
    $problem = { status => 'danger',
		 text => Umi::Html->fmt('<mark>%s</mark> is not a MAC address, nothing is searched. It can be written as 00:11:22:33:44:55, 00-11-22-33-44-55, 0011.2233.4455 or 001122334455.', $filter_meta) }
      if $mac->{error};
    my $mac_dlm = $self->h_macnorm({ mac => $filter_meta, dlm => ':' });
    $filter = $problem ? $filter_meta : sprintf("|(dhcpHWAddress=ethernet %s)(&(uid=%s)(authorizedService=dot1x*))(&(cn=%s)(authorizedService=dot1x*))",
		      $mac_dlm->{mac},
		      $mac->{mac},
		      $mac->{mac} );
    $base   = $self->{app}->{cfg}->{ldap}->{dc};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_name' ) {
    $p->{search_base_case} = $base = $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base};
    $filter = sprintf("|(givenName=%s)(sn=%s)(uid=%s)(cn=%s)",
		      $filter_meta, $filter_meta, $filter_meta, $filter_meta);
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_telephone' ) {
    $p->{search_base_case} = $base = $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base};
    $filter = sprintf("|(telephoneNumber=%s)(mobile=%s)(homePhone=%s)",
		      $filter_meta, $filter_meta, $filter_meta);
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_base' &&
	    $p->{search_base_case} eq $self->{app}->{cfg}->{ldap}->{object}->{org}->{base} ) {
    # SPECIAL CASE: we wanna each user (except admins) be able to see only org/s he belongs to
    $filter = $p->{'search_filter'} ne '' ? $p->{'search_filter'} : 'objectClass=*';
    $base   = $p->{search_base_case};
    ##$filter_armor = join('', @{[ map { '(associatedDomain=' . $_ . ')' } @{$c_user_d->{success}} ]} ) if ! $ldap_crud->role_admin;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq '' &&
	    exists $p->{'search_filter'} && $p->{'search_filter'} ne '' ) {
    $filter = $p->{'search_filter'};
    $base   = $p->{search_base_case};
  } elsif ( exists $p->{'ldap_subtree'} &&
	    $p->{'ldap_subtree'} ne '' ) {
    $filter = 'objectClass=*';
    $base   = $p->{'ldap_subtree'};
  } elsif ( exists $p->{'dn_to_history'} &&
	    $p->{'dn_to_history'} ne '' ) {
    $filter     = 'reqDN=' . escape_filter_value($p->{'dn_to_history'});
    $sort_order = 'straight';
    $base       = $self->{app}->{cfg}->{ldap}->{accesslog};
    # $self->h_log($filter);
    # $self->h_log($base);
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} ne '' &&
	    exists $p->{'search_filter'} && $p->{'search_filter'} ne '' ) {
    $filter = $p->{'search_filter'};
    $base   = $p->{search_base_case};
  } else {
    $filter = 'objectClass=*';
    $base   = $p->{search_base_case};
  }
  $self->h_log(sprintf("base: %s; filter_meta: %s; filter: %s",
		       $base, $filter_meta || 'NA (ldap_subtree called)', $filter));

  $scope = $p->{search_scope} // 'sub';

  # a filter as typed has its parentheses, those built above have not
  my $typed = $filter eq ( $p->{search_filter} // '' ) && ( $p->{search_base_case} // '' ) !~ /^search_by_/;
  $problem //= $self->_filter_problem($filter) if $typed;

  $filter4search = $typed              ? $filter
    : $filter_armor eq '' ? sprintf("(%s)", $filter )
    : sprintf("&(%s)(|%s)", $filter, $filter_armor );

  # $p->{'filter'} = '(' . $filter . ')';
  $p->{'filter'} = $filter =~ /^\(/ ? $filter : '(' . $filter . ')';

  $self->h_log('SEARCH RESULT');

  $ldap = $self->ldap;

  $search_arg = { base => $base,
		  filter => $filter4search,
		  scope => $scope };
  my $found = defined $problem ? { problem => $problem } : $self->_find($search_arg);
  $found->{problem} //= $trouble;
  return $self->_render_result('protected/search/common', $p, $search_arg, $found);
}

# One page of what $search_arg finds, in the order of the attributes
# @$order_by, else of the DNs, the access log from the newest. Only the DNs
# are read of all entries, the rest of those on the page. Returns
#   entries      those of the page
#   total        number of all
#   page, pages  number of this page and of pages
#   from, to     number of the first and of the last entry of the page
#   problem      see _search_problem
sub _find ($self, $search_arg, $order_by = []) {
  my $cf   = $self->{app}->{cfg};
  my $ldap = $self->ldap;

  my $arg    = { %$search_arg, attrs => @$order_by ? $order_by : [ '1.1' ] };
  my $search = $ldap->search($arg);
  $self->h_log( $self->{app}->h_ldap_err($search, $arg) ) if $search->code;
  my $problem = $self->_search_problem($ldap, $search, $search_arg);
  my @all = $search->sorted;
  @all = reverse @all if $search_arg->{base} =~ /(?:^|,)\Q$cf->{ldap}->{accesslog}\E$/i;
  my @dn = map { $_->dn } _order($order_by, @all);

  my $size = $cf->{ui}->{page}->{search}->{pagination_size} // '';
  $size = 100 if $size !~ /^[1-9]\d*$/;
  my $pages = int( ( @dn + $size - 1 ) / $size ) || 1;
  my $page  = $self->param('page') // '';
  $page = 1 if $page !~ /^[1-9]\d{0,8}$/;
  $page = $pages if $page > $pages;	# fewer than before, e.g. some are deleted
  my $from = ( $page - 1 ) * $size;
  my $to   = $from + $size > @dn ? @dn : $from + $size;

  my @arg = map { { base => $_, scope => 'base', attrs => $search_arg->{attrs} } } @dn[ $from .. $to - 1 ];
  my @m   = map { $ldap->search($_) } @arg;	# all are sent before the first answer is waited for
  my @entries;
  while ( my ($i, $m) = each @m ) {
    push @entries, $m->entries;
    next if ! $m->code || $m->code == LDAP_NO_SUCH_OBJECT;	# deleted meanwhile
    $self->h_log( $self->{app}->h_ldap_err($m, $arg[$i]) );
    $problem //= $self->_search_problem($ldap, $m, { %{$arg[$i]}, filter => $search_arg->{filter} });
  }
  return { entries => \@entries, total => scalar @dn, page => $page, pages => $pages,
	   from => $from + 1, to => $to, problem => $problem };
}

# entries in the order of the attributes @by, numbers as numbers and those
# without a value last; the same are left in the order of their DNs
sub _order ($by, @entries) {
  return @entries if ! @$by;
  my %key = map { my $e = $_; $e->dn => [ map { scalar $e->get_value($_) } @$by ] } @entries;
  my $cmp = sub ($x, $y) {
    return defined $y <=> defined $x if ! defined $x || ! defined $y;
    return $x <=> $y if $x =~ /^\d+$/ && $y =~ /^\d+$/;
    return fc $x cmp fc $y;
  };
  return sort {
    my ($x, $y) = @key{ $a->dn, $b->dn };
    my $r = 0;
    foreach ( 0 .. $#$by ) { last if $r = $cmp->($x->[$_], $y->[$_]) }
    $r;
  } @entries;
}

# show what _find found, for search_common and advanced
sub _render_result ($self, $template, $p, $search_arg, $found) {
  my @entries = @{ $found->{entries} // [] };
  my ($looks, $note) = $self->_looks(@entries);

  my %groups;			# gidNumber => cn
  if ( grep { $_->exists('gidNumber') } @entries ) {
    my $arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{group}->{base},
		filter => '(cn=*)', scope => 'one', attrs => [qw(cn gidNumber)] };
    my $s = $self->ldap->search($arg);
    $self->h_log( $self->{app}->h_ldap_err($s, $arg) ) if $s->code;
    %groups = map { $_->get_value('gidNumber') => $_->get_value('cn') } $s->entries;
  }

  # this search again, as a page of its own: for the page links and for
  # Umi::Controller::Protected/_back_to_search
  my $name  = $template =~ s{.*/}{}r;
  my $again = $self->req->params->clone->remove('csrf_token')->remove('no_layout');

  return $self->render( template => $template,
			( exists $p->{no_layout} ? ( layout => undef ) : () ),
			search_common_params => $p,
			search_back    => "$name?" . $again->to_string,
			search_again   => { path => "/search/$name", fields => $again->clone->remove('page')->pairs },
			search_arg     => $search_arg,
			search_found   => $found,
			search_problem => $found->{problem},
			search_note    => $note,
			looks          => $looks,
			groups         => \%groups,
			entries        => \@entries );
}

# Umi::SearchLook/look of each entry by DN, and a note for the page. In
# addition, for a root account or a service branch
#   below   number of entries with a problem below it
sub _looks ($self, @entries) {
  my $cf   = $self->{app}->{cfg}->{ldap};
  my $ldap = $self->ldap;
  my %x = ( people      => $cf->{object}->{acc_root}->{base},
	    accesslog   => $cf->{accesslog},
	    blocked_gid => $cf->{object}->{acc_root}->{group}->{blocked}->{gidnumber},
	    now         => strftime('%Y%m%d%H%M%S', gmtime) );
  my $search = sub ($arg) {
    my $m = $ldap->search($arg);
    return sub {		# the answer is waited for only here
      $self->h_log( $self->{app}->h_ldap_err($m, $arg) ) if $m->code;
      return $m;
    };
  };

  my %root;			# root account => 1, or 2 if to be read with all below it
  foreach my $e (@entries) {
    my $r = $self->h_get_root_dn($e->dn) // next;
    $root{$r} //= 1;
    $root{$r} = 2 if $e->dn eq $r || $e->dn =~ /^authorizedService=/i;
  }
  my @read = grep { $root{$_} == 2 } sort keys %root;

  # which root accounts are blocked, in batches of 50
  my %blocked;
  my @uids = map { $self->h_get_root_uid_val($_) } sort keys %root;
  while ( my @chunk = splice @uids, 0, 50 ) {
    my $m = $search->({ base => $x{people}, scope => 'one', attrs => [ 'uid' ],
			filter => sprintf('(&(gidNumber=%s)(|%s))', $x{blocked_gid},
					  join '', map { sprintf '(uid=%s)', $self->_dn_to_filter($_) } @chunk) })->();
    $blocked{lc $_->dn} = 1 foreach $m->entries;
  }

  # certificate of the OpenVPN server, by authorizedService
  my %server;
  my $server = sub ($svc) {
    return $server{$svc} if exists $server{$svc};
    my $e = $search->({ base => $cf->{object}->{ovpn}->{base}, filter => sprintf('(authorizedService=%s)', escape_filter_value($svc)),
			attrs => [ 'userCertificate;binary' ] })->()->entry;
    return $server{$svc} = $e && $e->exists('userCertificate;binary')
      ? $self->h_cert_info({ cert => $e->get_value('userCertificate;binary') }) : undef;
  };
  my $look = sub ($e) {
    my $wrong_ca;
    if ( $e->dn =~ /,authorizedService=(ovpn@[^,]+)/i ) {
      my $svc = $1;
      $wrong_ca = sub ($cert) { _other_ca($server->($svc), $self->h_cert_info({ cert => $cert })) };
    }
    return Umi::SearchLook::look($e, { %x, wrong_ca => $wrong_ca,
				       blocked => $blocked{ lc( $self->h_get_root_dn($e->dn) // '' ) } });
  };

  my %look = map { $_->dn => $look->($_) } @entries;

  # count each problem for everything above it
  my @wait = map { $search->({ base => $_, scope => 'sub', attrs => [ Umi::SearchLook::attrs() ] }) } @read;
  my @m    = map { $_->() } @wait;
  my (%below, %seen);
  foreach my $e ( @entries, map { $_->entries } @m ) {
    my $dn = lc $e->dn;
    next if $seen{$dn}++;
    next unless @{ ( $look{$e->dn} // $look->($e) )->{states} };
    $below{$dn}++ while $dn =~ s/^(?:[^,\\]|\\.)+,//s;
  }
  my $note;
  $note = 'Not all entries below the root accounts could be read: some problems may be missing.'
    if grep { $_->code } @m;
  $look{$_}->{below} = $below{lc $_} // 0 foreach grep { $look{$_}->{kind} =~ /^(?:root|branch)$/ } keys %look;

  return (\%look, $note);
}

# RDN value as it is in a DN, to be used in a filter
sub _dn_to_filter ($self, $v) {
  return escape_filter_value( $v =~ s/\\([0-9a-f]{2}|.)/length $1 == 2 ? chr hex $1 : $1/gier );
}

# are two certificates (h_cert_info) from different CAs: by the serial
# number of the CA, or by its key if a certificate does not have the first.
# h_cert_info calls the serial number 'AKI keyid' and the key 'AKI serial',
# and has a hash instead of a value that is missing
sub _other_ca ($one, $two) {
  foreach my $k ('AKI keyid', 'AKI serial') {
    my ($a, $b) = map { ( $_ // {} )->{$k} } $one, $two;
    next if grep { ! defined || ref } $a, $b;
    return $a ne $b;
  }
  return 0;
}

=head1 advanced

  GET|POST /search/advanced

The form of the advanced search and, if there is what to search for, its
result.

  search_filter   an LDAP filter
  base_dn         DN to search from, ldap.dc by default
  search_scope    sub, children, one or base
  show_attr       attributes to show, comma separated; all by default
  order_by        attributes to sort by, comma separated; by DN by default
  page            number of the page, see search_common
  search_results  find no more entries than this. The server stops there,
                  so they are its first ones, not the first in order;
                  empty or 0 for all

With I<search_history> the access log is searched. Instead of the first
three it takes values of its attributes, * allowed, any one or several:

  reqAuthzID reqDn reqEnd reqEntryUUID reqMessage reqMod reqOld
  reqResult reqStart reqType

=cut

my @HISTORY = qw( reqAuthzID reqDn reqEnd reqEntryUUID reqMessage reqMod reqOld reqResult reqStart reqType );

sub advanced ($self) {
  my $p = $self->h_compact($self->req->params->to_hash);
   $self->h_log($p);

  my $v = $self->validation;
  do {
    # $self->stash(debug => { warn => ["Form is empty"] });
    return $self->render(template => 'protected/search/advanced');
  # } unless $v->has_data;
  # return $self->render( template => 'protected/search/advanced' )
  } unless grep { exists $p->{$_} } qw( search_filter base_dn ), @HISTORY;

  my ( $base, @filter_arr, $filter, $scope, $sort_order );

  if ( defined $p->{search_history} && $p->{search_history} eq '1' ) {
    $base = $self->{app}->{cfg}->{ldap}->{accesslog};

    @filter_arr = map { exists $p->{$_} ? "($_=$p->{$_})" : () } @HISTORY;

    $filter =
      @filter_arr > 1 ? '(&' . join('', @filter_arr) . ')'
      : @filter_arr == 1
      ?                  $filter_arr[0]
      :                  undef;

    $scope = 'sub';
  } else {
    $base   = $p->{base_dn} // $self->{app}->{cfg}->{ldap}->{dc};
    $filter = $p->{search_filter};
    $scope  = $p->{search_scope};
  }

  my $ldap = $self->ldap;

  my $search_arg = { base => $base, filter => $filter, scope => $scope };
  $search_arg->{attrs} = $self->h_csv_to_arr($p->{show_attr}) if exists $p->{show_attr};
  my $limit = $p->{search_results} // 0;
  $search_arg->{sizelimit} = $limit if $limit =~ /^[1-9]\d*$/;
  my @order_by = grep { length } @{ $self->h_csv_to_arr($p->{order_by} // '') };
  $self->h_log( $search_arg );

  do {
    # $self->stash(debug => { warn => ["Form is empty"] });
    return $self->render(template => 'protected/search/advanced',
			 debug => { warn => ["Form is empty"] });
  } unless defined $filter && length($filter) > 0;
  ###} unless exists $p->{search_filter} && length($p->{search_filter}) > 0;

  return $self->_render_result('protected/search/advanced', $p, $search_arg, {
    problem => { status => 'danger',
		 text => Umi::Html->fmt('Search Results: <mark>%s</mark> is not a number, nothing is searched.', $limit) } })
    if $limit !~ /^\d+$/;

  # attributes the look needs are read too, but not shown
  my %arg = %$search_arg;
  if ( $arg{attrs} && ! grep { $_ eq '*' } @{$arg{attrs}} ) {
    my %asked = map { lc( s/;.*//r ) => 1 } @{$arg{attrs}};
    my @more  = grep { ! $asked{ lc( s/;.*//r ) }++ } Umi::SearchLook::attrs();
    $arg{attrs} = [ @{$arg{attrs}}, @more ];
    $self->stash( hide_attrs => { map { lc($_) => 1 } @more } );
  }

  return $self->_render_result('protected/search/advanced', $p, $search_arg, $self->_find(\%arg, \@order_by));
}

=head1 search_projects

  GET|POST /project[/:proj]

The project page: one project, or all of them (I<proj> C<*> or C<all>).
Each project is read from its entry under ldap.object.project.base and the
subtree below it:

  cn=PROJ,ou=Project            the project
  ou=teams,cn=PROJ,...          teams: posixGroups, RDN cn = role
                                (icon and title: ldap.object.project.role)
  cn=repository,cn=PROJ,...     labeledURI links

plus the team members' root accounts and, for admin and coadmin, the
machines whose grayAssociatedProject is PROJ or PROJ:ENV, listed by
environment (alphabetically, those without one last), then by name; a
machine in two environments of a project is listed under each. The legacy
ldap.object.project_groups.base is not read.

A fixed number of searches, whatever the number of projects, made with
the logged-in user's credentials; nothing is cached.

=cut

sub search_projects  ($self) {
  my $p = $self->req->params->to_hash;

  my $proj = $p->{proj} // $self->stash->{proj} // '';

  my $ldap = $self->ldap;
  my $cf    = $self->{app}->{cfg}->{ldap};
  my $pbase = $cf->{object}->{project}->{base};

  my $filter;
  if ($proj eq 'all') {
    $filter = '(cn=*)';
  } elsif ($proj eq 'disabled') {
    $filter = sprintf("(&(uid=*)(gidNumber=%s))",
		      $cf->{object}->{acc_root}->{group}->{blocked}->{gidnumber});
  } elsif ($proj eq 'active') {
    $filter = sprintf("(&(uid=*)(!(gidNumber=%s)))",
		      $cf->{object}->{acc_root}->{group}->{blocked}->{gidnumber});
  } elsif ($proj ne '') {
    # typed in the HR search bar: a search, kept as typed (S9)
    $filter = sprintf("(cn=%s)", $proj);
  } else {
    $filter = sprintf("(cn=%s)", escape_filter_value($self->session('proj') // ''));
  }

  # search; "no such object" is an empty answer, not an error
  my $find = sub ($arg) {
    my $m = $ldap->search($arg);
    $self->h_log( $self->{app}->h_ldap_err($m, $arg) ) if $m->code && $m->code != LDAP_NO_SUCH_OBJECT;
    return $m;
  };
  # DNs compared case-insensitively, without spaces after commas
  my $norm = sub ($dn) { lc($dn // '') =~ s/,\s+/,/gr };
  # parent DN: everything after the first unescaped comma
  my $parent = sub ($dn) { $dn =~ /^(?:[^,\\]|\\.)+,(.+)\z/s ? $1 : undef };

  ### PROJECTS: names, then each project's whole subtree in one search
  my @project_names = map { $_->get_value('cn') }
    $find->({ base => $pbase, filter => $filter, scope => 'one',
	      attrs => [qw(cn createTimestamp creatorsName modifiersName modifyTimestamp)] })->entries;
  my $bulk = @project_names > 1;
  my %name_of = map { ($norm->(sprintf "cn=%s,%s", escape_dn_value($_), $pbase) => $_) } @project_names;

  my $entries;
  $entries->{$_} = { group => {}, team => {} } foreach @project_names;
  my %teams_of;			# project => [ team entries ]
  if (@project_names) {
    my $sub = $find->({ base => $bulk ? $pbase : sprintf("cn=%s,%s", escape_dn_value($project_names[0]), $pbase), scope => 'sub' })->as_struct;
    foreach my $dn (keys %$sub) {
      # walk up to the entry right under ldap.object.project.base; legacy
      # ou=group,ou=Project and anything else not a project is skipped
      my ($top, $up) = ($dn, $parent->($dn));
      ($top, $up) = ($up, $parent->($up)) while defined $up && $norm->($up) ne $norm->($pbase);
      next unless defined $up;
      my $pn = $name_of{$norm->($top)} // next;
      $entries->{$pn}->{$dn} = $sub->{$dn};
      # a team: a direct child of ou=teams,cn=PROJ; its RDN cn is the role
      $entries->{$pn}->{group}->{$dn} = $sub->{$dn}
	if $norm->($parent->($dn)) eq $norm->("ou=teams,$top");
    }
  }

  ### TEAM: root accounts of the team members, in batches of 50 uids
  my %members;
  foreach my $g (map { values %{$_->{group}} } values %$entries) {
    $members{$_} = 1 foreach @{$g->{memberuid} // []};
  }
  my %acc_of;			# uid => { dn => attrs }
  my @uids = sort keys %members;
  while ( my @chunk = splice @uids, 0, 50 ) {
    my $acc = $find->({ base => $cf->{object}->{acc_root}->{base}, scope => 'one',
			filter => '(|' . join('', map { sprintf '(uid=%s)', escape_filter_value($_) } @chunk) . ')',
			attrs => [qw(uid cn gecos givenName sn telephoneNumber mobile mail jpegPhoto)] })->as_struct;
    $acc_of{ $acc->{$_}->{uid}->[0] // '' }->{$_} = $acc->{$_} foreach keys %$acc;
  }
  foreach my $pn (@project_names) {
    foreach my $g (values %{$entries->{$pn}->{group}}) {
      %{$entries->{$pn}->{team}} = ( %{$entries->{$pn}->{team}}, %{$acc_of{$_} // {}} )
	foreach @{$g->{memberuid} // []};
    }
  }

  ### MACHINES (admin and coadmin): grayAssociatedProject values are
  ### PROJ:ENV or PROJ
  if ( @project_names && ( $self->is_role('admin') or $self->is_role('coadmin') ) ) {
    $entries->{$_}->{machines} = {} foreach @project_names;
    my $mf = $bulk ? '(grayAssociatedProject=*)'
      : sprintf('(|(grayAssociatedProject=%s)(grayAssociatedProject=%s:*))',
		(escape_filter_value($project_names[0])) x 2);
    my $m = $find->({ base => $cf->{object}->{machines}->{base}, filter => $mf, attrs => ['*'] })->as_struct;
    my %lc_name = map { (lc($_) => $_) } @project_names;
    foreach my $dn (keys %$m) {
      foreach my $v (@{$m->{$dn}->{grayassociatedproject} // []}) {
	my ($name, $env) = split /:/, $v, 2;
	my $pn = $lc_name{ lc $name } // next;
	$entries->{$pn}->{machines}->{$dn} = $m->{$dn};
	# environments of the machine for this project ('' when no :ENV)
	$entries->{$pn}->{machine_env}->{$dn}->{$env // ''} = 1;
      }
    }
  }

  $self->stash( entries => $entries,
		base_proj => $pbase,
		base_acc => $cf->{object}->{acc_root}->{base} );
  $self->render( template => 'protected/search/projects' );
}

1;
