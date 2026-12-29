# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Search;

use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util qw(b64_encode dumper);

use Net::LDAP::Constant qw( LDAP_NO_SUCH_OBJECT LDAP_SIZELIMIT_EXCEEDED LDAP_TIMELIMIT_EXCEEDED LDAP_ADMIN_LIMIT_EXCEEDED );
use Net::LDAP::Filter;
use Net::LDAP::Util qw( escape_dn_value escape_filter_value );
use Umi::Helpers::SearchResult;
use Umi::Html;

use Encode qw(decode_utf8);

# why the result $search is empty or not complete, for the search page:
# { status, text }, or undef if it is neither
sub _search_problem ($self, $ldap, $search, $search_arg) {
  my $code = $search->code or return undef;
  my ($base, $filter) = @$search_arg{qw( base filter )};
  return $self->_not_a_filter($filter) unless Net::LDAP::Filter->new($filter);
  my %limit = map { $_ => 1 } LDAP_SIZELIMIT_EXCEEDED, LDAP_TIMELIMIT_EXCEEDED, LDAP_ADMIN_LIMIT_EXCEEDED;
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

=head1 search_common

  GET|POST /search/common

Search and show the entries found. I<search_base_case> tells what
I<search_filter> is:

  search_by_*     a value to look for, * allowed
  search_global   an LDAP filter (RFC 4515) with its parentheses,
                  searched from ldap.base.dc
  a DN            the same, searched from this DN; without a
                  search_filter all entries are shown

or, instead of the two:

  ldap_subtree    DN, show it and everything below it
  dn_to_history   DN, show its changes from the access log

I<search_scope> is C<sub> by default. With I<no_layout> only the result
is rendered. A wrong filter is not searched; it, an LDAP error and an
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
      $return,
      $scope,
      $search,
      $search_arg,
      $sizelimit,
      $sort_order,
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

  $p->{params_orig} = $self->req->params->to_hash;
  $sort_order = 'reverse';
  $filter_armor = '';

  if ( defined $p->{search_base_case} &&
       ( $p->{search_base_case} eq 'search_by_name'  ||
	 $p->{search_base_case} eq 'search_by_email' ||
	 $p->{search_base_case} eq 'search_by_jid'   ||
	 $p->{search_base_case} eq 'search_by_telephone' )) {
    $base = $self->{app}->{cfg}->{ldap}->{base}->{acc_root};
  } elsif ( defined $p->{'ldap_subtree'} && $p->{'ldap_subtree'} ne '' ) {
    $base = $p->{'ldap_subtree'};
    $sizelimit = 0;
  } else {
    $base = $p->{search_base_case};
  }

  $filter_meta = exists $p->{search_filter} && $p->{search_filter} eq ''
    ? '*' : $p->{search_filter};

  if ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_global' ) {
    $base = $self->{app}->{cfg}->{ldap}->{base}->{dc};
    $filter = $filter_meta;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_email' ) {
    $filter = sprintf("|(mail=%s)(&(uid=%s)(authorizedService=mail@*))",
		      $filter_meta, $filter_meta );
    $base   = $self->{app}->{cfg}->{ldap}->{base}->{acc_root};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_jid' ) {
    $filter = sprintf("&(authorizedService=xmpp@*)(uid=*%s*)", $filter_meta);
    $base   = $self->{app}->{cfg}->{ldap}->{base}->{acc_root};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_ip' ) {
    my @narr = split(/\./, $filter_meta);
    pop @narr if scalar @narr == 4;
    $filter = sprintf("|(dhcpStatements=fixed-address %s)(umiOvpnCfgIfconfigPush=%s*)(umiOvpnCfgIroute=%s.*)(ipHostNumber=%s*)",
		      $filter_meta, $filter_meta, join('.', @narr), $filter_meta);
    $base   = $self->{app}->{cfg}->{ldap}->{base}->{dc};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_pgp' ) {
    $filter = sprintf("|(pgpCertID=%s)(pgpKeyID=%s)(pgpUserID=%s)",
		      $filter_meta, $filter_meta, $filter_meta);
    $base   = $self->{app}->{cfg}->{ldap}->{base}->{pgp};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_mac' ) {
    my $mac = $self->h_macnorm({ mac => $filter_meta });
    push @{$return->{error}}, 'incorrect MAC address'
      if ! $mac;
    my $mac_norm = $self->h_macnorm({ mac => $filter_meta });
    my $mac_norm_dlm = $self->h_macnorm({ mac => $filter_meta, dlm => ':' });
    $filter = sprintf("|(dhcpHWAddress=ethernet %s)(&(uid=%s)(authorizedService=dot1x*))(&(cn=%s)(authorizedService=dot1x*))(hwMac=%s)",
		      $mac_norm_dlm->{mac},
		      $mac_norm->{mac},
		      $mac_norm->{mac},
		      $mac_norm->{mac} );
    $base   = $self->{app}->{cfg}->{ldap}->{base}->{dc};
    $p->{search_base_case} = $base;
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_name' ) {
    $p->{search_base_case} = $base = $self->{app}->{cfg}->{ldap}->{base}->{acc_root};
    $filter = sprintf("|(givenName=%s)(sn=%s)(uid=%s)(cn=%s)",
		      $filter_meta, $filter_meta, $filter_meta, $filter_meta);
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_by_telephone' ) {
    $p->{search_base_case} = $base = $self->{app}->{cfg}->{ldap}->{base}->{acc_root};
    $filter = sprintf("|(telephoneNumber=%s)(mobile=%s)(homePhone=%s)",
		      $filter_meta, $filter_meta, $filter_meta);
  } elsif ( exists $p->{search_base_case} && $p->{search_base_case} eq 'search_base' &&
	    $p->{search_base_case} eq $self->{app}->{cfg}->{ldap}->{base}->{org} ) {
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
  my $problem = $typed ? $self->_filter_problem($filter) : undef;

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
  return $self->render( template => 'protected/search/common',
			( exists $p->{no_layout} ? ( layout => undef ) : () ),
			search_common_params => $p, search_arg => $search_arg, search_problem => $problem,
			e_info => {}, e_meta => {}, groups => {}, entries => [] )
    if defined $problem;
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  $self->stash( search_problem => $self->_search_problem($ldap, $search, $search_arg) );
  # my @dn_s = map { $_->dn } $search->sorted;
  # $self->h_log(\@dn_s);

  # hash to keep aux data like disabled state of the root object for branch/leaf
  my $e_info;
  my $e_meta = {};
  foreach ($search->entries) {
    $e_info->{$_->dn}->{root_dn} = $self->h_get_root_dn($_->dn) if ! exists $e_info->{$_->dn}->{root_dn};
    $e_info->{$_->dn}->{disabled} = 0;

    $e_meta->{svc}->{ovpn}->{$_->get_value('authorizedService')}->{num}++ if $_->exists('umiUserCertificateSn');

    if ( defined $e_info->{$_->dn}->{root_dn} && $e_info->{$_->dn}->{root_dn} eq $_->dn ) {
      $e_info->{$_->dn}->{disabled} = 1
	if $_->get_value('gidNumber') eq $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber};
    } else {
      my $e_tmp = $ldap->search( { base => $e_info->{$_->dn}->{root_dn}, scope => 'base' } );
      my $e_tmp_entry = $e_tmp->entry;
      $e_info->{$_->dn}->{disabled} = 1
	if defined $e_tmp_entry && $e_tmp_entry->exists('gidNumber') && $e_tmp_entry->get_value('gidNumber') eq $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber};
    }
  }
  # $self->h_log($e_meta->{svc}->{ovpn});

  if ( exists $e_meta->{svc}->{ovpn} ) {
    foreach (keys %{$e_meta->{svc}->{ovpn}} ) {
      if ( ! exists $e_meta->{svc}->{ovpn}->{$_}->{server} ) {

	my $crt_search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{ovpn},
			       filter => sprintf('(authorizedService=%s)', $_) };
	my $crt_search = $ldap->search( $crt_search_arg );
	$self->h_log( $self->{app}->h_ldap_err($crt_search, $crt_search_arg) ) if $crt_search->code;
	if ( $crt_search->count > 0 ) {
	  my $e = $crt_search->entry;
	  # $self->h_log($e);

	  my $crt = $ldap->get_cert( $e->dn );
	  # $self->h_log($crt);
	  $e_meta->{svc}->{ovpn}->{$_}->{server} = $crt->[0]
	    if defined $crt->[0] && ref($crt->[0]) eq 'HASH';
	}
      }
    }
  }
  # $self->h_log($e_meta);

  my @entries = $search->sorted;
  $self->stash( search_common_params => $p,
		search_arg => $search_arg,
		e_info => $e_info,
		e_meta => $e_meta );

  my @search_sorted = $search->sorted;

  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{group},
		  filter => '(cn=*)', scope => 'one', attrs => [qw(cn gidNumber)] };
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  my %groups = map { $_->get_value('gidNumber') => $_->get_value('cn') } $search->entries;

  $self->stash(groups => \%groups);

  if ( exists $p->{no_layout} ) {
    $self->render( template => 'protected/search/common',
		   layout => undef,
		   entries => \@search_sorted );
  } else {
    $self->render( template => 'protected/search/common',
		   entries => \@search_sorted );
  }
}

sub advanced ($self) {
  my $p = $self->h_compact($self->req->params->to_hash);
   $self->h_log($p);

  my $v = $self->validation;
  do {
    # $self->stash(debug => { warn => ["Form is empty"] });
    return $self->render(template => 'protected/search/advanced');
  # } unless $v->has_data;
  # return $self->render( template => 'protected/search/advanced' )
  } unless exists $p->{search_filter}
    || exists $p->{base_dn}
    || exists $p->{reqDn}
    || exists $p->{reqMod}
    || exists $p->{reqOld}
    || exists $p->{reqEntryUUID} ;

  my ( $base, @filter_arr, $filter, $scope, $sort_order );

  if ( defined $p->{search_history} && $p->{search_history} eq '1' ) {
    $base = $self->{app}->{cfg}->{ldap}->{accesslog};

    @filter_arr = map
      { exists $p->{$_} ? "($_=$p->{$_})" : () }
      qw(reqAuthzID reqDn reqEnd reqEntryUUI reqMessage reqMod reqOld reqResult reqStart reqType);

    $filter =
      @filter_arr > 1 ? '(&' . join('', @filter_arr) . ')'
      : @filter_arr == 1
      ?                  $filter_arr[0]
      :                  '(abc stub)';

    $scope = 'sub';
  } else {
    $base   = $p->{base_dn} // $self->{app}->{cfg}->{ldap}->{base}->{dc};
    $filter = $p->{search_filter};
    $scope  = $p->{search_scope};
  }

  my $ldap = $self->ldap;

  my $search_arg = { base => $base, filter => $filter, scope => $scope };
  $search_arg->{attrs} = $self->h_csv_to_arr($p->{show_attr}) if exists $p->{show_attr};
  $self->h_log( $search_arg );

  do {
    # $self->stash(debug => { warn => ["Form is empty"] });
    return $self->render(template => 'protected/search/advanced',
			 debug => { warn => ["Form is empty"] });
  } unless defined $filter && length($filter) > 0;
  ###} unless exists $p->{search_filter} && length($p->{search_filter}) > 0;

  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  $self->stash( search_problem => $self->_search_problem($ldap, $search, $search_arg) );

  # hash to keep aux data like disabled state of the root object for branch/leaf
  my $e_info;
  foreach ($search->entries) {
    $e_info->{$_->dn}->{root_dn} = $self->h_get_root_dn($_->dn) if ! exists $e_info->{$_->dn}->{root_dn};
    $e_info->{$_->dn}->{disabled} = 0;
    if ( defined $e_info->{$_->dn}->{root_dn} && $e_info->{$_->dn}->{root_dn} eq $_->dn ) {
      $e_info->{$_->dn}->{disabled} = 1 if $_->exists('gidNumber')
	&& $_->get_value('gidNumber') eq $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber};
    } else {
      my $e_tmp = $ldap->search( { base => $e_info->{$_->dn}->{root_dn}, scope => 'base' } );
      my $e_tmp_entry = $e_tmp->entry;
      $e_info->{$_->dn}->{disabled} = 1 if defined $e_tmp_entry && $e_tmp_entry->exists('gidNumber')
	&& $e_tmp_entry->get_value('gidNumber') eq $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber};
    }
  }

  $self->stash( search_common_params => $p,
		search_arg => $search_arg,
		e_info => $e_info,
		e_meta => {},
		groups => {} );

  my @entries = $search->sorted;
  if ( exists $p->{no_layout} ) {
    $self->render( template => 'protected/search/advanced',
		   layout => undef,
		   entries => [ $search->sorted ] );
  } else {
    $self->render( template => 'protected/search/advanced',
		   entries => [ $search->sorted ]);
  }

}

=head1 search_projects

  GET|POST /project[/:proj]

The project page: one project, or all of them (I<proj> C<*> or C<all>).
Each project is read from its entry under ldap.base.project and the
subtree below it:

  cn=PROJ,ou=Project            the project
  ou=teams,cn=PROJ,...          teams: posixGroups, RDN cn = role
                                (icon and title: ui.project.team.roles)
  cn=repository,cn=PROJ,...     labeledURI links

plus the team members' root accounts and, for admin and coadmin, the
machines whose grayAssociatedProject is PROJ or PROJ:ENV, listed by
environment (alphabetically, those without one last), then by name; a
machine in two environments of a project is listed under each. The legacy
ldap.base.project_groups is not read.

A fixed number of searches, whatever the number of projects, made with
the logged-in user's credentials; nothing is cached.

=cut

sub search_projects  ($self) {
  my $p = $self->req->params->to_hash;

  my $proj = $p->{proj} // $self->stash->{proj} // '';

  my $ldap = $self->ldap;
  my $cf    = $self->{app}->{cfg}->{ldap};
  my $pbase = $cf->{base}->{project};

  my $filter;
  if ($proj eq 'all') {
    $filter = '(cn=*)';
  } elsif ($proj eq 'disabled') {
    $filter = sprintf("(&(uid=*)(gidNumber=%s))",
		      $cf->{defaults}->{group}->{blocked}->{gidnumber});
  } elsif ($proj eq 'active') {
    $filter = sprintf("(&(uid=*)(!(gidNumber=%s)))",
		      $cf->{defaults}->{group}->{blocked}->{gidnumber});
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
      # walk up to the entry right under ldap.base.project; legacy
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
    my $acc = $find->({ base => $cf->{base}->{acc_root}, scope => 'one',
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
    my $m = $find->({ base => $cf->{base}->{machines}, filter => $mf, attrs => ['*'] })->as_struct;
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
		base_acc => $cf->{base}->{acc_root} );
  $self->render( template => 'protected/search/projects' );
}

1;
