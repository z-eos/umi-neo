# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Group;

use Mojo::Base 'Mojolicious::Controller', -signatures;

use Umi::Html;
use Mojolicious::Validator;

use Net::LDAP::Constant qw(
			    LDAP_SUCCESS
			    LDAP_PROTOCOL_ERROR
			    LDAP_NO_SUCH_OBJECT
			    LDAP_INVALID_DN_SYNTAX
			    LDAP_INSUFFICIENT_ACCESS
			    LDAP_CONTROL_SORTRESULT
			 );
use Net::LDAP::Util qw( escape_dn_value );

sub new_grp ($self) {
  my (%debug, $p);
  $p = $self->req->params->to_hash;
  $self->h_log($p);

  my $ldap = $self->ldap;

  my ($emploees, $err);
  ($emploees, $err) = $ldap->all_users;
  return $self->h_render_err(@$err) if defined $err;
  # $self->h_log($emploees);

  $self->stash( debug => \%debug,
		emploees => $emploees );

  my $v = $self->validation;
  return $self->render(template => 'protected/group/new_grp') unless $v->has_data;

  # UNIX group name in POSIX portable characters, not like a number
  my $re_cn = qr/^[A-Za-z_][A-Za-z0-9._-]{0,31}\z/;
  $v->required('cn')->like($re_cn);
  $v->error( cn => ['Up to 32 characters: A-Z a-z 0-9 . - _, the first one a letter or _'] ) if $v->error('cn');
  return $self->render(template => 'protected/group/new_grp') if $v->has_error;

  my $attrs = {
	       objectClass => $self->{app}->{cfg}->{ldap}->{object}->{group}->{objectClass},
	       cn => $p->{cn},
	       memberUid => $p->{memberUid}
	      };
  my $gn = $ldap->next_gid;
  if ( defined $gn->[1] ) {
    push @{$debug{error}}, $gn->[1];
    return $self->render(template => 'protected/group/new_grp');
  }
  $attrs->{gidNumber} = $gn->[0];
  $self->h_log($attrs);

  my $msg = $ldap->add(sprintf("cn=%s,%s", escape_dn_value($p->{cn}), $self->{app}->{cfg}->{ldap}->{object}->{group}->{base}),
		       $attrs);
  push @{$debug{$msg->{status}}}, $msg->{message};


  $self->render(template => 'protected/group/new_grp');
}

sub new_netgrp ($self) {
  my (%debug, $p);
  # my $pp = $self->req->params->to_hash;
  # $self->h_log($pp);
  $p = $self->h_nested_params;
  # $self->h_log($p);
  foreach (keys %$p) {
    delete $p->{$_} if $p->{$_} eq '';
  }
  # $self->h_log($p);

  my $ldap = $self->ldap;

  my ($i, $l, $r, $memberUid, $hosts, $err, $msg, $entry, $search_arg, @tuples, @t, $attrs);
  ($memberUid, $err) = $ldap->all_users({with => 'root_and_ssh'});
  return $self->h_render_err(@$err) if defined $err;
  my %memberUid_hash = map { $_->[1] => $_->[0] } @$memberUid;
  ($hosts, $err) = $ldap->all_hosts;
  return $self->h_render_err(@$err) if defined $err;
  my %hosts_hash = map { $_ => 1 } @$hosts;

  $self->stash( debug => \%debug,
		memberUid => [[]],
		hosts => [[]],
		memberUid_orig => $memberUid,
		hosts_orig => $hosts );

  if ( ! exists $p->{dn_to_modify_netgr} ) {
    ####################################################
    # NEW object creation                              #
    ####################################################

    my $v = $self->validation;
    return $self->render(template => 'protected/group/new_netgrp') unless $v->has_data;

    my $re_cn = qr/^[[:alnum:]_-]+$/;
    $v->required('cn')->like($re_cn);
    # $self->h_log($v->input);
    $v->error( cn => ['ASCII alnum characters only'] ) if $v->error('cn');
    foreach ( 'memberUid[0]', 'hosts[0]' ) {
      $v->required($_, 'not_empty');
      $v->error( $_ => ['can not be empty'] ) if $v->error($_);
    }

    if ( $v->has_error ) {
      # nothing is written, the groups chosen are shown again; numbers of
      # deleted groups are absent from the request
      my ($m, $h) = map { $p->{$_} // [] } qw( memberUid hosts );
      my @groups = grep { $m->[$_] || $h->[$_] } 0 .. ( $#$m > $#$h ? $#$m : $#$h );
      $self->stash( memberUid => [ map { $m->[$_] // [] } @groups ],
		    hosts => [ map { $h->[$_] // [] } @groups ] ) if @groups;
      return $self->render(template => 'protected/group/new_netgrp');
    }

    $i = 0;
    foreach my $n (@{$p->{memberUid}}) {
      @t = map {
	my ($hostname, $domain) = split /\./, $_, 2;
	map {
	  sprintf("(%s,%s,%s)", $hostname, $_, $domain)
	} @{$p->{memberUid}->[$i]} }
	@{$p->{hosts}->[$i]};
      @tuples = (@tuples, @t);
      $i++;
    }

    $attrs = {
	      objectClass => $self->{app}->{cfg}->{ldap}->{object}->{netgroup}->{objectClass},
	      cn => $p->{cn},
	      nisNetgroupTriple => \@tuples
	     };

    $msg = $ldap->add(sprintf("cn=%s,ou=access,%s", escape_dn_value($p->{cn}), $self->{app}->{cfg}->{ldap}->{object}->{netgroup}->{base}),
		      $attrs);
    push @{$debug{$msg->{status}}}, $msg->{message};

    # the entry is there now: on error show it with the result, and
    # keep the hosts loaded before
    my ($hosts_now, $e) = $ldap->all_hosts;
    defined $e ? push @{$debug{error}}, @$e : ( $hosts = $hosts_now );

    # $self->h_log($p);
    $self->stash( attrs => $attrs,
		  memberUid => $p->{memberUid},
		  hosts => $p->{hosts},
		  hosts_orig => $hosts );

  } else {
    ####################################################
    # object MODIFICATION (Cartesian product grouping) #
    ####################################################

    my $ngt = $self->ngt($p, \%debug);
    return unless defined $ngt;	# no such entry, rendered
    # $self->h_log($ngt);

    # on form submit
    # $self->h_log($p);
    if ( keys %$p > 1 ) { # no data ==> no changes
      my $diff = $self->h_array_diff($ngt->{nisNetgroupTriple}, $ngt->{tuples});
      # $self->h_log($diff);
      my ($add, $delete, $changes);
      if ( @{$diff->{added}} ) {
	push @$add, nisNetgroupTriple => $diff->{added};
	push @$changes, add => $add;
      }
      if ( @{$diff->{removed}} ) {
	push @$delete, nisNetgroupTriple => $diff->{removed};
	push @$changes, delete => $delete;
      }

      if ($changes) {
	# $self->h_log($changes);
	$msg = $ldap->modify($p->{dn_to_modify_netgr}, $changes);
	$self->stash(debug => {$msg->{status} => [ $msg->{message} ]});
	undef $ngt;
	$ngt = $self->ngt( {dn_to_modify_netgr => $p->{dn_to_modify_netgr}}, \%debug);
	return unless defined $ngt;	# no such entry, rendered
	# $self->h_log($ngt);
      }

      $self->stash( hosts_orig => $hosts );

    }

    $self->stash( dn_to_modify_netgr => $p->{dn_to_modify_netgr},
		  cn => $ngt->{cn},
		  tuples_grouped => $ngt->{tuples_grouped},
		  memberUid => $ngt->{tuples_users},
		  hosts => $ngt->{tuples_hosts} );
  }

  $self->render(template => 'protected/group/new_netgrp');

}

sub ngt {
  my ( $self, $p, $debug ) = @_;
  my ($ret, $hosts);

  my $ldap = $self->ldap;

  my ($memberUid, $err) = $ldap->all_users({with => 'root_and_ssh'});
  push @{$debug->{error}}, @$err if defined $err;
  undef $err;
  my %memberUid_hash = map { $_->[1] => $_->[0] } @$memberUid;
  ($hosts, $err) = $ldap->all_hosts;
  push @{$debug->{error}}, @$err if defined $err;
  undef $err;
  my %hosts_hash = map { $_ => 1 } @$hosts;

  my $search_arg = { base => $p->{dn_to_modify_netgr}, scope => 'base' };
  my $msg = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($msg, $search_arg) ) if $msg->code;
  if ( ! $msg->count ) {
    $self->h_render_no_entry($msg, $p->{dn_to_modify_netgr});
    return undef;
  }
  my $entry = $msg->entry;
  $ret->{cn} = $entry->get_value('cn');

  #- STEP1: Build a mapping of `hostname.domain` to `user`s
  $ret->{nisNetgroupTriple} = $entry->get_value('nisNetgroupTriple', asref => 1);
  for my $triple ( @{$ret->{nisNetgroupTriple}} ) {
    ($ret->{hostname}, $ret->{user}, $ret->{domain}) = split /,/, substr($triple,1,-1);
    my $host_domain = "$ret->{hostname}.$ret->{domain}";
    push @{ $ret->{host_to_users}->{$host_domain} }, { user => $ret->{user}, host => $ret->{hostname}, domain => $ret->{domain} };
  }

  #- STEP2: Identify unique sets of users (Cartesian product groups)
  my %grouped;
  for my $host_domain (keys %{$ret->{host_to_users}}) {
    my @users = sort map { $_->{user} } @{ $ret->{host_to_users}->{$host_domain} };
    my $key   = join ',', @users; # Unique signature for this user set
    push @{ $grouped{$key} }, @{ $ret->{host_to_users}->{$host_domain} };
  }

  #- STEP3: Convert to a flat format to be compared with data from LDAP object
  @{$ret->{tuples_grouped}} = map {
    map { "($_->{host},$_->{user},$_->{domain})" } @$_
  } values %grouped;
  # $self->h_log(\@tuples_grouped);

  if ( exists $p->{memberUid} ) {
    $ret->{tuples} = [];
    my $i = 0;
    foreach my $n (@{$p->{memberUid}}) {
      my @t = map {
	my ($hostname, $domain) = split /\./, $_, 2;
	map {
	  sprintf("(%s,%s,%s)", $hostname, $_, $domain)
	} @{$p->{memberUid}->[$i]} }
	@{$p->{hosts}->[$i]};
      @{$ret->{tuples}} = (@{$ret->{tuples}}, @t);
      $i++;
    }
  }

  my @keys = sort keys %grouped;
  @{$ret->{tuples_users}} = map {
    my @all = map { $_->{user} } @{ $grouped{$_} };
    my %seen;
    [ grep { !$seen{$_}++ } @all ];
  } @keys;

  @{$ret->{tuples_hosts}} = map {
    my @all = map { "$_->{host}.$_->{domain}" } @{ $grouped{$_} };
    my %seen;
    [ grep { !$seen{$_}++ } @all ];
  } @keys;

  # $self->h_log(\@tuples_users);
  # $self->h_log(\@tuples_hosts);

  ### ---[ start existence check for users/hosts ]--------------------

  # Build uniqueness hashes for users and hosts
  my (%object_unique_tuples_users, %object_unique_tuples_hosts);
  for my $group (values %grouped) {
    $object_unique_tuples_users{ $_->{user} } = 1 for @$group;
    $object_unique_tuples_hosts{ "$_->{host}.$_->{domain}" } = 1 for @$group;
  }

  # Extract sorted unique keys
  my @all_object_unique_tuples_users = sort keys %object_unique_tuples_users;
  my @all_object_unique_tuples_hosts = sort keys %object_unique_tuples_hosts;

  # Push warnings for users not in %memberUid_hash
  my @memberUid_warnings = map {
    Umi::Html->fmt("no active user <mark>%s</mark> was found, corresponding tuple will be removed on submit", $_)
  } grep { ! exists $memberUid_hash{$_} } @all_object_unique_tuples_users;
  push @{$debug->{warn}}, @memberUid_warnings if @memberUid_warnings;

  # Push warnings for hosts not in %hosts_hash
  my @hosts_warnings = map {
    Umi::Html->fmt("no host <mark>%s</mark> was found, corresponding tuple will be removed on submit", $_)
  } grep { ! exists $hosts_hash{$_} } @all_object_unique_tuples_hosts;
  push @{$debug->{warn}}, @hosts_warnings if @hosts_warnings;

  ### ---[ stop  existence check for users/hosts ]--------------------

  return $ret;
}

1;
