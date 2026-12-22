# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Protected;

use Mojo::Base 'Mojolicious::Controller', -signatures;

use Umi::Html;
use Mojo::Util qw(b64_encode dumper trim);
use Mojo::JSON qw(decode_json encode_json to_json);

use Mojolicious::Validator;

use IO::Compress::Gzip qw(gzip $GzipError);
use POSIX qw(strftime);
use Time::Piece;
use Encode qw(decode_utf8);
use Net::LDAP::Constant qw(
			    LDAP_ALREADY_EXISTS
			    LDAP_SUCCESS
			    LDAP_PROTOCOL_ERROR
			    LDAP_NO_SUCH_OBJECT
			    LDAP_INVALID_DN_SYNTAX
			    LDAP_INSUFFICIENT_ACCESS
			    LDAP_CONTROL_SORTRESULT
			 );
use Net::LDAP::Util qw(generalizedTime_to_time escape_filter_value);

use Storable qw(nfreeze);
use Umi::Ldap;

sub homepage ($self) {
  if ($self->session('debug')) {
    $self->stash( debug => $self->session('debug') );
    delete $self->session->{debug};
  }

  my %debug;
  push @{$debug{ok}},
    'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.',
    'Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat.';
  push @{$debug{error}},
    'call from <b><em>Umi::Ldap::modify</em></b>: <dl class="row mt-3 w-100">
  <dt class="col-2 text-end">DN</dt>
  <dd class="col-10 font-monospace">uid=testoid,ou=People,dc=nxc,dc=no</dd>
  <dt class="col-2 text-end">admin note</dt>
  <dd class="col-10 font-monospace"></dd>
  <dt class="col-2 text-end">supplementary data</dt>
  <dd class="col-10 font-monospace"></dd>
  <dt class="col-2 text-end">code</dt>
  <dd class="col-10 font-monospace">21</dd>
  <dt class="col-2 text-end">error name</dt>
  <dd class="col-10 font-monospace">LDAP_INVALID_SYNTAX</dd>
  <dt class="col-2 text-end">error text</dt>
  <dd class="col-10 font-monospace"><em><small><pre><samp>Some part of the request contained an invalid syntax. It could be a search
with an invalid filter or a request to modify the schema and the given
schema has a bad syntax.
</samp></pre></small></em></dd>
  <dt class="col-2 text-end">error description</dt>
  <dd class="col-10 font-monospace">Invalid syntax</dd>
  <dt class="col-2 text-end">server_error</dt>
  <dd class="col-10 font-monospace">objectClass: value #6 invalid per syntax</dd>
</dl>',
  '[
    [0] "replace",
    [1] [
	    [0] "l",
	    [1] "деревня Гадюкино",
	    [2] "title",
	    [3] "big ass to kick ну или просто дурачок",
	    [4] "objectClass",
	    [5] [
		    [0] "grayAccount",
		    [1] "inetOrgPerson",
		    [2] "organizationalPerson",
		    [3] "person",
		    [4] "posixAccount",
		    [5] "shadowAccount",
		    [6] "topxfsfdgfg",
		    [7] "umiUser"
		],
	    [6] "givenName",
	    [7] "Тестойид 11111111111111111111"
	]
]';
  push @{$debug{warn}},
    'Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur.',
    'Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.';

  # $self->stash(debug => \%debug);

  $self->render( template => 'protected/home' );
}

sub other ($self) { $self->render(template => 'protected/other'); }

sub manage_chi ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  my $command = $p->{command} // 'remove';

   if ( $command eq 'remove' ) {
     $self->chi('fs')->clear;
   }

  return $self->render(template => 'protected/home');
}

sub delete ($self) {
  my %debug;
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $auth = $self->h_is_authorized($p->{delete_dn}, $ldap);

  return $self->render(template => 'not_allowed', status => 403,
		       debug => { warn => ['attempt to delete dn: ' . $p->{delete_dn}]})
    unless $auth;

  # for dot1x-eap-*** services, first we need modify relevant RADIUS group/profile
  my ($msg, $search_arg, $entry, @group);
  if ( $p->{delete_dn} =~ /.*,authorizedService=dot1x-eap-.*/ ) {
    $search_arg = { base => $p->{delete_dn}, scope => 'base' };
    $msg = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($msg, $search_arg) ) if $msg->code;
    $entry = $msg->entry;
    push @group, @{$entry->get_value('radiusGroupName', asref => 1)} if $entry->exists('radiusGroupName');
    push @group, @{$entry->get_value('radiusProfileDn', asref => 1)} if $entry->exists('radiusProfileDn');
    if ( @group ) {
      foreach (@group) {
	my $mesg = $ldap->modify( $_, [ delete => [ member => $p->{delete_dn}, ], ], );
	if ( $mesg->{status} eq 'error' ) {
	  push @{$debug{error}},
	    Umi::Html->fmt('Error deleting <mark>%s</mark> from group:%s</br>%s',
		    $p->{delete_dn}, $_, $mesg->{message}->{html});
	} else {
	  push @{$debug{ok}},
	    Umi::Html->fmt('<mark>%s</mark> successfully deleted from %s',
		    $p->{delete_dn}, $mesg->{message}->{html});
	}
      }
    }
  }


  $msg = $ldap->delete($p->{delete_dn},
			  exists $p->{delete_recursive} && $p->{delete_recursive} eq 'on' ? 1 : 0);
  push @{$debug{$msg->{status}}}, $msg->{message};
  $self->stash(debug => \%debug);
  $self->h_log(\%debug);

  ### alas, this redirect by nature performs a GET request
  return $self
    ->redirect_to($self->url_for('search_common')
		  ->query( search_base_case => $p->{search_base_case},
			   search_filter => $p->{search_filter},
			   ldap_subtree => $p->{ldap_subtree} )
		 );

}

=head1 moddn

Rename the entry given by "DN" on the server.

=cut

sub moddn ($self) {
  my $par = $self->req->params->to_hash;
  # $self->h_log($par);

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my $msg = $ldap->moddn($par);
  $self->session( debug => $msg );

  ### alas, this redirect by nature performs a GET request
  return $self
    ->redirect_to($self->url_for('search_common')
		  ->query( search_base_case => $par->{search_base_case},
			   search_filter => $par->{search_filter},
			   ldap_subtree => $par->{ldap_subtree} )
		 );
}

=head1 fire

steps to do on employee firing

=cut

sub fire ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  return $self->render(template => 'protected/home') unless $p->{fire_dn};

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $search_arg = { base => $p->{fire_dn},
		     scope => 'sub',
		     attrs => [] };
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;

  my ($ldif, $root_e);
  foreach ($search->entries) {
    $root_e = $_ if $_->dn eq $p->{fire_dn};
    $ldif .= $_->ldif( %{$self->{app}->{cfg}->{ldap}->{defaults}->{ldif}} );
  }

  $ldif = sprintf("%s### description: %s\n\n%s",
		  $self->h_ldif_header,
		  length($p->{description}) ? $p->{description} : '',
		  $ldif);

  # $self->h_log($ldif);

  my $ldif_gz;
  # Compress the data
  gzip \$ldif => \$ldif_gz
    or die "ERROR: gzip failed: $GzipError\n";

  my $ldif_gz_b64 = b64_encode $ldif_gz;

  # $self->h_log($ldif_gz_b64);

  my $aaa = $root_e->get_value('objectClass',asref => 1);
  $self->h_log($aaa);
  my $is_objectClass = grep { $_ eq 'umiUser' } @$aaa;
  $self->h_log($is_objectClass);
  my ($changes, $add, $replace);
  if ( $root_e->exists('umiUserBackup') ) {
      push @$replace, umiUserBackup => $ldif_gz_b64;
      push @$changes, replace => $replace;
  } elsif ( $is_objectClass ) {
      push @$add, umiUserBackup => $ldif_gz_b64;
      push @$changes, add => $add;
  } else {
      push @$add, objectClass => 'umiUser', umiUserBackup => $ldif_gz_b64;
      push @$changes, add => $add;
  }

  push @$replace, gidNumber => $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber};
  push @$replace, userPassword => '!' . $root_e->get_value('userPassword') if $root_e->exists('userPassword');

  push @$changes, replace => $replace;

  # !!! TODO TO FINISH ERROR HANDLING !!!
  # $self->h_log($changes);
  my $msg = $ldap->modify($p->{fire_dn}, $changes);
  $self->h_log($msg);
  if ( $msg->{status} eq 'ok' ) {
    $self->session(debug => {$msg->{status} => [ $msg->{message} ]});

    $msg = $ldap->delete($p->{fire_dn}, 1, 'children');
    push @{$self->session->{debug}->{$msg->{status}}}, $msg->{message};

    #################################################################
    # alas, no POST, this redirect by nature performs a GET request #
    #################################################################
    return $self
      ->redirect_to($self->url_for('search_common')
		    ->query( search_base_case => $p->{search_base_case},
			     search_filter => $p->{search_filter},
			     ldap_subtree => $p->{ldap_subtree} )
		   );
  }

}

=head2 block

block all user accounts (via password change and ssh-key modification)
to make it impossible to use any of them

unblock is possible only via password change, ssh-key modification and
removal from the special group for blocked users

=cut


sub block ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  return $self->render(template => 'protected/home') unless $p->{block_dn};

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $search_arg = { base => $p->{block_dn}, scope => 'sub', attrs => [] };
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;

  my (%debug, $msg);
  foreach my $e ( $search->entries ) {
    next if $e->dn =~ /^authorizedService=/;

    if ( $e->dn eq $p->{block_dn} ) {
      $msg = $ldap->modify( $e->dn,
			    [
			     replace => [ gidNumber => $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber},
					  userPassword => '!' . $e->get_value('userPassword') ]
			    ] );
      push @{$debug{$msg->{status}}}, $msg->{message};
    } else {

      if ( $e->exists('userPassword') && substr($e->get_value('userPassword'), 0, 1) ne '!') {
	$msg = $ldap->modify( $e->dn, [ replace =>
					[ userPassword =>	sprintf("!%s", $e->get_value('userPassword')), ],
				      ], );

	push @{$debug{$msg->{status}}}, $msg->{message};
      }

      if ( $e->exists('sshPublicKey') ) {
	my @keys = map
	  {
	    substr($_, 0, 4) eq 'ssh-' ? sprintf('from="0.0.0.0" %s', $_) : $_
	  }
	  @{$e->get_value('sshPublicKey', asref => 1)};

	$msg = $ldap->modify( $e->dn, [ replace => [ sshPublicKey => \@keys, ],], );
	push @{$debug{$msg->{status}}}, $msg->{message};
      }

      if ( $e->exists('grayPublicKey') ) {
	my @keys = map
	  {
	    substr($_, 0, 4) eq 'ssh-' ? sprintf('from="0.0.0.0" %s', $_) : $_
	  }
	  @{$e->get_value('grayPublicKey', asref => 1)};

	$msg = $ldap->modify( $e->dn, [ replace => [ grayPublicKey => \@keys, ],], );
	push @{$debug{$msg->{status}}}, $msg->{message};
      }

      if ( $e->exists('umiOvpnAddStatus') ) {
	$msg = $ldap->modify( $e->dn, [ replace => [ umiOvpnAddStatus => 'disabled', ], ], );
	push @{$debug{$msg->{status}}}, $msg->{message};
      }
    }
  }

  ### alas, this redirect by nature performs a GET request and the only way
  ### to pass debug is chi (not stash, not flash)
  #$self->chi('fs')->set( debug => \%debug );
  $self->flash( debug => \%debug );
  return $self
    ->redirect_to($self->url_for('search_common')
		  ->query( search_base_case => $p->{search_base_case},
			   search_filter => $p->{search_filter},
			   ldap_subtree => $p->{ldap_subtree} )
		 );


#   # is this user in block group?
#   my $blockgr_dn =
#     sprintf('cn=%s,%s',
#	    $self->cfg->{stub}->{group_blocked},
#	    $self->cfg->{base}->{group});

#   $msg = $self->search ( { base   => $self->cfg->{base}->{group},
#			   filter => sprintf('(&(cn=%s)(memberUid=%s))',
#					     $self->cfg->{stub}->{group_blocked},
#					     substr( (split /,/, $args->{dn})[0], 4 )),
#			   sizelimit => 0, } );
#   if ( $msg->is_error() ) {
#     $return->{error} .= $self->err( $msg )->{html};
#   } elsif ( $msg->count == 0) {
#     $msg_chg = $self->search ( { base => $blockgr_dn, } );
#     if ( $msg_chg->is_error() ) {
#       $return->{error} .= $self->err( $msg_chg )->{html};
#     } else {
#       $ent_chg = $self->modify( $blockgr_dn,
#				[ add =>
#				  [ memberUid => substr( (split /,/, $args->{dn})[0], 4 ), ], ], );
#       if ( ref($ent_chg) eq 'HASH' ) {
#	$return->{error} .= $ent_chg->{html};
#       } else {
#	$return->{success} .= $args->{dn} . " successfully blocked.\n";
#       }
#     }
#   }

#   log_debug { np( $return ) };

#   return $return;
}

=head1 ldif_import

import LDIF record or file

=cut

sub ldif_import ($self) {
  my $p = $self->req->params->to_hash;
  # $self->h_log($p);
  my $uploads = $self->req->uploads;
  # $self->h_log($uploads);
  $p->{file} = $uploads->[0]->slurp if @$uploads;

  my $v = $self->validation;
  return $self->render(template => 'protected/tool/ldif-import') unless $v->has_data;

  my ( $ldif, $err );
  $ldif->{ldif} = $p->{ldif} if defined $p->{ldif} && $p->{ldif} ne '';
  $ldif->{file} = $p->{file} if defined $p->{file};
  # $self->h_log($ldif);

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $res = $ldap->ldif_read(defined $p->{file} && $p->{file} ne '' ? $p->{file} : $p->{ldif} );

  $self->stash(debug => $res->{debug});

  # $self->h_log($key);
  return $self->render(template => 'protected/tool/ldif-import',
		       # layout => undef
		      );
}

=head1 ldif_clone

generate LDIF for the object chosen and insert it into an import form
template

=cut

sub ldif_clone ($self) {
  my $p = $self->req->params->to_hash;

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my ($ldif, $search, $search_arg, $res);
  if ( ! exists $p->{ldif} ) {
    $search_arg = { base => $p->{dn_to_clone}, scope => 'base', attrs => [] };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    $ldif .= $_->ldif( %{$self->{app}->{cfg}->{ldap}->{defaults}->{ldif}} ) foreach ($search->entries);
  } else {
    $res = $ldap->ldif_read( $p->{ldif} );
    $self->stash(debug => $res->{debug});
  }

  # $self->h_log($ldif);
  $self->stash(dn_to_clone => $p->{dn_to_clone},
	       ldif => exists $p->{ldif}
	       ? $p->{ldif}
	       : sprintf("%s##\n# dn: %s\n%s\n#\n%s",
			 $self->h_ldif_header,
			 $p->{dn_to_clone},
			 join("\n",
			      map {
				'# ' . $_ . ': ' . $self->h_np($search_arg->{$_}, 0) if defined $search_arg->{$_}
			      }
			      sort keys %$search_arg),
			 $ldif),
	       );
  return $self->render( template => 'protected/tool/ldif-clone', );
}

=head1 ldif_export

export LDIF record for the object chosen

=cut

sub ldif_export ($self) {
  my $v = $self->validation;
  return $self->render(template => 'protected/tool/ldif-export') unless $v->has_data;

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $p = $self->req->params->to_hash;
  # $self->h_log($p);
  $p->{dn} =~ s/ //g;
  my $search_arg = { base => $p->{dn}, scope => $p->{scope} };
  $search_arg->{attrs} = [] if !exists $p->{sysinfo};
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;

  my $ldif;
  $ldif .= $_->ldif( %{$self->{app}->{cfg}->{ldap}->{defaults}->{ldif}} ) foreach ($search->entries);

  # $self->h_log($ldif);
  $self->stash( ldif_export_params => $p,
		ldif => sprintf("%s##\n# dn: %s\n%s\n#\n%s",
				$self->h_ldif_header,
				$p->{dn},
				join("\n",
				     map {
				       '# ' . $_ . ': ' . $self->h_np($search_arg->{$_}, 0) if defined $search_arg->{$_}
				     }
				     sort keys %$search_arg),
				$ldif)
 );
  return $self->render(template => 'protected/tool/ldif-export'); #, layout => undef);
}

=head1 ldif_export_searchresult

export searchresult as LDIF

=cut

sub ldif_export_searchresult ($self) {
  my $p = $self->req->params->to_hash;
   $self->h_log($p);

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my $search_arg = { base => $p->{base_dn}, scope => $p->{search_scope} };
  $search_arg->{attrs} = $self->h_csv_to_arr($p->{show_attr}) if exists $p->{show_attr};

  $search_arg->{filter} = $p->{search_filter} if exists $p->{search_filter};

   $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;

  my $ldif;
  $ldif .= $_->ldif( %{$self->{app}->{cfg}->{ldap}->{defaults}->{ldif}} ) foreach ($search->entries);

  # $self->h_log($ldif);

  my $_val;
  return $self->render(text => sprintf("%s##\n%s\n#\n%s",
				       $self->h_ldif_header,
				       join("\n",
					    map {
					      if (defined $search_arg->{$_} && ref($search_arg->{$_}) eq 'ARRAY') {
						$_val = join(', ', @{$search_arg->{$_}});
					      } else {
						$_val = $search_arg->{$_};
					      }
					      '# ' . $_ . ': ' . $self->h_np($_val, 0) if defined $_val
					    }
					    sort keys %$search_arg),
				       $ldif),
		       format => 'txt');
}

=head1 undo_al

undo changes in the accesslog object chosen

=cut

sub undo_al ($self) {
  my $p = $self->req->params->to_hash;

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  $self->h_log($ldap->undo_al($p->{dn_to_undo}));

  $self->req->params->merge( ldif => $ldap->undo_al($p->{dn_to_undo})->{ldif} );
  $self->stash(dn_to_undo => $p->{dn_to_undo});
  return $self->render( template => 'protected/tool/ldif-import', );
}

sub sysinfo ($self) {
  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my $schema = $ldap->schema;
  my %oc = map { $_->{name} => $_ } $schema->all_objectclasses;
  my %aa = map { $_->{name} => $_ } $schema->all_attributes;
  my %as = map { $_->{name} => $_ } $schema->all_syntaxes;
  my %s;
  $s{all_objectclasses} = \%oc;
  $s{all_attributes} = \%aa;
  $s{all_syntaxes} = \%as;

  my $chi;
  @{$chi->{keys}} = $self->chi('fs')->get_keys;
  @{$chi->{namespaces}} = $self->chi('fs')->get_namespaces;

  return $self->render( template => 'protected/tool/sysinfo',
			schema => encode_json(\%s),
			chi => $chi,
			); # layout => undef);
}

sub version ($self) {
  my $git_log_cmd = q{git log --pretty=format:'%H%x1f%an%x1f%ad%x1f%s%x1e' --date=short --max-count=20};
  my $debug = {};

  open my $log_fh, '-|', $git_log_cmd ||
    $debug->{ 'error' => [ "Failed to run git log: $!" ] };

  my $git;
  if ( ! exists $debug->{error} ) {
    local $/ = "\x1e";		# record separator

    while (my $record = <$log_fh>) {
      chomp $record;
      my @fields = split /\x1f/, $record;
      next unless @fields == 4;
      push @{$git->{log}}, {
		      hash    => $fields[0],
		      author  => $fields[1],
		      date    => $fields[2],
		      subject => $fields[3],
		     };
    }
    close $log_fh;
    $git->{url} = `git config remote.origin.url`;
  }

  return $self->render( template => 'protected/tool/version',
			git => $git,
			debug => $debug );
}

sub pwdgen ($self) {
  my $cf = $self->{app}->{cfg}->{tool}->{pwdgen}->{xk};
  my $par = $self->req->params->to_hash;
  # $self->h_log($par);

  if ( exists $par->{pwd_chg_dn} ) {
    $par->{pwd_chg_rdn} = $self->h_get_rdn_val($par->{pwd_chg_dn}) if ! exists $par->{pwd_chg_rdn};
    if ( ! exists $par->{pwd_chg_svc} && $par->{pwd_chg_dn} =~ /authorizedService=/ ) {
      my $re = qr/^.*,authorizedService=([^,]+),uid=.*,$self->{app}->{cfg}->{ldap}->{base}->{acc_root}$/i;
      $par->{pwd_chg_svc} = $1 if $par->{pwd_chg_dn} =~ /$re/;
    }
  }

  $self->stash({ pwdgen_params => $par }) if exists $par->{pwd_chg_dn};

  return $self->render( template => 'protected/tool/pwdgen' ) unless exists $par->{pwd_vrf} || exists $par->{pwd_alg};

  my $v = $self->validation;

  if ( ! exists $par->{pwd_vrf} ) {
    if ( $par->{pwd_alg} ne 'alg-userdefined' ) {
      $v->error( xk_num_words => ['can not be empty']) if ! exists $par->{xk_num_words} || ( exists $par->{xk_num_words} && length($par->{xk_num_words}) < 1 );

      $v->error( xk_separator_character_char => ['can not be empty'] )
	if exists $par->{xk_separator_character} && $par->{xk_separator_character} eq 'sep-char'
	&& exists $par->{xk_separator_character_char} && $par->{xk_separator_character_char} eq '';

      $v->error( xk_separator_alphabet => ['can not be empty'])
	if exists $par->{xk_separator_character} && $par->{xk_separator_character} eq 'sep-random'
	&& exists $par->{xk_separator_alphabet} && length($par->{xk_separator_alphabet}) < 1;

      $v->error( xk_padding_digits_before => ['can not be empty']) if exists $par->{xk_padding_digits_before} && length($par->{xk_padding_digits_before}) < 1;
      $v->error( xk_padding_digits_after => ['can not be empty']) if exists $par->{xk_padding_digits_after} && length($par->{xk_padding_digits_after}) < 1;

      $v->error( xk_padding_characters_before => ['can not be empty'])
	if exists $par->{xk_padding_type} && $par->{xk_padding_type} eq 'pad-fixed'
	&& exists $par->{xk_padding_characters_before} && length($par->{xk_padding_characters_before}) < 1;
      $v->error( xk_padding_characters_after => ['can not be empty'])
	if exists $par->{xk_padding_type} && $par->{xk_padding_type} eq 'pad-fixed'
	&& exists $par->{xk_padding_characters_after} && length($par->{xk_padding_characters_after}) < 1;

      $v->error( xk_padding_character_char => ['can not be empty'])
	if exists $par->{xk_padding_character} && $par->{xk_padding_character} eq 'pch-character'
	&& exists $par->{xk_padding_character_char} && length($par->{xk_padding_character_char}) < 1;
      $v->error( xk_padding_alphabet => ['can not be empty'])
	if exists $par->{xk_padding_character} && $par->{xk_padding_character} eq 'pch-random'
	&& exists $par->{xk_padding_alphabet} && length($par->{xk_padding_alphabet}) < 1;

      $v->error( xk_pad_to_length => ['can not be empty'])
	if exists $par->{xk_padding_type} && $par->{xk_padding_type} eq 'pad-adaptive'
	&& exists $par->{xk_pad_to_length} && length($par->{xk_pad_to_length}) < 1;
    } else {
      $v->error( pwd_userdefined => ['can not be empty'])
	if $par->{pwd_alg} eq 'alg-userdefined'
	&& exists $par->{pwd_userdefined} && length($par->{pwd_userdefined}) < 1;
    }
  }

  my $pwdgen;
  if ( ! $v->has_error ) {

    # $self->h_log($par);
    $pwdgen = $self->h_pwdgen($par);
    my $qr = $self->h_qrcode({toqr => $pwdgen->{clear}, mod => 3, html => 1});
    # $self->h_log($pwdgen);
    if ( exists $pwdgen->{error} ) {
      $self->stash({debug => { error => [ $pwdgen->{error} ]}});
    } else {
      my ($ldap, $search, $search_arg, $pwd_from_ldap, $match, $mesg);
      if (exists $par->{pwd_chg_dn}) {
	$ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
	if (exists $par->{pwd_vrf}) {
	  ### password verification against LDAP
	  $search_arg = { base => $par->{pwd_chg_dn}, attrs => ['userPassword'] };
	  $search = $ldap->search( $search_arg );
	  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
	  $pwd_from_ldap = $search->entry->get_value('userPassword');
	  $self->h_log($pwd_from_ldap);
	  $match = $pwd_from_ldap eq $pwdgen->{ssha} ? 1 : 0;
	  $self->stash({debug => { $match ? 'ok' : 'warn' => [ Umi::Html->fmt('provided password <span class="badge text-bg-secondary user-select-all">%s</span> %s',
								       $pwdgen->{clear},
								       $match ? 'match' : 'does not match') ]
				 }});
	} else {
	  ### userPassword attribute modification
	  $mesg = $ldap->modify( $par->{pwd_chg_dn}, [ replace => [ 'userPassword' => $pwdgen->{ssha}, ], ] );
	  $self->h_log($mesg );
	  # $self->h_log( $self->{app}->h_ldap_err($mesg, undef) ) if $mesg->code;
	  $self->stash({debug =>
			{ $mesg->{status} => [ $mesg->{message}->{html},
					       Umi::Html->fmt('new password: <span class="badge text-bg-secondary user-select-all">%s</span>',
						       $pwdgen->{clear}),
					       $qr->{html} ]
			}});
	}
      } else {
	$self->stash({debug =>
		      { ok  => [ Umi::Html->fmt('<span class="badge text-bg-secondary user-select-all">%s</span>',
					 $pwdgen->{clear}),
				 $qr->{html} ]
		      }});
      }
    }
  }
  return $self->render(template => 'protected/tool/pwdgen',
		       pwdgen_params => $par,
		       pwdgen => $pwdgen,
		       ); # layout => undef);
}

sub qrcode ($self) {
  my $v = $self->validation;
  return $self->render(template => 'protected/tool/qrcode') unless $v->has_data;

  my $p = $self->req->params->to_hash;
  $self->stash(qrcode_params => $p);
  return $self->render(template => 'protected/tool/qrcode' => qrcode => $self->h_qrcode($p)); # , layout => undef);
}

sub translit ($self) {
  my $v = $self->validation;
  return $self->render(template => 'protected/tool/translit') unless $v->has_data;

  my $p = $self->req->params->to_hash;
  $self->stash( params => $p );
  return $self->render( template => 'protected/tool/translit',
			debug => { ok => [ Umi::Html->fmt('<div class="user-select-all my-4 text-center fs-3">%s</div>', $self->h_translit($p->{text})) ] } );
}

sub keygen_ssh ($self) {
  my $v = $self->validation;
  return $self->render(template => 'protected/tool/keygen/ssh') unless $v->has_data;

  my $p = $self->req->params->to_hash;
  $self->stash(kg_ssh_params => $p);

  my $k = $self->h_keygen_ssh($p);
  $self->stash(debug => $k->{debug});

  # $self->h_log($k);
  return $self->render(template => 'protected/tool/keygen/ssh',
		       key => {
			       ssh => $k,
			       name => { real => 'name will be here',
					 email => 'email will be here' }
			      },
		       # layout => undef
		      );
}

sub keygen_gpg ($self) {
  my (%debug, $ldap, $search_arg, $search, $msg, $k, $op_dn, $op_attrs);
  my $p = $self->req->params->to_hash;
  $self->h_log($p);
  my $v = $self->validation;
  return $self->render(template => 'protected/tool/keygen/gpg') unless $v->has_data;

  $p->{name} = {
		real => sprintf("%s %s", $self->session->{user_obj}->{givenname}, $self->session->{user_obj}->{sn}),
		email => exists $self->session->{user_obj}->{mail} ? $self->session->{user_obj}->{mail} : 'no email'
	       };

  $k = $self->h_keygen_gpg($p);
  %debug = %{$k->{debug}} if exists $k->{debug};
  #$self->h_log($k);

  if ( $p->{replace_keys} eq 'on') {
    # $self->h_log($self->session('user_obj')->{mail});
    # $self->h_log('!!! FINISH keygen_gpg controller !!!');

    $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
    $search_arg = {
		   base => $self->{app}->{cfg}->{ldap}->{base}->{pgp},
		   filter => sprintf("(|(pgpUserID=*%s*)(pgpUserID=*%s*))", $p->{name}->{real}, $p->{name}->{email})
		  };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    # $self->h_log( $self->h_ldap_err($search) );
    if ( $search->count ) {
      foreach ($search->entries) {
	$msg = $ldap->delete($_->dn, 0);
	$self->h_log( $msg );
	push @{$debug{$msg->{status}}}, $msg->{message};
      }
      # $self->h_log( 'DELETE DN:' . $_->dn ) foreach ($search->entries);
    }

    $op_dn = sprintf("pgpCertID=%s,%s",
		     $k->{send_key}->{pgpCertID},
		     $self->{app}->{cfg}->{ldap}->{base}->{pgp});
    %{$op_attrs} = map { $_ => $k->{send_key}->{$_} } keys %{$k->{send_key}};
    # $self->h_log($op_dn);
    # $self->h_log($op_attrs);
    $msg = $ldap->add( $op_dn, $op_attrs );
    push @{$debug{$msg->{status}}}, $msg->{message};
  }

  $self->stash(debug => \%debug);

  # $self->h_log(\%debug);

  return $self->render(template => 'protected/tool/keygen/gpg',
		       key => $k,
		       # layout => undef
		      );
}


=head1 keyimport_gpg

Import GPG from file or string

=cut

sub keyimport_gpg ($self) {
  my $par = $self->req->params->to_hash;
  # $self->h_log($par);
  my $uploads = $self->req->uploads;
  # $self->h_log($uploads);
  $par->{key_file} = $uploads->[0]->slurp if @$uploads;

  my $v = $self->validation;
  return $self->render(template => 'protected/tool/keyimport/gpg') unless $v->has_data;

  my ( $key, $err );
  $key->{import}->{key_text} = $par->{key_text} if defined $par->{key_text} && $par->{key_text} ne '';
  $key->{import}->{key_file} = $par->{key_file} if defined $par->{key_file};
  # $self->h_log($key);

  $key->{gpg} = $self->h_keygen_gpg({ import => $key->{import}, });
  $self->stash(debug => $key->{gpg}->{debug}) if exists $key->{gpg}->{debug};

  if ( !exists $key->{gpg}->{debug}->{error} ) {
    my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
    my ($add_dn, $add_arg);
    $add_dn = sprintf("pgpCertID=%s,%s",
		      $key->{gpg}->{send_key}->{pgpCertID},
		      $self->{app}->{cfg}->{ldap}->{base}->{pgp});
    @{$add_arg} = map { $_ => $key->{gpg}->{send_key}->{$_} } keys %{$key->{gpg}->{send_key}};
    my $a = $ldap->add( $add_dn, $key->{gpg}->{send_key} );
    $self->h_log( $a->{message} ) if $a->{status} eq 'error';
    $self->stash(debug => {$a->{status} => [ $a->{message} ]});
  }

  # $self->h_log($key);
  return $self->render(template => 'protected/tool/keyimport/gpg',
		       key => $key,
		       # layout => undef
		      );
}

=head1 modify

method to modify whole oject or some definite attribute (if parameter
attr_to_modify exists)

=cut

sub modify ($self) {
  my $p = $self->req->params->to_hash;

  return $self->render(template => 'protected/home') unless exists $p->{dn_to_modify};

  my $uploads = $self->req->uploads;
  my ($crt, %debug, $service);
  # $self->h_log($p);
  # $self->h_log($uploads);
  if ( @$uploads ) {
    if ( exists $p->{authorizedService} ) {
      ($service) = $p->{authorizedService} =~ /([^@]+)/;
    }

    foreach ( @$uploads ) {
      # $self->h_log($_);
      my $n = $_->name;
      $n =~ s/_binary/;binary/;
      $p->{$n} = $_->slurp;

      if ( $n eq 'userCertificate;binary' ) {
	$crt = $self->h_cert_info({ cert => $p->{$n}, ts => "%Y%m%d%H%M%S", });
	$p->{umiUserCertificateSn}        = '' . $crt->{'S/N'};
	$p->{umiUserCertificateNotBefore} = '' . $crt->{'Not Before'};
	$p->{umiUserCertificateNotAfter}  = '' . $crt->{'Not After'};
	$p->{umiUserCertificateSubject}   = '' . $crt->{Subject};
	$p->{umiUserCertificateIssuer}    = '' . $crt->{Issuer};
	$p->{cn} = $crt->{CN}
	  if exists $p->{cn} && $self->{app}->{cfg}->{ldap}->{authorizedService}->{$service}->{rdn} ne 'cn';
	# FIX ?? this relates to the services like `dot1x-eap-tls`
	# and not necesseraly should be equal to certificate CN
	# need to check, wheather userPassword was provided to not overwrite it
	$p->{userPassword} = $crt->{CN} if exists $p->{userPassword};
      } elsif ( $n eq 'jpegPhoto' && $p->{$n} ne '' ) {
	$p->{$n} = $self->h_img_resize( $p->{$n}, $_->size );
      }

    }
  }
  # $self->h_log($p);

  my $attr_to_add = exists $p->{attr_to_add} && $p->{attr_to_add} ne '' ? $p->{attr_to_add} : undef;
  my $dn_to_modify = $p->{dn_to_modify};
  my $attr_to_ignore;
  my $rdn = $self->h_get_rdn($dn_to_modify);
  %{$attr_to_ignore} = map {$_ => 1}
    @{[qw(dn_to_modify attr_to_add attr_unused modifyTimestamp modifiersName creatorsName createTimestamp)]};
  $attr_to_ignore->{$rdn} = 1;

  ##############################################
  # check for permissions to modify the object #
  ##############################################
  my $auth = $self->h_is_authorized($p->{dn_to_modify});
  # $self->h_log($auth);
  return $self->render(template => 'not_allowed', status => 403,
		       debug => { warn => ['attempt to modify dn: ' . $p->{dn_to_modify}]}) unless $auth;

  my $v = $self->validation;
  return $self->render(template => 'protected/tool/modify') unless $v->has_data;
  # return $self->render(template => 'protected/tool/modify') unless %$p;

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my $search_arg = { base => $p->{dn_to_modify}, scope => 'base' };
  $search_arg->{attrs} = defined $attr_to_add ? [$attr_to_add] : [];
  # $self->h_log( $search_arg );
  my $s = $ldap->search( $search_arg );
  if ( $s->code ) {
    $self->h_log( $self->h_ldap_err($s, $search_arg) );
    return $self->render(template => 'protected/home',
			 debug => {
				   status => 'error',
				   message => $ldap->err($s, 0, $p->{dn_to_modify})->{html}
				  });
    # $self->h_log( $s->as_struct );
  }

  my $e_orig = $self->h_modify_get_e_orig($s, $rdn, $p);

  # push @{$p->{objectClass}}, 'umiUser'
  #   if !grep { $_ eq 'umiUser' } @{$p->{objectClass}};

  # $self->h_log($p);
  # $self->h_log($e_orig);

  # `UNUSED ATTRIBUTES` select element
  my ($schema, %oc, %aa, %as, @attr_unused);
  if ( ! defined $attr_to_add ) {
    $schema = $ldap->schema;
    %oc = map { $_->{name} => $_ } $schema->all_objectclasses;
    %aa = map { $_->{name} => $_ } $schema->all_attributes;
    %as = map { $_->{name} => $_ } $schema->all_syntaxes;
    @attr_unused = $self->h_attr_unused($s->entry, \%oc);
  }
  # NEED to re-check what it is for :(
  $self->stash({ attr_to_add => $p->{attr_to_add} })
    if defined $attr_to_add;

  my ($add, $delete, $replace, $changes);
  if ( keys %$p < 3 && !exists $p->{add_objectClass} ) {
    #############
    # FIRST RUN #
    #############

    # here we've just clicked, search result  menu `modify` button
    $self->h_log('==========> MODIFY [' . $self->req->method . ']: FIRST RUN (a search result record action-menu item was chosen)');
  } elsif (exists $p->{add_objectClass}) {
    ########################################################
    # ADD OBJECTCLASS: new objectClass addition was chosen #
    ########################################################

    $self->h_log('==========> MODIFY [' . $self->req->method . ']: ADD OBJECTCLASS');
    $self->h_log($p);
    foreach (keys(%$p)) {
      next if $_ !~ /^add_/;
      push @$add, substr($_,4) => $p->{$_};
    }
    push @$changes, add => $add;
    if ($changes) {
      $self->h_log($changes);
      my $msg = $ldap->modify($s->entry->dn, $changes);
      push @{$debug{$msg->{status}}}, $msg->{message}->{html};
    }
  } else {
    ###############################################
    # IS FORM CHANGED? form modification was made #
    ###############################################

    $self->h_log('==========> MODIFY [' . $self->req->method . ']: WAS ANY FORM FIELD VALUE CHANGED?');
    delete $p->{$_} foreach (keys %{$attr_to_ignore});
    foreach (keys %$p) {
      delete $p->{$_} if $p->{$_} eq '';
    }
    $p->{gecos} = $self->h_translit($p->{gecos}) if exists $p->{gecos};


    my $diff = $self->h_hash_diff( $e_orig, $p);
    #$self->h_log($diff);
    if ( %{$diff->{added}} ) {
      push @$add, $_ => $diff->{added}->{$_} foreach (keys(%{$diff->{added}}));
      push @$changes, add => $add;
    }
    if ( %{$diff->{removed}} ) {
      push @$delete, $_ => [] foreach (keys(%{$diff->{removed}}));
      push @$changes, delete => $delete;
    }
    if ( %{$diff->{changed}} ) {
      push @$replace, $_ => $diff->{changed}->{$_}->{new} foreach (keys(%{$diff->{changed}}));
      push @$changes, replace => $replace;
    }

    if ($changes) {
      # $self->h_log($changes);
      my $msg = $ldap->modify($s->entry->dn, $changes);
      push @{$debug{$msg->{status}}}, $msg->{message}->{html}, $self->h_np($changes);

      if ( exists $p->{'userCertificate;binary'} ) {
	# ($service) = $p->{authorizedService} =~ /([^@]+)/;
	# $self->h_log($service);
	my $moddn = $self->{app}->{cfg}->{ldap}->{authorizedService}->{$service}->{rdn} . '=' . $crt->{CN};
	$msg = $ldap->moddn({ src_dn => $s->entry->dn, newrdn => $moddn, });
	# $self->h_log($msg);
	push @{$debug{$msg->{status}}}, $msg->{message};
	my $modified_dn = $s->entry->dn;
	$modified_dn =~ s/^(.*?=)[^,]+(,.*)/$1$crt->{CN}$2/;
	# $self->h_log(\%debug);

	my $changes_serialized = nfreeze(\%debug);
	my $changes_size = length($changes_serialized);
	# $self->h_log($changes_size);
	if ( $changes_size < 1000 ) {
	  $self->stash(debug => \%debug);
	} else {
	  # causes `Cookie "xxx" is bigger than 4KiB`, so ... if we really need it then put it into CHI
	  $self->chi('fs')->set( debug => { $msg->{status} => [ $msg->{message}, $self->h_np($changes) ] });
	}

	# return $self->session( debug => \%debug )
	return $self->redirect_to($self->url_for('modify')
				  ->query( dn_to_modify => $modified_dn ));
      }

    }
  }

  $search_arg->{base} = $dn_to_modify;
  $s = $ldap->search( $search_arg );
  $self->{app}->h_log( $self->{app}->h_ldap_err($s, $search_arg) ) if $s->code;
  @attr_unused = $self->h_attr_unused($s->entry, \%oc) if ! defined $attr_to_add;

  $self->stash(
	       entry => $s->entry,
	       aa => \%aa, as => \%as, oc => \%oc,
	       attr_unused => \@attr_unused,
	       attr_to_add => $attr_to_add,
	       attr_to_ignore => $attr_to_ignore,
	       #dn_to_modify => $attr_to_add
	      );

  my $changes_serialized = nfreeze(\%debug);
  my $changes_size = length($changes_serialized);
  if ( $changes_size < 3500 ) {
    $self->stash(debug => \%debug);
  } else {
    # causes `Cookie "xxx" is bigger than 4KiB`, so ... if we really need it then put it into CHI
    $self->chi('fs')->set( debug => \%debug );
  }

  return $self->render(template => 'protected/tool/modify'); #, layout => undef);
}

=head1 profile

  GET  /profile[/:uid]   POST /profile (uid)
  GET  /audit/users/*

Profiles of root accounts, as a page or, with C<as_json=yes>, as JSON.
I<uid> selects them:

  all        every root account
  active     not in the blocked group
  disabled   in the blocked group
  VALUE      uid, givenName or sn equal to VALUE
  (empty)    the logged-in user

Each root account comes with its service branches and service
accounts (without userPassword), PGP keys (pgpUserID holding its
givenName and sn, or its mail), projects (PROJECT:ROLE for each team
cn=ROLE,ou=teams,cn=PROJECT it is in) and modifiersName; for admin,
coadmin and hr also its groups and the servers of its netgroups.

All of it comes from a fixed number of searches, whatever the number
of root accounts, made with the logged-in user's credentials; nothing
is cached, so each user sees what their own LDAP access allows.

=cut

sub profile ($self) {
  my $p = $self->req->params->to_hash;
  my $reqpath = $self->req->url->to_abs->path;
  my ($uid, $filter, $data);

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $contextCSN = $ldap->get_contextCSN;
  if ( $reqpath =~ /^\/audit\/.*$/ ) {
    $uid = 'all';
  } else {
    $uid = $p->{uid} // $self->stash->{uid} // '';
  }

  ### PROFILE TO GET:
  if ($uid eq 'all') {
    $filter = '(uid=*)';
    ### $filter = '(uid=al*)';
  } elsif ($uid eq 'disabled') {
    $filter = sprintf("(&(uid=*)(gidNumber=%s))",
		      $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber});
  } elsif ($uid eq 'active') {
    $filter = sprintf("(&(uid=*)(!(gidNumber=%s)))",
		      $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber});
  } elsif ($uid ne '') {
    $filter = sprintf("(|(uid=%s)(givenName=%s)(sn=%s))", $uid, $uid, $uid);
  } else {
    $filter = sprintf("(uid=%s)", $self->session('uid'));
  }

  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{acc_root},
		     filter => $filter,
		     scope => 'one' };
  $search_arg->{attrs} = [qw(
			      gidNumber
			      givenName
			      mail
			      modifiersName
			      sn
			      telephoneNumber
			      uid
			      umiUserDateOfBirth
			      umiUserDateOfEmployment
			      umiUserDateOfTermination
			      umiUserIm
			   )]
    if $reqpath =~ /^\/audit\/.*$/;

  # $self->{app}->h_log( $search_arg);
  my $search = $ldap->search( $search_arg );
  $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  my $profiled_user = $search->as_struct;
  # $self->h_log($profiled_user);

  # Everything else comes from a few searches for all the root accounts
  # at once (one root account: the same searches narrowed to it), and is
  # matched to each root account here. Nothing is cached across users:
  # each user gets what their own LDAP access allows.
  my $cf    = $self->{app}->{cfg}->{ldap};
  my @roots = keys %$profiled_user;
  my $bulk  = @roots > 1;
  my $one   = $bulk ? undef : $roots[0];
  my ( $groups, $modifiersname, $pgp, $projects, $server_alive, $servers_alive_list, $servers, $service );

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

  # root accounts by uid (a uid may, wrongly, be used by more than one)
  my %uid = map { ($_ => exists $profiled_user->{$_}->{uid} ? $profiled_user->{$_}->{uid}->[0] // '' : '') } @roots;
  my %roots_of;
  push @{$roots_of{$uid{$_}}}, $_ foreach @roots;
  my $uid_filter = sub ($attr) {
    $bulk ? "($attr=*)" : sprintf('(%s=%s)', $attr, escape_filter_value($uid{$one}));
  };

  ### MODIFIERSNAME: gecos and uid of who last modified each root account
  my %modifier;
  foreach my $k (@roots) {
    my $dn = exists $profiled_user->{$k}->{modifiersname} ? $profiled_user->{$k}->{modifiersname}->[0] : undef;
    $modifier{$dn} = $find->({ base => $dn, scope => 'base', attrs => [qw(gecos uid)] })->as_struct->{$dn}
      if defined $dn && ! exists $modifier{$dn};
    $modifiersname->{$k} = defined $dn ? $modifier{$dn} : undef;
  }

  ### only admins, coadmins and hr see groups and servers
  if ( @roots && ( $self->is_role('admin,coadmin,hr', {cmp => 'or'}) || $reqpath eq '/audit/users' ) ) {
    ### GROUPS: groups each root account is a member of
    my $g = $find->({ base => $cf->{base}->{group}, filter => $uid_filter->('memberUid'),
		      attrs => [qw(cn memberUid)] })->as_struct;
    foreach my $e (values %$g) {
      foreach my $u (@{$e->{memberuid} // []}) {
	push @{$groups->{$_}}, $e->{cn}->[0] foreach @{$roots_of{$u} // []};
      }
    }

    ### SERVERS: hosts of the netgroups each root account is in
    my $ng = $find->({ base => 'ou=access,' . $cf->{base}->{netgroup},
		       filter => $bulk ? '(nisNetgroupTriple=*)'
		       : sprintf('(nisNetgroupTriple=*,%s,*)', escape_filter_value($uid{$one})),
		       attrs => ['nisNetgroupTriple'] })->as_struct;
    my %names;
    foreach my $e (values %$ng) {
      # (host,user,domain): a netgroup gives all its hosts to each of its users
      my @t = map { [ split /,/, substr($_, 1, -1) ] } @{$e->{nisnetgrouptriple} // []};
      my %users = map { ($_->[1] // '') => 1 } @t;
      foreach my $u (keys %users) {
	push @{$names{$_}}, map { sprintf('%s.%s', $_->[0] // '', $_->[2] // '') } @t
	  foreach @{$roots_of{$u} // []};
      }
    }

    # which of those hosts exist under ldap.base.machines
    my $mbase = $cf->{base}->{machines};
    my %machine;
    if ($bulk) {
      %machine = map { ($norm->($_) => 1) }
	keys %{ $find->({ base => $mbase, scope => 'one', attrs => ['cn'] })->as_struct };
    }
    my $alive = sub ($host) {
      my $dn = "cn=$host,$mbase";
      return $machine{$norm->($dn)} ? 1 : 0 if $bulk;
      return $find->({ base => $dn, scope => 'base', attrs => ['cn'] })->count ? 1 : 0;
    };

    foreach my $k (@roots) {
      @{$servers->{$k}} = do { my %seen; sort grep { !$seen{$_}++ } @{$names{$k} // []} };
      foreach (@{$servers->{$k}}) {
	$server_alive->{$k}->{$_} = $servers_alive_list->{$_} //= $alive->($_);
      }
    }
  }

  ### SERVICES: service branches with their service accounts (no userPassword)
  my %root = map { ($norm->($_) => $_) } @roots;
  my %branch;			# branch DN => { root, svc, dn, obj }
  if (@roots) {
    my $sm = $find->({ base => $bulk ? $cf->{base}->{acc_root} : $one, scope => 'sub',
		       filter => '(authorizedService=*)', attrs => ['*'] });
    foreach my $e ($sm->entries) {
      # walk up to the service branch: the ancestor right under a root account
      my ($dn, $child, $up) = ($e->dn, $e->dn, $parent->($e->dn));
      ($child, $up) = ($up, $parent->($up)) while defined $up && ! exists $root{$norm->($up)};
      next unless defined $up && $norm->($child) ne $norm->($up);
      my $b = $branch{$norm->($child)} //= { root => $root{$norm->($up)}, dn => $child, obj => {} };
      if ( $norm->($dn) eq $norm->($child) ) {
	$b->{dn}  = $dn;
	$b->{svc} = $e->get_value('authorizedService');
      } else {
	%{$b->{obj}->{$dn}} = map { $_ => $e->get_value($_, asref => 1) }
	  grep { lc ne 'userpassword' } $e->attributes;
      }
    }
  }
  foreach my $b (values %branch) {
    next unless defined $b->{svc} && %{$b->{obj}};
    my $cf_svc = $cf->{authorizedService}->{(split('@', $b->{svc}))[0]};
    $service->{$b->{root}}->{$b->{svc}} = { branch_dn => $b->{dn},
					     auth      => $cf_svc->{auth},
					     icon      => $cf_svc->{icon},
					     descr     => $cf_svc->{descr},
					     obj       => $b->{obj}, };
  }

  ### GPG: keys whose pgpUserID holds the root account's givenName and sn,
  ### or its mail
  my %who = map {
    my $v = $profiled_user->{$_};
    my ($gn, $sn, $mail) = map { my $x = exists $v->{$_} ? $v->{$_}->[0] : undef;
				  defined $x && $x ne '' ? lc $x : undef } qw(givenname sn mail);
    ($_ => [ $gn, $sn, $mail ])
  } @roots;
  my $pgp_filter;
  if ($bulk) {
    $pgp_filter = '(pgpUserID=*)';
  } elsif (@roots) {
    my ($gn, $sn, $mail) = @{$who{$one}};
    my @or;
    push @or, sprintf('(&(pgpUserID=*%s*)(pgpUserID=*%s*))', escape_filter_value($gn), escape_filter_value($sn))
      if defined $gn && defined $sn;
    push @or, sprintf('(pgpUserID=*%s*)', escape_filter_value($mail)) if defined $mail;
    $pgp_filter = '(|' . join('', @or) . ')' if @or;
  }
  if ($pgp_filter) {
    my $keys = $find->({ base => $cf->{base}->{pgp}, filter => $pgp_filter,
			 attrs => [qw(pgpUserID pgpKeyID pgpKey)] })->as_struct;
    foreach my $key (values %$keys) {
      my @ids = map { lc } @{$key->{pgpuserid} // []};
      foreach my $k (@roots) {
	my ($gn, $sn, $mail) = @{$who{$k}};
	next unless grep { ( defined $gn && defined $sn && index($_, $gn) >= 0 && index($_, $sn) >= 0 )
			     || ( defined $mail && index($_, $mail) >= 0 ) } @ids;
	$pgp->{$k}->{$key->{pgpuserid}->[0]} = { keyid => $key->{pgpkeyid}->[0], key => $key->{pgpkey}->[0] };
      }
    }
  }

  ### PROJECTS: project:role for each team (cn=ROLE,ou=teams,cn=PROJECT
  ### under ldap.base.project) the root account is a member of
  my %member_of;
  if (@roots) {
    my $pbase = $cf->{base}->{project};
    my $pr = $find->({ base => $pbase, scope => 'sub', filter => $uid_filter->('memberUid'),
		       attrs => [qw(cn memberUid)] })->as_struct;
    my $rdn = qr/((?:[^,\\]|\\.)+)/;
    foreach my $dn (keys %$pr) {
      my ($role, $proj, $rest) = $dn =~ /^cn=$rdn,ou=teams,cn=$rdn,(.+)\z/i or next;
      next unless $norm->($rest) eq $norm->($pbase);
      push @{$member_of{$_}}, "$proj:$role" foreach @{$pr->{$dn}->{memberuid} // []};
    }
  }
  @{$projects->{$_}} = sort @{$member_of{$uid{$_}} // []} foreach @roots;

  $data = {
	     contextCSN => $contextCSN,
	     profiled_user => $profiled_user,
	     groups => $groups,
	     pgp => $pgp,
	     servers => $servers,
	     services => $service,
	     server_alive => $server_alive,
	     servers_alive_list => $servers_alive_list,
	     search_base_case => $self->{app}->{cfg}->{ldap}->{base}->{machines},
	     projects => $projects,
	     modifiersname => $modifiersname,
	    };


  $self->stash(
	       profiled_user => $profiled_user,
	       groups => $groups,
	       pgp => $pgp,
	       servers => $servers,
	       services => $service,
	       server_alive => $server_alive,
	       servers_alive_list => $servers_alive_list,
	       search_base_case => $self->{app}->{cfg}->{ldap}->{base}->{machines},
	       projects => $projects,
	       modifiersname => $modifiersname,
	      );

  if ( exists $p->{as_json} && $p->{as_json} eq 'yes' ) {
    return $self->render(json => $data);
  } else {
    my $template = $reqpath =~ /^\/audit\/.*/ ? 'protected/audit/users' : 'protected/profile';
    # $self->h_log($template);
    return $self->render(template => $template); #layout => undef);
  }
}

=head1 profile_new

create a new user account - profile

=cut

sub profile_new ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);
  $self->stash(profile_new_params => $p);
  my $upload;
  my $uploads = $self->req->uploads;
  # $self->h_log($uploads);
  if ( @$uploads ) {
    %$upload = map { $_->name => $_ } @$uploads;
  }

  my $v = $self->validation;
  return $self->render(template => 'protected/profile/new') unless $v->has_data;

  my $re_name = qr/^\p{Lu}\p{L}*([-']\p{L}+)*[0-9]*$/;
  my $re_date = qr/^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;
  $v->required('givenName')->like($re_name);
  $v->required('sn')->like($re_name);
  $v->required('title');
  $v->required('umiUserDateOfEmployment')->like($re_date);
  ### $v->required('umiUserDateOfBirth')->like($re_date);
  $v->required('l');
  $v->required('umiUserGender');
  $v->required('umiUserCountryOfResidence');

  $v->error(givenName => ['Required, can contain alfanumeric characters and dash, first letter capital']) if $v->error('givenName');
  $v->error(sn => ['Required, can contain alfanumeric characters and dash, first letter capital']) if $v->error('sn');
  $v->error(l => ['City is required']) if $v->error('l');
  $v->error(mail => ['Email is required']) if $v->error('mail');
  $v->error(umiUserCountryOfResidence => ['Gender is required']) if $v->error('umiUserCountryOfResidence');
  $v->error(umiUserGender => ['Gender is required']) if $v->error('umiUserGender');

  my $nf = lc $self->h_translit($p->{givenName});
  my $nl = lc $self->h_translit($p->{sn});
  my $nn = sprintf("%s %s", $self->h_translit($p->{givenName}), $self->h_translit($p->{sn}));

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{acc_root},
		     filter => sprintf("(|(&(givenName=%s)(sn=%s))(uid=%s.%s))",
				       $p->{givenName}, $p->{sn}, $nf, $nl),
		     scope => "one" };
  my $search = $ldap->search( $search_arg );
  $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  $v->error(givenName => ['User with such first and last names exists']) if $search->count > 0;
  $v->error(sn  => ['User with such first and last names exists']) if $search->count > 0;

  my $phone_numbers;
  if ( exists $p->{telephoneNumber} && $p->{telephoneNumber} ne '' ) {
    $phone_numbers = $self->h_telephonenumber( $p->{telephoneNumber} );
    $v->error(telephoneNumber => [$phone_numbers->{err}]) if exists $phone_numbers->{err} && $phone_numbers->{err} ne '';
  }

  # my $jpegPhoto_error;
  # if ($upload->{jpegPhoto}->size) {
  #   my $sides = $self->h_img_info($upload->{jpegPhoto}->slurp);
  #   if ( $sides->{width} > $self->{app}->{cfg}->{ldap}->{defaults}->{attr}->{jpegPhoto}->{max_side} ) {
  #     $jpegPhoto_error .= sprintf('File %s width is %s what is bigger than %s px; ',
  #				  $upload->{jpegPhoto}->filename,
  #				  $sides->{width},
  #				  $self->{app}->{cfg}->{ldap}->{defaults}->{attr}->{jpegPhoto}->{max_side});
  #   } elsif ( $sides->{height} > $self->{app}->{cfg}->{ldap}->{defaults}->{attr}->{jpegPhoto}->{max_side} ) {
  #     $jpegPhoto_error .= sprintf('File %s height is %s what is bigger than %s px; ',
  #				  $upload->{jpegPhoto}->filename,
  #				  $sides->{height},
  #				  $self->{app}->{cfg}->{ldap}->{defaults}->{attr}->{jpegPhoto}->{max_side});
  #   }
  # }
  # $jpegPhoto_error .= sprintf('File %s is bigget than %s bytes.',
  #			      $upload->{jpegPhoto}->filename,
  #			      $self->{app}->{cfg}->{ldap}->{defaults}->{attr}->{jpegPhoto}->{max_size})
  #   if $upload->{jpegPhoto}->size > $self->{app}->{cfg}->{ldap}->{defaults}->{attr}->{jpegPhoto}->{max_size};
  # $v->error( jpegPhoto => [ $jpegPhoto_error ] ) if defined $jpegPhoto_error;

  if ( ! $v->has_error ) {
    my $attrs = {
		 cn                        => $nn,
		 gecos                     => $nn,
		 gidNumber                 => $self->{app}->{cfg}->{ldap}->{defaults}->{attr}->{gidNumber}->{onboarding},
		 givenName                 => $p->{givenName},
		 homeDirectory             => sprintf("/usr/local/home/%s.%s", $nf, $nl),
		 l                         => $p->{l},
		 mail                      => $p->{mail},
		 objectClass               => $self->{app}->{cfg}->{ldap}->{objectClass}->{acc_root},
		 sn                        => $p->{sn},
		 title                     => $p->{title},
		 uid                       => sprintf("%s.%s", $nf, $nl),
		 umiUserCountryOfResidence => $p->{umiUserCountryOfResidence},
		 umiUserDateOfBirth        => $self->h_ts_to_generalizedTime($p->{umiUserDateOfBirth}),
		 umiUserDateOfEmployment   => $self->h_ts_to_generalizedTime($p->{umiUserDateOfEmployment}),
		 umiUserGender             => $p->{umiUserGender},
		};

    # $attrs->{jpegPhoto} = $upload->{jpegPhoto}->slurp if $upload->{jpegPhoto}->size > 0;
    $attrs->{jpegPhoto} = $self->h_img_resize( $upload->{jpegPhoto}->slurp ) if $upload->{jpegPhoto}->size > 0;
    @{$attrs->{telephoneNumber}} = @{$phone_numbers->{num}} if exists $phone_numbers->{num} && @{$phone_numbers->{num}};

    if ( exists $p->{umiUserIm} && $p->{umiUserIm} ne '' ) {
      my @im = split /\s*,\s*/, $p->{umiUserIm};
      @im = map { s/[\s]+//gr } @im;
      my %t;
      $t{$_} = 1 foreach (@im);
      @im = keys %t;
      @{$attrs->{umiUserIm}} = @im if @im;
    }


    my $u = $ldap->next_num;
    if ( defined $u->[1] ) {
      $self->stash(debug => { error => [ $u->[1] ] });
      return $self->render(template => 'protected/profile/new');
    }
    $attrs->{uidNumber} = $u->[0];

    # $self->h_log($attrs);

    my $msg = $ldap->add(sprintf("uid=%s.%s,%s",
				 $nf,
				 $nl,
				 $self->{app}->{cfg}->{ldap}->{base}->{acc_root}),
			 $attrs);
    $self->stash(debug => {$msg->{status} => [ $msg->{message} ]});
  }

  $self->render(template => 'protected/profile/new');
}

=head1 profile_modify

modification of profile

=cut

sub profile_modify ($self) {
  my $from_form = $self->req->params->to_hash;
  # $self->h_log($from_form);
  $self->h_compact($from_form);
  $self->h_log($from_form);

  if (
      ! exists $from_form->{uid_to_modify} &&
      ( ! defined $self->stash('uid') || $self->stash('uid') eq '' )
      ) {
    return $self->render(template => 'protected/home');
  }

  my $attrs = [qw(
		   givenName
		   jpegPhoto
		   l
		   sn
		   telephoneNumber
		   title
		   umiUserCountryOfResidence
		   umiUserDateOfBirth
		   umiUserDateOfEmployment
		   umiUserDateOfTermination
		   umiUserGender
		   umiUserIm
		)];

  my $uid = $self->stash('uid') // $from_form->{uid_to_modify} // '';
  ###$from_form->{uid_to_modify} = $self->stash->{uid} if exists $self->stash->{uid};
  $from_form->{uid_to_modify} = $uid;
  $self->stash(uid_to_modify => $uid);

  my $ldap = Umi::Ldap->new($self->{app}, $self->session('uid'), $self->session('pwd'));
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{acc_root},
		     filter => '(uid=' . $uid .')',
		     scope => 'one',
		     attrs => $attrs, };
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  my ($from_ldap, $dn, $e);
  if ($search->count) {
    $e = $search->entry;
    %$from_ldap = map {
      if ( $_ eq 'mail' || $_ eq 'jpegPhoto' ) {
	$_ => $e->get_value($_);
      } elsif ( $_ eq 'telephoneNumber' || $_ eq 'umiUserIm' ) {
	#############################################################################
	# telephoneNumber and umiUserIm attributes values are treated as array refs #
	#############################################################################
	$_ => $e->get_value($_, asref => 1);
      } else {
	# deprecated $_ => utf8::is_utf8($e->get_value($_)) ? $e->get_value($_) : decode_utf8($e->get_value($_));
	$_ => $self->h_decode_text($e->get_value($_));
      }
    } $e->attributes;
    $dn = $e->dn;
  }

  # $self->h_log($from_ldap);
  # $self->h_log($from_form);
  $self->stash(from_ldap => $from_ldap);

  $from_form->{telephoneNumber} = $self->h_telephonenumber($from_form->{telephoneNumber})->{num}
    if exists $from_form->{telephoneNumber} && $from_form->{telephoneNumber} ne '';

  if ( exists $from_form->{umiUserIm} && $from_form->{umiUserIm} ne '' ) {
    my @im = split /\s*,\s*/, $from_form->{umiUserIm};
    @im = map { s/[\s]+//gr } @im;
    my %t;
    $t{$_} = 1 foreach (@im);
    @im = keys %t;
    $from_form->{umiUserIm} = \@im if @im;
  }

  $self->stash(from_form => $from_form);

  my $v = $self->validation;
  # return $self->render(template => 'protected/profile/modify') unless $v->has_data;

  ###############################
  # data population to the form #
  ###############################
  unless (keys %$from_form > 1) {
    foreach (@$attrs) {
      next if $_ eq 'jpegPhoto';
      if ( $_ eq 'telephoneNumber' || $_ eq 'umiUserIm' ) {
	###############################################################
	# telephoneNumber and umiUserIm attributes values are stings, #
	# form field assumes comma delimited string		      #
	###############################################################
	$self->req->params->merge( $_ => join(', ', @{$from_ldap->{$_}}) )
	  if exists $from_ldap->{$_};
      } elsif ( $_ eq 'umiUserDateOfBirth' || $_ eq 'umiUserDateOfEmployment' || $_ eq 'umiUserDateOfTermination' ) {
	###################################################
	# attribute value to form field conversion	  #
	###################################################
	$self->req->params->merge( $_ => strftime '%Y-%m-%d', localtime(generalizedTime_to_time($from_ldap->{$_})) )
	  if exists $from_ldap->{$_};
      } else {
	$self->req->params->merge( $_ => $from_ldap->{$_} ) if $e->exists($_);
      }
    }
    $self->req->params->merge( uid_to_modify => $uid );
    return $self->render(template => 'protected/profile/new');
  }

  my $upload;
  my $uploads = $self->req->uploads;
  # $self->h_log($uploads);
  if ( @$uploads ) {
    %$upload = map { $_->name => $_ } @$uploads;
  }

  my $re_name = qr/^\p{Lu}\p{L}*([-']\p{L}+)*[0-9]*$/;
  my $re_date = qr/^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;
  $v->required('givenName')->like($re_name);
  $v->required('sn')->like($re_name);
  $v->required('title');
  $v->required('umiUserDateOfEmployment')->like($re_date);
  ### $v->required('umiUserDateOfBirth')->like($re_date);
  $v->required('umiUserGender');
  $v->required('l');
  $v->required('umiUserCountryOfResidence');
  $v->error( givenName => ['UTF-8 and - characters only'] ) if $v->error('givenName');
  $v->error( sn        => ['UTF-8 and - characters only'] ) if $v->error('sn');
  $v->error( title     => ['UTF-8 and - characters only'] ) if $v->error('title');

  if ( ! $v->has_error ) {
    # $self->h_log($from_form);
    $from_form->{jpegPhoto} = $upload->{jpegPhoto}->slurp if $upload->{jpegPhoto}->size > 0;

    my ($tmp_k, $tmp_v) = ('uid_to_modify', $from_form->{uid_to_modify});

    my %l = %$from_ldap;
    delete $l{jpegPhoto} if exists $l{jpegPhoto};
    my %f = %$from_form;
    delete $f{jpegPhoto} if exists $f{jpegPhoto};
    delete $f{uid_to_modify};

    $f{umiUserDateOfBirth} = $self->h_ts_to_generalizedTime($f{umiUserDateOfBirth})
      if exists $f{umiUserDateOfBirth} && $f{umiUserDateOfBirth} ne '';
    $f{umiUserDateOfEmployment} = $self->h_ts_to_generalizedTime($f{umiUserDateOfEmployment})
      if exists $f{umiUserDateOfEmployment} && $f{umiUserDateOfEmployment} ne '';
    $f{umiUserDateOfTermination} = $self->h_ts_to_generalizedTime($f{umiUserDateOfTermination})
      if exists $f{umiUserDateOfTermination} && $f{umiUserDateOfTermination} ne '';

    ############################################################
    # telephoneNumber and umiUserIm attributes values are      #
    # treated as array refs, so diif should be done separately #
    ############################################################
    my ($l_tel, $f_tel, $diff_tel, $l_im, $f_im, $diff_im);
    if ( exists $l{telephoneNumber} && exists $f{telephoneNumber} ) {
      $l_tel = delete $l{telephoneNumber};
      $f_tel = delete $f{telephoneNumber};
      $diff_tel = $self->h_array_diff($l_tel, $f_tel);
      #$self->h_log($diff_tel);
    }
    if ( exists $l{umiUserIm} && exists $f{umiUserIm} ) {
      $l_im = delete $l{umiUserIm};
      $f_im = delete $f{umiUserIm};
      $diff_im = $self->h_array_diff($l_im, $f_im);
      #$self->h_log($diff_im);
    }

    my $diff = $self->h_hash_diff( \%l, \%f);
    # $self->h_log($diff);
    # $self->h_log([keys(%l)]);
    # $self->h_log([keys(%f)]);

    my ($add, $delete, $replace, $changes);

    push @$add,     jpegPhoto => $self->h_img_resize( $upload->{jpegPhoto}->slurp, $upload->{jpegPhoto}->size )
      if ! exists $from_ldap->{jpegPhoto} && exists $upload->{jpegPhoto} && $upload->{jpegPhoto}->size > 0;

    push @$replace, jpegPhoto => $self->h_img_resize( $upload->{jpegPhoto}->slurp, $upload->{jpegPhoto}->size )
      if exists $from_ldap->{jpegPhoto} && exists $upload->{jpegPhoto} && $upload->{jpegPhoto}->size > 0;

    if ( %{$diff->{added}} ) {
      push @$add, $_ => $diff->{added}->{$_} foreach (keys(%{$diff->{added}}));
    }
    push @$add, telephoneNumber => $diff_tel->{added} if defined $diff_tel && exists $diff_tel->{added} && @{$diff_tel->{added}};
    push @$add, umiUserIm => $diff_im->{added} if defined $diff_im && exists $diff_im->{added} && @{$diff_im->{added}};

    if ( %{$diff->{removed}} ) {
      push @$delete, $_ => [] foreach (keys(%{$diff->{removed}}));
    }
    push @$delete, telephoneNumber => $diff_tel->{removed} if defined $diff_tel && exists $diff_tel->{removed} && @{$diff_tel->{added}};
    push @$delete, umiUserIm => $diff_im->{removed} if defined $diff_im && exists $diff_im->{removed} && @{$diff_im->{added}};

    if ( %{$diff->{changed}} ) {
      push @$replace, $_ => $diff->{changed}->{$_}->{new} foreach (keys(%{$diff->{changed}}));
    }
    push @$changes, add => $add         if $add;
    push @$changes, delete => $delete   if $delete;
    push @$changes, replace => $replace if $replace;

    $self->h_log($changes);
    $from_form->{$tmp_k} = $tmp_v;
    $self->stash(from_form => $from_form);

    if ( $changes ) {
      my $msg = $ldap->modify($dn, $changes);
      $self->stash(debug => {$msg->{status} => [ $msg->{message} ]});
    }
  }

  $self->render(template => 'protected/profile/new'); #, layout => undef);
}

=head1 project_new

creation of a new project

=cut

sub project_new ($self) {
  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my ($search, $search_arg, $debug);
  my ($employees, $err) = $ldap->all_users;

  my $par = $self->req->params->to_hash;
  $self->h_log($par);
  $self->stash(project_new_params => $par, employees => $employees);

  my $v = $self->validation;
  return $self->render(template => 'protected/project/new') unless $v->has_data;

  $v->required('cn')->check('size', 2, 50)->check('like', qr/^[A-Za-z0-9.-_]+$/);
  $v->error( cn   => ['Must be 2-50 charaters in length and can be only ASCII characters: A-Za-z0-9.-_'] )
    if $v->error('cn');
  # looks like some projects can be empty
  # $v->required('team_pm');
  # $v->required('team_back');
  # $v->required('team_front');
  # $v->required('team_devops');
  # $v->required('team_qa');
  # $v->error( team_pm     => ['Select at least one member.']) if $v->error('team_pm');
  # $v->error( team_back   => ['Select at least one member.']) if $v->error('team_back');
  # $v->error( team_front  => ['Select at least one member.']) if $v->error('team_front');
  # $v->error( team_devops => ['Select at least one member.']) if $v->error('team_devops');
  # $v->error( team_qa    => ['Select at least one mamber.'])                 if $v->error('team_qa');

  # $self->h_log($v->error);

  if ( ! $v->has_error ) {
    $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{project},
		    filter => "(cn=" . $par->{cn} . ")",
		    scope => "one",
		    attrs => ['cn'] };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    $v->error(cn => ['Project with such name exists']) if $search->count > 0;

    my $attrs =
      {
       objectClass => $self->{app}->{cfg}->{ldap}->{objectClass}->{project},
       cn => lc $par->{cn},
       description => $par->{description} ne '' ? $par->{description} : 'no description',
       #------------------------------------------------------------------------------
       # attribute associatedDomain is set by admins after project object is creation
       #------------------------------------------------------------------------------
       associatedDomain => 'unknown'
      };
    $self->h_log($attrs);

    my $p_dn = sprintf("cn=%s,%s", lc $par->{cn}, $self->{app}->{cfg}->{ldap}->{base}->{project});
    my $msg = $ldap->add( $p_dn, $attrs );
    push @{$debug->{$msg->{status}}}, $msg->{message};

    if ( ! exists $msg->{error} ) {
      ###################################################
      # creating all, even empty, project teams groups  #
      ###################################################
      foreach my $g (keys %{$self->{app}->{cfg}->{ui}->{project}->{team}->{roles}}) {
	my $g_rdn = sprintf("%s_%s", lc $par->{cn}, $g);
	my $g_dn = sprintf("cn=%s,%s", $g_rdn, $self->{app}->{cfg}->{ldap}->{base}->{project_groups});
	$search_arg = { base => $g_dn, score => 'base' };
	$search = $ldap->search( $search_arg );
	$self->h_log( $self->h_ldap_err($search, $search_arg) )
	  if $search->code != LDAP_NO_SUCH_OBJECT;

	if ( $search->count > 0  ) {
	  push @{$debug->{warn}}, $g_dn . ' exists';
	} else {
	  $attrs = {
		    objectClass => $self->{app}->{cfg}->{ldap}->{objectClass}->{project_groups},
		    cn => $g_rdn,
		   };

	  $attrs->{memberUid} = $par->{$g}
	    if $self->h_is_meaningful_arrayref($g) || $par->{$g} ne '';

	  my $gn = $ldap->next_gid;
	  if ( defined $gn->[1] ) {
	    push @{$debug->{error}}, $gn->[1];
	    last;
	  }
	  $attrs->{gidNumber} = $gn->[0];
	  # $self->h_log($attrs);

	  $msg = $ldap->add( $g_dn, $attrs);
	  push @{$debug->{$msg->{status}}}, $msg->{message};
	}
      }
    }
    $self->stash(debug => $debug);
  }
  $self->render(template => 'protected/project/new'); #, layout => undef);
}

=head1 project_modify

modification of project

=cut

sub project_modify ($self) {
  my $from_form = $self->req->params->to_hash;
  my $debug;
  $self->h_log($from_form);

  if (
      ! exists $from_form->{proj_to_modify} &&
      ( ! defined $self->stash('proj') || $self->stash('proj') eq '' )
     ) {
    $self->h_log($from_form);
    return $self->render(template => 'protected/home');
  }

  my $proj = $self->stash->{proj} // $from_form->{proj_to_modify};
  $from_form->{proj_to_modify} = $proj;
  $self->stash(proj_to_modify => $proj);

  my $ldap = Umi::Ldap->new($self->{app}, $self->session('uid'), $self->session('pwd'));

  ### PROJECT OBJECT
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{project},
		     filter => '(cn=' . $proj .')',
		     scope => 'one',
		     attrs => [qw(cn description)]};
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  my $from_ldap;
  if ($search->count) {
    %{$from_ldap->{proj}->{obj}} =
      map {
	$_ => ref($search->entry->get_value($_)) eq 'ARRAY'
	  ? [$search->entry->get_value($_)]
	  : $search->entry->get_value($_)
	}
      $search->entry->attributes;
    $from_ldap->{proj}->{dn} = $search->entry->dn;
  }

  ### PROJECT GROUPS
  $from_ldap->{groups} = {};
  $search_arg = { base => 'ou=group,' . $self->{app}->{cfg}->{ldap}->{base}->{project},
		  filter => '(cn=' . $proj . '*)', };
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
  foreach ($search->entries) {
    $from_ldap->{groups}->{$_->get_value('cn')} =
      $_->exists('memberUid') ? $_->get_value('memberUid', asref => 1) : [];
  }

  ### EMPLOYEES:TEAM MEMBERS SELECT ELEMENTS
  my ($employees, $err) = $ldap->all_users;
  push @{$debug->{$err->{status}}}, $err->{message} if defined $err;
  undef $err;
  $self->stash( debug => $debug, employees => $employees );
  #$self->h_log($employees);

  ### REST

  $self->h_log($from_ldap, 'from_ldap');
  $self->stash(from_ldap => $from_ldap);

  $self->h_log($from_form, 'from_form');
  $self->stash(from_form => $from_form);

  $self->stash( proj => $self->stash->{proj},
		from_ldap => $self->stash->{from_ldap},
		project_team_roles => [ keys %{$self->{app}->{cfg}->{ui}->{project}->{team}->{roles}} ] );

  #############################################
  # data population to html form on first run #
  #############################################
  unless (keys %$from_form > 1) {
    $self->req->params->merge( cn => $from_ldap->{proj}->{obj}->{cn} );
    $self->req->params->merge( description => $from_ldap->{proj}->{obj}->{description});
    ##########################################################################
    # group name notation is PROJNAME_TEAMNAME, html form uses only TEAMNAME #
    ##########################################################################
    foreach (keys %{$from_ldap->{groups}}) {
      $self->req->params->merge( substr($_, length($proj) + 1)
				 =>
				 $from_ldap->{groups}->{$_} )
	if $self->h_is_meaningful_arrayref($from_ldap->{groups}->{$_});
    }

    return $self->render(template => 'protected/project/new');
  }

  my $re = qr/^[a-z0-9_.\-]+$/;
  my $v = $self->validation;
  $v->required('cn')->size(1, 50)->like($re);

  #############################
  # processing project object #
  #############################
  my ($msg, $diff, $add, $delete, $replace, $changes, $chg);
  $diff = $self->h_hash_diff( $from_ldap->{proj}->{obj},
			      { cn => $from_form->{cn},
				description => $from_form->{description} } );
  #$self->h_log($diff);
  if ( %{$diff->{added}} ) {
    push @$add, $_ => $diff->{added}->{$_} foreach (keys(%{$diff->{added}}));
    push @$changes, add => $add;
  }
  if ( %{$diff->{removed}} ) {
    push @$delete, $_ => [] foreach (keys(%{$diff->{removed}}));
    push @$changes, delete => $delete;
  }
  if ( %{$diff->{changed}} ) {
    push @$replace, $_ => $diff->{changed}->{$_}->{new}
      foreach (keys(%{$diff->{changed}}));
    push @$changes, replace => $replace;
  }

  if (defined $changes) {
    $msg = $ldap->modify($from_ldap->{proj}->{dn}, $changes);
    ### !!! to push to debug_message rather than overwrite
    push @{$debug->{$msg->{status}}}, $msg->{message};
    $chg->{proj} = $changes;
  }
  $diff = $add = $delete = $replace = $changes = undef;

  #####################################
  # processing project groups objects #
  #####################################
  foreach my $team_role (keys %{$self->{app}->{cfg}->{ui}->{project}->{team}->{roles}} ) {
    my $f = $from_form->{$team_role} if exists $from_form->{$team_role};
    my $lgn = $from_ldap->{proj}->{obj}->{cn} . '_' . $team_role;
    my $l = $from_ldap->{groups}->{$lgn} if exists $from_ldap->{groups}->{$lgn};
    # $self->h_log($l, "from_ldap->{groups}->{$lgn}");
    # $self->h_log($f, "from_form->{$team_role}");

    if ( (! defined $f && ! defined $l)
	 || (! defined $f && ! $self->h_is_meaningful_arrayref($l)) ) {
      # this is redundant since we create groups (even empty) for each role
      next;
    } elsif ( ! defined $f && defined $l && $self->h_is_meaningful_arrayref($l) ) {
      push @$changes, delete => [memberUid => []];
    } elsif ( defined $f && ! defined $l ) {
      push @$changes, add =>
	[ memberUid => ref($f) ne 'ARRAY' ? [ $f ] : $f ];
    } else {
      # $self->h_log($l); $self->h_log($f);
      $diff = $self->h_array_diff( $l, ref($f) ne 'ARRAY' ? [$f] : $f );
      # $self->h_log($diff);
      if ( scalar @{$diff->{added}} > 0 ) {
	push @$add, memberUid => $diff->{added};
	push @$changes, add => $add;
      }
      if ( scalar @{$diff->{removed}} > 0 ) {
	push @$delete, memberUid => [];
	push @$changes, delete => $delete;
      }
    }

    if (defined $changes) {
      $msg = $ldap->modify('cn=' . $lgn . ','
			   . $self->{app}->{cfg}->{ldap}->{base}->{project_groups},
			   $changes);
      ### !!! to push to debug_message rather than overwrite
      push @{$debug->{$msg->{status}}}, $msg->{message};
      $chg->{group}->{$team_role} = $changes if defined $changes;;
    }
    $diff = $add = $delete = $replace = $changes = undef;
  }
  $self->h_log($chg);

  $self->render(template => 'protected/project/new', debug => $debug); # , layout => undef);
}

=head2 resolve

  GET /resolve?name=example.com&type=A

Handles a DNS resource record lookup request and renders the results as
newline-delimited plain text without a layout.

B<Request Parameters:>

=over 4

=item * C<name> - The fully qualified domain name (FQDN) to query.

=item * C<type> - The DNS record type to look up (e.g., C<A>, C<AAAA>, C<MX>, C<TXT>).

=back

B<Behavior:>

Logs the incoming request parameters via the C<h_log> helper, then delegates
the DNS lookup to C<h_dns_rr>. Extracted C<rdstring> values from any
C<success> records are collected, followed by the C<errstr> value if an error
other than C<NOERROR> occurred.

B<Response:>

Renders plain text (C<layout =E<gt> undef>) containing one record or error
string per line, or an empty string if no results were returned.

=cut

sub resolve ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  my $q = $self->h_dns_rr({
			   fqdn => $p->{name},
			   type => $p->{type}
			  });
  # $self->h_log($q);
  my @r;
  @r = map { $_->{rdstring} } @{$q->{success}} if exists $q->{success};
  push @r, $q->{error}->{errstr}     if exists $q->{error} && $q->{error}->{errstr} ne 'NOERROR';

  $self->render( #template => 'protected/tool/resolv',
		 layout => undef,
		 text => join("\n", @r) // '' );
}

=head2 groups

  POST /groups

Displays and updates LDAP group memberships (C<memberUid>) for a target user
DN, then renders the group management form.

B<Request Parameters:>

=over 4

=item * C<dn_to_group> - Required. The LDAP Distinguished Name (DN) of the user
whose group memberships are being managed. If omitted, renders
C<protected/home>.

=item * C<group> - Optional. A single group C<cn> or an array of group C<cn>
values representing the desired group memberships.

=back

B<Behavior:>

=over 4

=item 1.

Logs incoming parameters and normalizes C<group> into an array reference if
present.

=item 2.

Connects to LDAP via C<Umi::Ldap> using the current session credentials
(C<uid> and C<pwd>).

=item 3.

Queries the user's current group memberships and fetches all available groups
under the configured LDAP group base, sorted by C<cn>.

=item 4.

Computes the difference between current and submitted memberships via
C<h_array_diff>, then executes LDAP C<modify> operations to add or remove
the user's RDN value from each affected group's C<memberUid> attribute.

=item 5.

Re-queries the user's updated memberships and builds the C<select_options>
list (marking active memberships as C<selected>).

=back

B<Stash & Response:>

Stashes C<dn_to_group>, C<select_options>, and C<debug> (a hash reference of
LDAP modification messages grouped by status), then renders
C<protected/profile/groups>.

=cut

sub groups ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  return $self->render(template => 'protected/home') unless exists $p->{dn_to_group};

  if ( exists $p->{group} ) {
    $p->{group} = ref($p->{group}) eq 'ARRAY' ? $p->{group} : [ $p->{group} ];
  }
  $self->h_log($self->h_get_rdn_val($p->{dn_to_group}));
  $self->stash( dn_to_group => $p->{dn_to_group} );

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  #--- BEFORE SUBMIT start --------------------------------------
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{group},
		     filter => '(memberUid=' . $self->h_get_rdn_val($p->{dn_to_group}) .')',};
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;

  my %u = map { $_->get_value('cn') => 1 } $search->entries;

  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{group}, scope => 'one' };
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  my @group_names = $search->sorted('cn');

  my @e = map {
    exists $u{$_->get_value('cn')} ?
      [ $_->get_value('cn') => $_->get_value('cn'), selected => 'selected'] :
      $_->get_value('cn')
    } @group_names;

  my @o = keys(%u);
  my $diff = $self->h_array_diff(\@o,$p->{group});
  $self->h_log($diff);
  #--- BEFORE SUBMIT stop ---------------------------------------

  my ($debug, $msg);
  #if ( exists $p->{group} ) {
    foreach (@{$diff->{added}}) {
      $msg = $ldap->modify( sprintf('cn=%s,%s',$_, $self->{app}->{cfg}->{ldap}->{base}->{group}),
			    [ add => [ memberUid => $self->h_get_rdn_val($p->{dn_to_group}) ]] );
      $self->h_log( $msg->{message} ) if $msg->{status} eq 'error';
      push @{$debug->{$msg->{status}}}, $msg->{message};
    }
    foreach (@{$diff->{removed}}) {
      $msg = $ldap->modify( sprintf('cn=%s,%s',$_, $self->{app}->{cfg}->{ldap}->{base}->{group}),
			    [ delete => [ memberUid => $self->h_get_rdn_val($p->{dn_to_group}) ]] );
      $self->h_log( $msg->{message} ) if $msg->{status} eq 'error';
      push @{$debug->{$msg->{status}}}, $msg->{message};
    }
  #}

  #--- AFTER SUBMIT start --------------------------------------
  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{group},
		  filter => '(memberUid=' . $self->h_get_rdn_val($p->{dn_to_group}) .')',};
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;

  %u = map { $_->get_value('cn') => 1 } $search->entries;

  @e = map {
    exists $u{$_->get_value('cn')} ?
      [ $_->get_value('cn') => $_->get_value('cn'), selected => 'selected'] :
      $_->get_value('cn')
    } @group_names;

  #--- AFTER SUBMIT stop ---------------------------------------

  $self->stash( select_options => \@e, debug => $debug );
  $self->render(template => 'protected/profile/groups');
}

=head1 onboarding

structure of svc_details

    $svc_details = {
      $service_name => {
	exists => 0 | 1,   # whether the service entry already existed (1) or was newly created (0)
	added  => [        # present only if exists == 0 and new entries were added
	  {
	    fqdn        => $fqdn,          # fully qualified domain name (associatedDomain)
	    svc_details => {
	      uid          => $uid,        # login name generated or supplied
	      userPassword => $cleartext,  # cleartext password, if generated (or cert CN, if cert-based)
	      # more fields may appear in future if svc_details is expanded
	    },
	  },
	  ...
	],
      },
      ...
    };

=cut

sub onboarding ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);
  # $self->stash( dn_to_onboard => $p->{dn_to_onboard} );

  ##########################################################
  # DRY RUN: dry_run to be set here by hands for debugging #
  ##########################################################
  my $dry_run = 0;

  $self->stash(	dry_run => $dry_run, dn_to_onboard => $self->session->{user_obj}->{dn} );

  my ($ldap, $search, $search_arg, $root);
  if ( $p ) {
    $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
    $search_arg = { base => $p->{dn_to_onboard}, scope => 'base', };
    $search = $ldap->search( $search_arg );
    # $self->h_log($search_arg);
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code && $search->code != LDAP_NO_SUCH_OBJECT;
    $root = $search->entry;
  }

  my $v = $self->validation;

  # On GET (not POST), render the form and stop here
  return $self->render(template => 'protected/profile/onboarding') unless $v->has_data;

  $self->stash( is_submited => 1 );

  my (%debug, $service);
  my $svcs = $self->{app}->{cfg}->{ui}->{onboarding}->{services};
  # $self->h_log($svcs);

  ###########################################
  # what services user does have or doesn't #
  ###########################################
  foreach my $svc (keys %$svcs) {
    foreach my $d (@{$svcs->{$svc}->{fqdn}}) {
      $search_arg = { base => sprintf('authorizedService=%s@%s,%s',
				      $svcs->{$svc}->{svc},
				      $d,
				      $self->session->{user_obj}->{dn}),
		      scope => 'one' };
      # $self->h_log($search_arg);
      $search = $ldap->search( $search_arg );
      $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code && $search->code != LDAP_NO_SUCH_OBJECT;
      if ($search->code && $search->code == LDAP_NO_SUCH_OBJECT) {
	$service->{$svc}->{exists} = 0;
	push @{$debug{ok}}, Umi::Html->fmt("You don't have account for service <mark>%s</mark>, will be created", $svc)
	  if ! $v->has_data;
      } else {
	foreach my $e ($search->entries) {
	  $service->{$svc}->{exists} = 1;
	  push @{$service->{$svc}->{acc}}, $e;
	  push @{$debug{warn}}, Umi::Html->fmt("Service <mark>%s</mark> account, login: <mark>%s</mark>, exists (created on %s)",
					$svc, $e->get_value('uid'), $e->get_value('createTimestamp'))
	    if ! $v->has_data;
	}
      }
    }
  }
  # $self->h_log($service);

  $self->stash( debug => \%debug );

  ########################
  # Generate SSH keypair #
  ########################
  my $k_ssh = $self->h_keygen_ssh;
  # $self->stash(debug => $k_ssh->{debug});
  # $self->h_log($k_ssh);
  # $self->h_log(\%debug);

  my ($svc_details, $br, $s);

  my (%to_enc, $op_dn, $mesg, $op_attrs);
  foreach my $svc (keys %$service) {
    # next if $service->{$svc}->{exists} == 1;

    $p->{authorizedService} = $svcs->{$svc}->{svc};
    $p->{sshKeyText} = $k_ssh->{public} if $svc eq 'ssh-acc';

    foreach my $d (@{$svcs->{$svc}->{fqdn}}) {
      $p->{associatedDomain} = $d;
      if ( $service->{$svc}->{exists} == 0 ) {
	$br = $self->h_branch_add_if_not_exists($p, $ldap, $root, \%debug, $dry_run);
	$s = $self->h_service_add_if_not_exists($p, $ldap, $root, $br, \%debug, $dry_run);
	push @{$svc_details->{$svc}->{added}}, { fqdn => $d, svc_details => $s->{svc_details} };
	$to_enc{ 'svc_' . $svc . $d . $s->{svc_details}->{uid} } = $s->{svc_details}->{userPassword};
      } elsif ( $svc eq 'ssh-acc' ) {
	$op_dn = sprintf('uid=%s,authorizedService=%s@%s,%s',
			 lc(sprintf("%s.%s", $self->session->{user_obj}->{givenname}, $self->session->{user_obj}->{sn})),
			 $svc,
			 $d,
			 $self->session->{user_obj}->{dn});
	$op_attrs = [ add => [ sshPublicKey => $k_ssh->{public} ] ];
	#$self->h_log($add_dn);
	#$self->h_log($add_attrs);
	$mesg = $ldap->modify( $op_dn, $op_attrs );
	push @{$debug{$mesg->{status}}}, $mesg->{message};
      }
    }

    $svc_details->{$svc}->{exists} = $service->{$svc}->{exists} == 1 ? 1 : 0;
  }
  # $self->h_log('DEBUG: ONBOARDING: ssh keypair generated');

  my $root_pwd = $self->h_pwdgen;
  $to_enc{root} = $root_pwd->{clear};
  # $self->h_log($root_pwd);
  # $self->h_log(\%to_enc);
  if ( $dry_run == 0 ) {
    $mesg = $ldap->modify( $self->session->{user_obj}->{dn},
			   [ replace => [ userPassword => $root_pwd->{ssha} ] ] );
    push @{$debug{$mesg->{status}}}, $mesg->{message};
  }
  # $self->h_log('DEBUG: ONBOARDING: root obj password re-generated');

  ##################################################
  # Generate GPG keypair and uload GPG key to LDAP #
  ##################################################
  my $k_gpg = $self->h_keygen_gpg({ name => {
					     real  => sprintf("%s %s",
							      $self->session->{user_obj}->{givenname},
							      $self->session->{user_obj}->{sn}) // "name is absent",
					     email => $self->session->{user_obj}->{mail} // "mail is absent"
					    },
				    to_enc => \%to_enc
				  });
  # $self->stash(debug => $k_gpg->{debug});
  # $self->h_log($k_gpg);

  if ( $dry_run == 0 && exists $k_gpg->{send_key} ) {
    $op_dn = sprintf("pgpCertID=%s,%s",
		     $k_gpg->{send_key}->{pgpCertID},
		     $self->{app}->{cfg}->{ldap}->{base}->{pgp});
    # $self->h_log($k_gpg);
    # %{$op_attrs} = map { $_ => $k_gpg->{send_key}->{$_} } keys %{$k_gpg->{send_key}};
    $op_attrs = { %{ $k_gpg->{send_key} } };
    #$self->h_log($add_dn);
    #$self->h_log($add_attrs);
    $mesg = $ldap->add( $op_dn, $op_attrs );
    push @{$debug{$mesg->{status}}}, $mesg->{message};
  }
  # $self->h_log('DEBUG: ONBOARDING: gpg keypair generated');

  delete $debug{ok};
  delete $service->{$_}->{acc} foreach (keys %$service);

  $self->stash( debug => \%debug,
		root_pwd => $root_pwd->{clear},
		svc_added => $svc_details,
		k_gpg => $k_gpg,
		k_ssh => $k_ssh );

  # $self->h_log('DEBUG: ONBOARDING: end');
  $self->render(template => 'protected/profile/onboarding');
}

sub sargon ($self) {
  my (%debug, $p);
  $p = $self->req->params->to_hash;
  $self->h_log($p);
  foreach (keys %$p) {
     if ( $p->{$_} eq '' ) {
       delete $p->{$_};
     } elsif (ref($p->{$_}) eq 'ARRAY') {
       @{$p->{$_}} = grep { $_ ne "" } @{$p->{$_}};
     }
  }
  $self->h_log($p);

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my %schema_all_attributes = map { $_->{name} => $_ } $ldap->schema->all_attributes;

  my ($sargonUser, $groups, $sargonHost, $err);
  ($sargonUser, $err) = $ldap->all_users;
  push @{$debug{$err->{status}}}, $err->{message} if defined $err;
  undef $err;
  ($groups, $err) = $ldap->all_groups;
  push @{$debug{$err->{status}}}, $err->{message} if defined $err;
  undef $err;
  ($sargonHost, $err) = $ldap->all_hosts;
  push @{$debug{$err->{status}}}, $err->{message} if defined $err;

  $p->{sargonMount} = [$p->{sargonMount}] if exists $p->{sargonMount} && ref($p->{sargonMount}) ne 'ARRAY';
  $p->{sargonMount} = [''] if ! exists $p->{sargonMount};

  $self->stash(
	       sargonUser => $sargonUser,
	       groups => $groups,
	       sargonHost => $sargonHost,
	       sargonMount => $p->{sargonMount},
	       schema => \%schema_all_attributes,
	       debug => \%debug,
	      );

  my $v = $self->validation;
  return $self->render(template => 'protected/sargon/new') unless $v->has_data;

  my $re_cn = qr/^[[:alnum:]_-]+$/;
  $v->required('cn')->like($re_cn);
  $v->error( cn => ['ASCII alnum, - and _ characters only'] ) if $v->error('cn');

  if ( ! $v->has_error ) {
    my $attrs;
    $attrs->{$_} = $p->{$_} foreach keys %$p;
    $attrs->{objectClass} = $self->{app}->{cfg}->{ldap}->{objectClass}->{sargon};

    if ( exists $attrs->{groups} ) {
      my @g = map { '+'.$_ } @{$attrs->{groups}};
      $attrs->{sargonUser} = [ @{$attrs->{sargonUser}}, @g ];
      delete $attrs->{groups};
    }
    if ( exists $attrs->{sargonAllowPrivileged} ) {
      $attrs->{sargonAllowPrivileged} = $attrs->{sargonAllowPrivileged} eq 'on' ? 'TRUE' : 'FALSE';
    }
    $attrs->{sargonNotBefore} .= 'Z' if exists $attrs->{sargonNotBefore};
    $attrs->{sargonNotAfter} .= 'Z' if exists $attrs->{sargonNotAfter};
    $self->h_log($attrs);

    my $msg = $ldap->add(sprintf("cn=%s,%s", $attrs->{cn}, $self->{app}->{cfg}->{ldap}->{base}->{sargon}),
			 $attrs);
    push @{$debug{$msg->{status}}}, $msg->{message};
  }

  $self->stash( debug => \%debug, schema => \%schema_all_attributes );
  $self->render(template => 'protected/sargon/new');

}

=head1 sudo

https://www.sudo.ws/docs/man/sudoers.ldap.man/

=cut

sub sudo ($self) {
  my (%debug, $p);
  $p = $self->req->params->to_hash;
  $self->h_log($p);
  foreach (keys %$p) {
     if ( $p->{$_} eq '' ) {
       delete $p->{$_};
     } elsif (ref($p->{$_}) eq 'ARRAY') {
       @{$p->{$_}} = grep { $_ ne "" } @{$p->{$_}};
     }
  }
  $self->h_log($p);

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my %schema_all_attributes = map { $_->{name} => $_ } $ldap->schema->all_attributes;

  my ($msg, $sudoUser, $groups, $sudoHost, $err);
  ($sudoUser, $err) = $ldap->all_users;
  push @{$debug{$err->{status}}}, $err->{message} if defined $err;
  undef $err;
  unshift @$sudoUser, '', 'ALL';
  ($groups, $err) = $ldap->all_groups;
  push @{$debug{$err->{status}}}, $err->{message} if defined $err;
  undef $err;
  unshift @$groups, '', 'ALL';
  ($sudoHost, $err) = $ldap->all_hosts;
  push @{$debug{$err->{status}}}, $err->{message} if defined $err;
  unshift @$sudoHost, '', 'ALL';

  $p->{sudoCommand} = [$p->{sudoCommand}] if exists $p->{sudoCommand} && ref($p->{sudoCommand}) ne 'ARRAY';
  $p->{sudoCommand} = [''] if ! exists $p->{sudoCommand};

  $p->{sudoOption} = [$p->{sudoOption}] if exists $p->{sudoOption} && ref($p->{sudoOption}) ne 'ARRAY';
  $p->{sudoOption} = [''] if ! exists $p->{sudoOption};

  $self->stash(
	       sudoUser => $sudoUser,
	       groups => $groups,
	       sudoHost => $sudoHost,
	       sudoCommand => $p->{sudoCommand},
	       sudoOption => $p->{sudoOption},
	       schema => \%schema_all_attributes,
	       debug => \%debug,
	      );

  my $v = $self->validation;
  return $self->render(template => 'protected/sudo/new') unless $v->has_data;
  my $re_cn = qr/^[[:alnum:]_-]+$/;
  $v->required('cn')->like($re_cn);
  $v->error( cn => ['ASCII alnum, - and _ characters only'] ) if $v->error('cn');
  $v->error( sudoUser => ['user or group are mandatory'] ) if ! exists $p->{sudoUser} && ! exists $p->{groups};
  $v->error( groups => ['user or group are mandatory'] ) if ! exists $p->{sudoUser} && ! exists $p->{groups};

  if ( ! $v->has_error ) {
    my $attrs;
    $attrs->{$_} = $p->{$_} foreach keys %$p;
    $attrs->{objectClass} = $self->{app}->{cfg}->{ldap}->{objectClass}->{sudo};

    if ( exists $attrs->{groups} ) {
      $attrs->{sudoUser} = '%' . $attrs->{groups};
      delete $attrs->{groups};
    }
    $self->h_log($attrs);

    # $msg = $ldap->add(sprintf("cn=%s,%s", $attrs->{cn}, $self->{app}->{cfg}->{ldap}->{base}->{sargon}),
    #			 $attrs);
    $self->stash(attrs => $attrs);
    push @{$debug{$msg->{status}}}, $msg->{message};
  }

  $self->stash( debug => \%debug, schema => \%schema_all_attributes );
  $self->render(template => 'protected/sudo/new');
}

=head1 audit_dns_zones

AXFR zones configured in config file

=cut

sub audit_dns_zones ($self) {
  my $p = $self->req->params->to_hash;

  my $v = $self->validation;
  return $self->render(template => 'protected/audit/dns') unless $v->has_data;

  my ($zones, $axfr);
  if ( $p->{zone} eq 'all' ) {
    $axfr = $self->h_dns_rr({ type => 'AXFR', ns_custom => 1, with_txt => 1, whole_axfr => 1 })->{success};
  } else {
    $axfr = $self->h_dns_axfr_single_zone($p->{zone}, { type => 'AXFR', ns_custom => 1, with_txt => 1, whole_axfr => 1 })->{success};
  }
  # $self->h_log($_) foreach ($axfr);
  push @$zones, {
		 fqdn => $_,
		 type => $axfr->{$_}->{type},
		 zone => $axfr->{$_}->{zone},
		 rdstring => $axfr->{$_}->{rdstring},
		 txt => $axfr->{$_}->{txt}
		}
    foreach (sort keys %{$axfr});

  $self->render( template => 'protected/audit/dns', zones => $zones );
}

=head1 audit_dns_chart

Domain occurrence frequency in LDAP objects

=cut

sub audit_dns_chart ($self) {
  my %debug;
  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my ($data, $err) = $ldap->all_hosts('frequencies');
  push @{$debug{error}}, @$err if defined $err;
  # $self->h_log($data);

  my $top_n = $self->{app}->{cfg}->{tool}->{dns}->{chart}->{top_number};
  my @top_pairs = sort { $data->{$b} <=> $data->{$a} } keys %$data;
  splice(@top_pairs, $top_n) if @top_pairs > $top_n;

  my %filtered = map { $_ => $data->{$_} } @top_pairs;

  $self->render( template => 'protected/audit/chart_dns',
		 debug => \%debug,
		 freq => encode_json(\%filtered) );
}

=head1 audit_ages_chart

personnel age chart

=cut

sub audit_ages_chart ($self) {
  my $p = $self->req->params->to_hash;
  # $self->h_log($self->stash('state'));
  my $filter;
  if ( defined $self->stash('state') ) {
    if ( $self->stash('state') eq 'active' ) {
      $filter = sprintf("(!(gidNumber=%s))",
			$self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber});
    } elsif ( $self->stash('state') eq 'disabled' ) {
      $filter = sprintf("(gidNumber=%s)",
			$self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber});
    } else {
      $filter = '(objectClass=*)';
    }
  }

  my %debug;
  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{acc_root},
		     filter => $filter,
		     scope => 'one',
		     attrs => [qw(uid umiUserDateOfBirth umiUserGender) ] };
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  # $self->h_log($search->count);

  my %ages;
  foreach ($search->entries) {
    # $self->h_log( $_->get_value('umiUserDateOfBirth') );
    my $age = $_->exists('umiUserDateOfBirth') ? $self->h_years_since( $_->get_value('umiUserDateOfBirth') ) : 0;
    my $gen = $_->exists('umiUserGender') ? $_->get_value('umiUserGender') : 0;
    $ages{ $_->get_value('uid') } = { age => $age, gender => $gen };
  }


  # $self->h_log(\%ages);

  $self->render( template => 'protected/audit/chart_ages', debug => \%debug, chart => encode_json(\@{[values %ages]}) );
}

=head1 audit_services_chart

services ration

=cut

sub audit_services_chart ($self) {
  my $p = $self->req->params->to_hash;
  # $self->h_log($self->stash('state'));

  my %debug;
  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
  my $filter;
  if ( defined $self->stash('service') ) {
    if ( $self->stash('service') eq 'all' ) {
      $filter = '(&(authorizedService=*@*)(|(objectClass=inetOrgPerson)(objectClass=uidObject)))';
    } else {
      $filter = sprintf('(&(authorizedService=%s@*)(|(objectClass=inetOrgPerson)(objectClass=uidObject)))', $self->stash('service'));
    }
  }
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{acc_root},
		     filter => $filter,
		     scope => 'sub',
		     attrs => [qw(authorizedService) ] };
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  # $self->h_log($search->count);

  my %svc;
  foreach ($search->entries) {
    my ($k, $v) = split /@/, $_->get_value('authorizedService');
    $svc{$k}{$v}++;
    # $self->h_log( $_->get_value('umiUserDateOfBirth') );
  }

  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{acc_root},
		  filter => sprintf("(!(gidNumber=%s))",
				    $self->{app}->{cfg}->{ldap}->{defaults}->{group}->{blocked}->{gidnumber}),
		  scope => 'one',
		  attrs => [qw(mail) ] };
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  foreach ($search->entries) {
    if ($_->exists('mail')) {
      my ($k, $v) = split /@/, $_->get_value('mail');
      $svc{mail}{$v}++;
      # $self->h_log( $_->get_value('umiUserDateOfBirth') );
    }
  }

  # $self->h_log(\%svc);

  $self->render( template => 'protected/audit/chart_services', debug => \%debug, chart => encode_json(\%svc) );
}

=head1 audit_gpg_keys



=cut

sub audit_gpg_keys ($self) {
  my $p = $self->req->params->to_hash;
  my $reqpath = $self->req->url->to_abs->path;
  my ($filter, $state);

  ### PROFILE TO GET:
  if ($self->stash->{key} eq 'all') {
    $filter = '(pgpCertId=*)';
  } elsif ($self->stash->{key} eq 'expired') {
    $filter = '(pgpCertId=*)';
    $state = $self->stash->{key};
  } elsif ($self->stash->{key} eq 'active') {
    $filter = '(pgpCertId=*)';
    $state = $self->stash->{key};
  } elsif ($self->stash->{key} ne '') {
    $filter = sprintf("(pgpUserID=*%s*)", $self->stash->{key});
    } else {
  }

  # $self->h_log($self->stash->{key});

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my $attrs = [qw(pgpCertID pgpKeyID pgpUserID pgpKeyCreateTime pgpKeyExpireTime pgpKey)];
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{pgp},
		     filter => $filter,
		     attrs => $attrs};
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;

  my %gpg;
  my $now = localtime;
  foreach ($search->entries) {
    my $exp_ts = $_->get_value('pgpKeyExpireTime') if $_->exists('pgpKeyExpireTime');
    # $self->h_log($exp_ts);
    my $exp = Time::Piece->strptime($exp_ts, '%Y%m%d%H%M%SZ') if defined $exp_ts;

    next if $self->stash->{key} eq 'active'  && defined $exp && $now > $exp;
    next if $self->stash->{key} eq 'expired' && ((defined $exp && $now < $exp) || ! defined $exp);

    $gpg{$_->get_value('pgpCertID')} = {
					pgpKeyID => $_->get_value('pgpKeyID'),
					pgpUserID => $_->get_value('pgpUserID'),
					pgpKeyCreateTime => $_->get_value('pgpKeyCreateTime'),
					pgpKeyExpireTime => $exp_ts // '',
				       };
    }

  return $self->render( template => 'protected/audit/gpg', gpg => \%gpg );
}

=head1 docker_registry_group_new

creates a new docker repository namespace

=cut

sub docker_registry_group ($self) {
  my (%debug, $p);
  $p = $self->h_nested_params;
  $self->h_log($p);

  # Clean up empty strings
  foreach (keys %$p) {
    delete $p->{$_} if defined $p->{$_} && $p->{$_} eq '';
  }

  # ==============================================================================
  # $unwrap_scalar: Extracts a single scalar string from nested array structures
  # ==============================================================================
  my $unwrap_scalar = sub ($v) {
    while (ref $v eq 'ARRAY') {
      $v = $v->[0];
    }
    return defined $v ? trim($v) : '';
  };

  # ==============================================================================
  # $unwrap_list: Normalizes multi-select / array form fields into a 1D array ref
  # ==============================================================================
  my $unwrap_list = sub ($v) {
    return [] unless defined $v;
    while (ref $v eq 'ARRAY' && scalar @$v == 1 && ref $v->[0] eq 'ARRAY') {
      $v = $v->[0];
    }
    my $list = ref $v eq 'ARRAY' ? $v : [$v];
    return [ grep { defined && length } @$list ];
  };

  # Resolve DN if accessed via route parameter (e.g. /modify/:mod_cn)
  my $mod_cn = $self->param('mod_cn');
  if (defined $mod_cn && length $mod_cn) {
    $p->{dn_to_modify_docker_registry_group} = sprintf(
      "cn=%s,%s",
      $mod_cn,
      $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group}
    );
  }

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my ($search, $search_arg);
  my ($memberUid, $err) = $ldap->all_users({
    with => 'svc',
    svc  => { as => 'web@tools.norse.co', rest => '(objectClass=uidObject)' }
  });
  push @{$debug{$err->{status}}}, $err->{message}->{html} if defined $err;
  undef $err;

  my @members_orig = sort map { $_->[1] } @$memberUid;

  # Prepend currently logged-in user to the top of the dropdown options
  my $login_uid = $self->session('uid');
  if ($login_uid) {
    @members_orig = grep { $_ ne $login_uid } @members_orig;
    unshift @members_orig, $login_uid;
  }

  # Unpack form parameters into clean, normalized variables
  my $cn          = $unwrap_scalar->($p->{cn});
  my $description = $unwrap_scalar->($p->{description});
  my $members     = $unwrap_list->($p->{members});
  my $permissions = $unwrap_list->($p->{permissions});

  # Default stash initialization with normalized inputs to persist form state
  $self->stash(
    debug            => \%debug,
    cn               => $cn,
    description      => $description,
    members          => $members,
    permissions      => $permissions,
    permissions_orig => [qw(pull push delete create)],
    members_orig     => \@members_orig,
  );

  if ( ! exists $p->{dn_to_modify_docker_registry_group} ) {
    ####################################################
    # NEW object creation                              #
    ####################################################
    $self->stash(docker_registry_group_new_params => $p);

    my $v = $self->validation;
    return $self->render(template => 'protected/docker/registry/docker_registry_group_new') unless $v->has_data;

    $v->required('cn')->check('size', 2, 50)->check('like', qr/^[A-Za-z0-9._-]+$/);
    $v->error( cn => ['Must be 2-50 characters in length and can be only ASCII characters: A-Za-z0-9.-_'] )
      if $v->error('cn');

    $v->error( members => ['at least one member is expected'] ) unless @$members;
    $v->error( permissions => ['at least one permission is expected'] ) unless @$permissions;

    if ( ! $v->has_error ) {
      $search_arg = {
	base   => $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group},
	filter => "(cn=" . $cn . ")",
	scope  => "one",
	attrs  => ['cn']
      };
      $search = $ldap->search( $search_arg );
      $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
      $v->error( cn => ['Repository group with such name exists'] ) if $search->count > 0;
    }

    return $self->render(template => 'protected/docker/registry/docker_registry_group_new') if $v->has_error;

    my $dn    = sprintf("cn=%s,%s", lc $cn, $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group});
    my $attrs = {
      objectClass          => $self->{app}->{cfg}->{ldap}->{objectClass}->{docker_registry_group},
      cn                   => lc $cn,
      ostiariusMemberName  => $members,
      description          => length $description ? $description : 'no description',
      ostiariusPermissions => $permissions,
    };
    $self->h_log($attrs);

    my $msg = $ldap->add( $dn, $attrs );
    push @{$debug{$msg->{status}}}, $msg->{message}->{html} if ref $msg;
    $self->stash(
      debug                               => \%debug,
      dn_to_modify_docker_registry_group => $dn,
    );

  } else {
    ####################################################
    # object MODIFICATION                              #
    ####################################################
    my $gr_dn = $p->{dn_to_modify_docker_registry_group};
    $self->stash( dn_to_modify_docker_registry_group => $gr_dn );

    # Search LDAP group entry safely inside modification scope
    $search_arg = { base => $gr_dn, scope => 'base' };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    my $gr_e = $search->entry;

    if ( ! $gr_e ) {
      push @{$debug{error}}, "Group not found for DN: $gr_dn";
      return $self->render(template => 'protected/docker/registry/docker_registry_group_new');
    }

    my $ldap_cn          = $gr_e->get_value('cn');
    my $ldap_description = $gr_e->get_value('description') // '';
    my $ldap_members     = $gr_e->get_value('ostiariusMemberName', asref => 1) // [];
    my $ldap_permissions = $gr_e->get_value('ostiariusPermissions', asref => 1) // [];

    # Initial GET / Load: populate form from LDAP entry
    if ( scalar keys %$p == 1 ) {
      $self->stash(
	cn               => $ldap_cn,
	description      => $ldap_description,
	members          => $ldap_members,
	permissions      => $ldap_permissions,
	members_orig     => \@members_orig,
	permissions_orig => [qw(pull push delete create)],
      );
    } else {
      # Form POST: Calculate and apply LDAP attribute diffs
      my @changes;

      # 1. Description diff
      if ($description ne $ldap_description) {
	push @changes, replace => [ description => (length $description ? $description : []) ];
      }

      # 2. Members diff
      my $mem_diff = $self->h_array_diff($ldap_members, $members);
      if (@{$mem_diff->{added}}) {
	push @changes, add => [ ostiariusMemberName => $mem_diff->{added} ];
      }
      if (@{$mem_diff->{removed}}) {
	push @changes, delete => [ ostiariusMemberName => $mem_diff->{removed} ];
      }

      # 3. Permissions diff
      my $perm_diff = $self->h_array_diff($ldap_permissions, $permissions);
      if (@{$perm_diff->{added}}) {
	push @changes, add => [ ostiariusPermissions => $perm_diff->{added} ];
      }
      if (@{$perm_diff->{removed}}) {
	push @changes, delete => [ ostiariusPermissions => $perm_diff->{removed} ];
      }

      if (@changes) {
	my $msg = $ldap->modify($gr_dn, \@changes);
	push @{$debug{$msg->{status}}}, [ $msg->{message}->{html}, $self->h_np(\@changes) ] if ref $msg;

	# Refresh entry after modification
	$search = $ldap->search( $search_arg );
	$self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
	$gr_e = $search->entry;

	$ldap_description = $gr_e->get_value('description') // '';
	$ldap_members     = $gr_e->get_value('ostiariusMemberName', asref => 1) // [];
	$ldap_permissions = $gr_e->get_value('ostiariusPermissions', asref => 1) // [];
      }

      $self->stash(
	cn               => $ldap_cn,
	description      => $ldap_description,
	members          => $ldap_members,
	permissions      => $ldap_permissions,
	members_orig     => \@members_orig,
	permissions_orig => [qw(pull push delete create)],
      );
    }
  }

  $self->render(template => 'protected/docker/registry/docker_registry_group_new');
}

###sub docker_registry_group ($self) {
###  my (%debug, $p);
###  # my $pp = $self->req->params->to_hash;
###  # $self->h_log($pp);
###  $p = $self->h_nested_params;
###  # $self->h_log($p);
###  foreach (keys %$p) {
###    delete $p->{$_} if $p->{$_} eq '';
###  }
###  # $self->h_log($p);
###
###  my $mod_cn = $self->param('mod_cn');
###  $p->{dn_to_modify_docker_registry_group} =
###    sprintf("cn=%s,%s",
###	    $mod_cn,
###	    $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group})
###    if defined $mod_cn;
###  $self->h_log($p);
###
###  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );
###
###  my ($i, $l, $r, $memberUid, $err, $msg, $search, $search_arg);
###  ($memberUid, $err) = $ldap->all_users({with => 'svc', svc => {as => 'web@tools.norse.co', rest => '(objectClass=uidObject)'}});
###  push @{$debug{$err->{status}}}, $err->{message} if defined $err;
###  undef $err;
###  my @members_orig = sort map { $_->[1] } @$memberUid;
###  # $self->h_log(\@members_orig);
###
###  $search_arg = { base => $p->{dn_to_modify_docker_registry_group} };
###  $search = $ldap->search( $search_arg );
###  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
###  my $obj = $search->as_struct;
###  my $attrs = $obj->{$p->{dn_to_modify_docker_registry_group}};
###  # $self->h_log($attrs);
###
###  $self->stash( debug => \%debug,
###		description => '',
###		members => [],
###		permissions => [],
###		permissions_orig => [qw(pull push delete create)],
###		members_orig => \@members_orig);
###
###  if ( ! exists $p->{dn_to_modify_docker_registry_group} ) {
###    ####################################################
###    # NEW object creation                              #
###    ####################################################
###    # $self->h_log($p);
###    $self->stash(docker_registry_group_new_params => $p, members => \@members_orig);
###
###
###    my $v = $self->validation;
###    return $self->render(template => 'protected/docker/registry/docker_registry_group_new') unless $v->has_data;
###
###    $v->required('cn')->check('size', 2, 50)->check('like', qr/^[A-Za-z0-9._-]+$/);
###    $v->error( cn   => ['Must be 2-50 charaters in length and can be only ASCII characters: A-Za-z0-9.-_'] )
###      if $v->error('cn');
###    $v->error( members => ['at least one member is expected'] ) if ! exists $p->{members};
###    $v->error( permissions => ['at least one permission is expected'] ) if ! exists $p->{permissions};
###    # $self->h_log($v->error);
###
###    if ( ! $v->has_error ) {
###      $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group},
###		      filter => "(cn=" . $p->{cn} . ")",
###		      scope => "one",
###		      attrs => ['cn'] };
###      $search = $ldap->search( $search_arg );
###      $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
###      $v->error(cn => ['Repository group with such name exists']) if $search->count > 0;
###
###      my $attrs =
###	{
###	 objectClass => $self->{app}->{cfg}->{ldap}->{objectClass}->{docker_registry_group},
###	 cn => lc $p->{cn},
###	 ostiariusMemberName => $p->{members},
###	 description => $p->{description} ne '' ? $p->{description} : 'no description',
###	 ostiariusPermissions => $p->{permissions}
###	};
###      $self->h_log($attrs);
###
###      my $dn = sprintf("cn=%s,%s", lc $p->{cn}, $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group});
###      my $msg = $ldap->add( $dn, $attrs );
###      push @{$debug{$msg->{status}}}, $msg->{message};
###      $self->stash(debug => \%debug);
###    }
###  } else {
###    ####################################################
###    # object MODIFICATION (Cartesian product grouping) #
###    ####################################################
###    if ( keys %$p > 1 ) {
###      #$self->h_log($p);
###      #$self->h_log($attrs);
###      my ($add, $delete, $changes) = ([], [], []);
###
###      my $diff = $self->h_array_diff($attrs->{ostiariusmembername}, $p->{members});
###      #$self->h_log($diff);
###      if ( @{$diff->{added}} ) {
###	push @$add, ostiariusmembername => $diff->{added};
###      }
###      if ( @{$diff->{removed}} ) {
###	push @$delete, ostiariusmembername => $diff->{removed};
###      }
###
###      $diff = $self->h_array_diff($attrs->{ostiariuspermissions}, $p->{permissions});
###      #$self->h_log($diff);
###      if ( @{$diff->{added}} ) {
###	push @$add, ostiariuspermissions => $diff->{added};
###      }
###      if ( @{$diff->{removed}} ) {
###	push @$delete, ostiariuspermissions => $diff->{removed};
###      }
###
###      push @$changes, add => $add if @$add;
###      push @$changes, delete => $delete if @$delete;
###
###      if (@$changes) {
###	# $self->h_log($changes);
###	my $msg = $ldap->modify($p->{dn_to_modify_docker_registry_group}, $changes);
###	$self->stash(debug => {$msg->{status} => [ $msg->{message}, $self->h_np($changes) ]});
###
###	$search_arg = { base => $p->{dn_to_modify_docker_registry_group} };
###	$search = $ldap->search( $search_arg );
###	$self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
###	$obj   = $search->as_struct;
###	$attrs = $obj->{$p->{dn_to_modify_docker_registry_group}};
###      }
###
###    }
###
###    $self->stash( dn_to_modify_docker_registry_group => $p->{dn_to_modify_docker_registry_group},
###		  cn               => $attrs->{cn}->[0],
###		  description      => $attrs->{description}->[0],
###		  members          => $attrs->{ostiariusmembername},
###		  permissions      => $attrs->{ostiariuspermissions},
###		  members_orig     => \@members_orig );
###  }
###
###  $self->render(template => 'protected/docker/registry/docker_registry_group_new'); #, layout => undef);
###}
###

=head1 docker_registry_namespace

create/modify docker repository namespace infrastructure

=cut

sub docker_registry_namespace ($self) {
  my (%debug, $p);
  $p = $self->h_nested_params;
  $self->h_log($p);

  # Clean up empty strings
  foreach (keys %$p) {
    delete $p->{$_} if defined $p->{$_} && $p->{$_} eq '';
  }
  #$self->h_log($p);

  my $mod_cn = $self->param('mod_cn');
  $p->{dn_to_modify_docker_registry_namespace} =
    sprintf("cn=%s,%s",
	    $mod_cn,
	    $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_namespace})
    if defined $mod_cn;
  $self->h_log($p);

  # ==============================================================================
  # $unwrap_scalar
  #
  # PURPOSE:
  #   Extracts a single scalar string from nested array structures generated by
  #   Mojolicious's $c->h_nested_params for single-value inputs (text fields, textareas).
  #
  # BEHAVIOR:
  #   - Recursively unwraps nested array wrappers (e.g., [['my_value']] -> 'my_value')
  #   - Trims leading/trailing whitespace
  #   - Returns an empty string '' if the value is undefined or empty
  #
  # INPUT / OUTPUT EXAMPLES:
  #   $unwrap_scalar->([['  my_namespace  ']])  => 'my_namespace'
  #   $unwrap_scalar->([])                      => ''
  #   $unwrap_scalar->(undef)                   => ''
  # ==============================================================================
  my $unwrap_scalar = sub ($v) {
    while (ref $v eq 'ARRAY') {
      $v = $v->[0];
    }
    return defined $v ? trim($v) : '';
  };

  # ==============================================================================
  # $unwrap_list
  #
  # PURPOSE:
  #   Normalizes multi-select / array form fields from $c->h_nested_params into
  #   a flat 1D array reference.
  #
  # BEHAVIOR:
  #   - Strips redundant outer single-element array wrappers: [[['pull', 'push']]] -> ['pull', 'push']
  #   - Ensures the return type is always an ARRAY ref (wraps standalone scalars into [$v])
  #   - Filters out undefined values, empty strings, and unselected options
  #
  # INPUT / OUTPUT EXAMPLES:
  #   $unwrap_list->([[ ['pull', '', undef, 'push'] ]]) => ['pull', 'push']
  #   $unwrap_list->('single_val')                     => ['single_val']
  #   $unwrap_list->(undef)                            => []
  # ==============================================================================
  my $unwrap_list = sub ($v) {
    return [] unless defined $v;
    while (ref $v eq 'ARRAY' && scalar @$v == 1 && ref $v->[0] eq 'ARRAY') {
      $v = $v->[0];
    }
    my $list = ref $v eq 'ARRAY' ? $v : [$v];
    return [ grep { defined && length } @$list ];
  };

  my $ldap = Umi::Ldap->new( $self->{app}, $self->session('uid'), $self->session('pwd') );

  my ($search, $search_arg);
  my ($memberUid_orig, $err) = $ldap->all_users({with => 'svc', svc => {as => 'web@tools.norse.co', rest => '(objectClass=uidObject)'}});
  push @{$debug{$err->{status}}}, $err->{message} if defined $err;
  undef $err;

  my @memberUid_orig = sort map { $_->[1] } @$memberUid_orig;

  # Prepend the currently logged-in user to the top of the members list
  my $login_uid = $self->session('uid');
  if ($login_uid) {
    @memberUid_orig = grep { $_ ne $login_uid } @memberUid_orig;
    unshift @memberUid_orig, $login_uid;
  }

  my ($repositories_orig, %seen);
  $search_arg = {
    base   => $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_namespace},
    filter => "(ostiariusRepository=*)",
    attrs  => ['ostiariusRepository']
  };
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
  push
    @$repositories_orig,
    grep { !$seen{$_}++ }
    @{$_->get_value('ostiariusRepository', asref => 1)}
    foreach ($search->entries);
  @$repositories_orig = sort @$repositories_orig;

  # Unpack group parameters cleanly into flat data structures
  my ($gr_cn, $gr_description, $repositories, $memberUid, $permissions) = ([], [], [], [[]], [[]]);

  if (exists $p->{gr_cn} || exists $p->{permissions} || exists $p->{memberUid}) {
    my $num_groups = 1;
    $num_groups = scalar @{$p->{gr_cn}} if ref $p->{gr_cn} eq 'ARRAY' && scalar @{$p->{gr_cn}} > $num_groups;
    $num_groups = scalar @{$p->{permissions}} if ref $p->{permissions} eq 'ARRAY' && scalar @{$p->{permissions}} > $num_groups;
    $num_groups = scalar @{$p->{memberUid}} if ref $p->{memberUid} eq 'ARRAY' && scalar @{$p->{memberUid}} > $num_groups;

    $gr_cn          = [ map { $unwrap_scalar->($p->{gr_cn}->[$_]) } 0 .. ($num_groups - 1) ];
    $gr_description = [ map { $unwrap_scalar->($p->{gr_description}->[$_]) } 0 .. ($num_groups - 1) ];
    $permissions    = [ map { $unwrap_list->($p->{permissions}->[$_]) } 0 .. ($num_groups - 1) ];
    $memberUid      = [ map { $unwrap_list->($p->{memberUid}->[$_]) } 0 .. ($num_groups - 1) ];
  }

  my $ns_cn = $p->{ns_cn} if exists $p->{ns_cn};
  my $ns_description = $p->{ns_description} if exists $p->{ns_description};

  # Populate stash with unwrapped arrays so template re-renders all groups correctly
  $self->stash(
    debug            => \%debug,
    ns_cn            => $ns_cn,
    ns_description   => $ns_description,
    gr_cn            => $gr_cn,
    gr_description   => $gr_description,
    memberUid        => $memberUid,
    permissions      => $permissions,
    memberUid_orig   => \@memberUid_orig,
    permissions_orig => [qw(pull push delete create)],
    repositories     => $repositories,
    repositories_orig => $repositories_orig,
  );

  if ( ! exists $p->{dn_to_modify_docker_registry_namespace} ) {
    ####################################################
    # NEW object creation                              #
    ####################################################
    $self->stash(docker_registry_namespace_params => $p);

    my $v = $self->validation;
    return $self->render(template => 'protected/docker/registry/docker_registry_namespace') unless $v->has_data;

    # Namespace Name Validation
    $v->required('ns_cn')->check('size', 2, 50)->check('like', qr/^[A-Za-z0-9._-]+$/);
    $v->error( ns_cn => ['Must be 2-50 characters in length and can be only ASCII characters: A-Za-z0-9.-_'] )
      if $v->error('ns_cn');
    $v->required('repository');

    $search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_namespace},
		    filter => "(cn=" . $p->{ns_cn} . ")",
		    scope => "one",
		    attrs => ['cn'] };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    $v->error(ns_cn => ['Repository namespace with such name already exists']) if $search->count > 0;

    # Validate group details per group index
    if ( ! $self->h_is_empty_nested_arr($gr_cn) ) {
      for my $i (0 .. $#$gr_cn) {
	my $gname = $gr_cn->[$i];

	# Group name format validation
	if ( length $ns_cn && $gname !~ /^\Q$ns_cn\E-([A-Za-z0-9._-]+)$/ ) {
	  $v->error( "gr_cn[$i]" => ["Group name must be in format '${ns_cn}-YYY' (e.g. '${ns_cn}-owner')"] );
	} elsif ( ! length $gname ) {
	  $v->error( "gr_cn[$i]" => ['Group name is required'] );
	}

	# Permissions validation per group
	$v->error( "permissions[$i]" => ['At least one permission is required'] )
	  if ! defined $permissions->[$i] || ! @{$permissions->[$i]};

	# Members validation per group
	$v->error( "memberUid[$i]" => ['At least one member is required'] )
	  if ! defined $memberUid->[$i] || ! @{$memberUid->[$i]};

	$search_arg = { base => $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group},
			filter => "(cn=" . $gname . ")",
			scope => "one",
			attrs => ['cn'] };
	$search = $ldap->search( $search_arg );
	$self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
	$v->error( "gr_cn[$i]" => ['Repository group with such name exists'] ) if $search->count > 0;

      }
    } else {
      $v->error( gr_cn => ['At least one group is required'] );
    }

    return $self->render(template => 'protected/docker/registry/docker_registry_namespace') if $v->has_error;

    my $obj = {
	       ns => {
		      dn => sprintf("cn=%s,%s", $ns_cn,$self->{app}->{cfg}->{ldap}->{base}->{docker_registry_namespace}),
		      attrs => {
				cn                  => $ns_cn,
				description         => $ns_description,
				ostiariusNamespace  => $ns_cn,
				ostiariusRepository => [ ref $p->{repository} eq 'ARRAY' ? @{$p->{repository}} : () ],
				objectClass         => $self->{app}->{cfg}->{ldap}->{objectClass}->{docker_registry_namespace}
			       }
		     },
	       gr => []
	      };

    for ( my $i = 0; $i < scalar @$gr_cn; $i++ ) {
      my $g = {
	       dn => sprintf("cn=%s,%s", $ns_cn,$self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group}),
	       attrs => {
			 cn                   => $gr_cn->[$i],
			 description          => $gr_description->[$i],
			 objectClass          => $self->{app}->{cfg}->{ldap}->{objectClass}->{docker_registry_group},
			 ostiariusNamespace   => $ns_cn,
			 ostiariusMemberName  => $memberUid->[$i],
			 ostiariusPermissions => $permissions->[$i],
			}
	      };
      push @{$obj->{gr}}, $g;
    }

    push @{$debug{debug}}, $self->h_np($obj);
    $self->h_log($obj);

    $self->stash( dn_to_modify_docker_registry_namespace => sprintf("cn=%s,%s", $ns_cn,$self->{app}->{cfg}->{ldap}->{base}->{docker_registry_namespace}) );

    my $msg = $ldap->add( $obj->{ns}->{dn}, $obj->{ns}->{attrs});
    push @{$debug{$msg->{status}}}, $msg->{message};

    foreach (@{$obj->{gr}}) {
      $msg = $ldap->add( $_->{dn}, $_->{attrs});
      push @{$debug{$msg->{status}}}, $msg->{message};
    }

  } else {
    ####################################################
    # MODIFICATION MODE (LDAP Updates)                  #
    ####################################################
    my $ns_dn = $p->{dn_to_modify_docker_registry_namespace};
    $self->stash( dn_to_modify_docker_registry_namespace => $ns_dn );

    # 1. Fetch current Namespace entry from LDAP
    $search_arg = { base => $ns_dn, scope => 'base' };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    my $ns_e = $search->entry;
    my $ns_cn_val = $ns_e->get_value('cn');

    # 2. Fetch current child Group entries from LDAP
    $search_arg = {
      base   => $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group},
      filter => 'cn=' . $ns_cn_val . '-*'
    };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;

    my %ldap_groups;
    foreach my $e ($search->entries) {
      my $gcn = $e->get_value('cn');
      $ldap_groups{$gcn} = {
	entry               => $e,
	dn                  => $e->dn,
	description         => $e->get_value('description') // '',
	ostiariusMemberName  => $e->get_value('ostiariusMemberName', asref => 1) // [],
	ostiariusPermissions => $e->get_value('ostiariusPermissions', asref => 1) // [],
      };
    }

    # Initial page render check (before any submit button press)
    if ( scalar keys %$p == 1 ) {
      my (@ldap_gr_cn, @ldap_gr_description, @ldap_memberUid, @ldap_permissions);
      foreach my $gcn (sort keys %ldap_groups) {
	push @ldap_gr_cn,          $gcn;
	push @ldap_gr_description, $ldap_groups{$gcn}->{description};
	push @ldap_memberUid,      $ldap_groups{$gcn}->{ostiariusMemberName};
	push @ldap_permissions,    $ldap_groups{$gcn}->{ostiariusPermissions};
      }

      $self->stash(
	debug             => \%debug,
	ns_cn             => $ns_cn_val,
	ns_description    => $ns_e->get_value('description') // '',
	gr_cn             => \@ldap_gr_cn,
	gr_description    => \@ldap_gr_description,
	memberUid         => \@ldap_memberUid,
	permissions       => \@ldap_permissions,
	memberUid_orig    => \@memberUid_orig,
	permissions_orig  => [qw(pull push delete create)],
	repositories      => $ns_e->get_value('ostiariusRepository', asref => 1) // [],
	repositories_orig => $repositories_orig,
      );

    } else {
      # --------------------------------------------------
      # Form Submitted: Compute & Apply LDAP Changes
      # --------------------------------------------------

      # Map submitted groups by CN
      my %submitted_groups;
      for my $i (0 .. $#$gr_cn) {
	my $gname = $gr_cn->[$i];
	next unless length $gname;
	$submitted_groups{$gname} = {
				     cn                   => $gname,
				     description          => $gr_description->[$i] // '',
				     ostiariusMemberName  => $memberUid->[$i] // [],
				     ostiariusPermissions => $permissions->[$i] // [],
				    };
      }

      # A. Process Namespace Object Modifications
      my $submitted_repos    = $unwrap_list->($p->{repository});
      my $ldap_repos         = $ns_e->get_value('ostiariusRepository', asref => 1) // [];
      my $repo_diff          = $self->h_array_diff($ldap_repos, $submitted_repos);

      my $submitted_ns_descr = $unwrap_scalar->($p->{ns_description});
      my $ldap_ns_descr      = $ns_e->get_value('description') // '';

      my @ns_changes;
      if (@{$repo_diff->{added}}) {
	push @ns_changes, add => [ ostiariusRepository => $repo_diff->{added} ];
      }
      if (@{$repo_diff->{removed}}) {
	push @ns_changes, delete => [ ostiariusRepository => $repo_diff->{removed} ];
      }
      if ($submitted_ns_descr ne $ldap_ns_descr) {
	push @ns_changes, replace => [ description => ($submitted_ns_descr ne '' ? $submitted_ns_descr : []) ];
      }

      if (@ns_changes) {
	my $msg = $ldap->modify($ns_dn, \@ns_changes);
	push @{$debug{$msg->{status}}}, $msg->{message}->{html} if ref $msg;
	$self->h_log('DEBUG: here we modify: ' . $ns_dn);
	$self->h_log(\@ns_changes);
      }

      # B. Process Group Deletions ($ldap->del)
      for my $gcn (keys %ldap_groups) {
	unless (exists $submitted_groups{$gcn}) {
	  my $del_dn = $ldap_groups{$gcn}->{dn};
	  $self->h_log('DEBUG: here we delete: ' . $del_dn);
	  my $msg = $ldap->del($del_dn);
	  push @{$debug{$msg->{status}}}, "Deleted group $gcn: ", $msg->{message} if ref $msg;
	}
      }

      # C. Process Group Additions ($ldap->add)
      for my $gcn (keys %submitted_groups) {
	unless (exists $ldap_groups{$gcn}) {
	  my $gdata  = $submitted_groups{$gcn};
	  my $add_dn = sprintf("cn=%s,%s", $gcn, $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group});
	  my $attrs  = {
			cn                   => $gcn,
			description          => $gdata->{description} ne '' ? $gdata->{description} : 'no description',
			objectClass          => $self->{app}->{cfg}->{ldap}->{objectClass}->{docker_registry_group},
			ostiariusNamespace   => $ns_cn_val,
			ostiariusMemberName  => $gdata->{ostiariusMemberName},
			ostiariusPermissions => $gdata->{ostiariusPermissions},
		       };
	  my $msg = $ldap->add($add_dn, $attrs);
	  push @{$debug{$msg->{status}}}, "Added group $gcn: " . ($msg->{message} // 'OK') if ref $msg;
	  $self->h_log('DEBUG: here we add: ' . $add_dn);
	}
      }

      # D. Process Group Modifications ($ldap->modify)
      for my $gcn (keys %submitted_groups) {
	if (exists $ldap_groups{$gcn}) {
	  my $gdata  = $submitted_groups{$gcn};
	  my $ldap_g = $ldap_groups{$gcn};
	  my @g_changes;

	  # Description diff
	  if ($gdata->{description} ne $ldap_g->{description}) {
	    push @g_changes, replace => [ description => ($gdata->{description} ne '' ? $gdata->{description} : []) ];
	  }

	  # Members diff
	  my $mem_diff = $self->h_array_diff($ldap_g->{ostiariusMemberName}, $gdata->{ostiariusMemberName});
	  if (@{$mem_diff->{added}}) {
	    push @g_changes, add => [ ostiariusMemberName => $mem_diff->{added} ];
	  }
	  if (@{$mem_diff->{removed}}) {
	    push @g_changes, delete => [ ostiariusMemberName => $mem_diff->{removed} ];
	  }

	  # Permissions diff
	  my $perm_diff = $self->h_array_diff($ldap_g->{ostiariusPermissions}, $gdata->{ostiariusPermissions});
	  if (@{$perm_diff->{added}}) {
	    push @g_changes, add => [ ostiariusPermissions => $perm_diff->{added} ];
	  }
	  if (@{$perm_diff->{removed}}) {
	    push @g_changes, delete => [ ostiariusPermissions => $perm_diff->{removed} ];
	  }

	  if (@g_changes) {
	    my $msg = $ldap->modify($ldap_g->{dn}, \@g_changes);
	    push @{$debug{$msg->{status}}}, $msg->{message}->{html} if ref $msg;
	    $self->h_log('DEBUG: here we modify: ' . $ldap_g->{dn});
	    $self->h_log(\@g_changes);
	  }
	}
      }

      # E. Re-query LDAP to refresh stash with updated state
      $search_arg = { base => $ns_dn, scope => 'base' };
      $search = $ldap->search( $search_arg );
      $ns_e = $search->entry;

      $search_arg = {
		     base   => $self->{app}->{cfg}->{ldap}->{base}->{docker_registry_group},
		     filter => 'cn=' . $ns_cn_val . '-*'
		    };
      $search = $ldap->search( $search_arg );

      my (@refreshed_gr_cn, @refreshed_gr_descr, @refreshed_members, @refreshed_perms);
      foreach my $e ($search->entries) {
	push @refreshed_gr_cn,    $e->get_value('cn');
	push @refreshed_gr_descr, $e->get_value('description') // '';
	push @refreshed_members,  $e->get_value('ostiariusMemberName', asref => 1) // [];
	push @refreshed_perms,    $e->get_value('ostiariusPermissions', asref => 1) // [];
      }

      $self->stash(
		   debug             => \%debug,
		   ns_cn             => $ns_cn_val,
		   ns_description    => $ns_e->get_value('description') // '',
		   gr_cn             => \@refreshed_gr_cn,
		   gr_description    => \@refreshed_gr_descr,
		   memberUid         => \@refreshed_members,
		   permissions       => \@refreshed_perms,
		   memberUid_orig    => \@memberUid_orig,
		   permissions_orig  => [qw(pull push delete create)],
		   repositories      => $ns_e->get_value('ostiariusRepository', asref => 1) // [],
		   repositories_orig => $repositories_orig,
		  );

    }
  }
  $self->h_log(\%debug);
  $self->render(template => 'protected/docker/registry/docker_registry_namespace');
}

1;
