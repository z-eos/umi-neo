# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Protected;

use Mojo::Base 'Mojolicious::Controller', -signatures;

use Umi::Html;
use Umi::Page qw( page by_text );
use Umi::QRText qw( qr_text );
use Mojo::Util qw(b64_encode dumper trim);
use Mojo::JSON qw(decode_json encode_json to_json);
use Mojo::Parameters;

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
use Net::LDAP::Util qw(generalizedTime_to_time escape_dn_value escape_filter_value canonical_dn);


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

# address of the search an action was chosen from. search_back is its page
# and query, common?... or advanced?...; without it, the home page
sub _search_url ($self) {
  my ($page, $query) = ( $self->param('search_back') // '' ) =~ /^(common|advanced)\?(.*)/s;
  return $self->url_for( ($page // '') eq 'advanced' ? 'advanced' : 'search_common' )
    ->query( Mojo::Parameters->new($query // '') );
}

# after an action on a search result: the same search again
sub _back_to_search ($self) { return $self->redirect_to( $self->_search_url ) }

# 403 page for the action $what (delete, block, ...) on $dn, if the role
# ranks below the one of its owner, see h_is_authorized; undef: go on
sub _refuse ($self, $what, $dn, $tree = 0) {
  return undef if $self->h_is_authorized($dn, $self->ldap, $tree);
  $self->render(template => 'not_allowed', status => 403,
		debug => { warn => [ "attempt to $what dn: $dn" ] });
  return 1;
}

=head1 delete

  POST /delete

Delete the entry delete_dn, with delete_recursive everything below it
too.

If that is more than ldap.action.delete.confirm_above entries (10 if not
set), or a root account is among them, nothing is deleted yet: a page
tells how many there are and asks for the DN. It comes back here as
confirm_dn. The value 0 asks always.

=cut

# what a delete of $dn takes away: number of entries, number of root
# accounts, is the own one among them. undef and the failed search if it
# can not be told
sub _to_be_deleted ($self, $dn, $recursive) {
  my @dns = ($dn);
  if ( $recursive ) {
    my $search = $self->ldap->search({ base => $dn, scope => 'sub', filter => '(objectClass=*)', attrs => [ '1.1' ] });
    return ( undef, $search ) if $search->code;
    @dns = map { $_->dn } $search->entries;
  }
  my $own = lc $self->session->{user_obj}->{dn};
  return { entries  => scalar @dns,
	   accounts => scalar( grep { lc($_) eq lc( $self->h_get_root_dn($_) // '' ) } @dns ),
	   own      => scalar( grep { lc($_) eq $own } @dns ) };
}

sub delete ($self) {
  my %debug;
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  my $ldap = $self->ldap;

  return if $self->_refuse(delete => $p->{delete_dn}, 1);

  my $recursive = ( $p->{delete_recursive} // '' ) eq 'on';
  my $above     = $self->{app}->{cfg}->{ldap}->{action}->{delete}->{confirm_above};
  my ($what, $failed) = $self->_to_be_deleted($p->{delete_dn}, $recursive);
  return $self->h_render_no_entry($failed, $p->{delete_dn}) unless $what;
  return $self->render(template => 'protected/delete-confirm', dn => $p->{delete_dn}, what => $what, back => $self->_search_url)
    if ( $what->{entries} > $above || $what->{accounts} ) && trim($p->{confirm_dn} // '') ne $p->{delete_dn};

  # for dot1x-eap-*** services, first we need modify relevant RADIUS group/profile
  my ($msg, $search_arg, $entry, @group);
  if ( $p->{delete_dn} =~ /.*,authorizedService=dot1x-eap-.*/ ) {
    $search_arg = { base => $p->{delete_dn}, scope => 'base' };
    $msg = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($msg, $search_arg) ) if $msg->code;
    return $self->h_render_no_entry($msg, $p->{delete_dn}) unless $msg->count;
    $entry = $msg->entry;
    push @group, @{$entry->get_value('radiusGroupName', asref => 1)} if $entry->exists('radiusGroupName');
    push @group, @{$entry->get_value('radiusProfileDn', asref => 1)} if $entry->exists('radiusProfileDn');
    if ( @group ) {
      foreach (@group) {
	my $mesg = $ldap->modify( $_, [ delete => [ member => $p->{delete_dn}, ], ], );
	push @{$debug{$mesg->{status}}}, $mesg->{message};
      }
    }
  }


  $msg = $ldap->delete($p->{delete_dn}, $recursive);
  push @{$debug{$msg->{status}}}, $msg->{message};
  $self->h_log(\%debug);
  $self->h_flash_debug(\%debug);	# for the page after the redirect

  ### alas, this redirect by nature performs a GET request
  return $self->_back_to_search;

}

=head1 moddn

Rename the entry given by "DN" on the server. The role must allow to
change the entry and the new entry above it. Without "new rdn" the entry
keeps its name, without "new superior" its place.

=cut

sub moddn ($self) {
  my $par = $self->req->params->to_hash;
  # $self->h_log($par);
  # an empty field: the name, the place stays as it is
  $par->{$_} = trim($par->{$_} // '') foreach qw( newrdn newsuperior );
  delete $par->{newsuperior} if $par->{newsuperior} eq '';
  $par->{newrdn} = $1 if $par->{newrdn} eq '' && ( $par->{src_dn} // '' ) =~ /^((?:\\.|[^,\\])+)/s;

  return if $self->_refuse(rename => $par->{src_dn}, 1);
  return if $self->_refuse('move an entry to' => $par->{newsuperior});

  my $ldap = $self->ldap;
  my $msg = $ldap->moddn($par);
  $self->h_flash_debug({ $msg->{status} => [ $msg->{message} ] });	# for the page after the redirect

  ### alas, this redirect by nature performs a GET request
  return $self->_back_to_search;
}

=head1 fire

steps to do on employee firing:

  - back up the root account and everything below it, as LDIF, to its
    umiUserBackup
  - block the root account
  - delete everything below it

Each step is done only if the one before succeeded. The result is shown
on the search page. The own root account can not be fired.

=cut

sub fire ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  return $self->render(template => 'protected/home') unless $p->{fire_dn};
  return $self->_own_account if $self->_is_own_account($p->{fire_dn});
  return if $self->_refuse(fire => $p->{fire_dn}, 1);

  my $ldap = $self->ldap;

  my %debug;
  my $done = sub ($status, $message) {
    push @{$debug{$status}}, $message;
    $self->h_flash_debug(\%debug);	# for the page after the redirect
    #################################################################
    # alas, no POST, this redirect by nature performs a GET request #
    #################################################################
    return $self->_back_to_search;
  };

  my $search_arg = { base => $p->{fire_dn},
		     scope => 'sub',
		     attrs => [] };
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  if ( $search->code ) {	# no backup, or an incomplete one: stop
    $self->h_log( $self->h_ldap_err($search, $search_arg) );
    return $done->( error => $ldap->err($search, 0, $p->{fire_dn})->{html} );
  }

  my ($ldif, $root_e);
  foreach ($search->entries) {
    $root_e = $_ if $_->dn eq $p->{fire_dn};
    $ldif .= $_->ldif( %{$self->{app}->{cfg}->{tool}->{ldif}} );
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

  return $done->( error => Umi::Html->fmt('No entry <mark>%s</mark>, nothing is changed', $p->{fire_dn}) )
    unless defined $root_e;

  my $aaa = $root_e->get_value('objectClass',asref => 1);
  $self->h_log($aaa);
  my $is_objectClass = grep { $_ eq 'umiUser' } @$aaa;
  $self->h_log($is_objectClass);
  my ($changes, $add, $replace);
  if ( $root_e->exists('umiUserBackup') ) {
      push @$replace, umiUserBackup => $ldif_gz_b64;
  } elsif ( $is_objectClass ) {
      push @$add, umiUserBackup => $ldif_gz_b64;
      push @$changes, add => $add;
  } else {
      push @$add, objectClass => 'umiUser', umiUserBackup => $ldif_gz_b64;
      push @$changes, add => $add;
  }

  push @$replace, @{ $self->_block_changes($root_e, 1) // [] };

  push @$changes, replace => $replace if $replace;

  # $self->h_log($changes);
  my $msg = $ldap->modify($p->{fire_dn}, $changes);
  $self->h_log($msg);
  return $done->( $msg->{status}, $msg->{message} ) if $msg->{status} ne 'ok';
  push @{$debug{ok}}, $msg->{message};

  $msg = $ldap->delete($p->{fire_dn}, 1, 'children');
  return $done->( $msg->{status}, $msg->{message} );
}

=head2 block

  POST /block

Block the entry block_dn and all entries below it, each one by what it
has. Parameters: block_dn and those of the search to go back to.

  userPassword       {!} before each value, h_pwd_block
  sshPublicKey       #{!} before each key, h_key_block
  grayPublicKey      the same
  umiOvpnAddStatus   disabled
  gidNumber          the group ldap.object.acc_root.group.blocked, only for
                     block_dn itself and only if it has a gidNumber

A group is not an account and is not changed. An entry already blocked is
not written again; marks made by older versions are replaced.

A certificate can not be blocked here: the OpenVPN and RADIUS servers
have to check umiOvpnAddStatus and userPassword, or a CRL.

The own root account, or an entry above it, is refused. An entry that is
missing or can not be read is reported, and nothing is changed.

There is no unblock: set a new password, take the marks from the keys,
set umiOvpnAddStatus and gidNumber.

=cut

# what to replace in the entry $e to block it: [ attr => value(s), ... ],
# empty if it is blocked already, undef if it has nothing to block
sub _block_changes ($self, $e, $chosen) {
  return undef if grep { lc $_ eq 'posixgroup' } @{ $e->get_value('objectClass', asref => 1) // [] };

  my $gid = $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber};
  my %to = ( userPassword     => sub ($v) { $self->h_pwd_block($v) },
	     sshPublicKey     => sub ($v) { $self->h_key_block($v) },
	     grayPublicKey    => sub ($v) { $self->h_key_block($v) },
	     umiOvpnAddStatus => sub ($v) { $v eq '0' ? $v : 'disabled' },	# 0: disabled, deprecated
	     ( $chosen ? ( gidNumber => sub ($v) { $gid } ) : () ) );
  my ($found, @replace);
  foreach my $attr (sort keys %to) {
    my $old = $e->get_value($attr, asref => 1) or next;
    $found = 1;
    my %seen;
    my @new = grep { ! $seen{$_}++ } map { $to{$attr}->($_) } @$old;
    push @replace, $attr => \@new if join("\0", @new) ne join("\0", @$old);
  }
  return $found ? \@replace : undef;
}

# is $dn the root account of the logged in user, or above it
sub _is_own_account ($self, $dn) {
  my ($own, $it) = map { canonical_dn($_, casefold => 'lower') // '' } $self->session->{user_obj}->{dn}, $dn;
  return $it ne '' && ( $own eq $it || $own =~ /,\Q$it\E\z/ );
}

sub _own_account ($self) {
  return $self->render(template => 'not_allowed', status => 403,
		       debug => { error => [ 'This is your own account or an entry above it. Nothing is changed.' ] });
}

sub block ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);

  return $self->render(template => 'protected/home') unless $p->{block_dn};
  return $self->_own_account if $self->_is_own_account($p->{block_dn});
  return if $self->_refuse(block => $p->{block_dn}, 1);

  my $ldap = $self->ldap;

  my $search_arg = { base => $p->{block_dn}, scope => 'sub', attrs => [] };
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
  return $self->h_render_no_entry($search, $p->{block_dn}) unless $search->count;

  my (%debug, $msg);
  # not all entries were read: those found are blocked, the rest is not
  push @{$debug{error}}, Umi::Html->fmt('Not all accounts of <mark>%s</mark> are blocked: %s',
					$p->{block_dn}, $ldap->err($search, 0, $p->{block_dn})->{html})
    if $search->code;
  my $found;
  foreach my $e ( $search->entries ) {
    my $replace = $self->_block_changes($e, $e->dn eq $p->{block_dn}) or next;
    $found = 1;
    next unless @$replace;	# blocked already
    $msg = $ldap->modify( $e->dn, [ replace => $replace ] );
    push @{$debug{$msg->{status}}}, $msg->{message};
  }
  push @{$debug{warn}}, Umi::Html->fmt('Nothing to block in <mark>%s</mark>: it has no password, key or OpenVPN status.', $p->{block_dn})
    unless $found;
  push @{$debug{ok}}, Umi::Html->fmt('<mark>%s</mark> is blocked already.', $p->{block_dn}) if $found && ! %debug;

  $self->h_flash_debug(\%debug);	# for the page after the redirect
  return $self->_back_to_search;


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

import LDIF record or file; if a record changes an entry the role may
not change, nothing is written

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

  my $ldap = $self->ldap;

  my $res = $ldap->ldif_read(defined $p->{file} && $p->{file} ne '' ? $p->{file} : $p->{ldif},
			     sub ($dn) { $self->h_is_authorized($dn, $ldap) } );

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

  my $ldap = $self->ldap;

  my ($ldif, $search, $search_arg, $res);
  if ( ! exists $p->{ldif} ) {
    $search_arg = { base => $p->{dn_to_clone}, scope => 'base', attrs => [] };
    $search = $ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    $ldif .= $_->ldif( %{$self->{app}->{cfg}->{tool}->{ldif}} ) foreach ($search->entries);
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

  GET /tool/ldif-export   POST /tool/ldif-export

Export the entry I<dn>, or those below it by I<scope>, as LDIF; with
I<sysinfo>, operational attributes too. If there is none, the page says
why. For the role admin only, as is L</ldif_export_searchresult>.

=cut

sub ldif_export ($self) {
  my $p = $self->req->params->to_hash;
  # $self->h_log($p);
  return $self->h_render_err('No DN to export is given.') unless length( $p->{dn} // '' );
  $p->{scope} //= 'base';

  my $ldap = $self->ldap;
  my $search_arg = { base => $p->{dn}, scope => $p->{scope} };
  $search_arg->{attrs} = [] if !exists $p->{sysinfo};
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
  if ( ! $search->count ) {
    return $self->h_render_no_entry($search, $p->{dn}) if $search->code || $p->{scope} eq 'base';
    return $self->h_render_err( Umi::Html->fmt('There are no entries below <mark>%s</mark>.', $p->{dn}) );
  }
  # a part of the entries, a size limit for example
  $self->stash( debug => { error => [ 'The LDIF is not complete.', $ldap->err($search, 0, $p->{dn})->{html} ] } ) if $search->code;

  my $ldif;
  $ldif .= $_->ldif( %{$self->{app}->{cfg}->{tool}->{ldif}} ) foreach ($search->entries);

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

export searchresult as LDIF, for the role admin only

=cut

sub ldif_export_searchresult ($self) {
  my $p = $self->req->params->to_hash;
   $self->h_log($p);

  my $ldap = $self->ldap;
  my $search_arg = { base => $p->{base_dn}, scope => $p->{search_scope} };
  $search_arg->{attrs} = $self->h_csv_to_arr($p->{show_attr}) if exists $p->{show_attr};

  $search_arg->{filter} = $p->{search_filter} if exists $p->{search_filter};

   $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;

  my $ldif;
  $ldif .= $_->ldif( %{$self->{app}->{cfg}->{tool}->{ldif}} ) foreach ($search->entries);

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

Undo the change in the accesslog entry I<dn_to_undo>: opens the LDIF
import form with the LDIF from L<Umi::Ldap/undo_al>, to review and
import. If there is none, the form is empty and the reason is shown.

=cut

sub undo_al ($self) {
  my $dn  = $self->req->params->to_hash->{dn_to_undo};
  my $res = $self->ldap->undo_al($dn);

  $self->req->params->merge( ldif => $res->{ldif} ) if defined $res->{ldif};
  $self->stash( debug => { error => [ $res->{err} ] } ) if defined $res->{err};
  $self->stash( dn_to_undo => $dn // '' );
  return $self->render( template => 'protected/tool/ldif-import', );
}

sub sysinfo ($self) {
  my $ldap = $self->ldap;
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

  open my $log_fh, '-|', $git_log_cmd
    or $debug->{error} = [ "Failed to run git log: $!" ];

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

=head2 pwdgen

  GET /tool/pwdgen   POST /tool/pwdgen

Generate passwords, change the password of an account (pwd_chg_dn), or
compare one with the stored hash (pwd_vrf). A password of one's own
choice (alg-userdefined) is for the roles admin and coadmin only. If LDAP
refuses a new password, only the error is shown. A page with a password is
not to be cached.

=cut

sub pwdgen ($self) {
  my $cf = $self->{app}->{cfg}->{tool}->{pwdgen}->{xk};
  my $par = $self->req->params->to_hash;
  # $self->h_log($par);

  if ( exists $par->{pwd_chg_dn} ) {
    $par->{pwd_chg_rdn} = $self->h_get_rdn_val($par->{pwd_chg_dn}) if ! exists $par->{pwd_chg_rdn};
    if ( ! exists $par->{pwd_chg_svc} && $par->{pwd_chg_dn} =~ /authorizedService=/ ) {
      my $re = qr/^.*,authorizedService=([^,]+),uid=.*,$self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base}$/i;
      $par->{pwd_chg_svc} = $1 if $par->{pwd_chg_dn} =~ /$re/;
    }
  }

  $self->stash({ pwdgen_params => $par }) if exists $par->{pwd_chg_dn};

  return $self->render( template => 'protected/tool/pwdgen' ) unless exists $par->{pwd_vrf} || exists $par->{pwd_alg};

  # the form does not offer it either
  return $self->render( template => 'protected/tool/pwdgen', status => 403,
			debug => { error => [ 'USERDEFINED is for the roles admin and coadmin only. Nothing is changed.' ] } )
    if ( $par->{pwd_alg} // '' ) eq 'alg-userdefined' && ! $self->is_role('admin,coadmin', {cmp => 'or'});

  return if exists $par->{pwd_chg_dn} && ! exists $par->{pwd_vrf}
    && $self->_refuse('set the password of' => $par->{pwd_chg_dn});

  # a new password would unblock the account (S25)
  if ( exists $par->{pwd_chg_dn} && ! exists $par->{pwd_vrf} && ! $self->is_role('admin,coadmin', {cmp => 'or'}) ) {
    my $search_arg = { base => $par->{pwd_chg_dn}, scope => 'base', attrs => [qw(gidNumber userPassword)] };
    my $search = $self->ldap->search( $search_arg );
    $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
    return $self->h_render_no_entry($search, $par->{pwd_chg_dn}) unless $search->count;
    return $self->render( template => 'protected/tool/pwdgen', status => 403,
			  debug => { error => [ 'This account is blocked. Only the roles admin and coadmin can set its password. Nothing is changed.' ] } )
      if $self->h_entry_blocked($search->entry);
  }

  $self->res->headers->cache_control('no-store');

  my $v = $self->validation;

  if ( exists $par->{pwd_vrf} ) {
    return $self->render( template => 'protected/tool/pwdgen', debug => { error => [ 'Type the password to verify.' ] } )
      unless length $par->{pwd_vrf};
  } else {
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
    delete $par->{pwd_num} if exists $par->{pwd_chg_dn};	# an account has one password
    $pwdgen = $self->h_pwdgen($par);
    # $self->h_log($pwdgen);
    if ( exists $pwdgen->{error} ) {
      $self->stash({debug => { error => [ $pwdgen->{error} ]}});
    } else {
      my $qr = $self->h_qrcode({toqr => $pwdgen->{clear}, mod => 3, html => 1});
      my ($ldap, $search, $search_arg, $pwd_from_ldap, $match, $mesg);
      if (exists $par->{pwd_chg_dn}) {
	$ldap = $self->ldap;
	if (exists $par->{pwd_vrf}) {
	  ### password verification against LDAP
	  $search_arg = { base => $par->{pwd_chg_dn}, scope => 'base', attrs => ['userPassword'] };
	  $search = $ldap->search( $search_arg );
	  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
	  return $self->h_render_no_entry($search, $par->{pwd_chg_dn}) unless $search->count;
	  # one of several values is enough, as for slapd
	  my $why = 'the account has no password, or you have no right to read it';
	  foreach $pwd_from_ldap ( @{ $search->entry->get_value('userPassword', asref => 1) // [] } ) {
	    ( my $m, $why ) = $self->h_pwd_check($pwd_from_ldap, $pwdgen->{clear});
	    $match = $m if defined $m && ! $match;
	  }
	  $self->stash({debug => { $match ? 'ok' : 'warn' => [ Umi::Html->fmt('provided password <span class="badge text-bg-secondary user-select-all">%s</span> %s',
								       $pwdgen->{clear},
								       $match ? 'matches' : defined $match ? 'does not match' : "is not verified: $why") ]
				 }});
	} else {
	  ### userPassword attribute modification
	  $mesg = $ldap->modify( $par->{pwd_chg_dn}, [ replace => [ 'userPassword' => $pwdgen->{ssha}, ], ] );
	  $self->h_log($mesg );
	  # $self->h_log( $self->{app}->h_ldap_err($mesg, undef) ) if $mesg->code;
	  # the password only if it is saved: the old one is still valid otherwise
	  my @new = $mesg->{status} ne 'ok' ? ()
	    : ( Umi::Html->fmt('new password: <span class="badge text-bg-secondary user-select-all">%s</span>',
			       $pwdgen->{clear}), $qr->{html} );
	  $self->stash({debug => { $mesg->{status} => [ $mesg->{message}, @new ] }});
	}
      } else {
	my $badge = '<span class="badge text-bg-secondary user-select-all">%s</span>';
	# several: each one on its own line, selected by a click on its
	# own, with a QR code to open
	$self->stash({debug =>
		      { ok  => @{$pwdgen->{all}} == 1
			? [ Umi::Html->fmt($badge, $pwdgen->{clear}), $qr->{html} ]
			: [ map { Umi::Html->fmt('<div class="umi-pwd mb-2">' . $badge
						 . '<details class="d-inline-block ms-3 align-top"><summary class="umi-text-tiny">QR</summary>%s</details></div>',
						 $_, $self->h_qrcode({toqr => $_, mod => 3, html => 1})->{html}) }
			    @{$pwdgen->{all}} ]
		      }});
      }
    }
  }
  return $self->render(template => 'protected/tool/pwdgen',
		       pwdgen_params => $par,
		       pwdgen => $pwdgen,
		       ); # layout => undef);
}

=head1 qrcode

  GET  /tool/qrcode[?toqr=TEXT&mod=SIZE&ecc=LEVEL]
  GET  /tool/qrcode?type=TYPE    open the tab of TYPE
  POST /tool/qrcode

QR code of a text, a vCard, a Wi-Fi network, an email or a phone number.
The types and their fields are in L<Umi::QRText>. All but the text are
taken from POST only, so that a Wi-Fi password is not in the address of
a page and in the access log.

=cut

sub qrcode ($self) {
  my $v    = $self->validation;
  my $p    = $self->req->params->to_hash;
  my $type = $p->{type} // 'text';
  $type = 'text' unless $type =~ /^(?:text|vcard|wifi|email|phone)\z/;

  # what the form shows; mod is limited: it is the size of the picture
  my $mod = ( $p->{mod} // '' ) =~ /^(\d{1,2})\z/ && $1 >= 1 && $1 <= 30 ? $1 : 5;
  $self->stash(type => $type, mod => $mod, fields => {}, content => undef, qrcode => {});
  my $template = 'protected/tool/qrcode';
  return $self->render(template => $template)
    if $self->req->method ne 'POST' && ( $type ne 'text' || ! exists $p->{toqr} );

  # a field sent twice is a list: the last one counts
  my %f = map { ( $_ => ref $p->{$_} ? $p->{$_}->[-1] : $p->{$_} ) } keys %$p;
  $v->input(\%f);
  $self->stash(fields => \%f);

  if ( $type eq 'text' ) {
    $v->required('toqr', 'not_empty');
  } elsif ( $type eq 'vcard' ) {
    $v->required('sn', 'trim', 'not_empty');
  } elsif ( $type eq 'wifi' ) {
    $v->required('ssid', 'not_empty');
    $v->required('encryption')->in(qw( WPA WEP nopass ));
    $v->required('wifi_password', 'not_empty') if ( $f{encryption} // '' ) ne 'nopass';
  } elsif ( $type eq 'email' ) {
    $v->required('mail_to', 'trim', 'not_empty')->like(qr/^[^\s\@,]+\@[^\s\@,]+\z/);
  } elsif ( $type eq 'phone' ) {
    $v->required('number', 'trim', 'not_empty')->like(qr/^\+?[\d ().-]*\d[\d ().-]*\z/);
  }
  return $self->render(template => $template) if $v->has_error;

  my $text = qr_text($type, \%f);
  my $ecc  = ( $f{ecc} // '' ) =~ /^([LMQH])\z/ ? $1 : 'M';
  $self->stash(content => $text, qrcode => $self->h_qrcode({ toqr => $text, mod => $mod, ecc => $ecc }));
  return $self->render(template => $template);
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
  $self->stash(debug => { error => $k->{error} }) if $k->{error};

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

=head1 keygen_gpg

  GET /tool/keygen/gpg   POST /tool/keygen/gpg

Make a GPG key for the logged in user and show it. Parameters:

  key_type       eddsa or RSA
  replace_keys   "on": store the new key in LDAP and delete those of the
                 user Umi made before, as onboarding does, see
                 L<Umi::Helpers::Common/h_gpg_key_replace>
                 otherwise the key is only shown

=cut

sub keygen_gpg ($self) {
  my $p = $self->req->params->to_hash;
  $self->h_log($p);
  my $v = $self->validation;
  return $self->render(template => 'protected/tool/keygen/gpg') unless $v->has_data;

  # name and mail are never taken from the form
  my $user = $self->session->{user_obj};
  $p->{name} = { real  => join(' ', grep { length( $_ // '' ) } @$user{qw(givenname sn)}),
		 email => $user->{mail} };

  my $k = eval { $self->h_keygen_gpg($p) };	# dies if gpg(1) fails
  my $err = $@;
  my %debug = %{ ( $k // {} )->{debug} // {} };
  if ( $debug{error} || ! ( $k // {} )->{private} || ! $k->{send_key} ) {
    $self->h_log($err) if $err;
    push @{$debug{error}}, 'The key could not be made. Nothing is changed.', $err || ();
    return $self->render(template => 'protected/tool/keygen/gpg', debug => \%debug);
  }

  $self->h_gpg_key_replace( $self->ldap, $k->{send_key}, \%debug )
    if ( $p->{replace_keys} // '' ) eq 'on';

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
    my $ldap = $self->ldap;
    my ($add_dn, $add_arg);
    $add_dn = sprintf("pgpCertID=%s,%s",
		      $key->{gpg}->{send_key}->{pgpCertID},
		      $self->{app}->{cfg}->{ldap}->{object}->{pgp}->{base});
    @{$add_arg} = map { $_ => $key->{gpg}->{send_key}->{$_} } keys %{$key->{gpg}->{send_key}};
    my $a = $ldap->add( $add_dn, $key->{gpg}->{send_key} );
    $self->h_log( $a->{text} ) if $a->{status} eq 'error';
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
  return if $self->_refuse(modify => $p->{dn_to_modify});

  my $v = $self->validation;
  return $self->render(template => 'protected/tool/modify') unless $v->has_data;
  # return $self->render(template => 'protected/tool/modify') unless %$p;

  my $ldap = $self->ldap;
  my $search_arg = { base => $p->{dn_to_modify}, scope => 'base' };
  $search_arg->{attrs} = defined $attr_to_add ? [$attr_to_add] : [];
  # $self->h_log( $search_arg );
  my $s = $ldap->search( $search_arg );
  return $self->h_render_no_entry($s, $p->{dn_to_modify}) if $s->code || ! $s->count;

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
      push @{$debug{$msg->{status}}}, $msg->{message};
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
      push @{$debug{$msg->{status}}}, $msg->{message};

      if ( exists $p->{'userCertificate;binary'} ) {
	# ($service) = $p->{authorizedService} =~ /([^@]+)/;
	# $self->h_log($service);
	my $moddn = $self->{app}->{cfg}->{ldap}->{authorizedService}->{$service}->{rdn} . '=' . escape_dn_value($crt->{CN});
	$msg = $ldap->moddn({ src_dn => $s->entry->dn, newrdn => $moddn, });
	# $self->h_log($msg);
	push @{$debug{$msg->{status}}}, $msg->{message};
	my $modified_dn = $s->entry->dn;
	$modified_dn =~ s/^(.*?=)(?:[^,\\]|\\.)+(,.*)/$1 . escape_dn_value($crt->{CN}) . $2/e;
	# $self->h_log(\%debug);

	# for the page after the redirect (S11)
	$self->h_flash_debug(\%debug);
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

  # rendered on this page: the stash never reaches the session cookie
  $self->stash(debug => \%debug);

  return $self->render(template => 'protected/tool/modify'); #, layout => undef);
}

=head1 profile

  GET  /profile[/:uid][?page=N]   POST /profile (uid)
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

The page shows ui.page.profile.pagination_size profiles, in the order of
last and first names; I<page> is the number of the page, 1 by default.
Of the others only the names are read. JSON has all of them.

For JSON and the audit all of it comes from a fixed number of searches,
whatever the number of root accounts. All searches are made with the logged-in user's credentials; nothing
is cached, so each user sees what their own LDAP access allows.

=cut

sub profile ($self) {
  my $p = $self->req->params->to_hash;
  my $reqpath = $self->req->url->to_abs->path;
  my ($uid, $filter, $data);

  my $ldap = $self->ldap;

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
		      $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber});
  } elsif ($uid eq 'active') {
    $filter = sprintf("(&(uid=*)(!(gidNumber=%s)))",
		      $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber});
  } elsif ($uid ne '') {
    # typed in the HR search bar: a search, kept as typed (S9)
    $filter = sprintf("(|(uid=%s)(givenName=%s)(sn=%s))", $uid, $uid, $uid);
  } else {
    $filter = sprintf("(uid=%s)", escape_filter_value($self->session('uid')));
  }

  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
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
  # the page: names of all first, then the entries to be shown
  my $as_json = ( $p->{as_json} // '' ) eq 'yes';
  my $paged   = ! $as_json && $reqpath !~ /^\/audit\//;
  my ( $pages, @shown, $incomplete );
  my $search = $ldap->search( $paged ? { %$search_arg, attrs => [qw( sn givenName uid )] } : $search_arg );
  $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  my $profiled_user = {};
  if ($paged) {
    $incomplete = $search->code && $search->code != LDAP_NO_SUCH_OBJECT;
    my @all  = by_text( sub ($e) { map { $self->h_decode_text( $e->get_value($_) // '' ) } qw( sn givenName uid ) }, $search->sorted );
    my $size = $self->{app}->{cfg}->{ui}->{page}->{profile}->{pagination_size};
    $pages   = page( scalar @all, $size > 0 ? $size : 20, $self->param('page') );
    @shown   = map { $_->dn } @all[ $pages->{first} .. $pages->{last} ];
    # all are sent before the first answer is waited for
    my @m    = map { $ldap->search({ base => $_, scope => 'base' }) } @shown;
    $profiled_user = { %$profiled_user, %{ $_->as_struct } } foreach @m;
    @shown   = grep { exists $profiled_user->{$_} } @shown;	# not deleted meanwhile
  } else {
    $profiled_user = $search->as_struct;
  }
  # $self->h_log($profiled_user);

  # Everything else comes from a few searches for all the root accounts
  # at once (one root account or a page: the same searches narrowed to
  # it), and is matched to each root account here. Nothing is cached across users:
  # each user gets what their own LDAP access allows.
  my $cf    = $self->{app}->{cfg}->{ldap};
  my @roots = keys %$profiled_user;
  my $bulk  = @roots > 1;
  my $narrow = $paged || ! $bulk;	# ask for these root accounts only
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
  my $any = sub (@f) { @f > 1 ? '(|' . join('', @f) . ')' : $f[0] };
  my $uid_filter = sub ($attr, $format = '%s') {
    return "($attr=*)" unless $narrow;
    return $any->( map { "($attr=" . sprintf($format, escape_filter_value($_)) . ')' } sort keys %roots_of );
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
    my $g = $find->({ base => $cf->{object}->{group}->{base}, filter => $uid_filter->('memberUid'),
		      attrs => [qw(cn memberUid)] })->as_struct;
    foreach my $e (values %$g) {
      foreach my $u (@{$e->{memberuid} // []}) {
	push @{$groups->{$_}}, $e->{cn}->[0] foreach @{$roots_of{$u} // []};
      }
    }

    ### SERVERS: hosts of the netgroups each root account is in
    my $ng = $find->({ base => 'ou=access,' . $cf->{object}->{netgroup}->{base},
		       filter => $uid_filter->('nisNetgroupTriple', '*,%s,*'),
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

    # which of those hosts exist under ldap.object.machines.base
    my $mbase = $cf->{object}->{machines}->{base};
    my %machine;
    if ($bulk) {
      %machine = map { ($norm->($_) => 1) }
	keys %{ $find->({ base => $mbase, scope => 'one', attrs => ['cn'] })->as_struct };
    }
    my $alive = sub ($host) {
      my $dn = sprintf("cn=%s,%s", escape_dn_value($host), $mbase);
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
    my @arg = map { { base => $_, scope => 'sub', filter => '(authorizedService=*)', attrs => ['*'] } }
      $narrow ? sort @roots : $cf->{object}->{acc_root}->{base};
    my @m = map { $ldap->search($_) } @arg;
    foreach ( 0 .. $#m ) {
      $self->h_log( $self->{app}->h_ldap_err($m[$_], $arg[$_]) ) if $m[$_]->code && $m[$_]->code != LDAP_NO_SUCH_OBJECT;
    }
    foreach my $e ( map { $_->entries } @m ) {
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
  if (! $narrow) {
    $pgp_filter = '(pgpUserID=*)';
  } else {
    my @or;
    foreach (sort @roots) {
      my ($gn, $sn, $mail) = @{$who{$_}};
      push @or, sprintf('(&(pgpUserID=*%s*)(pgpUserID=*%s*))', escape_filter_value($gn), escape_filter_value($sn))
	if defined $gn && defined $sn;
      push @or, sprintf('(pgpUserID=*%s*)', escape_filter_value($mail)) if defined $mail;
    }
    $pgp_filter = $any->(@or) if @or;
  }
  if ($pgp_filter) {
    my $keys = $find->({ base => $cf->{object}->{pgp}->{base}, filter => $pgp_filter,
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
  ### under ldap.object.project.base) the root account is a member of
  my %member_of;
  if (@roots) {
    my $pbase = $cf->{object}->{project}->{base};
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
	     search_base_case => $self->{app}->{cfg}->{ldap}->{object}->{machines}->{base},
	     projects => $projects,
	     modifiersname => $modifiersname,
	    };


  $self->stash(
	       profiled_user => $profiled_user,
	       shown => \@shown,
	       pages => $pages,
	       # the list again, for the page links
	       page_url => sub ($n) {
		 my $url = $self->url_for('/profile')->query(page => $n);
		 push @{$url->path->parts}, $uid if $uid ne '';	# as typed, may have any characters
		 return $url;
	       },
	       incomplete => $incomplete,
	       groups => $groups,
	       pgp => $pgp,
	       servers => $servers,
	       services => $service,
	       server_alive => $server_alive,
	       servers_alive_list => $servers_alive_list,
	       search_base_case => $self->{app}->{cfg}->{ldap}->{object}->{machines}->{base},
	       projects => $projects,
	       modifiersname => $modifiersname,
	      );

  if ($as_json) {
    return $self->render(json => $data);
  } else {
    my $template = $reqpath =~ /^\/audit\/.*/ ? 'protected/audit/users' : 'protected/profile';
    # $self->h_log($template);
    return $self->render(template => $template); #layout => undef);
  }
}

=head1 profile_vcard

  GET /profile/vcard?dn=uid=UID,ou=People,...

vCard of a root account for the window of the search page, JSON:

  vcard   text, see L<Umi::Helpers::Common/h_vcard>
  qr      its QR code, PNG in Base64
  file    name for the file
  error   what went wrong; vcard is there if only qr is not

Any role can ask for it; what is in it is up to the LDAP ACLs, as in
L</profile>.

=cut

sub profile_vcard ($self) {
  my $dn   = $self->param('dn') // '';
  my $base = $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base};
  return $self->render(json => { error => 'Not a user' }, status => 400)
    if $dn !~ /^uid=(?:[^,\\]|\\.)+,\Q$base\E$/i;

  # the root account with its mail and xmpp accounts
  my $arg = { base => $dn, scope => 'sub',
	      filter => '(objectClass=*)',
	      attrs => [qw( authorizedService gecos givenName l mail mobile o sn telephoneNumber title uid
			    umiUserCountryOfResidence umiUserIm )] };
  my $search = $self->ldap->search($arg);
  $self->h_log( $self->{app}->h_ldap_err($search, $arg) ) if $search->code;
  my ( $root, @accounts );
  foreach my $e ( $search->entries ) {
    if ( lc $e->dn eq lc $dn ) {
      $root = { map { ( lc $_ => $e->get_value($_, asref => 1) ) } $e->attributes };
    } elsif ( $e->dn =~ /^(?:uid|cn)=(?:[^,\\]|\\.)+,authorizedService=/i ) {
      push @accounts, [ $e->get_value('authorizedService') // '', $e->get_value('uid') ];
    }
  }
  return $self->render(json => { error => 'No such user, or you are not allowed to read it' }, status => 404)
    unless $root;

  my $vcard = $self->h_vcard($root, @accounts);
  my $qr    = $self->h_qrcode({ toqr => $vcard, mod => 4 });
  $self->render(json => { vcard => $vcard, qr => $qr->{qr},
			  $qr->{qr} ? () : ( error => 'No QR code: the vCard is too long for it' ),
			  file => ( $root->{uid}->[0] // 'user' ) =~ s/[^\w.\-\@+]/_/gr . '.vcf' });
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
  $v->required('title', 'not_empty');
  $v->required('mail', 'not_empty');
  $v->required('umiUserDateOfEmployment')->like($re_date);
  ### $v->required('umiUserDateOfBirth')->like($re_date);
  $v->required('l', 'not_empty');
  $v->required('umiUserGender', 'not_empty');
  $v->required('umiUserCountryOfResidence', 'not_empty');

  $v->error(givenName => ['Required, can contain alfanumeric characters and dash, first letter capital']) if $v->error('givenName');
  $v->error(sn => ['Required, can contain alfanumeric characters and dash, first letter capital']) if $v->error('sn');
  $v->error(title => ['Title is required']) if $v->error('title');
  $v->error(umiUserDateOfEmployment => ['Employment date is required, yyyy-MM-dd']) if $v->error('umiUserDateOfEmployment');
  $v->error(l => ['City is required']) if $v->error('l');
  $v->error(mail => ['Email is required']) if $v->error('mail');
  $v->error(umiUserCountryOfResidence => ['Country is required']) if $v->error('umiUserCountryOfResidence');
  $v->error(umiUserGender => ['Gender is required']) if $v->error('umiUserGender');

  my @name = $self->h_translit_name( $p->{givenName}, $p->{sn} );
  my ($nf, $nl) = map { lc } @name;
  my $nn = join ' ', @name;

  my $ldap = $self->ldap;
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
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
  #   if ( $sides->{width} > $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{jpegPhoto}->{max_side} ) {
  #     $jpegPhoto_error .= sprintf('File %s width is %s what is bigger than %s px; ',
  #				  $upload->{jpegPhoto}->filename,
  #				  $sides->{width},
  #				  $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{jpegPhoto}->{max_side});
  #   } elsif ( $sides->{height} > $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{jpegPhoto}->{max_side} ) {
  #     $jpegPhoto_error .= sprintf('File %s height is %s what is bigger than %s px; ',
  #				  $upload->{jpegPhoto}->filename,
  #				  $sides->{height},
  #				  $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{jpegPhoto}->{max_side});
  #   }
  # }
  # $jpegPhoto_error .= sprintf('File %s is bigget than %s bytes.',
  #			      $upload->{jpegPhoto}->filename,
  #			      $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{jpegPhoto}->{max_size})
  #   if $upload->{jpegPhoto}->size > $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{jpegPhoto}->{max_size};
  # $v->error( jpegPhoto => [ $jpegPhoto_error ] ) if defined $jpegPhoto_error;

  if ( ! $v->has_error ) {
    my $attrs = {
		 cn                        => $nn,
		 gecos                     => $nn,
		 gidNumber                 => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{onboardee}->{gidnumber},
		 givenName                 => $p->{givenName},
		 homeDirectory             => sprintf("/usr/local/home/%s.%s", $nf, $nl),
		 l                         => $p->{l},
		 mail                      => $p->{mail},
		 objectClass               => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{objectClass},
		 sn                        => $p->{sn},
		 title                     => $p->{title},
		 uid                       => sprintf("%s.%s", $nf, $nl),
		 umiUserCountryOfResidence => $p->{umiUserCountryOfResidence},
		 umiUserDateOfBirth        => $self->h_ts_to_generalizedTime($p->{umiUserDateOfBirth}),
		 umiUserDateOfEmployment   => $self->h_ts_to_generalizedTime($p->{umiUserDateOfEmployment}),
		 umiUserGender             => $p->{umiUserGender},
		};

    # $attrs->{jpegPhoto} = $upload->{jpegPhoto}->slurp if $upload->{jpegPhoto}->size > 0;
    $attrs->{jpegPhoto} = $self->h_img_resize( $upload->{jpegPhoto}->slurp )
      if exists $upload->{jpegPhoto} && $upload->{jpegPhoto}->size > 0;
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

    my $msg = $ldap->add(sprintf("uid=%s,%s",
				 escape_dn_value("$nf.$nl"),
				 $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base}),
			 $attrs);
    $self->stash(debug => {$msg->{status} => [ $msg->{message} ]});
  }

  $self->render(template => 'protected/profile/new');
}

=head1 profile_modify

modification of profile

mail, telephoneNumber and umiUserIm are comma separated lists in the
form, and all their values are saved as they are in it. Phone numbers are checked
(L<Umi::Helpers::Common/h_telephonenumber>) unless the field was not
touched.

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
		   mail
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

  my $ldap = $self->ldap;
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		     filter => sprintf('(uid=%s)', escape_filter_value($uid)),
		     scope => 'one',
		     attrs => $attrs, };
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->{app}->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  return $self->h_render_no_entry($search, "uid=$uid") unless $search->count;
  my ($from_ldap, $dn, $e);
  if ($search->count) {
    $e = $search->entry;
    %$from_ldap = map {
      if ( $_ eq 'jpegPhoto' ) {
	$_ => $e->get_value($_);
      } elsif ( $_ eq 'mail' || $_ eq 'telephoneNumber' || $_ eq 'umiUserIm' ) {
	# all values, as array refs
	$_ => $e->get_value($_, asref => 1);
      } else {
	# deprecated $_ => utf8::is_utf8($e->get_value($_)) ? $e->get_value($_) : decode_utf8($e->get_value($_));
	$_ => $self->h_decode_text($e->get_value($_));
      }
    } $e->attributes;
    $dn = $e->dn;
    return if $self->_refuse(modify => $dn);
  }

  # $self->h_log($from_ldap);
  # $self->h_log($from_form);
  $self->stash(from_ldap => $from_ldap);

  # phone numbers not touched in the form are neither checked nor
  # rewritten. On an error the list of numbers is incomplete or empty,
  # and must not be saved: the missing ones would be removed.
  my $phone_err;
  if ( exists $from_form->{telephoneNumber} ) {
    my $was = $from_ldap->{telephoneNumber} // [];
    if ( $from_form->{telephoneNumber} eq join(', ', @$was) ) {
      $from_form->{telephoneNumber} = $was;
    } else {
      my $phones = $self->h_telephonenumber($from_form->{telephoneNumber});
      $phone_err = $phones->{err};
      $from_form->{telephoneNumber} = $phones->{num};
    }
  }

  foreach my $n (qw( mail umiUserIm )) {
    next unless length( $from_form->{$n} // '' );
    my %t;
    $from_form->{$n} = [ grep { $_ ne '' && ! $t{$_}++ } map { s/\s+//gr } split /,/, $from_form->{$n} ];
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
      if ( $_ eq 'mail' || $_ eq 'telephoneNumber' || $_ eq 'umiUserIm' ) {
	# the form field is a comma separated list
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
  $v->required('title', 'not_empty');
  $v->required('umiUserDateOfEmployment')->like($re_date);
  ### $v->required('umiUserDateOfBirth')->like($re_date);
  $v->required('umiUserGender', 'not_empty');
  $v->required('l', 'not_empty');
  $v->required('umiUserCountryOfResidence', 'not_empty');
  $v->required('mail', 'not_empty');
  $v->error( givenName => ['UTF-8 and - characters only'] ) if $v->error('givenName');
  $v->error( sn        => ['UTF-8 and - characters only'] ) if $v->error('sn');
  $v->error(title => ['Title is required']) if $v->error('title');
  $v->error(umiUserDateOfEmployment => ['Employment date is required, yyyy-MM-dd']) if $v->error('umiUserDateOfEmployment');
  $v->error(l => ['City is required']) if $v->error('l');
  $v->error(mail => ['Email is required']) if $v->error('mail') || ! @{ $from_form->{mail} // [] };
  $v->error(umiUserCountryOfResidence => ['Country is required']) if $v->error('umiUserCountryOfResidence');
  $v->error(umiUserGender => ['Gender is required']) if $v->error('umiUserGender');
  $v->error( telephoneNumber => [$phone_err] ) if defined $phone_err;

  if ( ! $v->has_error ) {
    # $self->h_log($from_form);
    $from_form->{jpegPhoto} = $upload->{jpegPhoto}->slurp
      if exists $upload->{jpegPhoto} && $upload->{jpegPhoto}->size > 0;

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

    # mail, telephoneNumber and umiUserIm are array refs on both sides: a
    # change replaces all values, an empty list removes the attribute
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

    if ( %{$diff->{removed}} ) {
      push @$delete, $_ => [] foreach (keys(%{$diff->{removed}}));
    }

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

  GET|POST /project/new

Create a project in the layout read by L<Umi::Controller::ProtectedSearch/search_projects>:

  cn=PROJ,ou=Project         objectClass ldap.object.project.objectClass,
                             description, associatedDomain "unknown"
  ou=teams,cn=PROJ,...       one posixGroup cn=ROLE per role of
                             ldap.object.project.role, gidNumber from
                             L<Umi::Ldap/next_gid>, the members chosen
                             in the form
  ou=hosts, ou=domains,      empty
  cn=repository,cn=PROJ,...

I<cn>: 2-50 characters of A-Z a-z 0-9 . - _, stored in lower case. If
the project exists or can not be added, nothing else is created.

=cut

sub project_new ($self) {
  my $ldap = $self->ldap;
  my ($employees, $err) = $ldap->all_users;
  return $self->h_render_err(@$err) if defined $err;
  my $cf  = $self->{app}->{cfg}->{ldap};
  my $par = $self->req->params->to_hash;
  $self->stash(project_new_params => $par, employees => $employees);

  my $v = $self->validation;
  return $self->render(template => 'protected/project/new') unless $v->has_data;

  $v->required('cn')->size(2, 50)->like(qr/^[A-Za-z0-9._-]+$/);
  $v->error( cn => ['Must be 2-50 characters long, only A-Z a-z 0-9 . - _'] ) if $v->error('cn');
  return $self->render(template => 'protected/project/new') if $v->has_error;

  my $name = lc $par->{cn};
  my $p_dn = sprintf('cn=%s,%s', $name, $cf->{object}->{project}->{base});
  my $debug;

  my $search_arg = { base => $cf->{object}->{project}->{base}, scope => 'one',
		     filter => sprintf('(cn=%s)', escape_filter_value($name)), attrs => ['cn'] };
  my $search = $ldap->search($search_arg);
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
  if ( $search->count ) {
    $v->error( cn => ['Project with such name exists'] );
    return $self->render(template => 'protected/project/new');
  }

  my $msg = $ldap->add( $p_dn, { objectClass      => $cf->{object}->{project}->{objectClass},
				 cn               => $name,
				 description      => ($par->{description} // '') ne '' ? $par->{description} : 'no description',
				 # set by admins once the project is created
				 associatedDomain => 'unknown' } );
  push @{$debug->{$msg->{status}}}, $msg->{message};
  return $self->render(template => 'protected/project/new', debug => $debug) if $msg->{status} ne 'ok';

  # the subtree: teams, hosts, domains (empty) and the repository links
  my @sub = ( [ "ou=teams,$p_dn",      { objectClass => [qw(top organizationalUnit)], ou => 'teams',
					 description => 'project teams' } ],
	      [ "ou=hosts,$p_dn",      { objectClass => [qw(top organizationalUnit hostObject)], ou => 'hosts',
					 description => 'project related hosts/servers/devices' } ],
	      [ "ou=domains,$p_dn",    { objectClass => [qw(top organizationalUnit)], ou => 'domains',
					 description => 'project related domains' } ],
	      [ "cn=repository,$p_dn", { objectClass => 'inetOrgPerson', cn => 'repository',
					 sn => "repo_$name" } ] );
  my $teams_ok;
  foreach (@sub) {
    $msg = $ldap->add(@$_);
    push @{$debug->{$msg->{status}}}, $msg->{message};
    $teams_ok = $msg->{status} eq 'ok' if $_->[0] =~ /^ou=teams,/;
  }

  if ($teams_ok) {
    foreach my $role (sort keys %{$self->{app}->{cfg}->{ldap}->{object}->{project}->{role}}) {
      $msg = $self->_project_team_add($ldap, $p_dn, $role, $self->_form_list($par->{$role}));
      push @{$debug->{$msg->{status}}}, $msg->{message};
      last if $msg->{status} ne 'ok' && $msg->{fatal};
    }
  }
  $self->render(template => 'protected/project/new', debug => $debug);
}

# list of non-empty values of a form field (absent, a value or a list)
sub _form_list ($self, $f) {
  return grep { defined && $_ ne '' } ref $f eq 'ARRAY' ? @$f : ($f);
}

# add team cn=ROLE,ou=teams,PROJECT-DN with gidNumber from next_gid;
# { status, message [, fatal] }, fatal when no gidNumber could be had
sub _project_team_add ($self, $ldap, $p_dn, $role, @members) {
  my $gn = $ldap->next_gid;
  return { status => 'error', message => $gn->[1], fatal => 1 } if defined $gn->[1];
  return $ldap->add( sprintf('cn=%s,ou=teams,%s', $role, $p_dn),
		     { objectClass => $self->{app}->{cfg}->{ldap}->{object}->{project_groups}->{objectClass},
		       cn          => $role,
		       gidNumber   => $gn->[0],
		       ( @members ? ( memberUid => [ @members ] ) : () ) } );
}

=head1 project_modify

  GET /project/modify/:proj   POST /project/modify (proj_to_modify)

Edit a project: its description, and per role of ldap.object.project.role
the members of team cn=ROLE,ou=teams,cn=PROJ: exactly the members added
or removed in the form are added or removed. A role without a team
gets one (and ou=teams, if missing). Teams of roles no longer
configured are left alone. The name can not be changed here.

=cut

sub project_modify ($self) {
  my $from_form = $self->req->params->to_hash;
  my $proj = $self->stash->{proj} || $from_form->{proj_to_modify};
  return $self->render(template => 'protected/home') unless defined $proj && $proj ne '';
  $from_form->{proj_to_modify} = $proj;
  $self->stash(proj_to_modify => $proj);

  my $ldap = $self->ldap;
  my $cf   = $self->{app}->{cfg}->{ldap};
  my @roles = sort keys %{$self->{app}->{cfg}->{ldap}->{object}->{project}->{role}};
  my $debug;

  ### PROJECT OBJECT
  my $search_arg = { base => $cf->{object}->{project}->{base}, scope => 'one',
		     filter => sprintf('(cn=%s)', escape_filter_value($proj)), attrs => [qw(cn description)] };
  my $search = $ldap->search($search_arg);
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;
  my $from_ldap;
  if ( ! $search->count ) {
    push @{$debug->{error}}, Umi::Html->fmt('No project <mark>%s</mark>', $proj);
    return $self->render(template => 'protected/home', debug => $debug);
  }
  my $p_e  = $search->entry;
  my $p_dn = $p_e->dn;
  $from_ldap->{proj} = { dn  => $p_dn,
			 obj => { map { ($_ => scalar $p_e->get_value($_)) } $p_e->attributes } };

  ### TEAMS: role (the RDN cn) => members
  $from_ldap->{groups} = {};
  my $teams_dn = "ou=teams,$p_dn";
  $search_arg = { base => $teams_dn, scope => 'one', filter => '(objectClass=posixGroup)',
		  attrs => [qw(cn memberUid)] };
  $search = $ldap->search($search_arg);
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) )
    if $search->code && $search->code != LDAP_NO_SUCH_OBJECT;
  my $teams_exist = $search->code != LDAP_NO_SUCH_OBJECT;
  foreach ($search->entries) {
    my ($role) = $_->dn =~ /^cn=((?:[^,\\]|\\.)+),/i or next;
    $from_ldap->{groups}->{$role} = $_->get_value('memberUid', asref => 1) // [];
  }

  ### EMPLOYEES: team member select elements
  my ($employees, $err) = $ldap->all_users;
  return $self->h_render_err(@$err) if defined $err;
  $self->stash( debug => $debug, employees => $employees, from_ldap => $from_ldap,
		from_form => $from_form, proj => $self->stash->{proj}, project_team_roles => \@roles );

  ### first run: the form filled from LDAP
  unless (keys %$from_form > 1) {
    $self->req->params->merge( cn => $from_ldap->{proj}->{obj}->{cn},
			       description => $from_ldap->{proj}->{obj}->{description} );
    $self->req->params->merge( $_ => $from_ldap->{groups}->{$_} )
      foreach grep { @{$from_ldap->{groups}->{$_}} } keys %{$from_ldap->{groups}};
    return $self->render(template => 'protected/project/new');
  }

  ### description
  my ($old, $new) = ( $from_ldap->{proj}->{obj}->{description} // '', $from_form->{description} // '' );
  if ( $old ne $new ) {
    my $msg = $ldap->modify( $p_dn, [ $new eq '' ? ( delete => [ 'description' ] )
				      : ( replace => [ description => $new ] ) ] );
    push @{$debug->{$msg->{status}}}, $msg->{message};
  }

  ### teams
  if ( ! $teams_exist ) {
    my $msg = $ldap->add( $teams_dn, { objectClass => [qw(top organizationalUnit)], ou => 'teams',
				       description => 'project teams' } );
    push @{$debug->{$msg->{status}}}, $msg->{message};
  }
  foreach my $role (@roles) {
    my @want = $self->_form_list($from_form->{$role});
    my $msg;
    if ( ! exists $from_ldap->{groups}->{$role} ) {
      $msg = $self->_project_team_add($ldap, $p_dn, $role, @want);
    } else {
      my $diff = $self->h_array_diff( $from_ldap->{groups}->{$role}, \@want );
      my @changes;
      push @changes, add    => [ memberUid => $diff->{added} ]   if @{$diff->{added}};
      push @changes, delete => [ memberUid => $diff->{removed} ] if @{$diff->{removed}};
      next unless @changes;
      $msg = $ldap->modify( sprintf('cn=%s,%s', $role, $teams_dn), \@changes );
    }
    push @{$debug->{$msg->{status}}}, $msg->{message};
    last if $msg->{fatal};
  }

  $self->render(template => 'protected/project/new', debug => $debug);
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
  return if $self->_refuse('change the groups of' => $p->{dn_to_group});
  $self->h_log($self->h_get_rdn_val($p->{dn_to_group}));
  $self->stash( dn_to_group => $p->{dn_to_group} );

  my $ldap = $self->ldap;

  #--- BEFORE SUBMIT start --------------------------------------
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{group}->{base},
		     filter => sprintf('(memberUid=%s)', escape_filter_value($self->h_get_rdn_val($p->{dn_to_group}))),};
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->{app}->h_ldap_err($search, $search_arg) ) if $search->code;

  my %u = map { $_->get_value('cn') => 1 } $search->entries;

  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{group}->{base}, scope => 'one' };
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
      $msg = $ldap->modify( sprintf('cn=%s,%s', escape_dn_value($_), $self->{app}->{cfg}->{ldap}->{object}->{group}->{base}),
			    [ add => [ memberUid => $self->h_get_rdn_val($p->{dn_to_group}) ]] );
      $self->h_log( $msg->{text} ) if $msg->{status} eq 'error';
      push @{$debug->{$msg->{status}}}, $msg->{message};
    }
    foreach (@{$diff->{removed}}) {
      $msg = $ldap->modify( sprintf('cn=%s,%s', escape_dn_value($_), $self->{app}->{cfg}->{ldap}->{object}->{group}->{base}),
			    [ delete => [ memberUid => $self->h_get_rdn_val($p->{dn_to_group}) ]] );
      $self->h_log( $msg->{text} ) if $msg->{status} eq 'error';
      push @{$debug->{$msg->{status}}}, $msg->{message};
    }
  #}

  #--- AFTER SUBMIT start --------------------------------------
  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{group}->{base},
		  filter => sprintf('(memberUid=%s)', escape_filter_value($self->h_get_rdn_val($p->{dn_to_group}))),};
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

  GET /onboarding   POST /onboarding

Onboard the logged in user: create the missing service accounts of
onboarding.services, an SSH and a GPG key, and a new password of the
root account. Can be repeated, for a lost password or key. The POST has
no parameters; any sent are ignored.

Each FQDN of a service is checked on its own: an account is created if
the service branch is missing or empty, none if the search fails. No
account is created for a service with C<disabled: 1> in
ldap.authorizedService, and the page does not list it. The new SSH
public key goes to all ssh-acc accounts found, except the blocked ones.

The keys are made first; if that fails, nothing is changed. The password
of the root account is replaced last. The page shows what was done, with
the passwords encrypted with the new GPG key, and is not to be cached.

A user has one SSH and one GPG key made by Umi: each onboarding replaces
those made before. They are known by their comment. The flow:

  1. both key pairs are made; the private keys are only on the page

  2. SSH, for each ssh-acc account found, in one modify:
       "by umi for NAME (MAIL) on DATE"  deleted, the new key is added
       same, with options before it      left, named on the page
       same, with the mark of "block"    deleted
       any other comment                 left
     a blocked account is not touched; a new account gets the new key

  3. GPG, under ldap.object.pgp.base:
       the new key is added; if that fails, none is deleted
       "NAME (by umi on DATE) <MAIL>"    deleted, if NAME and MAIL are
                                         the same as in the new key
       same, user without mail           left, the page tells so
       any other pgpUserID               left

"by umi for" is tool.ssh.comment, "by umi" is tool.gpg.comment: keys made
before a change of these are not recognized. Keys of the key generators
in Tools have the same comments and are replaced too. See
L<Umi::Helpers::Common/h_key_made_by_umi> and, for step 3,
L<Umi::Helpers::Common/h_gpg_key_replace>.

structure of svc_details

    $svc_details = {
      $service_name => [               # one for each FQDN
	{
	  fqdn        => $fqdn,          # associatedDomain
	  exists      => 1,              # only if there was an account already
	  failed      => 1,              # only if no account was created
	  svc_details => {               # only if an account was created
	    uid          => $uid,        # login name generated
	    userPassword => $cleartext,  # cleartext password (or cert CN, if cert-based)
	  },
	},
	...
      ],
      ...
    };

=cut

sub onboarding ($self) {
  ##########################################################
  # DRY RUN: dry_run to be set here by hands for debugging #
  ##########################################################
  my $dry_run = 0;

  # the logged in user, never an account named in the form (S14)
  my $dn = $self->session->{user_obj}->{dn};

  $self->stash( dry_run => $dry_run );
  return $self->render(template => 'protected/profile/onboarding') if $self->req->method ne 'POST';

  my $ldap = $self->ldap;
  my $search_arg = { base => $dn, scope => 'base' };
  my $search = $ldap->search( $search_arg );
  # before anything is generated or written
  return $self->h_render_no_entry($search, $dn) unless $search->count;
  my $root = $search->entry;

  my (%debug, $service);
  my $svcs = $self->{app}->{cfg}->{onboarding}->{services};
  # $self->h_log($svcs);

  ###########################################
  # what services user does have or doesn't #
  ###########################################
  foreach my $svc (keys %$svcs) {
    foreach my $d (@{$svcs->{$svc}->{fqdn}}) {
      $search_arg = { base => sprintf('authorizedService=%s@%s,%s',
				      $svcs->{$svc}->{svc},
				      $d,
				      $dn),
		      scope => 'one' };
      # $self->h_log($search_arg);
      $search = $ldap->search( $search_arg );
      if ( $search->code && $search->code != LDAP_NO_SUCH_OBJECT ) {
	$self->h_log( $self->{app}->h_ldap_err($search, $search_arg) );
	$service->{$svc}->{$d}->{error} = $ldap->err($search, 0, $search_arg->{base})->{html};
      } else {
	# no branch or an empty one: no account
	$service->{$svc}->{$d}->{acc} = [ $search->entries ];
      }
    }
  }
  # $self->h_log($service);

  $self->stash( debug => \%debug );

  ###########################################################
  # Keys and the new root password first: if any of it fails #
  # nothing is written, no password is lost (B49)            #
  ###########################################################
  my $root_pwd = $self->h_pwdgen;
  if ( $root_pwd->{error} ) {
    $self->stash( debug => { error => [ 'The new password could not be made. Nothing is changed, your password is the same.', $root_pwd->{error} ] } );
    return $self->render(template => 'protected/profile/onboarding');
  }
  my $user     = $self->session->{user_obj};
  my ($k_ssh, $k_gpg);
  my $ok = eval {
    $k_ssh = $self->h_keygen_ssh;
    $k_gpg = $self->h_keygen_gpg({ name => { real  => join(' ', grep { defined } @$user{qw(givenname sn)}),
					     email => $user->{mail} },
				   to_enc => { root => $root_pwd->{clear} } });
    1;
  };
  my @key_err = ( $ok ? () : "$@",
		  map { ref $_ eq 'ARRAY' ? @$_ : () } $k_ssh->{error}, $k_ssh->{debug}->{error}, $k_gpg->{debug}->{error} );
  if ( ! $ok || ! $k_ssh->{private} || ! $k_ssh->{public} || ! $k_gpg->{private} || ! $k_gpg->{send_key}
       || ! ( $k_gpg->{enc} // {} )->{root} ) {
    $self->stash( debug => { error => [ 'The keys could not be made. Nothing is changed, your password is the same.', @key_err ] } );
    return $self->render(template => 'protected/profile/onboarding');
  }

  # the keys are good, but a file with one may have stayed
  push @{$debug{error}}, @{$k_ssh->{error}} if $k_ssh->{error};

  $self->stash( is_submited => 1 );
  # private keys and passwords: for this page view only
  $self->res->headers->cache_control('no-store');

  my ($svc_details, $br, $s);

  my (%to_enc, $op_dn, $mesg, $op_attrs);
  foreach my $svc (keys %$service) {
    foreach my $d (@{$svcs->{$svc}->{fqdn}}) {
      my $found = $service->{$svc}->{$d};

      if ( $found->{error} ) {
	push @{$debug{error}}, $found->{error};
	push @{$svc_details->{$svc}}, { fqdn => $d, failed => 1 };
	next;
      }

      if ( @{$found->{acc}} ) {
	push @{$svc_details->{$svc}}, { fqdn => $d, exists => 1 };
	next if $svc ne 'ssh-acc';
	foreach my $e ( @{$found->{acc}} ) {
	  # a new key would let a blocked account in again
	  if ( $self->h_entry_blocked($e) ) {
	    push @{$debug{warn}}, Umi::Html->fmt('<mark>%s</mark> is blocked, the new SSH key is not added', $e->dn);
	    next;
	  }
	  # flow of the keys, step 2 (see POD): the keys Umi made before are
	  # replaced, in one modify, so the account is never without a key
	  my @old;
	  foreach my $key ( @{ $e->get_value('sshPublicKey', asref => 1) // [] } ) {
	    my $by_umi = $self->h_key_made_by_umi( ssh => $key ) or next;
	    if ( $by_umi eq 'options' ) {
	      # set by hand, a restriction may be: not to be lost silently
	      push @{$debug{warn}}, Umi::Html->fmt('<mark>%s</mark>: a key made by Umi has options before it and is left as it is: <code>%s</code>', $e->dn, $key);
	    } else {
	      push @old, $key;
	    }
	  }
	  next if $dry_run;
	  $mesg = $ldap->modify( $e->dn, [ ( @old ? ( delete => [ sshPublicKey => \@old ] ) : () ),
					   add => [ sshPublicKey => $k_ssh->{public} ] ] );
	  push @{$debug{$mesg->{status}}}, $mesg->{message};
	}
	next;
      }

      # disabled: no new accounts, as in the new service form (B71)
      next if ( $self->{app}->{cfg}->{ldap}->{authorizedService}->{ $svcs->{$svc}->{svc} } // {} )->{disabled};

      # all there is to a new account; nothing comes from the form
      my $p = { dn_to_onboard     => $dn,
		authorizedService => $svcs->{$svc}->{svc},
		associatedDomain  => $d,
		( $svc eq 'ssh-acc' ? ( sshKeyText => $k_ssh->{public} ) : () ) };
      $br = $self->h_branch_add_if_not_exists($p, $ldap, $root, \%debug, $dry_run);
      $s = $self->h_service_add_if_not_exists($p, $ldap, $root, $br, \%debug, $dry_run);
      if ( defined $s->{msg} && $s->{msg}->{status} eq 'ok' ) {
	push @{$svc_details->{$svc}}, { fqdn => $d, svc_details => $s->{svc_details} };
	$to_enc{ 'svc_' . $svc . $d . $s->{svc_details}->{uid} } = $s->{svc_details}->{userPassword};
      } else {
	push @{$svc_details->{$svc}}, { fqdn => $d, failed => 1 };
      }
    }
  }
  # passwords of the accounts created, for the page
  my $enc = $self->h_gpg_encrypt($k_gpg->{fingerprint}, \%to_enc);
  $k_gpg->{enc}->{$_} = $enc->{enc}->{$_} foreach keys %{$enc->{enc}};
  push @{$debug{error}}, @{$enc->{error}} if @{$enc->{error}};

  ##########################################################
  # GPG key to LDAP: the new one first, then the ones made #
  # by Umi before are deleted (flow of the keys, step 3)   #
  ##########################################################
  $self->h_gpg_key_replace( $ldap, $k_gpg->{send_key}, \%debug ) if $dry_run == 0;
  # $self->h_log('DEBUG: ONBOARDING: gpg keypair generated');

  ##########################################
  # Root account password, the last change #
  ##########################################
  my $root_pwd_changed = 0;
  if ( $dry_run == 0 ) {
    $mesg = $ldap->modify( $dn, [ replace => [ userPassword => $root_pwd->{ssha} ] ] );
    push @{$debug{$mesg->{status}}}, $mesg->{message};
    $root_pwd_changed = $mesg->{status} eq 'ok' ? 1 : 0;
  }

  delete $debug{ok};

  $self->stash( debug => \%debug,
		root_pwd_changed => $root_pwd_changed,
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

  my $ldap = $self->ldap;
  my %schema_all_attributes = map { $_->{name} => $_ } $ldap->schema->all_attributes;

  my ($sargonUser, $groups, $sargonHost, $err);
  ($sargonUser, $err) = $ldap->all_users;
  return $self->h_render_err(@$err) if defined $err;
  ($groups, $err) = $ldap->all_groups;
  return $self->h_render_err(@$err) if defined $err;
  ($sargonHost, $err) = $ldap->all_hosts;
  return $self->h_render_err(@$err) if defined $err;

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
    $attrs->{objectClass} = $self->{app}->{cfg}->{ldap}->{object}->{sargon}->{objectClass};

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

    my $msg = $ldap->add(sprintf("cn=%s,%s", escape_dn_value($attrs->{cn}), $self->{app}->{cfg}->{ldap}->{object}->{sargon}->{base}),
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

  my $ldap = $self->ldap;
  my %schema_all_attributes = map { $_->{name} => $_ } $ldap->schema->all_attributes;

  my ($msg, $sudoUser, $groups, $sudoHost, $err);
  ($sudoUser, $err) = $ldap->all_users;
  return $self->h_render_err(@$err) if defined $err;
  unshift @$sudoUser, '', 'ALL';
  ($groups, $err) = $ldap->all_groups;
  return $self->h_render_err(@$err) if defined $err;
  unshift @$groups, '', 'ALL';
  ($sudoHost, $err) = $ldap->all_hosts;
  return $self->h_render_err(@$err) if defined $err;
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
    $attrs->{objectClass} = $self->{app}->{cfg}->{ldap}->{object}->{sudo}->{objectClass};

    if ( exists $attrs->{groups} ) {
      $attrs->{sudoUser} = '%' . $attrs->{groups};
      delete $attrs->{groups};
    }
    $self->h_log($attrs);

    # $msg = $ldap->add(sprintf("cn=%s,%s", $attrs->{cn}, $self->{app}->{cfg}->{ldap}->{object}->{sargon}->{base}),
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
  my $ldap = $self->ldap;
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
			$self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber});
    } elsif ( $self->stash('state') eq 'disabled' ) {
      $filter = sprintf("(gidNumber=%s)",
			$self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber});
    } else {
      $filter = '(objectClass=*)';
    }
  }

  my %debug;
  my $ldap = $self->ldap;

  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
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
  my $ldap = $self->ldap;
  my $filter;
  if ( defined $self->stash('service') ) {
    if ( $self->stash('service') eq 'all' ) {
      $filter = '(&(authorizedService=*@*)(|(objectClass=inetOrgPerson)(objectClass=uidObject)))';
    } else {
      $filter = sprintf('(&(authorizedService=%s@*)(|(objectClass=inetOrgPerson)(objectClass=uidObject)))', escape_filter_value($self->stash('service')));
    }
  }
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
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

  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		  filter => sprintf("(!(gidNumber=%s))",
				    $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber}),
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
    $filter = sprintf("(pgpUserID=*%s*)", escape_filter_value($self->stash->{key}));
    } else {
  }

  # $self->h_log($self->stash->{key});

  my $ldap = $self->ldap;

  my $attrs = [qw(pgpCertID pgpKeyID pgpUserID pgpKeyCreateTime pgpKeyExpireTime pgpKey)];
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{pgp}->{base},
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
      $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base}
    );
  }

  my $ldap = $self->ldap;

  my ($search, $search_arg);
  my ($memberUid, $err) = $ldap->all_users({
    with => 'svc',
    svc  => { as => 'web@tools.norse.co', rest => '(objectClass=uidObject)' }
  });
  return $self->h_render_err(@$err) if defined $err;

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
	base   => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base},
	filter => sprintf("(cn=%s)", escape_filter_value($cn)),
	scope  => "one",
	attrs  => ['cn']
      };
      $search = $ldap->search( $search_arg );
      $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
      $v->error( cn => ['Repository group with such name exists'] ) if $search->count > 0;
    }

    return $self->render(template => 'protected/docker/registry/docker_registry_group_new') if $v->has_error;

    my $dn    = sprintf("cn=%s,%s", escape_dn_value(lc $cn), $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base});
    my $attrs = {
      objectClass          => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{objectClass},
      cn                   => lc $cn,
      ostiariusMemberName  => $members,
      description          => length $description ? $description : 'no description',
      ostiariusPermissions => $permissions,
    };
    $self->h_log($attrs);

    my $msg = $ldap->add( $dn, $attrs );
    push @{$debug{$msg->{status}}}, $msg->{message} if ref $msg;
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
	push @{$debug{$msg->{status}}}, $msg->{message} if ref $msg;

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
###	    $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base})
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
###      $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base},
###		      filter => "(cn=" . $p->{cn} . ")",
###		      scope => "one",
###		      attrs => ['cn'] };
###      $search = $ldap->search( $search_arg );
###      $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code;
###      $v->error(cn => ['Repository group with such name exists']) if $search->count > 0;
###
###      my $attrs =
###	{
###	 objectClass => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{objectClass},
###	 cn => lc $p->{cn},
###	 ostiariusMemberName => $p->{members},
###	 description => $p->{description} ne '' ? $p->{description} : 'no description',
###	 ostiariusPermissions => $p->{permissions}
###	};
###      $self->h_log($attrs);
###
###      my $dn = sprintf("cn=%s,%s", lc $p->{cn}, $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base});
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
	    escape_dn_value($mod_cn),
	    $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_namespace}->{base})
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

  my $ldap = $self->ldap;

  my ($search, $search_arg);
  my ($memberUid_orig, $err) = $ldap->all_users({with => 'svc', svc => {as => 'web@tools.norse.co', rest => '(objectClass=uidObject)'}});
  return $self->h_render_err(@$err) if defined $err;

  my @memberUid_orig = sort map { $_->[1] } @$memberUid_orig;

  # Prepend the currently logged-in user to the top of the members list
  my $login_uid = $self->session('uid');
  if ($login_uid) {
    @memberUid_orig = grep { $_ ne $login_uid } @memberUid_orig;
    unshift @memberUid_orig, $login_uid;
  }

  my ($repositories_orig, %seen) = ([]);	# none at all is fine
  $search_arg = {
    base   => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_namespace}->{base},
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

    $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_namespace}->{base},
		    filter => sprintf("(cn=%s)", escape_filter_value($p->{ns_cn})),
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

	$search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base},
			filter => sprintf("(cn=%s)", escape_filter_value($gname)),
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
		      dn => sprintf("cn=%s,%s", escape_dn_value($ns_cn), $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_namespace}->{base}),
		      attrs => {
				cn                  => $ns_cn,
				description         => $ns_description,
				ostiariusNamespace  => $ns_cn,
				ostiariusRepository => [ ref $p->{repository} eq 'ARRAY' ? @{$p->{repository}} : () ],
				objectClass         => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_namespace}->{objectClass}
			       }
		     },
	       gr => []
	      };

    for ( my $i = 0; $i < scalar @$gr_cn; $i++ ) {
      my $g = {
	       dn => sprintf("cn=%s,%s", escape_dn_value($gr_cn->[$i]), $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base}),
	       attrs => {
			 cn                   => $gr_cn->[$i],
			 description          => $gr_description->[$i],
			 objectClass          => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{objectClass},
			 ostiariusNamespace   => $ns_cn,
			 ostiariusMemberName  => $memberUid->[$i],
			 ostiariusPermissions => $permissions->[$i],
			}
	      };
      push @{$obj->{gr}}, $g;
    }

    push @{$debug{debug}}, $self->h_np($obj);
    $self->h_log($obj);

    $self->stash( dn_to_modify_docker_registry_namespace => sprintf("cn=%s,%s", escape_dn_value($ns_cn), $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_namespace}->{base}) );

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
    return $self->h_render_no_entry($search, $ns_dn) unless $search->count;
    my $ns_e = $search->entry;
    my $ns_cn_val = $ns_e->get_value('cn');

    # 2. Fetch current child Group entries from LDAP
    $search_arg = {
      base   => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base},
      filter => sprintf('(cn=%s-*)', escape_filter_value($ns_cn_val))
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
	push @{$debug{$msg->{status}}}, $msg->{message} if ref $msg;
	$self->h_log('DEBUG: here we modify: ' . $ns_dn);
	$self->h_log(\@ns_changes);
      }

      # B. Process Group Deletions ($ldap->del)
      for my $gcn (keys %ldap_groups) {
	unless (exists $submitted_groups{$gcn}) {
	  my $del_dn = $ldap_groups{$gcn}->{dn};
	  $self->h_log('DEBUG: here we delete: ' . $del_dn);
	  my $msg = $ldap->delete($del_dn);
	  push @{$debug{$msg->{status}}}, "Deleted group $gcn: ", $msg->{message} if ref $msg;
	}
      }

      # C. Process Group Additions ($ldap->add)
      for my $gcn (keys %submitted_groups) {
	unless (exists $ldap_groups{$gcn}) {
	  my $gdata  = $submitted_groups{$gcn};
	  my $add_dn = sprintf("cn=%s,%s", escape_dn_value($gcn), $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base});
	  my $attrs  = {
			cn                   => $gcn,
			description          => $gdata->{description} ne '' ? $gdata->{description} : 'no description',
			objectClass          => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{objectClass},
			ostiariusNamespace   => $ns_cn_val,
			ostiariusMemberName  => $gdata->{ostiariusMemberName},
			ostiariusPermissions => $gdata->{ostiariusPermissions},
		       };
	  my $msg = $ldap->add($add_dn, $attrs);
	  push @{$debug{$msg->{status}}}, $msg->{message} if ref $msg;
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
	    push @{$debug{$msg->{status}}}, $msg->{message} if ref $msg;
	    $self->h_log('DEBUG: here we modify: ' . $ldap_g->{dn});
	    $self->h_log(\@g_changes);
	  }
	}
      }

      # E. Re-query LDAP to refresh stash with updated state
      $search_arg = { base => $ns_dn, scope => 'base' };
      $search = $ldap->search( $search_arg );
      return $self->h_render_no_entry($search, $ns_dn) unless $search->count;
      $ns_e = $search->entry;

      $search_arg = {
		     base   => $self->{app}->{cfg}->{ldap}->{object}->{docker_registry_group}->{base},
		     filter => sprintf('(cn=%s-*)', escape_filter_value($ns_cn_val))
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
