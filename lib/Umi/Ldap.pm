# -*- mode: cperl; eval: (follow-mode) -*-

package Umi::Ldap;

use Mojo::Base qw( -base -signatures );
use Mojo::DOM;
use Mojo::Log;
use Mojo::Util qw( dumper trim );

use Net::LDAP;
use Net::LDAP::LDIF;
use Net::LDAP::Schema;
use Net::LDAP::Constant qw(
			    LDAP_SUCCESS
			    LDAP_PROTOCOL_ERROR
			    LDAP_NO_SUCH_OBJECT
			    LDAP_SIZELIMIT_EXCEEDED
			    LDAP_INVALID_DN_SYNTAX
			    LDAP_INSUFFICIENT_ACCESS
			    LDAP_UNWILLING_TO_PERFORM
			    LDAP_CONTROL_SORTRESULT
			 );
use Net::LDAP::Util qw(
			ldap_error_text
			ldap_error_name
			ldap_error_desc
			ldap_explode_dn
			escape_filter_value
			escape_dn_value
			canonical_dn
			generalizedTime_to_time
			time_to_generalizedTime
		     );

use Umi::Html;
use Try::Tiny;

# true while a safe request (GET, HEAD, OPTIONS) is dispatched: writes are
# refused, see the around_action hook in Umi.pm and refused()
our $READ_ONLY = 0;

=head1 METHODS

=head2 new

  $ldap = Umi::Ldap->new($app, $uid, $pwd [, $uid_is_dn]);

Connect to the configured server and bind as I<$uid>. I<$uid> is a
bare C<uid> placed under C<ldap.object.acc_root.base>, or a full DN if
I<$uid_is_dn> is 1.

If C<ldap.conn.start_tls> is present in the config, STARTTLS is
mandatory: when it fails the bind is not attempted. Without that
section the bind goes in cleartext.

Returns the object on a successful bind and C<undef> otherwise. An empty
I<$uid> or I<$pwd> is refused without contacting the server: a DN with
an empty password is an unauthenticated bind (RFC 4513, 5.1.2) that
many servers accept as anonymous.

=cut

sub new {
  my ($class, $app, $uid, $pwd, $uid_is_dn) = @_;
  my $self =
    bless {
	   app => $app,
	   uid => $uid,
	   pwd => $pwd,
	   uid_is_dn => defined $uid_is_dn && $uid_is_dn =~ /^(?:0|1)$/ ? $uid_is_dn : 0,
	  }, $class;

  my $cf = $self->{app}->{cfg}->{ldap};
  # $self->{app}->h_log('Umi::Ldap->ldap() HAS BEEN CALLED');

  if ( ! length($uid // '') || ! length($pwd // '') ) {
    $self->{app}->h_log('Ldap.pm: new(): empty uid or password, bind refused');
    return undef;
  }

  ##############################################
  #                                            #
  #                                            #
  #                                            #
  #          !!! to do tests with !!!          #
  #              Test::OpenLDAP                #
  #         or Net::LDAP::Server::Test         #
  #                                            #
  #                                            #
  #                                            #
  ##############################################

  my $options = $cf->{conn}->{options} // {};
  my $ldap = Net::LDAP->new( $cf->{conn}->{host},
			     ( map { ( $_ => $options->{$_} ) } grep { defined $options->{$_} } qw( debug keepalive timeout ) ),
			     async => 1,
			     raw => qr/(?i:^jpegPhoto|;binary)/
			   );
  if ( ! defined $ldap ) {
    $self->{app}->h_log("Error connecting to $cf->{conn}->{host}: $@");
    return undef;
  }

  my $dn = $self->{uid_is_dn}
    ? $self->{uid}
    : sprintf("uid=%s,%s", escape_dn_value($self->{uid}), $cf->{object}->{acc_root}->{base});

  my $m;
  # STARTTLS is mandatory once ldap.conn.start_tls is present in the
  # config: on failure do not fall back to a cleartext bind
  if ( exists $cf->{conn}->{start_tls} ) {
    my $tls_err;
    try {
      $m = $ldap->start_tls(
			    verify     => $cf->{conn}->{start_tls}->{verify},
			    cafile     => $cf->{conn}->{start_tls}->{cafile},
			    checkcrl   => $cf->{conn}->{start_tls}->{checkcrl},
			    sslversion => $cf->{conn}->{start_tls}->{sslversion},
			   );
      $tls_err = $m->error if $m->code;
    }
    catch {
      $tls_err = "caught: $_";
    };
    if ( defined $tls_err ) {
      $self->{app}->h_log("Ldap.pm: new(): STARTTLS to $cf->{conn}->{host} failed, bind refused: $tls_err");
      $ldap->disconnect;
      return undef;
    }
  }

  $m = $ldap->bind($dn,
		   password => $self->{pwd},
		   version  => 3,);
  if ( $m->is_error ) {
    $self->{app}->h_log(sprintf("Ldap.pm: new(): bind as %s failed: code: %s; mesg: %s; txt: %s",
				$dn, $m->code, $m->error_name, $m->error_text) );
    $ldap->disconnect;
    return undef;
  }

  $self->{ldap} = $ldap;

  # $self->{app}->h_log($ldap->uri);
  # $self->{app}->h_log($m->code);

  return $self;
}

sub ldap ($self) {
  return $self->{ldap};
}

sub err {
  my ($self, $mesg, $debug, $dn) = @_;

  my $caller = (caller(1))[3];
  my $err = {
	     code          => $mesg->code // 'NA',
	     name          => ldap_error_name($mesg),
	     text          => ldap_error_text($mesg),
	     desc          => ldap_error_desc($mesg),
	     srv           => $mesg->server_error,
	     caller        => $caller // 'main',
	     matchedDN     => $mesg->{matchedDN} // '',
	     dn            => $dn // '',
	     supplementary => '',
	    };

  $err->{supplementary} = Umi::Html->fmt('<li><h6><b>matchedDN:</b><small> %s</small><h6></li>', $err->{matchedDN})
    if $err->{matchedDN} ne '';

  $err->{supplementary} = Umi::Html->fmt('<div class=""><ul class="list-unstyled">%s</ul></div>', $err->{supplementary})
    if $err->{supplementary} ne '';

  $err->{html} = Umi::Html->fmt( 'call from <b><em>%s</em></b>: <dl class="row mt-3 w-100">
  <dt class="col-2 text-end">DN</dt>
  <dd class="col-10 font-monospace">%s</dd>
  <dt class="col-2 text-end">admin note</dt>
  <dd class="col-10 font-monospace">%s</dd>
  <dt class="col-2 text-end">supplementary data</dt>
  <dd class="col-10 font-monospace">%s</dd>
  <dt class="col-2 text-end">code</dt>
  <dd class="col-10 font-monospace">%s</dd>
  <dt class="col-2 text-end">error name</dt>
  <dd class="col-10 font-monospace">%s</dd>
  <dt class="col-2 text-end">error text</dt>
  <dd class="col-10 font-monospace"><em><small><pre><samp>%s</samp></pre></small></em></dd>
  <dt class="col-2 text-end">error description</dt>
  <dd class="col-10 font-monospace">%s</dd>
  <dt class="col-2 text-end">server_error</dt>
  <dd class="col-10 font-monospace">%s</dd>
</dl>',
			  $caller,
			  $err->{dn},

			  defined $self->{app}->{cfg}->{ldap}->{err}->{$mesg->code} &&
			  $self->{app}->{cfg}->{ldap}->{err}->{$mesg->code} ne ''
			  ? Umi::Html->new($self->{app}->{cfg}->{ldap}->{err}->{$mesg->code}) # config: trusted markup
			  : '',

			  $err->{supplementary},
			  $mesg->code,
			  ldap_error_name($mesg),
			  ldap_error_text($mesg),
			  ldap_error_desc($mesg),
			  $mesg->server_error
			 );

  return $err; # if $mesg->code;
}

=head2 search

Net::LDAP->search wrapper

expected input:

  mandatory:
     base
     attrs

  optional:
     deref     : default 'never',
     filter    : default '(objectClass=*)',
     scope     : default 'sub',
     sizelimit : default 0,
     timelimit : default 0,

=cut

sub search {
  my ($self, $a) = @_;

  my $cf = $self->{app}->{cfg}->{ldap};
  my $o =
    {
     base      => $a->{base}      // $cf->{dc},
     attrs     => $a->{attrs}     // $cf->{action}->{search}->{attrs},
     deref     => $a->{deref}     // $cf->{action}->{search}->{deref},
     filter    => $a->{filter}    // $cf->{action}->{search}->{filter},
     scope     => $a->{scope}     // $cf->{action}->{search}->{scope},
     sizelimit => $a->{sizelimit} // $cf->{action}->{search}->{sizelimit},
     timelimit => $a->{timelimit} // $cf->{action}->{search}->{timelimit},
     # attributes not to decode, instead of those set in new()
     ( defined $a->{raw} ? ( raw => $a->{raw} ) : () ),
    };

  # $self->{log}->debug(dumper($o));
  return $self->ldap->search( %{$o} );
}

=head2 refused

  $html = $ldap->refused($operation, $dn);

Log and describe a write refused because C<$Umi::Ldap::READ_ONLY> is
set. C<add>, C<modify>, C<delete>, C<moddn> and C<ldif_read> return
their usual error result with this message instead of writing.

C<$Umi::Ldap::READ_ONLY> is true while a GET, HEAD or OPTIONS request
is dispatched, so a link or a page load cannot change the directory;
changes come from submitted forms (POST), which carry a CSRF token.

=cut

sub refused {
  my ($self, $op, $dn) = @_;
  $self->{app}->log->warn(sprintf('Umi::Ldap: %s %s refused: read-only (safe HTTP method) request',
				  $op, $dn // ''));
  return Umi::Html->fmt('%s <mark>%s</mark> refused: changes are accepted only from a submitted form',
			$op, $dn // '');
}

=head2 add, modify, delete, moddn

  $msg = $ldap->add($dn, \%attrs);
  $msg = $ldap->modify($dn, [ add => [ memberUid => $uid ] ]);
  $msg = $ldap->delete($dn [, $recursively [, $scope]]);
  $msg = $ldap->moddn({ src_dn => $dn, newrdn => $rdn
                        [, deleteoldrdn => 1, newsuperior => $dn] });

Change the directory. All four return the same hash:

  status    ok, warn (delete: no such entry) or error
  code      LDAP result code, 0 on success; 53, unwillingToPerform,
            for a write refused by Umi itself, see L</refused>
  message   what to show on the page, markup (L<Umi::Html>), see below
  text      the same in one plain sentence, for logs and JSON

I<message> is a card: a header with what was done and the DN, and under
it, foldable,

  MODIFIED   old and new value of each attribute changed. Of an
             attribute with several values those added and removed
  ADDED      the attributes of the new entry, folded
  RENAMED    old and new RDN, and place in the tree
  DELETED    nothing more
  NOT ...    the reason and the LDAP error, then what was to be done

LDAP does not return old values, so C<modify> reads the attributes to be
changed first. If they can not be read, only the new ones are shown. A
password or another secret is never shown, only that it was changed;
binary data is shown by its size, a long value is cut.

A recursive C<delete> removes the entries found in I<$scope>, default
C<sub>, deepest first. It goes on when an entry can not be deleted, but
does not try the entries above that one. I<status> is error if any
entry failed, I<code> is that of the first failure, and I<message>
lists the entries not deleted, each with the reason and the LDAP error,
and those deleted. When the search for the entries
fails or is cut by a size limit, nothing is deleted.

=cut

# what add, modify, delete and moddn return
sub _result ($status, $code, $message, $text = undef) {
  $text //= Umi::Html::is_markup($message) ? Mojo::DOM->new("$message")->all_text : $message;
  return { status => $status, code => $code, message => $message, text => trim( $text =~ s/\s+/ /gr ) };
}

# the same for one write: $done is ADDED, MODIFIED, RENAMED or DELETED,
# $msg the answer of the server, $rows what _rows() returns
sub _write_result ($self, $done, $dn, $msg, $rows = []) {
  return _result( ok => $msg->code, $self->_card($done, $dn, $rows),
		  sprintf('DN: %s has been successfully %s.', $dn, lc $done) ) if ! $msg->is_error;
  my $err = $self->err($msg, 0, $dn);
  return _result( $done eq 'DELETED' && $msg->code == LDAP_NO_SUCH_OBJECT ? 'warn' : 'error', $msg->code,
		  $self->_card("NOT $done", $dn, $rows, $err),
		  sprintf('DN: %s has not been %s: %s (%s, %s) %s', $dn, lc $done, $err->{desc}, $err->{code}, $err->{name},
			  $err->{srv} || $err->{text}) );
}

sub add {
  my ($self, $dn, $attrs) = @_;
  return _result( error => LDAP_UNWILLING_TO_PERFORM, $self->refused(add => $dn) ) if $READ_ONLY;
  my $msg = $self->ldap->add ( $dn, attrs => [%{$attrs}], );
  return $self->_write_result( ADDED => $dn, $msg, _rows([ add => [ %$attrs ] ], {}) );
}

sub delete {
  my ($self, $dn, $recursively, $scope) = @_;
  return _result( error => LDAP_UNWILLING_TO_PERFORM, $self->refused(delete => $dn) ) if $READ_ONLY;

  # !! to add it latter # my $g_mod = $self->del_from_groups($dn);
  # !! to add it latter # push @{$return->{error}}, $g_mod->{error} if defined $g_mod->{error};

  my $msg;
  if ( ! $recursively ) {
    return $self->_write_result( DELETED => $dn, $self->ldap->delete($dn) );
  }

  $scope //= 'sub';
  my $search = $self->search({ base => $dn, filter => '(objectclass=*)', scope => $scope, attrs => [ '1.1' ] });
  # an incomplete answer (size limit) is an error too: delete nothing
  return _result( $search->code == LDAP_NO_SUCH_OBJECT ? 'warn' : 'error',
		  $search->code, $self->err( $search, 0, $dn )->{html} ) if $search->code;

  ## taken from perl-ldap/contrib/recursive-ldap-delete.pl
  # delete the entries found in a sorted way:
  # those with more "," (= more elements) in their DN, which are deeper in the DIT, first
  # trick for the sorting: tr/,// returns number of , (see perlfaq4 for details)
  my @dns = sort { $b =~ tr/,// <=> $a =~ tr/,// } map { $_->dn } $search->entries;
  return _result( ok => LDAP_SUCCESS, 'DN: ' . $dn . ' has nothing to delete' ) if ! @dns;

  my ($code, @deleted, @failed, @gone, @not_deleted);
  foreach my $e (@dns) {
    # not a leaf as long as an entry below it is there
    if ( grep { /,\Q$e\E\z/i } @failed ) {
      push @not_deleted, { dn => $e };
      next;
    }
    $msg = $self->ldap->delete($e);
    if ( $msg->code == LDAP_SUCCESS ) {
      push @deleted, { dn => $e };
    } elsif ( $msg->code == LDAP_NO_SUCH_OBJECT ) {
      push @gone, { dn => $e };
    } else {
      push @failed, $e;
      push @not_deleted, { dn => $e, err => $self->err( $msg, 0, $e ) };
      $code //= $msg->code;
    }
  }

  return _result( @failed ? 'error' : @gone ? 'warn' : 'ok',
		  $code // ( @gone ? LDAP_NO_SUCH_OBJECT : LDAP_SUCCESS ),
		  $self->_delete_report($dn, $scope, \@deleted, \@not_deleted, \@gone) );
}

# the message of a recursive delete: a foldable card per list, a row per
# entry { dn => DN [, err => what err() returns] }, the part of the DN
# common to all of them dimmed. DELETED is folded when something failed.
sub _delete_report {
  my ($self, $dn, $scope, $deleted, $not_deleted, $gone) = @_;
  state $n = 0;
  my $id = sprintf('umi-delete-%d-%d', $$, ++$n);	# collapse targets, unique on the page

  my $i = 0;
  my $row = sub ($e, $kept) {
    my ($rel) = $e->{dn} =~ /^(.+),\Q$dn\E\z/i;
    my $name = defined $rel
      ? Umi::Html->fmt('<b>%s</b><span class="opacity-50">,%s</span>', $rel, $dn)
      : Umi::Html->fmt('<b>%s</b>', $e->{dn});
    my ($why, $details) = ('', '');
    if ( my $err = $e->{err} ) {
      my $target = "$id-err-" . ++$i;
      $why = Umi::Html->fmt( '<span class="ms-auto ps-2 text-nowrap"><span class="badge text-bg-danger">%s</span>%s</span>', $err->{desc},
			     _fold($target, 1, 'btn btn-link btn-sm p-0 ms-2 text-nowrap', 'details') );
      $details = Umi::Html->fmt( '<div id="%s" class="collapse show">%s</div>', $target, $self->_err_details($err) );
    } elsif ( $kept ) {
      $why = Umi::Html->new('<span class="badge text-bg-secondary ms-auto" title="an entry below it could not be deleted">kept: entry below it</span>');
    }
    return Umi::Html->fmt( '<li class="list-group-item"><div class="d-flex flex-wrap align-items-center"><span class="font-monospace small text-break">%s</span>%s</div>%s</li>',
			   $name, $why, $details );
  };

  my $card = sub ($color, $icon, $header, $list, $open) {
    my $target = $id . '-' . lc($header) =~ s/ /-/gr;
    my $label  = Umi::Html->fmt( '<i class="fa-solid %s me-2"></i><b>%s</b> <span class="badge rounded-pill text-bg-%s ms-1">%s</span>',
				 $icon, $header, $color, scalar @$list );
    return _accordion( $color, $target, $open, $label,
		       Umi::Html->fmt( '<ul class="list-group list-group-flush">%s</ul>',
				       Umi::Html->new( join '', map { $row->($_, $header eq 'NOT DELETED') } @$list ) ) );
  };

  return Umi::Html->fmt( '<div class="umi-delete-report fs-6"><p class="mb-2">%s <b class="font-monospace">%s</b></p>%s%s%s</div>',
			 $scope eq 'sub' ? 'Recursive delete of' : 'Delete of all entries below', $dn,
			 @$not_deleted ? $card->('danger', 'fa-circle-xmark', 'NOT DELETED', $not_deleted, 1) : '',
			 $card->('success', 'fa-circle-check', 'DELETED', $deleted, ! @$not_deleted),
			 @$gone ? $card->('warning', 'fa-circle-question', 'ALREADY GONE', $gone, 1) : '' );
}

# a Bootstrap accordion of one item: $label in $color and, if there is a
# $body, a button that folds it, the element $target
sub _accordion ($color, $target, $open, $label, $body = undef) {
  my $class = "bg-$color-subtle text-$color-emphasis px-3 py-2";
  $label = Umi::Html->fmt('<span class="small text-break">%s</span>', $label);
  return Umi::Html->fmt( '<div class="accordion small mb-2"><div class="accordion-item border-%s-subtle">%s</div></div>', $color,
			 defined $body
			 ? Umi::Html->fmt( '<div class="accordion-header">%s</div><div id="%s" class="accordion-collapse collapse%s">%s</div>',
					   _fold($target, $open, 'accordion-button ' . ( $open ? '' : 'collapsed ' ) . $class, $label),
					   $target, $open ? ' show' : '', $body )
			 : Umi::Html->fmt('<div class="accordion-header fs-6 %s">%s</div>', $class, $label) );
}

# button that folds the element $target
sub _fold ($target, $open, $class, $label) {
  return Umi::Html->fmt( '<button type="button" class="%s" data-bs-toggle="collapse" data-bs-target="#%s" aria-expanded="%s" aria-controls="%s">%s</button>',
			 $class, $target, $open ? 'true' : 'false', $target, $label );
}

# the LDAP error $err, what err() returns, as a list
sub _err_details ($self, $err) {
  my $note = $self->{app}->{cfg}->{ldap}->{err}->{ $err->{code} };
  my @dl = ( [ 'code',         "$err->{code}, $err->{name}" ],
	     [ 'error text',   $err->{text} ],
	     [ 'server error', $err->{srv} ],
	     [ 'matched DN',   $err->{matchedDN} ],
	     [ 'admin note',   length($note // '') ? Umi::Html->new($note) : '' ] );	# config: trusted markup
  return Umi::Html->fmt( '<dl class="row g-0 small mt-2 mb-0 border-start border-danger border-3">%s</dl>',
			 Umi::Html->new( join '', map {
			   Umi::Html->fmt('<dt class="col-3 fw-normal text-body-secondary text-end pe-2">%s:</dt><dd class="col-9 mb-0">%s</dd>', @$_)
			 } grep { length($_->[1] // '') } @dl ) );
}

# the message of a single write: a card with the header $what (ADDED, NOT
# ADDED, ...; NOT TRIED: records of an LDIF) and $dn; in it the error, if any, and the $rows, each
# [ name, value ]. ADDED is folded, the rest is open; the page folds all
# but errors when there are many (h_msg_folded in Umi.pm)
sub _card ($self, $what, $dn, $rows, $err = undef) {
  state $n = 0;
  my $id = sprintf('umi-write-%d-%d', $$, ++$n);	# collapse target, unique on the page
  my $color = $err ? 'danger' : $what eq 'NOT TRIED' ? 'warning' : 'success';
  my $label = Umi::Html->fmt( '<i class="fa-solid %s me-2"></i><b>%s</b> <span class="font-monospace small ms-1">%s</span>%s',
			      { danger => 'fa-circle-xmark', warning => 'fa-circle-question', success => 'fa-circle-check' }->{$color}, $what, $dn,
			      $err ? Umi::Html->fmt(' <span class="badge text-bg-danger ms-1">%s</span>', $err->{desc})
			      : @$rows ? Umi::Html->fmt(' <span class="badge rounded-pill text-bg-%s ms-1">%s</span>', $color, scalar @$rows)
			      : '' );
  return Umi::Html->fmt( '<div class="umi-write-report fs-6">%s</div>', _accordion($color, $id, 0, $label) )
    if ! $err && ! @$rows;

  my $list = @$rows
    ? Umi::Html->fmt( '%s<dl class="row g-0 small mb-0">%s</dl>',
		      $err ? Umi::Html->new('<p class="small text-body-secondary mt-3 mb-1">was to be done:</p>') : '',
		      Umi::Html->new( join '', map {
			Umi::Html->fmt('<dt class="col-3 fw-normal text-body-secondary text-end text-break pe-2">%s:</dt><dd class="col-9 mb-1 font-monospace text-break">%s</dd>', @$_)
		      } @$rows ) )
    : '';
  my $open = $err || $what ne 'ADDED';
  return Umi::Html->fmt( '<div class="umi-write-report fs-6">%s</div>',
			 _accordion( $color, $id, $open, $label,
				     Umi::Html->fmt( '<div class="accordion-body px-3 py-2">%s%s</div>',
						     $err ? $self->_err_details($err) : '', $list ) ) );
}

# values of the attributes in $changes before the change, lc attribute =>
# [ values ]; undef if the entry can not be read
sub _old_values ($self, $dn, $changes) {
  my @c = @$changes;
  my %attr;
  while ( my ($op, $list) = splice @c, 0, 2 ) {
    my @l = @$list;
    while ( my ($attr) = splice @l, 0, 2 ) { $attr{$attr} = 1 }
  }
  my $search = $self->ldap->search( base => $dn, scope => 'base', filter => '(objectClass=*)', attrs => [ sort keys %attr ] );
  my $e = $search->code ? undef : $search->entry;
  return defined $e ? { map { ( lc $_ => $e->get_value($_, asref => 1) // [] ) } keys %attr } : undef;
}

# rows of a card, [ attribute, what became of its values ], for $changes
# as in modify(); $old is what _old_values() returns
sub _rows ($changes, $old) {
  my @c = @$changes;
  my (%new, %name, @order, %added, %removed);
  while ( my ($op, $list) = splice @c, 0, 2 ) {
    my @l = @$list;
    while ( my ($attr, $v) = splice @l, 0, 2 ) {
      my $a = lc $attr;
      my @v = grep { defined && length } ref $v eq 'ARRAY' ? @$v : $v;
      utf8::decode($_) foreach @v;	# bytes, as from "attr:: BASE64" in an LDIF; binary data stays
      if ( ! exists $name{$a} ) {
	push @order, $a;
	$name{$a} = $attr;
	$new{$a}  = [ @{ ( $old // {} )->{$a} // [] } ];
      }
      if ( $op eq 'add' ) {
	push @{$new{$a}}, @v;
	push @{$added{$a}}, @v;
      } elsif ( $op eq 'increment' ) {
	$_ += $v[0] // 0 foreach @{$new{$a}};
      } elsif ( $op eq 'delete' && @v ) {
	my %gone = map { ( lc $_ => 1 ) } @v;
	$new{$a} = [ grep { ! $gone{ lc $_ } } @{$new{$a}} ];
	push @{$removed{$a}}, @v;
      } else {				# replace, or delete as a whole
	$new{$a} = [ @v ];
	push @{$added{$a}}, @v;
      }
    }
  }

  my @rows;
  foreach my $a ( sort @order ) {
    my ($before, $after) = ( ( $old // {} )->{$a} // [], $new{$a} );
    my %was = map { ( $_ => 1 ) } @$before;
    my %is  = map { ( $_ => 1 ) } @$after;
    # what was there is not known: show what was asked for
    my @add = defined $old ? grep { ! $was{$_} } @$after  : @{ $added{$a}   // [] };
    my @del = defined $old ? grep { ! $is{$_} }  @$before : @{ $removed{$a} // [] };
    push @rows, [ $name{$a}, _row_value( $name{$a}, \@add, \@del, scalar @$before, scalar @$after ) ];
  }
  return \@rows;
}

sub _row_value ($attr, $add, $del, $before, $after) {
  if ( $attr =~ /passw(?:or)?d|secret|private/i || grep { /^!*(?:\{!\})?\{[\w-]+\}|PRIVATE KEY/ } @$add, @$del ) {
    return 'blocked' if @$add && ! grep { ! /^\{!\}/ } @$add;
    return @$add ? ( $before ? 'changed' : 'set' ) : @$del || ! $after ? 'removed' : 'not changed';
  }
  my $markup = sub ($class, $sign, $v) {
    Umi::Html->fmt( '<span class="%s">%s%s</span>', $class, $sign, _short($attr, $v) );
  };
  return Umi::Html->fmt( '%s <i class="fa-solid fa-arrow-right-long mx-2 text-body-secondary" title="changed to"></i> %s',
			 $markup->('text-body-secondary', '', $del->[0]), $markup->('fw-bold', '', $add->[0]) )
    if @$add == 1 && @$del == 1 && $before == 1 && $after == 1;
  my @lines = ( ( map { $markup->('text-success-emphasis', '+ ', $_) } @$add ),
		( map { $markup->('text-danger-emphasis', "\x{2212} ", $_) } @$del ) );
  return @lines ? Umi::Html->new( join '<br>', @lines ) : $after ? 'not changed' : 'removed';
}

# a value in a card: binary data by its size, a long one cut
sub _short ($attr, $v) {
  if ( $attr =~ /^jpegPhoto|^userPKCS12|^umiUserBackup|certificate|;binary/i || $v =~ /[^\t\n\r\x20-\x7e\x{a0}-\x{10ffff}]/ ) {
    my $n = length $v;
    return sprintf( '%s, %s', $attr =~ /^jpegPhoto/i ? 'photo' : 'binary data', $n < 1024 ? "$n bytes" : sprintf('%.0f KB', $n / 1024) );
  }
  # an SSH key: options, type, both ends of the key, comment
  return "$1\x{2026}$2$3" if length $v > 100 && $v =~ /^(.*?\b(?:ssh|ecdsa|sk)-\S+\s+AAAA)\S*(\S{8})((?:\s.*)?)$/s;
  return length $v > 200 ? substr($v, 0, 120) . " \x{2026} " . substr($v, -40) . ' (' . length($v) . ' characters)' : $v;
}

# rows of a card for moddn($args)
sub _rename_rows ($args) {
  my ($rdn, $parent) = ( $args->{src_dn} // '' ) =~ /^((?:[^,\\]|\\.)+),(.*)\z/s;
  my $row = sub ($name, $old, $new) {
    [ $name, _row_value( $name, ( map { $old eq $new ? [] : [ $_ ] } $new, $old ), 1, 1 ) ];
  };
  return [ $row->( RDN => $rdn // '', $args->{newrdn} // '' ),
	   ( defined $args->{newsuperior} ? $row->( 'entry above' => $parent // '', $args->{newsuperior} ) : () ) ];
}

sub modify {
  my ($self, $dn, $changes ) = @_;
  return _result( error => LDAP_UNWILLING_TO_PERFORM, $self->refused(modify => $dn) ) if $READ_ONLY;
  my $old = $self->_old_values($dn, $changes);
  my $msg = $self->ldap->modify ( $dn, changes => $changes, );
  return $self->_write_result( MODIFIED => $dn, $msg, _rows($changes, $old) );
}

sub moddn {
  my ($self, $args) = @_;
  return _result( error => LDAP_UNWILLING_TO_PERFORM, $self->refused(rename => $args->{src_dn}) ) if $READ_ONLY;
  # $self->{app}->h_log($args);

  my $msg;
  if (defined $args->{newsuperior} ) {
    $msg = $self->ldap->moddn ( $args->{src_dn},
				newrdn       => $args->{newrdn},
				deleteoldrdn => $args->{deleteoldrdn} // '1',
				newsuperior  => $args->{newsuperior} );
  } else {
    $msg = $self->ldap->moddn ( $args->{src_dn},
				newrdn       => $args->{newrdn},
				deleteoldrdn => $args->{deleteoldrdn} // '1' );
  }
  return $self->_write_result( RENAMED => $args->{src_dn}, $msg, _rename_rows($args) );
}

sub schema ($self) {
  return $self->ldap->schema();
}

sub compare {
  my ($self, $dn, $attr, $value) = @_;
  return $self->ldap->compare($dn, attr => $attr, value => $value);
}

=head2 get_contextCSN

get current contextCSN of top most object $self->{app}->{cfg}->{ldap}->{dc}

returns the number of seconds since the Epoch, UTC, or undef if it can
not be read

=cut

sub get_contextCSN ($self) {
  my $res;
  my $search_arg = { base   => $self->{app}->{cfg}->{ldap}->{dc},
		     scope  => 'base',
		     attrs  => [ 'contextCSN' ], };
  my $mesg = $self->search( $search_arg );
  my $contextCSN = $mesg->count ? $mesg->entry->get_value( 'contextCSN' ) : undef;
  # $self->{app}->h_log( $contextCSN );
  if ( $mesg->code ) {
    $self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $search_arg) );
  } elsif ( ( $contextCSN // '' ) =~ /^(\d{14}(?:\.\d+)?Z)/ ) {
    my $ccsn = $1;
    my $gt = generalizedTime_to_time($ccsn);
    # $self->{app}->h_log( $gt );
    $res = POSIX::strftime( "%s", localtime($gt));
    # $self->{app}->h_log( $res );
  }
  return $res; #, $err ];
}

=head2 get_all_superior_classes

Recursive routine to retrieve all superior object classes

=cut

sub get_all_superior_classes {
  my ($self, $schema, $oc_name, $seen) = @_;

  $seen ||= {};
  my @supers = ();

  return () if $seen->{$oc_name}++;

  my $oc = $schema->objectclass($oc_name);
  my @direct_supers = ();

  if ( ref($oc) eq 'HASH' ) {
    # If 'sup' is stored as an array ref, use it, otherwise force it into an array.
    if ( exists $oc->{sup} ) {
      @direct_supers = ref($oc->{sup}) eq 'ARRAY' ? @{$oc->{sup}} : ($oc->{sup});
    }
  }
  # Otherwise, if it's a blessed object that provides a 'sup' method, use it.
  elsif ( $oc and $oc->can("sup") ) {
    @direct_supers = $oc->sup;
  }

  for my $super (@direct_supers) {
    push @supers, $super;
    push @supers, $self->get_all_superior_classes($schema, $super, $seen);
  }
  return @supers;

}

=head2 last_num

  ($max, $err) = @{ $ldap->last_num([$base, $filter, $attr, $scope]) };

The largest numeric value of I<$attr> among the entries found.
Values are compared as numbers; values that are not whole numbers are
skipped.

  base     default ldap.object.acc_root.base
  filter   default (uid=*)
  attr     default uidNumber
  scope    default one

Returns C<[ $max, undef ]>; I<$max> is undef when nothing is found.
On a search error, including a server size limit, returns
C<[ undef, $err ]>: a partial result can not give the maximum.

=cut

sub last_num {
  my ($self, $base, $filter, $attr, $scope) = @_;
  $attr //= 'uidNumber';
  my $search_arg = { base   => $base   // $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		     filter => $filter // '(uid=*)',
		     scope  => $scope  // 'one',
		     attrs  => [ $attr ], };
  my $mesg = $self->search( $search_arg );
  if ( $mesg->code ) {
    my $err = sprintf("can not find the last %s under %s%s\n%s",
		      $attr, $search_arg->{base},
		      $mesg->code == LDAP_SIZELIMIT_EXCEEDED
		      ? ': server size limit reached, this bind DN must be allowed to read all of them'
		      : '',
		      $self->{app}->h_ldap_err($mesg, $search_arg));
    $self->{app}->h_log($err);
    return [ undef, $err ];
  }

  my $max;
  foreach my $e ( $mesg->entries ) {
    foreach my $v ( @{ $e->get_value($attr, asref => 1) // [] } ) {
      next unless defined $v && $v =~ /^[0-9]+$/;
      $max = $v if ! defined $max || $v > $max;
    }
  }
  return [ $max, undef ];
}

=head2 next_num

  ($num, $err) = @{ $ldap->next_num([$base, $filter, $attr, $scope, $shift]) };

The number for a new entry: L</last_num> plus one, but not less than
I<$shift>. Arguments as for L</last_num>.

  shift    default ldap.object.acc_root.uidNumberShift, or
           ldap.object.group.gidNumberShift when attr is gidNumber;
           10000 if not configured

Returns C<[ $num, undef ]>, or C<[ undef, $err ]> as last_num does.
Two requests at the same time can get the same number.

=cut

sub next_num {
  my ($self, $base, $filter, $attr, $scope, $shift) = @_;
  $attr //= 'uidNumber';
  $shift //= $self->{app}->{cfg}->{ldap}->{object}->{ $attr eq 'gidNumber' ? 'group' : 'acc_root' }
    ->{ $attr eq 'gidNumber' ? 'gidNumberShift' : 'uidNumberShift' };

  my ($last, $err) = @{ $self->last_num($base, $filter, $attr, $scope) };
  return [ undef, $err ] if defined $err;
  return [ defined $last && $last + 1 > $shift ? $last + 1 : $shift, undef ];
}

=head2 next_gid

  ($gid, $err) = @{ $ldap->next_gid };

The gidNumber for a new group. All groups share one sequence: the
largest gidNumber of any posixGroup under ldap.dc plus one, not
less than ldap.object.group.gidNumberShift. See L</next_num>.

=cut

sub next_gid {
  my ($self) = @_;
  return $self->next_num($self->{app}->{cfg}->{ldap}->{dc},
			 '(&(objectClass=posixGroup)(gidNumber=*))',
			 'gidNumber', 'sub');
}

=head2 next_svc_uid

  ($uid, $err) = @{ $ldap->next_svc_uid($service) };

The uidNumber for a new service account of I<$service>, a key of
ldap.authorizedService. One uidNumber sequence per service: the largest
uidNumber among the service accounts of I<$service> plus one, not less
than its uidNumberShift.

  accounts         last_num_filter, or
                   (&(authorizedService=SERVICE@*)(uidNumber=*)):
                   under every SERVICE@* service branch of
                   ldap.object.acc_root.base
  uidNumberShift   required

Returns C<[ undef, $err ]> when the service has no uidNumberShift, or
as L</next_num> does.

=cut

sub next_svc_uid {
  my ($self, $svc) = @_;
  my $sc = $self->{app}->{cfg}->{ldap}->{authorizedService}->{$svc} // {};
  return [ undef, sprintf('service %s: uidNumberShift is not set in ldap.authorizedService.%s, so no uidNumber can be assigned',
			  $svc, $svc) ]
    unless defined $sc->{uidNumberShift};
  return $self->next_num(undef,
			 $sc->{last_num_filter}
			 // sprintf('(&(authorizedService=%s@*)(uidNumber=*))', escape_filter_value($svc)),
			 'uidNumber', 'sub', $sc->{uidNumberShift});
}

=head2 must_attrs

  %must = $ldap->must_attrs($schema, @objectclasses);

The attributes required (MUST) by I<@objectclasses> and all their
superior classes, as lowercased keys. Classes unknown to I<$schema> add
nothing.

=cut

sub must_attrs {
  my ($self, $schema, @oc) = @_;
  my %must;
  foreach my $name ( map { ($_, $self->get_all_superior_classes($schema, $_)) } @oc ) {
    my $oc = $schema->objectclass($name);
    next unless ref $oc eq 'HASH';
    $must{lc $_} = 1 foreach @{ $oc->{must} // [] };
  }
  return %must;
}

=head2 check_services

  @problems = Umi::Ldap->check_services($app);

Startup check of ldap.authorizedService against the LDAP schema. Binds
as ldap.conn.management. For every service that is not disabled, a
problem is reported when its objectClasses require

  uidNumber   and uidNumberShift is not set
  gidNumber   and attr.gidNumber is not set

Returns the list of problems; empty when all is well. A failed connect,
bind or schema read is a problem too: Umi does not start without LDAP.

=cut

sub check_services {
  my ($class, $app) = @_;
  my $cf = $app->{cfg}->{ldap}->{conn}->{management};

  my $self = $class->new( $app, $cf->{binddn}, $cf->{bindpw}, 1 );
  return sprintf('LDAP: connect or bind as %s failed (ldap.conn.management)', $cf->{binddn} // 'undef')
    unless defined $self;

  my $schema = $self->schema;
  if ( ! $schema ) {
    $self->ldap->disconnect;
    return 'LDAP: the schema can not be read';
  }

  my @problems;
  my $svcs = $app->{cfg}->{ldap}->{authorizedService} // {};
  foreach my $svc ( sort keys %$svcs ) {
    my $sc = $svcs->{$svc};
    next unless ref $sc eq 'HASH';
    next if $sc->{disabled};
    my @oc = @{ $sc->{attr}->{objectClass} // [] };
    my %must = $self->must_attrs($schema, @oc);
    push @problems, sprintf('ldap.authorizedService.%s: its objectClasses require uidNumber, but uidNumberShift is not set', $svc)
      if $must{uidnumber} && ! defined $sc->{uidNumberShift};
    push @problems, sprintf('ldap.authorizedService.%s: its objectClasses require gidNumber, but attr.gidNumber is not set', $svc)
      if $must{gidnumber} && ! defined $sc->{attr}->{gidNumber};
  }
  $self->ldap->disconnect;
  return @problems;
}

=head2 get_role

  ($role, $err) = @{ $ldap->get_role($uid) };

Look up the role group (under C<ldap.object.system_role.base>) that has
I<$uid> as C<memberUid>.

  one role        [ $cn,   undef ]
  no role         [ undef, undef ]
  several roles   [ undef, $err  ]
  search error    [ undef, $err  ]
  $uid undef      [ undef, undef ]

=cut

sub get_role {
  my ($self, $uid) = @_;
  return [ undef, undef ] unless defined $uid;

  my $search_arg = { base   => $self->{app}->{cfg}->{ldap}->{object}->{system_role}->{base},
		     filter => sprintf('(memberUid=%s)', escape_filter_value($uid)),
		     attrs  => [ 'cn' ], };
  my $msg = $self->search( $search_arg );
  if ( $msg->code ) {
    my $err = $self->{app}->h_ldap_err($msg, $search_arg);
    $self->{app}->h_log( $err );
    return [ undef, $err ];
  }

  return [ undef, undef ]                         if $msg->count == 0;
  return [ $msg->entry->get_value('cn'), undef ]  if $msg->count == 1;
  return [ undef, sprintf("uid %s belongs to %d roles: %s",
			  $uid, $msg->count,
			  join(', ', map { $_->get_value('cn') } $msg->entries)) ];
}

=head2 get_cert

returns cert and it's info for dn provided

=cut

sub get_cert {
  my ($self, $dn, $attr) = @_;
  $attr //= 'userCertificate;binary';
  my ($err, $res);
  if ( defined $dn ) {
    my $search_arg = { base => $dn, scope => 'base', };
    # $self->{app}->h_log( $search_arg );
    my $msg = $self->search( $search_arg );
    # $self->{app}->h_log( $search_arg );
    if ( $msg->code && $msg->code != LDAP_NO_SUCH_OBJECT ) {
      $self->{app}->h_log( $self->{app}->h_ldap_err($msg, $search_arg) );
      $err = $self->{app}->h_ldap_err($msg, $search_arg);
    } elsif ( $msg->count && $msg->count > 0 && ! $msg->entry->exists($attr) ) {
      $err = 'attribute ' . $attr . ' does not exist';
      $self->{app}->h_log( $err );
    } elsif ( $msg->count && $msg->count > 0 ) {
      #$self->{app}->h_log( $msg->entry->get_value( 'cn', asref => 1 ) );
      if ( $msg->count && $msg->count > 0 ) {
	#$res->{cert} = $msg->entry->get_value( $attr );
	$res = $self->{app}->h_cert_info({ cert => $msg->entry->get_value( $attr ) });
      }
    }
  }
  return [ $res, $err ];
}

=head2 all_hosts

  ($hosts, $err) = $ldap->all_hosts([$format]);

Every host and domain name in use: associatedDomain of machines,
projects and services, hosts of netgroups, names from the zones' AXFR, and
the domains in the map mailer of each MTA (below ldap.object.mta.base),
if there is one. Each name is counted once per place it occurs.

  unique-alphabetically   (default) arrayref of names, most used
                          first, then alphabetically
  frequencies             hashref name => count

The counts are cached in CHI C<fs> under C<all_hosts>, and both formats
are built from them. A result with errors is not cached. I<$err> is an
arrayref of LDAP error texts, or undef.

=cut

sub all_hosts {
  my ($self, $format) = @_;
  $format = 'unique-alphabetically' if ! defined $format;
  my ($mesg, $search_arg, $err, $domains, $domains_ref);

  # the cache holds counts (name => count), whatever format is asked
  # for; anything else in it is from an older version: rebuild
  my $freq = $self->{app}->chi('fs')->get('all_hosts');
  if ( ref $freq ne 'HASH' ) {
    ####################################
    # collecting domains from machines #
    ####################################
    $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{machines}->{base},
		    scope => 'one', attrs => [qw(cn associatedDomain)] };
    # $self->{app}->h_log( $search_arg );
    $mesg = $self->search( $search_arg );
    if ( $mesg->code && $mesg->code != 32 ) {
      $self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $search_arg) );
      push @$err, $self->{app}->h_ldap_err($mesg, $search_arg);
    } else {
      if ( $mesg->count ) {
	foreach my $e ($mesg->entries) {
	  push @$domains, $e->get_value('cn');
	  if ($e->exists('associatedDomain')) {
	    $domains_ref = $e->get_value('associatedDomain', asref => 1);
	    push @$domains, @$domains_ref if $domains_ref->[0] ne 'unknown';
	  }
	}
      }
    }
    # $self->{app}->h_log( \%hosts );

    #####################################
    # collecting domains from netgroups #
    #####################################
    $search_arg = { base => 'ou=access,' . $self->{app}->{cfg}->{ldap}->{object}->{netgroup}->{base},
		    filter => '(nisNetgroupTriple=*)',
		    scope => 'one',
		    attrs => [qw(cn nisNetgroupTriple)] };
    $mesg = $self->search( $search_arg );
    if ( $mesg->code && $mesg->code != 32 ) {
      $self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $search_arg) );
      push @$err, $self->{app}->h_ldap_err($mesg, $search_arg);
    } else {
      if ( $mesg->count ) {
	my @tuple;
	foreach my $e ($mesg->entries) {
	  foreach (@{$e->get_value('nisnetgrouptriple', asref => 1)}) {
	    @tuple = split(/,/, substr($_, 1, -1));
	    push @$domains, sprintf("%s.%s", $tuple[0], $tuple[2]);
	  }
	}
      }
    }
    # $self->{app}->h_log( \%hosts );

    ####################################
    # collecting domains from projects #
    ####################################
    $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{project}->{base},
		    scope => 'one',
		    filter => '(cn=*)',
		    attrs => ['associatedDomain'] };
    $mesg = $self->search( $search_arg );
    if ( $mesg->code && $mesg->code != 32 ) {
      $self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $search_arg) );
      push @$err, $self->{app}->h_ldap_err($mesg, $search_arg);
    } else {
      if ( $mesg->count ) {
	foreach my $e ($mesg->entries) {
	  $domains_ref = $e->get_value('associatedDomain', asref => 1);
	  push @$domains, @$domains_ref if $domains_ref->[0] ne 'unknown';
	}
      }
    }

    ####################################
    # collecting domains from services #
    ####################################

    ### !!! WARNING: this query is VERY HEAVY, we need manage that somehow ... !!!

    $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		    ### filter => '(&(authorizedService=*@*)(|(objectClass=inetOrgPerson)(objectClass=uidObject)(objectClass=umiOvpnCfg)(objectClass=umiUserCertificate)))',
		    filter => '(associatedDomain=*)',
		    attrs => ['associatedDomain'] };
    $mesg = $self->search( $search_arg );
    if ( $mesg->code && $mesg->code != 32 ) {
      $self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $search_arg) );
      push @$err, $self->{app}->h_ldap_err($mesg, $search_arg);
    } else {
      if ( $mesg->count ) {
	foreach my $e ($mesg->entries) {
	  $domains_ref = $e->get_value('associatedDomain', asref => 1);
	  push @$domains, @$domains_ref if defined $domains_ref && $domains_ref->[0] ne 'unknown';
	}
      }
    }

    ###############################################
    # collecting mail domains from the mailer map #
    ###############################################
    # of every MTA. No ldap.object.mta.base, no entry there, no map, or an
    # empty one: there are no such domains, which is not an error
    if ( length( my $mta = $self->{app}->{cfg}->{ldap}->{object}->{mta}->{base} // '' ) ) {
      $search_arg = { base => $mta,
		      filter => '(&(sendmailMTAMapName=mailer)(sendmailMTAKey=*))',
		      attrs => ['sendmailMTAKey'] };
      $mesg = $self->search( $search_arg );
      if ( $mesg->code && $mesg->code != 32 ) {
	$self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $search_arg) );
	push @$err, $self->{app}->h_ldap_err($mesg, $search_arg);
      } else {
	# a key can be other than a domain, as .example.org: all below it
	push @$domains, map { lc } grep { /\A[\w-]+(?:\.[\w-]+)+\z/ }
	  map { @{ $_->get_value('sendmailMTAKey', asref => 1) // [] } } $mesg->entries;
      }
    }

    ################################
    # collecting domains from AXFR #
    ################################
    my $axfr = $self->{app}->h_dns_rr({ type => 'AXFR', whole_axfr => 0 })->{success};

    my %unique;
    $unique{$_}++ foreach (@$domains, sort keys %{$axfr});
    $freq = \%unique;
    $self->{app}->chi('fs')->set( all_hosts => $freq ) if ! $err;
  }

  if ( $format eq 'frequencies' ) {
    $domains = $freq;
  } else {
    # most used first, then alphabetically
    $domains = [ sort { $freq->{$b} <=> $freq->{$a} || $a cmp $b } keys %$freq ];
  }

  # $self->{app}->h_log( $res );
  return wantarray ? ( $domains, $err ) : [ $domains, $err ];
}

=head2 all_groups

  ($groups, $err) = $ldap->all_groups;

The names of all groups under ldap.object.group.base. I<$err> as for
L</all_hosts>.

=cut

sub all_groups ($self) {
  my ($search_arg, $mesg, $res, $err);
  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{group}->{base}, attrs => ['cn'] };
  $mesg = $self->search( $search_arg );
  if ( $mesg->code && $mesg->code != 32 ) {
    $self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $search_arg) );
    $err = [ $self->{app}->h_ldap_err($mesg, $search_arg) ];
  } else {
    @$res = map { $_->get_value('cn') } $mesg->sorted('cn');
  }
  return wantarray ? ( $res, $err ) : [ $res, $err ];
}

=head2 all_users

get all active (not disabled) users list of categories

    root           root objects only
    root_and_ssh   root objects and ssh service accounts
    ssh            ssh service accounts only
    web            web service accounts only

return all, unique users arrayref and I<$err> as for L</all_hosts>

=cut

sub all_users {
  my ($self, $args) = @_;
  my $arg = {
	     with => $args->{with} // 'root',
	     svc  => { as => $args->{svc}->{as} // 'web@*',
		       rest => $args->{svc}->{rest} // '(objectClass=uidObject)' }
	    };
  my $o = {
	   root => {
		    base   => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		    filter => sprintf("(&(uid=*)(!(gidNumber=%s))(!(objectClass=authorizedServiceObject)))",
				      $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber}),
		    scope  => 'sub',
		    attrs  => [qw(givenName sn uid)]
		   },
	   root_and_ssh => {
			    base   => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
			    filter => sprintf("(|(&(uid=*)(!(gidNumber=%s))(!(objectClass=authorizedServiceObject)))(&(objectClass=posixAccount)(authorizedService=ssh-acc@*)))",
					      $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber}),
			    scope  => 'sub',
			    attrs  => [qw(givenName sn uid)]
			},
	   ssh => {
		   base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		   filter => "(&(objectClass=posixAccount)(authorizedService=ssh-acc@*))",
		   scope => 'sub',
		   attrs => [qw(givenName sn uid)]
		  },
	   web => {
		   base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		   filter => "(&(objectClass=uidObject)(authorizedService=web@*))",
		   scope => 'sub',
		   attrs => ['uid']
		  },
	   svc => {
		   base => $self->{app}->{cfg}->{ldap}->{object}->{acc_root}->{base},
		   filter => sprintf('(&(authorizedService=%s)%s)',
				     $arg->{svc}->{as},
				     $arg->{svc}->{rest}),
		   scope => 'sub',
		   attrs => ['uid']
		  }

	  };
  my ($mesg, $res, $err, @users);
  # $self->{app}->h_log($o->{$arg->{with}});
  $mesg = $self->search( $o->{$arg->{with}} );
  if ( $mesg->code && $mesg->code != 32 ) {
    $self->{app}->h_log( $self->{app}->h_ldap_err($mesg, $o->{$arg->{with}}) );
    $err = [ $self->{app}->h_ldap_err($mesg, $o->{$arg->{with}}) ];
  } else {
    # $self->{app}->h_log( $mesg->as_struct );
    my ($i, %seen, $res);
    $res = [
	    map {
	      my $sn  = $_->get_value('sn') // '';
	      my $gn  = $_->get_value('givenName') // '';
	      my $uid = $_->get_value('uid');
	      my $i   = $self->{app}->h_decode_text( sprintf("%s %s (%s)", $sn, $gn, $uid) );
	      # $self->{app}->h_log( $i );
	      [ $i => $uid ]
	    }
	    grep {
	      my $key = sprintf("%s|%s|%s", $_->get_value('sn') // '', $_->get_value('givenName') // '', $_->get_value('uid'));
	      !$seen{$key}++
	    } $mesg->sorted('sn')
	   ];
    # $self->{app}->h_log( $res );
    @users = @$res;
  }
  # $self->{app}->h_log( \@users );
  return wantarray ? ( \@users, $err ) : [ \@users, $err ];
}

=head2 ldif_read

  $res = $ldap->ldif_read($ldif [, $allowed]);

Write the records of I<$ldif>, characters or UTF-8 bytes. All of it is
read first: if a record is malformed, nothing is written. Then the
records are written in their order, up to the first one refused by the
server, for later records may depend on it. Nothing is rolled back.

A value to be read from a file or a URL (C<attr:E<lt> file:///PATH>,
RFC 2849) is refused as malformed: it would be read on the server, with
the rights of Umi.

I<$allowed> is called with the DN of each record, and the new entry above
it, if any. If it returns false for one of them, nothing is written.

Returns C<{ debug =E<gt> { status =E<gt> [ messages ] } }>: a card for
each record written, see L</add, modify, delete, moddn>, one for the
record refused, and a list of the records not tried.

=cut

sub ldif_read {
  my ($self, $ldif, $allowed) = @_;
  return { debug => { error => [ $self->refused('LDIF import' => '') ] } } if $READ_ONLY;

  utf8::encode($ldif) if utf8::is_utf8($ldif);	# from a form field: characters
  open( my $file, '<:encoding(UTF-8)', \$ldif )
    or return { debug => { error => [ "Cannot read the LDIF: $!" ] } };

  my ($res, @entries, @malformed);
  my $l = Umi::Ldap::LDIF->new( $file, 'r', onerror => undef );
  while ( ! $l->eof ) {
    my $entry = $l->read_entry;
    if ( $l->error ) {
      push @malformed, Umi::Html->fmt( '<p class="mb-1">Malformed record, <b>nothing is written</b>: %s</p><pre class="ps-3">%s</pre>',
				       $l->error, $l->error_lines );
    } elsif ( defined $entry ) {	# none: only comments are left
      push @entries, $entry;
    }
  }
  $l->done;
  return { debug => { error => \@malformed } } if @malformed;
  return { debug => { error => [ 'There are no records in the LDIF' ] } } if ! @entries;

  my @refused = $allowed ? grep { ! $allowed->($_) }
    map { ( $_->dn, grep { length } $_->changetype =~ /^modr?dn$/ ? $_->get_value('newsuperior') // '' : () ) } @entries : ();
  return { debug => { error => [ map { Umi::Html->fmt( 'You are not allowed to change <mark>%s</mark>, <b>nothing is written</b>', $_ ) } @refused ] } }
    if @refused;

  while ( my $entry = shift @entries ) {
    my ($done, $rows) = $self->_ldif_rows($entry);
    my $r = $self->_write_result( $done, $entry->dn, scalar $entry->update($self->ldap), $rows );
    push @{$res->{debug}->{ $r->{code} ? 'error' : 'ok' }}, $r->{message};
    next if ! $r->{code};
    $self->{app}->h_log( $r->{text} );
    push @{$res->{debug}->{error}},
      $self->_card( 'NOT TRIED', '', [ map { [ $_->changetype, $_->dn ] } @entries ] ) if @entries;
    last;
  }

  return $res;
}

# the parser without values from files and URLs of the server; it reads
# them while parsing, so they can not be refused later (S28)
package Umi::Ldap::LDIF {
  our @ISA = ('Net::LDAP::LDIF');
  sub _read_url_attribute ($self, $url, @lines) {
    return $self->_error( 'a value from a file or URL (":<") is not allowed', @lines );
  }
}

# what a record of an LDIF does, for _write_result(): ( MODIFIED => $rows )
sub _ldif_rows ($self, $entry) {
  my $type = $entry->changetype;
  return ( DELETED => [] ) if $type eq 'delete';
  return ( MODIFIED => _rows( [ $entry->changes ], $self->_old_values( $entry->dn, [ $entry->changes ] ) ) ) if $type eq 'modify';
  return ( RENAMED => _rename_rows({ src_dn => $entry->dn, map { ( $_ => scalar $entry->get_value($_) ) } qw( newrdn newsuperior ) }) )
    if $type =~ /^modr?dn$/;
  return ( ADDED => _rows( [ add => [ map { ( $_ => $entry->get_value($_, asref => 1) ) } $entry->attributes ] ], {} ) );
}

=head2 undo_al

  $res = $ldap->undo_al($dn);

LDIF that undoes the write logged in I<$dn>, an entry of cn=accesslog
(slapo-accesslog(5)), for ldif_read(). Returns C<{ ldif =E<gt> $ldif }>
or C<{ err =E<gt> $message }>.

  add      the entry is deleted
  delete   the entry is added with its old attributes
  modrdn   the entry goes back to its old name and place
  modify   values added are deleted, values deleted are added; an
           attribute replaced, or deleted as a whole, gets its old
           values back, whatever was written to it later

Old values come from C<reqOld>: the overlay writes it for the entries
matching C<olcAccessLogOld>. Without the old values needed there is no
LDIF, and I<err> names the attributes. Attributes maintained by the
server are left out.

=cut

sub undo_al ($self, $dn) {
  return { err => 'Undo: no accesslog entry given' } if ( $dn // '' ) eq '';

  # reqMod and reqOld can hold binary values, which decoding would break
  my $search_arg = { base   => $dn, scope => 'base', raw => qr/^req(?:Mod|Old)$/i,
		     attrs  => [qw( reqDN reqMod reqOld reqType reqResult
				    reqNewRDN reqNewSuperior )] };
  my $mesg = $self->search( $search_arg );
  if ( $mesg->code && $mesg->code != LDAP_NO_SUCH_OBJECT ) {
    my $err = $self->{app}->h_ldap_err($mesg, $search_arg);
    $self->{app}->h_log($err);
    return { err => $err };
  }
  my $al = $mesg->entry;
  return { err => Umi::Html->fmt('Undo: <mark>%s</mark> is not in the access log', $dn) }
    unless defined $al && $al->exists('reqDN');

  my $type   = $al->get_value('reqType') // '';
  my $req_dn = $al->get_value('reqDN');
  return { err => Umi::Html->fmt('Undo: this %s of <mark>%s</mark> failed (code %s), nothing was changed',
				 $type, $req_dn, $al->get_value('reqResult')) }
    if $al->get_value('reqResult');

  my $undo = Net::LDAP::Entry->new;
  $undo->dn($req_dn);

  if ( $type eq 'add' ) {
    $undo->changetype('delete');

  } elsif ( $type eq 'delete' ) {
    my $old = $self->_al_old($al);
    return { err => Umi::Html->fmt('Undo: the access log has no old values of <mark>%s</mark>, it can not be restored', $req_dn) }
      unless exists $old->{objectclass};
    $undo->changetype('add');
    $undo->add( $_->{attr} => $_->{val} )
      foreach grep { ! $self->_al_by_server($_->{attr}) } map { $old->{$_} } sort keys %$old;

  } elsif ( $type =~ /^modr?dn$/ ) {
    my ($rdn, $parent) = $req_dn =~ /^((?:[^,\\]|\\.)+),(.*)$/s;
    my $superior = $al->get_value('reqNewSuperior');
    $undo->dn( join(',', $al->get_value('reqNewRDN'), $superior // $parent) );
    $undo->changetype('modrdn');
    $undo->add( newrdn => $rdn, deleteoldrdn => 1 );
    $undo->add( newsuperior => $parent ) if defined $superior;

  } elsif ( $type eq 'modify' ) {
    my ($changes, $missing) = $self->_al_undo_modify($al);
    return { err => Umi::Html->fmt('Undo: the access log has no old values of %s, <mark>%s</mark> can not be restored',
				   join(', ', @$missing), $req_dn) }
      if @$missing;
    return { err => Umi::Html->fmt('Undo: nothing to undo, only attributes maintained by the server were changed in <mark>%s</mark>', $req_dn) }
      unless @$changes;
    $undo->changetype('modify');
    foreach (@$changes) {
      my ($op, $attr, $val) = @$_;
      $undo->$op( $attr => $val );
    }

  } else {
    return { err => Umi::Html->fmt('Undo: <mark>%s</mark> can not be undone', $type) };
  }

  return { ldif => $undo->ldif( change => 1, wrap => 78 ) =~ s{^\n+}{}r };
}

# old values in accesslog entry $al: lc attribute => { attr, val => [] }
sub _al_old ($self, $al) {
  my %old;
  foreach ( @{ $al->get_value('reqOld', asref => 1) // [] } ) {
    my ($attr, $val) = /^([^:]+): ?(.*)$/s or next;
    $old{lc $attr}->{attr} = $attr;
    push @{$old{lc $attr}->{val}}, $val;
  }
  return \%old;
}

# the definition of an attribute, options like ;binary aside, or undef
sub _al_schema ($self, $attr) {
  $self->{al_schema} //= $self->schema;
  return $self->{al_schema} ? $self->{al_schema}->attribute( $attr =~ s/;.*//r ) : undef;
}

# maintained by the server, can not be written
sub _al_by_server ($self, $attr) {
  return 1 if $attr =~ /^(?:structuralObjectClass|entry(?:UUID|CSN|DN)|creatorsName|createTimestamp|modifiersName|modifyTimestamp)$/i;
  my $def = $self->_al_schema($attr) or return 0;
  return $def->{'no-user-modification'} ? 1 : 0;
}

# one value can be deleted only with an equality rule (jpegPhoto has none)
sub _al_has_equality ($self, $attr) {
  return 0 if $attr =~ /;binary/i;
  return 1 unless $self->_al_schema($attr);
  return defined $self->{al_schema}->matchingrule_for_attribute($attr =~ s/;.*//r, 'equality') ? 1 : 0;
}

# undo of the reqMod values in $al, "ATTR:OP[ VALUE]", OP is one of + - = #:
# ([ [ add|delete|replace, attr, [values] ], ... ], [ attrs without old values ])
sub _al_undo_modify ($self, $al) {
  my $old = $self->_al_old($al);
  # entryCSN changes with every write: with it in reqOld, an attribute
  # not in reqOld did not exist
  my $logold = exists $old->{entrycsn};

  my (@order, %ops);
  foreach ( @{ $al->get_value('reqMod', asref => 1) // [] } ) {
    my ($attr, $op, $val) = /^([^:]+):([-+=#])(?: (.*))?$/s or next;	# ":" separates changes
    next if $self->_al_by_server($attr);
    push @order, $attr unless $ops{lc $attr};
    push @{$ops{lc $attr}}, [ $op, $val ];
  }

  my (@changes, @missing);
  foreach my $attr (reverse @order) {
    my @o = @{$ops{lc $attr}};
    if ( $self->_al_has_equality($attr) && ! grep { $_->[0] !~ /[-+]/ || ! defined $_->[1] } @o ) {
      # consecutive values of one kind make one change
      my @c;
      foreach (reverse @o) {
	my $op = $_->[0] eq '+' ? 'delete' : 'add';
	push @c, [ $op, $attr, [] ] unless @c && $c[-1]->[0] eq $op;
	unshift @{$c[-1]->[2]}, $_->[1];
      }
      push @changes, @c;
    } elsif ( exists $old->{lc $attr} ) {
      push @changes, [ replace => $attr, $old->{lc $attr}->{val} ];
    } elsif ( $logold && ! grep { $_->[0] eq '-' } @o ) {
      push @changes, [ replace => $attr, [] ];
    } else {
      push @missing, $attr;
    }
  }
  return (\@changes, \@missing);
}


1;
