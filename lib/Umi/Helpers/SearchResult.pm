# -*- mode: cperl; eval(follow-mode); -*-

package Umi::Helpers::SearchResult;

use Mojo::Base 'Mojolicious::Plugin';

use Umi::Html;
use Mojo::Util qw( b64_decode trim );

use Umi::Constants qw( DNS UMIAUTH );

use Encode qw(decode_utf8);
use Net::DNS;
use Net::LDAP::Util qw( ldap_explode_dn escape_dn_value );

use POSIX qw(strftime);

sub register {
  my ($self, $app) = @_;

=head1 h_rewrite_dn

  $html = $c->h_rewrite_dn($dn [, $delim]);

RDN values of I<$dn> joined with I<$delim> (default C<< > >>), for the
header of an entry on the search page. The two topmost RDNs are dropped
unless I<$dn> is under C<cn=accesslog>. Values are escaped; I<$delim>
is trusted markup. Returns L<Umi::Html>.

=cut

  $app->helper( h_rewrite_dn => sub {
		 my ($c, $dn, $delim) = @_;
		 $delim = ' > ' if ! defined $delim;
		 my @x = split(/,/, $dn);
		 if ( $dn !~ /^.*,cn=accesslog$/ ) {
		   pop @x;
		   pop @x;
		 }
		 my @y = map { substr($_, index($_, '=') + 1) } @x;
		 # parts are text, $delim is trusted markup
		 return Umi::Html->new(join $delim, map { Umi::Html::esc($_) } @y);
	       });

=head1 h_col_to_bg

converts color class to bg color class

    text-info -> text-bg-info

    umi-text-orange -> umi-text-bg-orange

=cut

  $app->helper( h_col_to_bg => sub {
		  my ($c, $col) = @_;
		  my $bg = $col =~ s/-(?!.*-)/-bg-/r;
		  return $bg;
	       });

=head1 h_subst_attr_value

  $out = $c->h_subst_attr_value($attr, $value [, \%subst, $label]);

If I<$value> has a substitute in I<%subst> (default
C<ui.page.subst>), return the substitute with the original value in a
badge, as L<Umi::Html> with both escaped. Otherwise return I<$value>
unchanged, as text: print it with C<< <%= %> >>.

hash format defined for $app->{cfg}->{ui}->{page}->{subst} and is:

    ...
    attributeName => { attrValueOriginal => attrValueToSubstituteWith }
    ...

usage:

   <%= h_subst_attr_value 'groups', $attr_val, { groups => $groups }, 'gr.num.' %>

=cut

  $app->helper( h_subst_attr_value => sub {
		  my ($c, $attr, $attr_val, $hash, $text) = @_;
		  $text = 'orig. value' if ! defined $text;
		  $hash = $app->{cfg}->{ui}->{page}->{subst} if ! defined $hash;
		  if ( exists $hash->{$attr}->{$attr_val} ) {
		    return Umi::Html->fmt('%s <span id="h_subst_attr_value" class="badge text-bg-secondary umi-text-tiny align-middle ms-2" title="substitution of an attribute original value with a human friendly something"><i class="fa-solid fa-rotate small"></i> %s: %s</span>',
				   $hash->{$attr}->{$attr_val},
				   $text,
				   $attr_val);
		  } else {
		    return $attr_val;
		  }
		});

=head1 h_get_col

gets color part after the last dash

    text-info -> info

    umi-text-orange -> orange

=cut

  $app->helper( h_get_col => sub {
		  my ($c, $col) = @_;
		  $col =~ /-([^-]+)$/;
		  return $1;
	       });

=head1 h_get_root_dn

returns root object dn (root account dn) from current object dn if it
matches $app->{cfg}->{ldap}->{object}->{acc_root}->{base}

returns undef if it doesn't

=cut

  $app->helper( h_get_root_dn => sub {
		 my ($c, $dn) = @_;
		 my $root_dn;
		 my $re = qr/^.*(uid=[^,]+,$app->{cfg}->{ldap}->{object}->{acc_root}->{base})$/i;
		 $root_dn = $1 if $dn =~ /$re/;
		 return $root_dn;
	       });

=head1 h_get_root_uid_val

returns uid value of root dn if dn matches $app->{cfg}->{ldap}->{object}->{acc_root}->{base}

returns undef if it doesn't

=cut

  $app->helper( h_get_root_uid_val => sub {
		 my ($self, $dn) = @_;
		 my $val;
		 my $re = qr/^.*uid=([^,]+),\Q$app->{cfg}->{ldap}->{object}->{acc_root}->{base}\E$/i;
		 $val = $1 if $dn =~ /$re/;
		 return $val;
	       });


=head2 h_is_authorized

  $ok = $c->h_is_authorized($dn [, $ldap [, $tree]]);

Return 1 if the session user may change I<$dn>, 0 otherwise.

I<$dn> belongs to the user whose root entry (C<uid=X,acc_root>) it is
in. The session role must rank equal to or above that user's role;
ranks come from C<UMIAUTH> in L<Umi::Constants>, lower is stronger.
A user without a role, or with a role not in C<UMIAUTH>, ranks below
every ranked role. The own account may always be changed.

An entry of C<system_role> (C<cn=ROLE,...>) ranks as the role it gives:
who changes it, makes others ROLE.

With I<$tree> true the action concerns everything below I<$dn> too: an
entry above C<acc_root> or C<system_role>, or one of these, is for the
role admin only.

Returns 1 for any other I<$dn>. Returns 0 when I<$dn> can not be parsed
and when the owner's role cannot be determined: LDAP error, several
roles, or no LDAP connection. I<$ldap> defaults to the connection of
the request, C<< $c->ldap >>.

=cut

  # names slapd accepts for the attributes our DNs are made of
  my %rdn_type = ( userid                 => 'uid', '0.9.2342.19200300.100.1.1'  => 'uid',
		   domaincomponent        => 'dc',  '0.9.2342.19200300.100.1.25' => 'dc',
		   organizationalunitname => 'ou',  '2.5.4.11'                   => 'ou',
		   organizationname       => 'o',   '2.5.4.10'                   => 'o',
		   commonname             => 'cn',  '2.5.4.3'                    => 'cn' );

  # RDNs of $dn from the top down, [ { type => value }, ... ]; undef if it
  # can not be parsed. slapd ignores the case and extra spaces of a value
  my $rdns = sub {
    my $dn = ldap_explode_dn(shift, casefold => 'lower') or return undef;
    my @r;
    foreach my $rdn (reverse @$dn) {
      my %h;
      while ( my ($type, $value) = each %$rdn ) {
	return undef if ref $value;	# #hex, a BER value
	$h{ $rdn_type{$type} // $type } = lc trim($value) =~ s/\s+/ /gr;
      }
      push @r, \%h;
    }
    return \@r;
  };

  # do the first RDNs, as many as both have, match
  my $same = sub {
    my ($x, $y) = @_;
    my $n = @$x < @$y ? @$x : @$y;
    my $str = sub { my $h = shift; join "\0", map { "$_=$h->{$_}" } sort keys %$h };
    return ! grep { $str->($x->[$_]) ne $str->($y->[$_]) } 0 .. $n - 1;
  };

  $app->helper( h_is_authorized => sub {
		 my ($self, $dn, $ldap, $tree) = @_;
		 return 1 unless length($dn // '');

		 my $deny = sub {
		   $self->log->info(sprintf("h_is_authorized: %s (%s) denied on %s: %s",
					    $self->session('uid') // '-', $self->session('role') // '-',
					    $dn, shift));
		   return 0;
		 };

		 my $it = $rdns->($dn) or return $deny->('malformed DN');

		 my $rank   = UMIAUTH->{role};
		 my $lowest = 1 + (sort { $b <=> $a } values %$rank)[0];
		 my $mine   = $rank->{ $self->session('role') // '' } // $lowest;

		 my ($owner, $role, $err);
		 foreach ( [ acc_root => 'uid' ], [ system_role => 'cn' ] ) {
		   my ($base, $type) = @$_;
		   $base = $app->{cfg}->{ldap}->{object}->{$base}->{base} // next;
		   my $top = $rdns->($base) // next;
		   next unless $same->($it, $top);
		   if ( @$it <= @$top ) {
		     return $deny->("admins are below it") if $tree && $mine > $rank->{admin};
		   } elsif ( $type eq 'uid' ) {
		     $owner = $it->[@$top]->{uid};
		   } else {
		     $role = $it->[@$top]->{cn};
		   }
		 }
		 return 1 unless defined $owner || defined $role;

		 if ( defined $owner ) {
		   return 1 if $owner eq lc( $self->session('uid') // '' );	# the own account
		   $ldap //= $self->ldap;
		   return $deny->('no LDAP connection') unless defined $ldap;
		   # memberUid is case sensitive, a DN is not: as it is stored
		   my $e = $ldap->search({ base  => sprintf('uid=%s,%s', escape_dn_value($owner), $app->{cfg}->{ldap}->{object}->{acc_root}->{base}),
					   scope => 'base', attrs => [ 'uid' ] })->entry;
		   $owner = ( grep { lc trim($_) =~ s/\s+/ /gr eq $owner } $e ? $e->get_value('uid') : () )[0] // $owner;
		   ($role, $err) = @{ $ldap->get_role($owner) };
		   return $deny->("role of $owner: $err") if defined $err;
		 }

		 my $theirs = defined $role ? $rank->{$role} // $lowest : $lowest;

		 return 1 if $mine <= $theirs;
		 return $deny->(defined $owner ? "owner $owner has role $role" : "it gives the role $role");
	       });


=head2 h_modify_get_e_orig

strip original Net::LDAP::Entry object from binary attributes

used in I<modify> to avoid comparison of those attributes

=cut

  $app->helper( h_modify_get_e_orig => sub {
		  my ($self, $e, $rdn, $p) = @_;

		  my %skip = (
			      jpegPhoto => 1,
			      cACertificate => 1,
			      certificateRevocationList => 1,
			      umiUserCertificateSubject => 1,
			      umiUserCertificateNotBefore => 1,
			      umiUserCertificateNotAfter => 1,
			      umiUserCertificateSn => 1,
			      umiUserCertificateIssuer => 1,
			      'userCertificate;binary' => 1,
			     );

		  my ($e_orig, $e_tmp);
		  foreach my $a ($e->entry->attributes) {
		    next if $a eq $rdn;
		    # change only on non empty field
		    next if $skip{$a} && exists $p->{$a} && $p->{$a} eq '';
		    $e_tmp = $e->entry->get_value($a, asref => 1);
		    if ( scalar @$e_tmp == 1 ) {
		      $e_orig->{$a} = $e_tmp->[0];
		    } else {
		      $e_orig->{$a} = [ @$e_tmp ];
		    }
		  }
		  return $e_orig;
		});

=head1 h_attr_unused

expected arguments: entry object and a hash by objectclasses and may/must arguments for each objectclass

returns a list of each objectclass attributes (both 'must' and 'may')
across all objectclasses of the entry, excluding attributes that are
already present

=cut

  $app->helper( h_attr_unused => sub {
		 my ($c, $e, $s) = @_;
		 my $au;
		 foreach my $oc (@{$e->get_value('objectClass', asref => 1)}) {
		   if ( exists $s->{$oc}->{must} ) {
		     $au->{$_} = 0 foreach (@{$s->{$oc}->{must}});
		   }
		   if ( exists $s->{$oc}->{may} ) {
		     $au->{$_} = 0 foreach (@{$s->{$oc}->{may}});
		   }
		 }
		 foreach my $a ($e->attributes) {
		   $a =~ s/;binary//;
		   delete $au->{$a};
		 }
		 return sort(keys %$au);
	       });

=head1 h_is_contextCSN

is there contextCSN variable in stash

=cut

  $app->helper( h_is_contextCSN => sub {
		  my  ($self) = @_;
		  my $res = '';
		  if ( defined $self->stash->{contextCSN} ) {
		    my $contextCSN = $self->stash->{contextCSN};
		    if (defined $contextCSN) {
		      $res = sprintf('<sup class="umi-text-xxs ms-3 text-secondary align-top"><i>cache on %s</i></sup>',
				     strftime("%F %T UTC%z", gmtime($contextCSN)));
		    }
		  }
		  # $self->h_log( $res );
		  return $res;
	       });

=head1 h_search_bases

  \%base = $c->h_search_bases;

Buttons of the search menu, name => DN: each ldap.object.NAME.base but
those of acc_*; people is ldap.object.acc_root.base.

=cut

  $app->helper( h_search_bases => sub {
		  my $o = $app->{cfg}->{ldap}->{object};
		  return { people => $o->{acc_root}->{base},
			   map { ( $_ => $o->{$_}->{base} ) } grep { ! /^acc_/ && defined $o->{$_}->{base} } keys %$o };
		});

=head1 h_ldif_header

generate LDIF header

=cut

  $app->helper( h_ldif_header => sub {
		  my  ($self) = @_;
		  return $self->
		    h_decode_text( sprintf("### Generated by %s (%s %s) on %s\n",
					   $self->session('uid'),
					   $self->h_translit( $self->session('user_obj')->{givenname} ),
					   $self->h_translit( $self->session('user_obj')->{sn} ),
					   strftime("%F %T", localtime)) );
		  });


  ### END OF REGISTER --------------------------------------------------------------------------------------------
}

1;
