# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::SearchLook;

use Mojo::Base -strict, -signatures;

use Umi::Constants;

# What an entry is. The first match wins.
#
#   name          color        indent     DN; $x: see look
our @KIND = (
  [ 'root',       'info',      '',        sub ($x) { qr/^uid=[^,]+,\Q$x->{people}\E$/i } ],
  [ 'branch',     'warning',   'ms-4',    sub ($x) { qr/^authorizedService=/i } ],
  [ 'leaf',       'success',   'ms-5',    sub ($x) { qr/^(?:cn|uid)=[^,]+,authorizedService=/i } ],
  [ 'history',    'light',     '',        sub ($x) { qr/,\Q$x->{accesslog}\E$/i } ],
  [ 'other',      'secondary', '',        sub ($x) { qr/^/ } ],
);

# What is wrong with it. All matches are shown and any of them makes the
# card red. The test gets each value of each attribute; the rows of those
# that match are red too. The text can be a sub too, it gets the value.
#
#   text                attributes                           icon
#   test, $v: value, $x: see look
our @STATE = (
  [ 'account blocked',  [qw( gidNumber )],                   'fa-user-slash',
    sub ($v, $x) { $x->{account} && $v eq $x->{blocked_gid} } ],
  [ 'password blocked', [qw( userPassword )],                'fa-lock',
    sub ($v, $x) { $v =~ /^(?:!|\{!\})/ } ],
  [ 'key blocked',      [qw( sshPublicKey grayPublicKey )],  'fa-key',
    sub ($v, $x) { $v =~ /^(?:#\{!\}|from="0\.0\.0\.0") / } ],
  [ 'disabled',         [qw( umiOvpnAddStatus )],            'fa-ban',
    sub ($v, $x) { $v eq 'disabled' || $v eq '0' } ],
  [ 'expired',          [qw( umiUserCertificateNotAfter pgpKeyExpireTime )], 'fa-hourglass-end',
    sub ($v, $x) { $v =~ /^(\d{14})/ && $1 < $x->{now} } ],
  [ 'wrong CA',         [qw( userCertificate;binary )],      'fa-link-slash',
    sub ($v, $x) { $x->{wrong_ca} && $x->{wrong_ca}->($v) } ],
  [ 'down',             [qw( grayStatus )],                  'fa-plug-circle-xmark',
    sub ($v, $x) { $v eq 'down' } ],
  # an operation in the access log; compare answers 5 or 6, a SASL bind 14
  [ sub ($v) { ( Umi::Constants->LDAP->{PROTOCOL}->{$v} // "LDAP error $v" ) =~ s/^\d+ - //r },
                        [qw( reqResult )],                   'fa-circle-exclamation',
    sub ($v, $x) { $v !~ /^(?:0|5|6|14)$/ } ],
);

=head1 NAME

Umi::SearchLook - colour, indent, badges and action menu of an entry in a
search result

=head1 SYNOPSIS

  my $look = Umi::SearchLook::look($entry, \%x);

=head1 DESCRIPTION

Two tables at the top of this file tell how a search result looks:
C<@KIND>, what an entry is, and C<@STATE>, what is wrong with it. To
change a colour or an icon change its value, to add a kind of entry or a
state add a line:

  [ 'locked', [qw( pwdAccountLockedTime )], 'fa-lock', sub ($v, $x) { 1 } ],

Colours and indents are those of Bootstrap, icons those of Font Awesome.
The icon of a service is not here but in ldap.authorizedService.*.icon.

=head1 FUNCTIONS

=head2 look

  $look = look($entry, \%x);

I<$entry> is a L<Net::LDAP::Entry>. I<%x> is what can not be seen from
it:

  people        ldap.object.acc_root.base
  accesslog     ldap.accesslog
  blocked_gid   ldap.object.acc_root.group.blocked.gidnumber
  now           current time, UTC, YYYYmmddHHMMSS
  blocked       true if its root account is blocked
  wrong_ca      sub ($certificate), true if the certificate is not from
                the CA of the server; optional

Returns

  kind          name of the first match in @KIND
  indent        its indent, a class or ''
  color         danger if there is a state, else its colour in @KIND
  states        [ { text, icon }, ... ]
  rows          { attribute => 1 }, lower case, attributes to mark red

=head2 attrs

The attributes C<@STATE> needs.

=head2 other_ca

  $bool = other_ca($cert1, $cert2);

Are two certificates, results of h_cert_info, from different CAs: by the
serial number of the CA, or by its key, if a certificate does not have the
first. undef if there is nothing to compare.

h_cert_info calls the serial number C<AKI keyid> and the key C<AKI
serial>, and has a hash instead of a value that is missing.

=head2 items

  @names = items($entry, $kind, \%menu, \%x);

Names of the items of the action menu for I<$entry>, sorted. An item
that is an empty section, C<{}>, is never shown. I<$kind> is
the one of L</look>, I<%menu> is C<ui.menu>, I<%x>:

  role          role of the user
  project       ldap.object.project.base

These keys of an item decide whether it is shown, each one can be left
out:

  affinity      kinds of entries, names from @KIND. Empty: all but
                history, which has to be named
  role          roles. Empty: all
  re            regular expression the DN has to match

Besides, password needs the attribute userPassword, but the roles admin
and coadmin have it on a root account without one too: a new root account
has no password until they set the first. And profile on an entry of the
kind other is for projects only. An unknown name in affinity matches
nothing.

=cut

sub look ($e, $x) {
  my $dn = $e->dn;
  my ($kind) = grep { $dn =~ $_->[3]->($x) } @KIND;
  $x = { %$x, account => scalar $dn =~ /(?:^|,)\Q$x->{people}\E$/i };

  my (@states, %rows);
  foreach my $s (@STATE) {
    my ($text, $attrs, $icon, $test) = @$s;
    my $value;			# the first that matches
    my @hit = grep { my @v = grep { $test->($_, $x) } @{ $e->get_value($_, asref => 1) // [] };
		     $value //= $v[0]; scalar @v } @$attrs;
    # a blocked root account blocks everything below it
    next unless @hit || $text eq 'account blocked' && $x->{blocked};
    push @states, { text => ref $text ? $text->($value) : $text, icon => $icon };
    $rows{lc $_} = 1 foreach @hit;
  }
  return { kind   => $kind->[0],
	   indent => $kind->[2],
	   color  => @states ? 'danger' : $kind->[1],
	   states => \@states,
	   rows   => \%rows };
}

sub items ($e, $kind, $menu, $x) {
  my $dn  = $e->dn;
  my $has = sub ($list, $name) { scalar grep { $_ eq $name } ref $list ? @$list : $list // () };
  # a new root account has no password yet, somebody has to set the first one
  my $first_pwd = $kind eq 'root' && $has->([qw( admin coadmin )], $x->{role} // '');
  return grep {
    my $i   = $menu->{$_};
    my $any = sub ($key) { ! defined $i->{$key} || ref $i->{$key} && ! @{$i->{$key}} };
    %$i && ( $any->('affinity') ? $kind ne 'history' : $has->($i->{affinity}, $kind) )
      && ( $any->('role') || $has->($i->{role}, $x->{role} // '') )
      && ( ! defined $i->{re} || $dn =~ /$i->{re}/ )
      && ( $_ ne 'password' || $e->exists('userPassword') || $first_pwd )
      && ( $_ ne 'profile' || $kind ne 'other' || $dn =~ /^cn=[^,]+,\Q$x->{project}\E$/i );
  } sort keys %$menu;
}

sub other_ca ($one, $two) {
  foreach my $k ('AKI keyid', 'AKI serial') {
    my ($a, $b) = map { ( $_ // {} )->{$k} } $one, $two;
    next if grep { ! defined || ref } $a, $b;
    return $a ne $b ? 1 : 0;
  }
  return undef;
}

sub attrs () { return map { @{$_->[1]} } @STATE }

1;
