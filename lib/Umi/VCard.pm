# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::VCard;

use Mojo::Base -strict, -signatures;

use Exporter qw( import );

our @EXPORT_OK = qw( vcard );

=head1 NAME

Umi::VCard - contact data as vCard 3.0

=head1 SYNOPSIS

  use Umi::VCard qw( vcard );
  my $text = vcard({ given => 'Ann', family => 'Lee', mail => [ 'ann@example.org' ] });

=head1 DESCRIPTION

C<vcard(\%data)> returns a vCard as in RFC 2426, a string of characters
with CRLF line ends. All keys are optional, empty values are left out:

  given, family   first and last name
  name            full name, if there is neither given nor family
  title, org      title and organization
  city, country
  phone, mobile   array refs
  mail            array ref
  im              array ref of messengers, see below

A mail address or a messenger given twice is written once.

=head2 Messengers

  xmpp://ann@example.org   IMPP:xmpp:ann@example.org (RFC 4770)
  https://t.me/ann         URL:https://t.me/ann
  skype:ann                IMPP:skype:ann
  anything else            NOTE

=cut

# a text value
sub _text ($v) { $v =~ s/([\\,;])/\\$1/gr =~ s/\r\n?|\n/\\n/gr }

# a phone number, an address or a URI: not escaped, but one line
sub _line ($v) { $v =~ s/[[:cntrl:]]+//gr }

sub vcard ($d) {
  my %d;
  $d{$_} = _trim($d->{$_}) foreach qw( given family name title org city country );
  foreach my $k (qw( phone mobile mail im )) {
    my %seen;
    $d{$k} = [ grep { $_ ne '' && ! $seen{lc $_}++ } map { _trim($_) } @{ $d->{$k} // [] } ];
  }

  my $name = join(' ', grep { $_ ne '' } @d{qw( given family )}) || $d{name};
  my @l = ( 'N:' . join(';', map { _text($_) } $d{family}, $d{given}, '', '', ''), 'FN:' . _text($name) );
  push @l, 'TITLE:' . _text($d{title}) if $d{title} ne '';
  push @l, 'ORG:' . _text($d{org})     if $d{org} ne '';
  push @l, 'TEL;TYPE=WORK:' . _line($_) foreach @{$d{phone}};
  push @l, 'TEL;TYPE=CELL:' . _line($_) foreach @{$d{mobile}};
  push @l, 'EMAIL;TYPE=INTERNET:' . _line($_) foreach @{$d{mail}};
  push @l, 'ADR;TYPE=WORK:' . join(';', map { _text($_) } '', '', '', $d{city}, '', '', $d{country})
    if $d{city} ne '' || $d{country} ne '';

  my %im;
  my @note;
  foreach ( map { _line($_) } @{$d{im}} ) {
    if ( /^https?:/i ) { push @l, "URL:$_" }
    elsif ( m{^([a-z][a-z0-9+.-]*):(?://)?(.+)}i ) {
      my $uri = lc($1) . ":$2";
      push @l, "IMPP:$uri" unless $im{lc $uri}++;
    }
    else { push @note, $_ }
  }
  push @l, 'NOTE:' . _text(join "\n", @note) if @note;

  return join "\r\n", 'BEGIN:VCARD', 'VERSION:3.0', @l, 'END:VCARD', '';
}

sub _trim ($v) { ($v // '') =~ s/^\s+|\s+$//gr }

1;
