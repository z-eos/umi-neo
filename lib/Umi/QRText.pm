# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::QRText;

use Mojo::Base -strict, -signatures;

use Exporter qw( import );
use Mojo::Util qw( encode trim url_escape );
use Umi::VCard qw( vcard );

our @EXPORT_OK = qw( qr_text );

=head1 NAME

Umi::QRText - what a QR code of each type says

=head1 SYNOPSIS

  use Umi::QRText qw( qr_text );
  my $text = qr_text( wifi => { ssid => 'Guest', encryption => 'WPA', wifi_password => 'secret12' } );

=head1 DESCRIPTION

C<qr_text($type, \%fields)> returns the text to put into a QR code, or
undef if there is no such type. The types and their fields:

  text   toqr
  vcard  givenName, sn, title, o, telephoneNumber, mobile, mail, l,
         country, umiUserIm; see L<Umi::VCard>. Phones and addresses are
         separated by commas, messengers by commas or line breaks
  wifi   ssid, encryption (WPA, WEP or nopass), wifi_password, hidden
  email  mail_to, subject, body
  phone  number

The fields are taken as they are, the caller checks them.

=cut

my %TEXT = (
  text  => sub ($f) { $f->{toqr} // '' },
  vcard => sub ($f) {
    my $list = sub ($v) { [ split /[,\r\n]+/, $v // '' ] };
    return vcard({ given => $f->{givenName}, family => $f->{sn}, title => $f->{title}, org => $f->{o},
		   city => $f->{l}, country => $f->{country},
		   phone => $list->($f->{telephoneNumber}), mobile => $list->($f->{mobile}),
		   mail => $list->($f->{mail}), im => $list->($f->{umiUserIm}) });
  },
  wifi  => sub ($f) {
    my $enc = $f->{encryption} || 'WPA';
    return join '', "WIFI:T:$enc;S:", _wifi($f->{ssid}), ';',
      $enc eq 'nopass' ? () : ( 'P:', _wifi($f->{wifi_password}), ';' ),
      $f->{hidden} ? 'H:true;' : (), ';';
  },
  email => sub ($f) {
    my @q = map { length($f->{$_} // '') ? "$_=" . _url( $f->{$_} =~ s/\r?\n/\r\n/gr ) : () } qw( subject body );
    return 'mailto:' . ( _url( trim $f->{mail_to} // '' ) =~ s/%40/@/gr ) . ( @q ? '?' . join('&', @q) : '' );
  },
  phone => sub ($f) { 'tel:' . ( ( $f->{number} // '' ) =~ s/[^\d+]//gr ) },
);

sub _wifi ($v) { ( $v // '' ) =~ s/([\\;,:"])/\\$1/gr }

sub _url ($v) { url_escape encode 'UTF-8', $v }

sub qr_text ($type, $fields) { $TEXT{$type} ? $TEXT{$type}->($fields) : undef }

1;
