package Umi::Redact;

# -*- mode: cperl; eval: (follow-mode 1); -*-

use Mojo::Base -strict, -signatures;

use Exporter qw( import );
use Scalar::Util qw( blessed refaddr reftype );

our @EXPORT_OK = qw( redact );

=head1 NAME

Umi::Redact - mask secrets in debug output

=head1 SYNOPSIS

  use Umi::Redact qw( redact );
  p redact($data);

=head1 DESCRIPTION

B<redact>(I<$data>) returns a deep copy of I<$data> with C<***> in place
of secrets. The original is not touched. Masked are

=over 4

=item *

the value of a hash key, and the list element after a string, that is
the name of a secret: a name that ends in "password" (also with a
number), bindpw, passwd, passphrase, pwd, pwd_vrf, pwd_userdefined,
clear, ssha, salt, secret, secrets, token, csrf_token, private,
umiUserBackup, or ends in _key. A hash or a list under a _key is
searched in turn;

=item *

in text: password hashes (C<{SSHA}...>), PEM and PGP private keys, LDIF
lines of a password, C<attr: userPassword = ...> as logged for a new
service, the password in a message of Umi, and the one in the text of a
Wi-Fi QR code.

=back

An object is copied as a plain hash or list with its class in
C<(object)>; one that is a string (L<Umi::Html>) stays an object.

=cut

my $NAME = qr/(?:\w*password\d*|bindpw|passwd|passphrase|pwd|pwd_vrf|pwd_userdefined|clear|ssha|salt|secrets?|token|csrf_token|private|umiUserBackup)/i;
my $MASK = '***';

sub redact ($data) { return _copy( $data, {} ) }

sub _copy ($d, $seen) {
  return _text($d) unless ref $d;
  my $class = blessed $d;
  my $type  = reftype $d;

  if ( $type eq 'SCALAR' ) {
    return defined $class ? $d : \_text($$d) if ! defined $$d || ( defined $class && ! $class->can('to_string') );
    return defined $class ? bless( \( my $s = _text($$d) ), $class ) : \_text($$d);
  }
  return $d if $type ne 'HASH' && $type ne 'ARRAY';
  return '(seen above)' if $seen->{ refaddr $d };
  local $seen->{ refaddr $d } = 1;

  if ( $type eq 'HASH' ) {
    my %h = map { ( $_ => _value( $_, $d->{$_}, $seen ) ) } keys %$d;
    # an attribute inside Net::LDAP::Entry and LDAP messages
    $h{vals} = $MASK if exists $h{vals} && ( $d->{type} // '' ) =~ /^$NAME$/;
    # all passwords of the generator, see h_pwdgen
    $h{all} = $MASK if exists $h{all} && exists $h{clear} && exists $h{ssha};
    $h{'(object)'} = $class if defined $class;
    return \%h;
  }

  my ( @a, $name );
  foreach my $v (@$d) {
    push @a, defined $name ? _value( $name, $v, $seen ) : _copy( $v, $seen );
    $name = defined $name || ref $v ? undef : $v;
    undef $name unless defined $name && $name =~ /^(?:$NAME|\w+_key)$/;
  }
  return defined $class ? { '(object)' => $class, list => \@a } : \@a;
}

sub _value ($name, $v, $seen) {
  return $v    if ! defined $v || ( ! ref $v && $v eq '' );
  return $MASK if $name =~ /^$NAME$/ || ( $name =~ /^\w+_key$/i && ! ref $v );
  return _copy( $v, $seen );
}

sub _text ($s) {
  return $s if ! defined $s;
  my $t = $s;
  my $n = 0;
  $n += $t =~ s/(\{(?:S?SHA\d*|S?MD5|CRYPT|PBKDF2[\w-]*|ARGON2\w*)\})[^\s"'<>,]+/$1$MASK/gi;
  $n += $t =~ s/(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----).*?(-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)/$1 $MASK $2/gs;
  $n += $t =~ s/^(\w*password|umiUserBackup)(::?)(?! *<)[^\n]*(?:\n [^\n]*)*/$1$2 $MASK/gim;
  $n += $t =~ s/^(attr: \w*password\d* = ).*/$1$MASK/is;
  $n += $t =~ s/(password:? *<span[^>]*>)[^<]*/$1$MASK/gi;
  $n += $t =~ s/(\bWIFI:(?:(?:\\.|[^\\])*?;)?P:)(?:\\.|[^\\;])*/$1$MASK/gs;
  return $n ? $t : $s;
}

1;
