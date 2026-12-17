# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Html;

use Mojo::Base -strict, -signatures;

use Mojo::ByteStream;
use Mojo::Util qw( xml_escape );
use Scalar::Util qw( blessed );

sub new ($class, $markup) { Mojo::ByteStream->new($markup // '') }

sub fmt ($class, $fmt, @args) {
  return Mojo::ByteStream->new(sprintf $fmt, map { esc($_) } @args);
}

sub esc ($v) {
  return '' unless defined $v;
  return "$v" if is_markup($v);
  return xml_escape("$v");
}

sub is_markup ($v) { blessed $v && $v->isa('Mojo::ByteStream') }

# markup in a debug structure ({ status => [ items ] }) as { html => ... },
# which survives JSON (session, flash); see h_msg in Umi.pm
sub freeze ($debug) {
  return $debug unless ref $debug eq 'HASH';
  for my $items (values %$debug) {
    $items = [ map { is_markup($_) ? { html => "$_" } : $_ } ref $items eq 'ARRAY' ? @$items : $items ];
  }
  return $debug;
}

1;

__END__

=head1 NAME

Umi::Html - build HTML fragments with escaped values

=head1 SYNOPSIS

  use Umi::Html;

  my $m = Umi::Html->fmt('DN <mark>%s</mark> deleted', $dn);
  my $r = Umi::Html->new('<i class="fa-solid fa-check"></i>');   # trusted as is

  # in a controller or template
  my $m = $c->h_html('login <mark>%s</mark> exists', $login);
  %= $m

=head1 DESCRIPTION

Fragments are L<Mojo::ByteStream> objects: C<< <%= %> >> prints them as
is and escapes everything else. Build markup with C<fmt>, never by
concatenating strings with untrusted values.

=head1 FUNCTIONS

=head2 fmt

  $html = Umi::Html->fmt($format, @args);

C<sprintf> I<$format> with each argument XML-escaped. Arguments that
are already markup are inserted as they are. I<$format> is trusted.

=head2 new

  $html = Umi::Html->new($markup);

Mark trusted I<$markup> (config, constants) as markup.

=head2 esc

  $text = Umi::Html::esc($value);

Escaped string for I<$value>; C<undef> gives C<''>, markup is kept.

=head2 is_markup

  $bool = Umi::Html::is_markup($value);

=head2 freeze

  Umi::Html::freeze($debug);

Replace markup items of a debug structure C<< { status => [ ... ] } >>
in place with C<< { html => $markup } >>, so they survive JSON in the
session or flash. Called by an C<after_dispatch> hook in L<Umi>.

=head1 SEE ALSO

L<Mojo::ByteStream>, L<Mojo::Util/xml_escape>

=cut
