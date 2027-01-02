# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Page;

use Mojo::Base -strict, -signatures;

use Exporter qw( import );
use Unicode::Collate;

our @EXPORT_OK = qw( page by_text );

=head1 NAME

Umi::Page - a long list, page by page

=head1 SYNOPSIS

  use Umi::Page qw( page by_text );
  my @all  = by_text( sub ($e) { $e->get_value('sn') }, @entries );
  my $p    = page( scalar @all, $size, $c->param('page') );
  my @part = @all[ $p->{first} .. $p->{last} ];

=head1 DESCRIPTION

=head2 page

  $p = page($total, $size, $n);

Page I<$n> of a list of I<$total> entries, I<$size> on a page. A number
that is not a page is 1, one after the last page is the last page.

  total         as given
  page, pages   number of this page and of pages, from 1
  from, to      number of its first and last entry, from 1
  first, last   the same as indexes, from 0

An empty list has one page, with last less than first.

=head2 by_text

  @sorted = by_text($keys, @list);

The list in the alphabetical order of texts, for any alphabet and
without regard to case. I<$keys> is a sub that returns the texts of an
entry, the most important first. An entry without a text comes after
those that have it.

=cut

sub page ($total, $size, $n) {
  my $pages = int( ( $total + $size - 1 ) / $size ) || 1;
  $n = 1 if ( $n // '' ) !~ /^[1-9]\d{0,8}\z/;
  $n = $pages if $n > $pages;	# fewer than before, e.g. some are deleted
  my $first = ( $n - 1 ) * $size;
  my $last  = ( $first + $size > $total ? $total : $first + $size ) - 1;
  return { total => $total, page => $n, pages => $pages,
	   from => $first + 1, to => $last + 1, first => $first, last => $last };
}

sub by_text ($keys, @list) {
  state $collate = Unicode::Collate->new(level => 2);	# made once, it takes time
  my @k = map { [ map { length( $_ // '' ) ? '0' . $collate->getSortKey($_) : '1' } $keys->($_) ] } @list;
  my @i = sort {
    my $r = 0;
    foreach ( 0 .. $#{$k[$a]} ) { last if $r = $k[$a]->[$_] cmp $k[$b]->[$_] }
    $r || $a <=> $b;
  } 0 .. $#list;
  return @list[@i];
}

1;
