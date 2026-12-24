# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# debug output (h_np, h_log): text is shown, binary data is masked (B48)

use Mojo::Base -strict;
use utf8;

use Test::More;
use File::Temp;
use Mojo::File qw( curfile path );
use Mojo::Util qw( decode encode );
use lib 't/lib';
use Test::Umi;

binmode Test::More->builder->$_, ':utf8' for qw( output failure_output todo_output );

my $app = Test::Umi->new->app;
$app->cfg->{debug}->{level} = 1;

# what h_log writes to STDERR, as bytes
sub logged {
  my $val = shift;
  my $tmp = File::Temp->new;
  my @warn;
  local $SIG{__WARN__} = sub { push @warn, @_ };
  open my $save, '>&', \*STDERR or die $!;
  open STDERR, '>', $tmp->filename or die $!;
  $app->h_log($val);
  open STDERR, '>&', $save or die $!;
  is_deeply \@warn, [], 'h_log: no warnings';
  return path($tmp->filename)->slurp;
}

my $MASK = qr/\[ BINARY DATA \]/;

subtest 'text' => sub {
  foreach my $text ( 'plain', "two\nlines\tand a tab", 'Зевс', 'ТОВ «Зевс»', 'Müller', '20 °C', "a\x{A0}b" ) {
    foreach ( [ decoded => decode('UTF-8', encode('UTF-8', $text)) ], [ bytes => encode('UTF-8', $text) ] ) {
      my ($kind, $val) = @$_;
      is $app->h_np($val, 0), $text, "$text, $kind: h_np";
      like $app->h_np({ cn => [ $val ] }, 0), qr/\Q$text\E/, '... in a structure';
      like decode('UTF-8', logged($val)) // '', qr/\Q$text\E/, '... h_log, in UTF-8';
    }
  }
};

subtest 'binary data' => sub {
  my %bin = ( JPEG => "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00", DER => "\x30\x82\x03\x5D\x30\x82\x02\x45\xA0",
	      'control characters' => "a\x01b", 'not UTF-8' => "M\xFCller",
	      PNG => curfile->dirname->sibling('public/assets/images/favicon.png')->slurp );
  $bin{'DER decoded by Net::LDAP'} = Encode::decode_utf8("\x30\x82\x33\x5D\xA0");
  foreach ( sort keys %bin ) {
    like   $app->h_np($bin{$_}, 0), $MASK, "$_: h_np";
    like   logged($bin{$_}),        $MASK, '... h_log';
  }
};

subtest 'h_log colors, as Data::Printer decides for STDERR' => sub {
  delete local @ENV{qw( ANSI_COLORS_DISABLED COLORTERM TERM_PROGRAM )};
  local $ENV{TERM} = 'xterm';
  like   logged({ cn => 'x' }), qr/\e\[/, 'color terminal';
  local $ENV{TERM} = 'dumb';
  unlike logged({ cn => 'x' }), qr/\e\[/, 'no color terminal';
  local @ENV{qw( TERM ANSI_COLORS_DISABLED )} = ( 'xterm', 1 );
  unlike logged({ cn => 'x' }), qr/\e\[/, 'ANSI_COLORS_DISABLED';
};

subtest 'values are not changed' => sub {
  my $val = encode('UTF-8', 'Зевс');
  my $was = $val;
  $app->h_np($val, 0); logged($val);
  ok $val eq $was && ! utf8::is_utf8($val), 'still bytes';
  is $app->h_np(undef, 0), 'undef', 'undef';
};

done_testing;
