package Umi::Config;

# -*- mode: cperl; eval: (follow-mode 1); -*-

use Mojo::Base -strict, -signatures;

use parent 'Config::Parser';

use CPAN::Meta::YAML;
use Encode qw( encode );
use Storable qw( dclone );
use Text::Locus;
use Umi::Redact qw( redact );

=head1 NAME

Umi::Config - definition and check of F<conf/umi.yml>

=head1 SYNOPSIS

  my $c = Umi::Config->load('conf/umi.yml');
  say for $c->errors, $c->warnings;
  my $cfg = $c->hash;

=head1 DESCRIPTION

Every key of F<umi.yml> that Umi reads is defined at the end of this
file, after C<__DATA__>, in the format of F<umi.yml> itself: instead of
a value there is its type, options and default. It is the default
configuration, too. It holds no value that belongs to one site; those
keys are marked C<:mandatory>, or have no default.

A new key is added there in the same patch as the code that reads it
(F<t/config.t> looks for keys that are read and not defined).

B<umi-config>(1), F<script/umi-config>, is the command line for this
module.

=head1 DEFINITION

  key: TYPE [OPTION...] [DEFAULT]

=over 4

=item B<STRING>, B<NUMBER>, B<BOOL>

The type. BOOL takes 1, yes, true, on and 0, no, false, off, and becomes
1 or 0. To the YAML parser alone C<no> and C<false> are texts that are
not empty, that is, true.

=item B<:mandatory>

The key has to be in F<umi.yml>.

=item B<:array>

A list, one C<- item> on a line. The default is a list of words; quote a
word with spaces.

=item B<:one=>I<A>B<|>I<B>...

The value, or each one of a list, is one of these words.

=item B<:free>

Anything below this key is accepted, as it is.

=item B<:default=>

The default is an empty text.

=item B<ANY>

As the name of a key: any name. The keys of a section ANY can be used in
its named neighbours, too. They must not have a default there, if the
neighbours have the same key.

=back

The comment above a key is its description, for L</help>. Its first
sentence is also written into a new F<umi.yml>, so it has to be clear
alone. A key that a manual describes needs no other text:

  # see: ITEM in PAGE(SECTION)
  # each: description of all keys below, that have none

A key in a neighbour of ANY has the description of the same key in ANY.
F<t/config.t> finds keys without a description.

A list (C<[]>) or a section (C<{}>) in F<umi.yml> that is empty stays
empty, it gets no defaults. A key without a value is as if it were
absent; a section without defaults, as start_tls, is there and empty.

=head1 METHODS

=head2 load

  $c = Umi::Config->load($file, [\%data]);

Reads and checks I<$file>. It always returns an object; if the file can
not be read or parsed, that is one of L</errors>. With I<\%data>, that
is checked instead, and I<$file> is only its name in the messages.

=head2 errors

The list of errors, as texts in the order of lines.

=head2 warnings

=head2 renamed

The same for warnings, and for keys with a name of the old hierarchy:
they still work, L</load> moves them. A text is C<FILE:LINE: KEY: what is wrong>.
No text contains a value from the file, it may be a password.

Errors: a mandatory key is not set or still C<CHANGE-ME>, a value of the
wrong type, a file that can not be parsed. Warnings: a key that is not
defined, that is, one that no code reads, and a key that is there twice.

=head2 hash

The configuration as a hash: the file, with defaults for what is not in
it. Keys that are not defined are kept.

=head2 new_path

  @path = Umi::Config->new_path(@old);

The present path of a key of the old hierarchy, whatever its case. Empty,
if the key has not moved.

=head2 convert

  $yaml = $c->convert;

The file as a new one: with the present names, the descriptions of the
definition, and without the keys that are equal to their default or not
defined. The hashes of both are the same, but for keys that are not
defined; dies if they are not. There must be no L</errors>.

=head2 missing

  @keys = $c->missing;

The keys that are not in the file and have got their default, as
C<[ $key, $default ]>, sorted.

=head2 single

  ($value, $error) = $c->single(\@path, $text);

Checks a single value for the key at I<\@path>, as if it were in the
file: C<no> is 0 for a BOOL. I<$error> is what is wrong, without the
value. A key that is not defined takes any value.

=head2 changed

  @keys = $c->changed;

The keys of the file that have a default, as
C<[ $key, $value, $default, $line ]>. I<$value> is equal to I<$default> or not,
see L</same>. Lists are references.

=head2 same

  $bool = Umi::Config::same($x, $y);

True if two values, single or lists, are equal.

=head2 template

  $yaml = Umi::Config->template([$all]);

A starting F<umi.yml>: the mandatory keys with their descriptions. Their
values are C<CHANGE-ME>, C<secrets> gets a random one. With I<$all>
every key is there: those with a default have it, those without are
commented out.

=head2 help

  $text = Umi::Config->help([$key], [$c]);

Type, options, default and description of I<$key> and all keys below it,
of all keys without it. With I<$c>, an object of L</load>, also the value
in its file, if it is not the default; secrets are C<(set)>. The path of a key can have any name where the
definition has ANY. A single name that is not at the top is looked for
at all places. Empty, if there is no such key.

=cut

use constant TODO_VALUE => 'CHANGE-ME';

sub load ($class, $file, $data = undef, $fh = undef) {
  local $.;	# or each later message of Perl has "<DATA> line N" in it
  my $self = $class->new;
  _named( $self->lexicon );
  $self->{umi} = { file => $file, note => [], empty => [], unknown => [] };
  if ( $data ) {
    $data = dclone $data;
    $self->_move($data);
    $self->_add( $data, $self->lexicon );
    $self->commit;
  } elsif ( $self->parse( $file, fh => $fh ) ) {
    $self->commit;
  }
  return $self;
}

# named sections know the keys of their neighbour ANY
sub _named ($lex) {
  my $any = ref $lex->{'*'} ? $lex->{'*'}->{section} : undef;
  foreach my $k ( keys %$lex ) {
    my $s = ref $lex->{$k} ? $lex->{$k}->{section} : undef;
    next unless $s;
    $s->{$_} //= $any->{$_} foreach keys %{ $any // {} };
    _named($s);
  }
}

sub errors   ($self) { return $self->_notes('error') }
sub warnings ($self) { return $self->_notes('warning') }
sub renamed  ($self) { return $self->_notes('renamed') }

sub hash ($self) {
  my $hash = dclone $self->as_hash;
  foreach ( @{$self->{umi}->{empty}} ) {
    my ($at, @path) = ( $hash, @$_ );
    my $last = pop @path;
    $at = $at->{$_} //= {} foreach @path;
    $at->{$last} = {};
  }
  return $hash;
}

sub single ($self, $path, $text) {
  my ($x, $lex) = ( undef, $self->lexicon );
  foreach ( @$path ) {
    $x = ref $lex ? $lex->{$_} // $lex->{'*'} : undef;
    return $text if ! $x || $x->{free};
    $lex = $x->{section};
  }
  my $c = ( ref $self )->load( 'value', {} );
  $c->{umi}->{note} = [];
  $c->_value( $path, $x, $text );
  my ($error) = map { $_->[2] =~ s/^\Q@{[ join '.', @$path ]}\E: //r } @{$c->{umi}->{note}};
  return defined $error ? ( undef, $error ) : $c->get(@$path);
}

sub _notes ($self, $kind) {
  return map { sprintf '%s%s: %s', $self->{umi}->{file}, $_->[1] ? ":$_->[1]" : '', $_->[2] }
    sort { $a->[1] <=> $b->[1] || $a->[2] cmp $b->[2] }
    grep { $_->[0] eq $kind } @{$self->{umi}->{note}};
}

sub _note ($self, $kind, $line, $text) {
  push @{$self->{umi}->{note}}, [ $kind, $line // 0, $text ];
  return;
}

# Config::AST reports through this. While a value is added, _add knows
# the whole key and says more; what is left comes from commit
sub error ($self, $text, %o) {
  return $self->SUPER::error($text, %o) unless $self->{umi};	# our own definition is broken
  return if $self->{umi}->{adding};
  $text = "$1: is mandatory and not set" if $text =~ /^mandatory (?:variable "|section \[)(.+?)["\]]/;
  my $line = $o{locus} && $o{locus} =~ /:(\d+)/ ? $1 : 0;
  $self->_note( error => $line, $text );
}

# a section ANY without any entry has nothing to check
sub fixup_tree ($self, $section, $params, @path) {
  if ( ref $params->{'*'} && $params->{'*'}->{section} && ! $section->keys ) {
    $params = { %$params };
    delete $params->{'*'};
  }
  return $self->SUPER::fixup_tree($section, $params, @path);
}

# called for the definition (with fh) by Config::Parser::new, then for
# the file
sub parse ($self, $file, %o) {
  my $fh = $o{fh};
  if ( ! $fh && ! open $fh, '<:encoding(UTF-8)', $file ) {
    $self->_note( error => 0, "can not be read: $!" );
    return 0;
  }
  my $text = do { local $/; <$fh> } // '';

  my ($data, @warn);
  my $ok = eval {
    local $SIG{__WARN__} = sub { push @warn, $_[0] };
    local $SIG{__DIE__};
    $data = CPAN::Meta::YAML->read_string($text);
    1;
  };
  my $died = $@;
  my ($lines, $twice) = _lines($text);

  if ( ! $self->{umi} ) {
    die "Umi::Config: broken definition: $died" unless $ok;
    $self->_define( $data->[0] );
    return 1;
  }

  if ( ! $ok ) {
    # the message quotes the line, which may hold a password
    my ($what, $quote) = $died =~ /^(?:CPAN::Meta::YAML )?(.*?)(?: in line)?:? '(.*)'/s;
    my $n = 0;
    if ( defined $quote ) {
      my ($i, @text) = ( 0, split /\n/, $text );
      ($n) = map { $_ + 1 } grep { index($text[$_], $quote) >= 0 } 0 .. $#text;
    }
    $what //= 'can not be parsed';
    $self->_note( error => $n // 0, "YAML: $what" );
    return 0;
  }
  $self->_note( warning => $_->[1], "$_->[0]: is there twice, the last one counts" ) foreach @warn ? @$twice : ();

  if ( ref $data->[0] ne 'HASH' ) {
    $self->_note( error => 0, 'has no keys' );
    return 0;
  }
  $self->{umi}->{line} = $lines;
  $self->_move( $data->[0] );
  $self->_add( $data->[0], $self->lexicon );
  return 1;
}

# the lines of the keys, by their paths: CPAN::Meta::YAML does not tell
sub _lines ($text) {
  my ($n, @at, %line, @twice) = (0);
  foreach ( split /\n/, $text ) {
    $n++;
    next unless /^(\s*)('[^']*'|"[^"]*"|[^\s#'"-][^:]*?)\s*:(?:\s|$)/;
    my ($indent, $key) = ( length $1, $2 );
    $key =~ s/^(['"])(.*)\1$/$2/;
    pop @at while @at && $at[-1]->[0] >= $indent;
    push @at, [ $indent, $key ];
    my $path = join '.', map { $_->[1] } @at;
    push @twice, [ $path, $n ] if $line{$path};
    $line{$path} = $n;
  }
  return ( \%line, \@twice );
}

sub _define ($self, $d, @path) {
  my $at = Text::Locus->new( __FILE__, 1 );
  foreach my $k ( keys %$d ) {
    if ( ref $d->{$k} eq 'HASH' ) { $self->_define( $d->{$k}, @path, $k ) }
    else                          { $self->add_value( [ @path, $k ], $d->{$k}, $at ) }
  }
}

sub _add ($self, $d, $lex, @path) {
  my $line = $self->{umi}->{line} // {};
  foreach my $k ( sort { ( $line->{ join '.', @path, $a } // 0 ) <=> ( $line->{ join '.', @path, $b } // 0 ) } keys %$d ) {
    my $v    = $d->{$k};
    my $x    = $lex->{$k} // $lex->{'*'};
    my @key  = ( @path, $k );
    my $key  = join '.', @key;
    my $bad  = sub ($why) { $self->_note( error => $line->{$key}, "$key: $why" ) };

    if ( ! $x || ! $k ) {
      my $like = _like( $k, grep { $_ ne '*' } keys %$lex );
      $self->_note( warning => $line->{$key}, "$key: is unknown, Umi does not read it"
		    . ( defined $like ? ", did you mean $like?" : '' ) );
      push @{$self->{umi}->{unknown}}, [@key];
      # Config::AST can not have a key 0
      $self->set( @key, $v ) if $k;
      next;
    }
    # start_tls: without keys below it has to be noticed, it is not absent
    $v = {} if $x->{section} && ! _defaults( $x->{section} )
      && ( ! defined $v || ref $v eq 'HASH' && ! grep { defined } values %$v );
    next unless defined $v;

    if ( $x->{free} ) {
      $self->set( @key, $v );
    } elsif ( $x->{section} ) {
      if    ( ref $v eq 'HASH' && ! %$v )        { push @{$self->{umi}->{empty}}, [@key] }
      elsif ( ref $v eq 'HASH' )                 { $self->_add( $v, $x->{section}, @key ) }
      elsif ( ref $v ? @$v : length $v )         { $bad->('must have keys below it, not a value') }
    } elsif ( $x->{array} ) {
      if    ( ref $v eq 'HASH' ? ! %$v : ref $v && ! @$v ) { $self->set( @key, [] ) }
      elsif ( ref $v ne 'ARRAY' )                { $bad->('must be a list, one "- item" on a line') }
      elsif ( grep { ref } @$v )                 { $bad->('must be a list of single values') }
      else  { $self->_value( \@key, $x, $_ ) || last foreach grep { defined } @$v }
    } elsif ( ref $v ) {
      $bad->('must be a single value');
    } else {
      $self->_value( \@key, $x, $v );
    }
  }
}

# is there any default in a section, for a key with a fixed name
sub _defaults ($lex) {
  foreach my $k ( grep { $_ ne '*' } keys %$lex ) {
    my $x = $lex->{$k};
    return 1 if exists $x->{default} || $x->{section} && _defaults( $x->{section} );
  }
  return 0;
}

# keys of the old hierarchy (before R29) and where they are now; "=": one
# key that was there twice; * is any name. The order counts
my @MOVED = map { my ($old, $same, $new) = /^(\S+) (=?)>? *(\S+)$/; [ [ split /\./, $old ], [ split /\./, $new ], $same ] } (
  'ldap.base.dc > ldap.dc',
  ( map { "ldap.base.$_ = ldap.object.acc_root.base" } qw( people acc_svc_common acc_svc_branch ) ),
  'ldap.base.* > ldap.object.*.base',
  'ldap.objectClass.* > ldap.object.*.objectClass',
  'ldap.defaults.group > ldap.object.acc_root.group',
  'ldap.defaults.uidNumberShift > ldap.object.acc_root.uidNumberShift',
  'ldap.defaults.gidNumberShift > ldap.object.group.gidNumberShift',
  'ldap.defaults.rdn > ldap.object.acc_svc_common.rdn',
  'ldap.defaults.attr.jpegPhoto > ldap.object.acc_root.jpegPhoto',
  'ldap.defaults.attr.gidNumber.onboarding = ldap.object.acc_root.group.onboardee.gidnumber',
  'ldap.defaults.attr.*.val > ui.form_fields.*.ph',
  'ldap.defaults.ldif > tool.ldif',
  ( map { "ldap.defaults.$_ > ldap.action.search.$_" } qw( attrs deref filter scope sizelimit timelimit ) ),
  ( map { "ldap.conn.management.healthcheck_$_ > ldap.conn.management.healthcheck.$_" } qw( dn attr value ) ),
  'ui.onboarding > onboarding',
  'ui.project.team.roles > ldap.object.project.role',
);

# the new path of an old one, () if it has not moved
sub new_path ($class, @path) {
  foreach ( @MOVED ) {
    my ($old, $new) = @$_;
    next if @path < @$old || grep { $old->[$_] ne '*' && lc $old->[$_] ne lc $path[$_] } 0 .. $#$old;
    my ($name) = map { $path[$_] } grep { $old->[$_] eq '*' } 0 .. $#$old;
    return ( ( map { $_ eq '*' ? $name : $_ } @$new ), @path[ @$old .. $#path ] );
  }
  return;
}

# the hash that holds the last key of a path; undef if there is none.
# With $make missing ones are made
sub _parent ($data, $path, $make = 0) {
  foreach ( @$path[ 0 .. $#$path - 1 ] ) {
    $data->{$_} //= {} if $make;
    $data = $data->{$_};
    return unless ref $data eq 'HASH';
  }
  return $data;
}

# move the keys of the old hierarchy in %$data to where they are now
sub _move ($self, $data) {
  my $line = $self->{umi}->{line} //= {};
  my $note = sub ($kind, $key, $text) { $self->_note( $kind => $line->{$key}, "$key: $text" ) };
  my $ldap = ref $data->{ldap} eq 'HASH' ? $data->{ldap} : {};
  my $is_old = grep { exists $ldap->{$_} } qw( base objectClass defaults );

  # login_delim was read by no code; delim_mandatory meant @
  my $svcs = ref $ldap->{authorizedService} eq 'HASH' ? $ldap->{authorizedService} : {};
  foreach my $svc ( sort keys %$svcs ) {
    my $sc = $svcs->{$svc};
    next unless ref $sc eq 'HASH';
    my $key = "ldap.authorizedService.$svc";
    if ( exists $sc->{delim_mandatory} ) {
      my $on = ( delete $sc->{delim_mandatory} // '' ) =~ /^(?:1|yes|true|on|t)\z/i;
      delete $sc->{login_delim};
      $sc->{login_delim} = '@' if $on;
      $note->( renamed => "$key.delim_mandatory", $on ? "is now login_delim: '\@'" : 'is gone: a service without login_delim' );
    } elsif ( $is_old && exists $sc->{login_delim} ) {
      delete $sc->{login_delim};
      $note->( renamed => "$key.login_delim", 'is ignored, as before; with the new names it would count' );
    }
  }

  # an empty placeholder gave way to ldap.defaults.attr.X.val
  my $ff = _parent( $data, [qw( ui form_fields x )] );
  if ( $is_old && $ff ) {
    foreach ( grep { ref $ff->{$_} eq 'HASH' && defined $ff->{$_}->{ph} && $ff->{$_}->{ph} eq '' } keys %$ff ) {
      delete $ff->{$_}->{ph} if /^(?:homeDirectory|loginShell)\z/ || ref( _parent( $data, [ qw( ldap defaults attr ), $_, 'val' ] ) );
    }
  }

  # a type of a form field that has no effect, as select. It is text where
  # the field has another default
  my $types = $self->lexicon->{ui}->{section}->{form_fields}->{section};
  foreach ( $ff ? sort keys %$ff : () ) {
    my $f = ref $ff->{$_} eq 'HASH' ? $ff->{$_} : next;
    next if ! defined $f->{type} || ref $f->{type} || $f->{type} =~ /^(?:textarea|file)\z/;
    my $type = delete $f->{type};
    $f->{type} = 'text' if exists( ( $types->{$_} // {} )->{section}->{type}->{default} );
    $note->( warning => "ui.form_fields.$_.type", 'has no effect, use text, textarea or file' ) if $type !~ /^(?:text|select)\z/;
  }

  foreach my $twice ( '', '=' ) {
    foreach ( @MOVED ) {
      my ($old, $new, $same) = @$_;
      next if $same ne $twice;
      my ($star) = grep { $old->[$_] eq '*' } 0 .. $#$old;
      my $above = defined $star ? _parent( $data, [ @$old[ 0 .. $star ] ] ) : undef;
      foreach my $name ( ! defined $star ? '' : $above ? sort keys %$above : () ) {
	my @from = map { $_ eq '*' ? $name : $_ } @$old;
	my @to   = map { $_ eq '*' ? $name : $_ } @$new;
	my $at   = _parent( $data, \@from );
	next unless $at && exists $at->{$from[-1]};
	my ($key, $now) = map { join '.', @$_ } \@from, \@to;
	next if ! $twice && grep { "@{$_->[0]}" eq "@from" && $_->[2] } @MOVED;	# later
	next unless $self->_known(@to);
	my $v  = delete $at->{$from[-1]};
	next unless defined $v;
	my $in = _parent( $data, \@to, 1 );
	if ( ! $in ) {
	  $note->( error => $key, "is now $now, but there is a value above it" );
	} elsif ( ! defined $in->{$to[-1]} ) {
	  $in->{$to[-1]} = $v;
	  $line->{ $now . substr( $_, length $key ) } //= $line->{$_} foreach grep { /^\Q$key\E(?:\.|\z)/ } keys %$line;
	  $note->( renamed => $key, "is now $now" );
	} elsif ( $twice && ! ref $v && ! ref $in->{$to[-1]} && lc $v eq lc $in->{$to[-1]} ) {
	  $note->( renamed => $key, "is gone, $now is the same" );
	} else {
	  $note->( warning => $key, "is ignored, $now is used and is different" );
	}
      }
    }
  }

  # what is left of the old sections
  my $left;
  $left = sub ($at, @path) {
    my $v = $at->{$path[-1]};
    if ( ref $v eq 'HASH' ) { $left->( $v, @path, $_ ) foreach sort keys %$v }
    else                    { $self->_unknown(@path) }
    delete $at->{$path[-1]};
  };
  $left->( $ldap, 'ldap', $_ ) foreach grep { exists $ldap->{$_} } qw( base objectClass defaults );
  $left->( $data->{ui}, 'ui', 'project' ) if ref $data->{ui} eq 'HASH' && exists $data->{ui}->{project};
  return;
}

sub _unknown ($self, @path) {
  my $key = join '.', @path;
  return $self->_note( warning => $self->{umi}->{line}->{$key}, "$key: is unknown, Umi does not read it" );
}

# is the path in the definition
sub _known ($self, @path) {
  my $lex = $self->lexicon;
  foreach ( @path ) {
    my $x = $lex->{$_} // $lex->{'*'} // return 0;
    return 1 if $x->{free};
    $lex = $x->{section} // {};
  }
  return 1;
}

sub _value ($self, $key, $x, $v) {
  my $name = join '.', @$key;
  my $line = $self->{umi}->{line}->{$name} // 0;
  if ( $v eq TODO_VALUE ) {
    $self->_note( error => $line, "$name: is still " . TODO_VALUE );
    $self->set( @$key, $v );
    return 0;
  }
  if ( $x->{one} && ! grep { $_ eq $v } split /\|/, $x->{one} ) {
    $self->_note( error => $line, "$name: must be " . ( $x->{array} ? 'a list of: ' : 'one of: ' ) . $x->{one} =~ s/\|/, /gr );
    $self->set( @$key, undef );
    return 0;
  }
  local $self->{umi}->{adding} = 1;
  return 1 if $self->add_value( $key, $v, Text::Locus->new( $self->{umi}->{file}, $line || 1 ) );
  $self->_note( error => $line, "$name: must be " . ( $x->{check} ? 'yes or no (1 or 0)' : 'a number' ) );
  # commit is not to call it missing
  $self->set( @$key, undef );
  return 0;
}

# the name most like $name, if it is like enough
sub _like ($name, @names) {
  my ($best, $min) = ( undef, 1 + int( length($name) / 3 ) );
  foreach my $n ( sort @names ) {
    my @d = 0 .. length $n;
    foreach my $i ( 1 .. length $name ) {
      my @e = ($i);
      foreach my $j ( 1 .. length $n ) {
	my $c = $d[$j - 1] + ( lc substr($name, $i - 1, 1) ne lc substr($n, $j - 1, 1) );
	foreach ( $d[$j] + 1, $e[$j - 1] + 1 ) { $c = $_ if $_ < $c }
	push @e, $c;
      }
      @d = @e;
    }
    ( $best, $min ) = ( $n, $d[-1] ) if $d[-1] < $min;
  }
  return $best;
}

sub changed ($self) {
  my ($line, @res) = ( $self->{umi}->{line} // {} );
  my $walk;
  $walk = sub ($node, $lex, @path) {
    my $sub = $node->subtree;
    foreach my $k ( sort keys %$sub ) {
      my $x = $lex->{$k} // $lex->{'*'} // next;
      my $n = $sub->{$k};
      if ( $x->{section} ) {
	$walk->( $n, $x->{section}, @path, $k ) if $n->is_section;
      } elsif ( exists $x->{default} && ! $n->default && ! $n->is_section ) {
	my $key = join '.', @path, $k;
	push @res, [ $key, scalar $n->value, $x->{default}, $line->{$key} ];
      }
    }
  };
  $walk->( $self->tree, $self->lexicon );
  return sort { ( $a->[3] // 0 ) <=> ( $b->[3] // 0 ) } @res;
}

sub missing ($self) {
  my %empty = map { ( join( '.', @$_ ) => 1 ) } @{$self->{umi}->{empty}};
  my ($walk, @res);
  $walk = sub ($node, @path) {
    return if $empty{ join '.', @path };
    my $sub = $node->subtree;
    foreach my $k ( sort keys %$sub ) {
      my $n = $sub->{$k};
      if    ( $n->is_section ) { $walk->( $n, @path, $k ) }
      elsif ( $n->default )    { push @res, [ join( '.', @path, $k ), scalar $n->value ] }
    }
  };
  $walk->( $self->tree );
  return @res;
}

sub same ($x, $y) {
  my ($p, $q) = map { ref $_ ? $_ : [$_] } $x, $y;
  return @$p == @$q && ! grep { ( $p->[$_] // '' ) ne ( $q->[$_] // '' ) } 0 .. $#$p;
}

# the definition as a list, in its order: path, indent, the line, the
# comment above it, and the entry of the lexicon
sub _definition ($class) {
  my (undef, undef, $data) = $class->findsynt;
  my $lex = $class->new->lexicon;
  my (@list, @open, @note);
  foreach ( split /\n/, $data ) {
    if ( /^\s*#/ ) { push @note, $_; next }
    if ( ! /^(\s*)([^:]+):\s*(.*)$/ ) { @note = (); next }
    my ($indent, $key, $def) = ( length $1, $2, $3 );
    pop @open while @open && $open[-1]->{indent} >= $indent;
    my $x = @open ? $open[-1]->{x}->{section} : $lex;
    my $e = { path   => [ map { $_->{key} } @open ],
	      key    => $key, indent => $indent, note => [@note],
	      type   => $def =~ /^'?(STRING|NUMBER|BOOL)/ ? $1 : '',
	      x      => $x->{ $key eq 'ANY' ? '*' : $key } };
    push @{$e->{path}}, $key;
    push @list, $e;
    push @open, $e unless length $def;
    @note = ();
  }

  # the comments: description, manuals, description of the keys below
  foreach my $e (@list) {
    my ($to, %say) = ('text');
    foreach ( map { s/^\s*#\s*//r } @{ delete $e->{note} } ) {
      if    ( s/^see:\s*// )  { push @{$e->{see}}, $_; $to = 'see' }
      elsif ( s/^each:\s*// ) { $say{each} = $_; $to = 'each' }
      elsif ( $to eq 'see' )  { $e->{see}->[-1] .= " $_" }
      else			{ $say{$to} = join ' ', $say{$to} // (), $_ }
    }
    @$e{ keys %say } = values %say;
  }
  return @list;
}

# the description of a key: its own, that of the same key in ANY, or that
# the section above has for each key
sub _describe ($e, $list) {
  return $e if defined $e->{text} || $e->{see} || $e->{x}->{section};
  my @path = @{$e->{path}};
  my %at   = map { ( join( '.', @{$_->{path}} ) => $_ ) } @$list;
  foreach my $i ( reverse 0 .. $#path - 1 ) {
    my $any = $at{ join '.', @path[ 0 .. $i - 1 ], 'ANY', @path[ $i + 1 .. $#path ] };
    return $any if $any && ( defined $any->{text} || $any->{see} );
  }
  my $above = $at{ join '.', @path[ 0 .. $#path - 1 ] };
  return $above && defined $above->{each} ? { text => $above->{each} } : {};
}

# its first sentence, as comments for a file
sub _comment ($e, $pad) {
  my ($text) = ( $e->{text} // '' ) =~ /^(.*?)\.?(?:(?<=\.) .*)?\z/;
  $text = 'see: ' . join '; ', @{$e->{see}} if ! length $text && $e->{see};
  return map { "$pad# $_\n" } _wrap( $text, 74 - length $pad );
}

sub _wrap ($text, $width) {
  my @line;
  foreach ( split ' ', $text ) {
    if ( @line && length("$line[-1] $_") <= $width ) { $line[-1] .= " $_" }
    else						      { push @line, $_ }
  }
  return @line;
}

sub template ($class, $all = 0) {
  my @list = $class->_definition;
  # the lines to print: a mandatory key, or all that have a value, and
  # the sections above them
  my @above;
  foreach my $e (@list) {
    pop @above while @above && $above[-1]->{indent} >= $e->{indent};
    if ( $e->{x}->{section} ) { push @above, $e; next }
    $e->{value} = $e->{x}->{mandatory} ? 1 : $all && exists $e->{x}->{default};
    $e->{value} = 0 if grep { $_ eq 'ANY' } @{$e->{path}};
    $_->{value} ||= $e->{value} foreach @above;
  }
  my $out = '';
  my $off;	# indent of the outermost section that is commented out
  foreach my $e (@list) {
    next unless $all || $e->{value};
    my $x = $e->{x};
    $off = undef if defined $off && ( $e->{value} || $e->{indent} <= $off );
    $off //= $e->{indent} unless $e->{value};
    my $pad = defined $off ? ' ' x $off . '# ' . ' ' x ( $e->{indent} - $off ) : ' ' x $e->{indent};
    $out .= "\n" if $all && ! $e->{indent};
    $out .= join '', _comment( $e, defined $off && $e->{indent} > $off ? $pad : ' ' x $e->{indent} );
    my $v = $e->{path}->[0] eq 'secrets' ? _random() : TODO_VALUE;
    $out .= $pad . "$e->{key}:"
      . ( $x->{section}   ? ''
	: ! $e->{value}   ? ' ' . _about($e)
	: $x->{mandatory} ? ( $x->{array} ? "\n$pad  - $v" : " $v" )
	: $x->{array}     ? join( '', map { "\n$pad  - " . _quoted($_) } @{$x->{default}} )
	: ' ' . _quoted( $x->{default} ) ) . "\n";
  }
  return $out =~ s/^\n//r;
}

sub convert ($self) {
  my %def;	# path of a section, with ANY => its keys in order
  push @{$def{ join '.', @{$_->{path}}[ 0 .. $#{$_->{path}} - 1 ] }}, $_ foreach ( ref $self )->_definition;
  my $line = $self->{umi}->{line} // {};
  my $hash = $self->hash;
  foreach ( @{$self->{umi}->{unknown}} ) {
    my $at = _parent( $hash, $_ );
    delete $at->{$_->[-1]} if $at;
  }

  my %said;	# comments that are printed
  my $walk;
  $walk = sub ($at, $lex, $where, @path) {
    my $out = '';
    # the keys of the definition in its order, then the other names in
    # that of the file. A named section has those of its neighbour ANY, too
    my (%e, @key);
    foreach my $w ( @$where ) {
      foreach ( @{$def{$w} // []} ) {
	next if $e{$_->{key}};
	$e{$_->{key}} = $_;
	push @key, $_->{key} if $_->{key} ne 'ANY';
      }
    }
    my $n = sub ($k) { $line->{ join '.', @path, $k } // 0 };
    push @key, sort { $n->($a) <=> $n->($b) || $a cmp $b } grep { ! $e{$_} } keys %$at;
    foreach my $k ( grep { exists $at->{$_} } @key ) {
      my $x = $lex->{$k} // $lex->{'*'} // next;
      my $e = $e{$k} // $e{ANY};
      my $v = $at->{$k};
      next if ! defined $v;
      my $pad  = '  ' x @path;
      my $text;
      if ( $x->{section} ) {
	my @w = map { ( "$_$k", "${_}ANY" ) } map { length ? "$_." : '' } @$where;
	$text = %$v ? $walk->( $v, $x->{section}, \@w, @path, $k ) : ' {}';
	next if ! length $text;
	$text = "\n$text" if %$v;
      } else {
	next if exists $x->{default} && ! $x->{mandatory} && same( $v, $x->{default} );
	$text = _yaml( $v, 1 + @path );
      }
      $out .= "\n" if ! @path || $path[-1] eq 'authorizedService' && length $out;
      $out .= join '', $said{$e}++ ? () : _comment( $e, $pad );
      $out .= $pad . _yaml_word($k) . ":$text";
      $out .= "\n" if $out !~ /\n\z/;
    }
    return $out;
  };
  my $yaml = "---\n# made by umi-config convert. A key that is not here has its default, see\n# umi-config help\n"
    . $walk->( $hash, $self->lexicon, [''] );

  # it has to be the same configuration
  my $new = ( ref $self )->new_from($yaml);
  die "the new file would not be the same\n" if $new->errors || $new->warnings || $new->renamed || ! _equal( $new->hash, $hash );
  return $yaml;
}

sub new_from ($class, $yaml) {
  open my $fh, '<:encoding(UTF-8)', \encode( 'UTF-8', $yaml ) or die "text: $!\n";
  return $class->load( 'text', undef, $fh );
}

sub _equal ($x, $y) {
  return 0 if ref $x ne ref $y;
  return @$x == @$y && ! grep { ! _equal( $x->[$_], $y->[$_] ) } 0 .. $#$x if ref $x eq 'ARRAY';
  return keys %$x == keys %$y && ! grep { ! exists $y->{$_} || ! _equal( $x->{$_}, $y->{$_} ) } keys %$x if ref $x;
  return defined $x ? defined $y && $x eq $y : ! defined $y;
}

# a value as YAML, with what is between it and the colon
sub _yaml ($v, $level) {
  my $pad = '  ' x $level;
  if ( ref $v eq 'HASH' ) {
    return ' {}' if ! %$v;
    return "\n" . join '', map { $pad . _yaml_word($_) . ':' . _yaml( $v->{$_}, $level + 1 ) } sort keys %$v;
  }
  if ( ref $v ) {
    return " []\n" if ! @$v;
    die "a list with sections can not be written\n" if grep { ref } @$v;
    return "\n" . join '', map { "$pad- " . _yaml_word($_) . "\n" } @$v;
  }
  return defined $v ? ' ' . _yaml_word($v) . "\n" : "\n";
}

sub _yaml_word ($v) {
  return $v if $v =~ m{^[\w/][\w/.;+-]*(?: [\w/.;+-]+)*\z};
  return "'" . $v =~ s/'/''/gr . "'" if $v !~ /[\x00-\x1f\x7f]/;
  my %esc = ( "\n" => 'n', "\t" => 't', "\r" => 'r', '"' => '"', '\\' => '\\' );
  return '"' . $v =~ s/([\n\t\r"\\])/\\$esc{$1}/gr =~ s/([\x00-\x1f\x7f])/sprintf '\\x%02x', ord $1/ger . '"';
}

sub _quoted ($v) { return $v =~ m{^[\w/][\w/. -]*\z} && $v !~ / \z/ ? $v : "'" . $v =~ s/'/''/gr . "'" }

# type, options and default in words
sub _about ($e) {
  my $x = $e->{x};
  return 'section' if $x->{section};
  my @say = $x->{free} ? 'anything' : lc $e->{type};
  $say[0] = 'yes or no (1 or 0)' if $e->{type} eq 'BOOL';
  $say[0] = 'one of ' . $x->{one} =~ s/\|/, /gr if $x->{one};
  $say[0] = "list: $say[0]" if $x->{array};
  push @say, 'mandatory' if $x->{mandatory};
  push @say, 'default: ' . join ', ', map { _quoted($_) } ref $x->{default} ? @{$x->{default}} : $x->{default}
    if exists $x->{default};
  return join '; ', @say;
}

# LABEL: text, wrapped
sub _labelled ($label, $text) {
  return '    ' . join( "\n      ", _wrap( "$label: $text", 72 ) ) . "\n";
}

# what the file has for a key of the definition, if it is not the default:
# with the path, if that has other names than $e
sub _set ($self, $e, $list, @want) {
  my %named = map { ( join( '.', @{$_->{path}} ) => 1 ) } @$list;
  my @res;
  my $walk;
  $walk = sub ($at, $i, @path) {
    if ( $i == @{$e->{path}} ) {
      return if ! defined $at || ref $at eq 'HASH' || exists $e->{x}->{default} && same( $at, $e->{x}->{default} );
      my $v = $path[-1] eq 'secrets' ? '***' : redact( { $path[-1] => $at } )->{ $path[-1] };
      $v = ref $v ? join( ', ', map { _quoted( $_ // '' ) } @$v ) || '[]' : $v eq '***' ? '(set)' : _quoted($v);
      push @res, "@path" eq "@{$e->{path}}" ? $v : join( '.', @path ) . ": $v";
      return;
    }
    return if ref $at ne 'HASH';
    my $k = $e->{path}->[$i];
    foreach ( $k ne 'ANY' ? $k : defined $want[$i] && $want[$i] ne 'ANY' ? $want[$i] : sort keys %$at ) {
      next if ! exists $at->{$_};
      # a name that has the key by itself is not an ANY
      next if $k eq 'ANY' && $named{ join '.', @path, $_, @{$e->{path}}[ $i + 1 .. $#{$e->{path}} ] };
      $walk->( $at->{$_}, $i + 1, @path, $_ );
    }
  };
  $walk->( $self->hash, 0 );
  return @res;
}

sub help ($class, $key = '', $c = undef) {
  my @want = split /\./, $key;
  my @list = $class->_definition;
  # ANY stands for every name, unless a neighbour has just this one
  my $like = sub ($path, $exact) {
    return 0 if @$path < @want;
    foreach my $i ( 0 .. $#want ) {
      next if $path->[$i] eq $want[$i];
      return 0 if $exact || $path->[$i] ne 'ANY';
    }
    return 1;
  };
  my @found = grep { $like->( $_->{path}, 1 ) } @list;
  # and the keys that a section has from its neighbour ANY
  my %seen = map { ( join( '.', @{$_->{path}}[ @want .. $#{$_->{path}} ] ) => 1 ) } @found;
  push @found, grep { $like->( $_->{path}, 0 ) && ! $seen{ join '.', @{$_->{path}}[ @want .. $#{$_->{path}} ] }++ } @list if @want;
  # not a path: any key of this name
  @found = grep { $_->{key} eq $key } @list if ! @found && @want == 1;
  return join '', map {
    my $e = $_;
    my $d = _describe( $e, \@list );
    join( '.', @{$e->{path}} ) . "\n" . _labelled( type => _about($e) )
      . join( '', map { _labelled( 'in umi.yml', $_ ) } $c && ! $e->{x}->{section} ? $c->_set( $e, \@list, @found && @want > 1 ? @want : () ) : () )
      . ( defined $d->{text} ? _labelled( description => $d->{text} ) : '' )
      . join '', map { _labelled( see => $_ ) } @{ $d->{see} // [] };
  } grep { ! $_->{x}->{section} || defined $_->{text} || $_->{see} } @found;
}

sub _random () {
  open my $fh, '<:raw', '/dev/urandom' or die "/dev/urandom: $!\n";
  read( $fh, my $r, 32 ) == 32 or die "/dev/urandom: too short\n";
  return unpack 'H*', $r;
}

1;

__DATA__
---
plugin:
  # Caches: name => options of CHI. Umi uses the cache fs.
  # see: CONSTRUCTOR in CHI(3)
  CHI:
    # Another cache; Umi does not use it.
    ANY: 'STRING :free'
    fs:
      # Any other option of the driver, as global: 1 for Memory, root_dir
      # for File.
      # see: CONSTRUCTOR in CHI(3)
      # see: CONSTRUCTOR OPTIONS in CHI::Driver::File(3)
      ANY: 'STRING :free'
      # Where the cache is: Memory (needs global: 1) or File (needs
      # root_dir).
      # see: driver in CHI(3)
      driver: STRING :mandatory
  StaticCache:
    # Let browsers cache the static files in the development mode, too.
    # see: even_in_dev in Mojolicious::Plugin::StaticCache(3)
    even_in_dev: BOOL 0

# Options of the server hypnotoad. It reads them, Umi does not.
# see: SETTINGS in Mojo::Server::Hypnotoad(3)
hypnotoad: 'STRING :free'

# Secrets that sign the session cookie. The first one is used for new
# cookies, the others are still accepted. A change of all of them logs
# everybody out.
# see: secrets in Mojolicious(3)
secrets: STRING :array :mandatory
session:
  # Seconds until an unused session ends.
  # see: default_expiration in Mojolicious::Sessions(3)
  expiration: NUMBER 86400
  # Send the session cookie over HTTPS only. With 1 nobody can log in over
  # plain HTTP.
  # see: secure in Mojolicious::Sessions(3)
  secure: BOOL 1
debug:
  # Lowest level of the messages in the log.
  # see: level in Mojo::Log(3)
  log_level: STRING :one=trace|debug|info|warn|error|fatal debug
  # Above 0: debug output on STDERR.
  level: NUMBER 0
  # Show passwords in the debug output. Otherwise they are ***.
  log_secrets: BOOL 0
# Let environment variables, UMI_CFG_KEY, change values of this file.
# see: ENVIRONMENT in Umi(3)
remap_env: BOOL 1

ldap:
  conn:
    # The LDAP server: a name, name:port, or a URI like
    # ldaps://ldap.example.org.
    # see: new in Net::LDAP(3)
    host: STRING :mandatory
    # Options of the connection. async and raw are set by Umi.
    # see: new in Net::LDAP(3)
    options:
      # Seconds to wait for the connection. Net::LDAP has 120, if it is not
      # set.
      # see: timeout in Net::LDAP(3)
      timeout: NUMBER
      # Print the LDAP packets on STDERR, WITH PASSWORDS. 1: sent, 2:
      # received, 4 and 8: the same, decoded; add up what you need.
      # see: debug in Net::LDAP(3)
      debug: NUMBER
      # Send keep-alive packets of TCP.
      # see: keepalive in Net::LDAP(3)
      keepalive: BOOL
    # If this section is there, STARTTLS is used and required; without it
    # the connection is NOT encrypted, unless host is ldaps://.
    # see: start_tls in Net::LDAP(3)
    start_tls:
      # see: start_tls, verify in Net::LDAP(3)
      verify: STRING
      # see: start_tls, cafile in Net::LDAP(3)
      cafile: STRING
      # see: start_tls, checkcrl in Net::LDAP(3)
      checkcrl: STRING
      # see: start_tls, sslversion in Net::LDAP(3)
      sslversion: STRING
    # Account of Umi itself, for the check at startup and for /healthcheck.
    # It only reads.
    management:
      # DN of this account.
      binddn: STRING :mandatory
      # Password of this account.
      bindpw: STRING :mandatory
      # /healthcheck asks LDAP if this attribute of this entry has this
      # value.
      healthcheck:
        # DN of the entry.
        dn: STRING :mandatory
        # Name of the attribute.
        attr: STRING :mandatory
        # Value the attribute has to have.
        value: STRING :mandatory
  # Suffix of the directory, as dc=example,dc=org.
  dc: STRING :mandatory
  # LDAP base of the log of changes, for the search of the history.
  # see: logdb in slapo-accesslog(5)
  accesslog: STRING cn=accesslog
  # Settings for each kind of LDAP request.
  action:
    # What a search uses, if the code does not say otherwise.
    # see: search in Net::LDAP(3)
    search:
      # see: search, attrs in Net::LDAP(3)
      attrs: STRING :array * createTimestamp creatorsName entryCSN entryDN entryExpireTimestamp entryTtl entryUUID modifiersName modifyTimestamp
      # see: search, deref in Net::LDAP(3)
      deref: STRING never
      # see: search, filter in Net::LDAP(3)
      filter: STRING (objectClass=*)
      # see: search, scope in Net::LDAP(3)
      scope: STRING sub
      # see: search, sizelimit in Net::LDAP(3)
      sizelimit: NUMBER 0
      # see: search, timelimit in Net::LDAP(3)
      timelimit: NUMBER 0
    delete:
      # A delete of more entries than this asks to type the DN.
      confirm_above: NUMBER 20
  # Settings for each kind of LDAP entry. Each base, except those of acc_*,
  # is a button of the search menu.
  object:
    ANY:
      # LDAP base for one more button of the search menu, with the name of
      # the section.
      base: STRING
    acc_root:
      # LDAP base for root accounts, uid=XXX. The accounts of their services
      # are below them.
      base: STRING :mandatory
      # Object classes of a new root account.
      objectClass: STRING :array grayAccount inetLocalMailRecipient inetOrgPerson organizationalPerson person posixAccount umiUser
      # Lowest uidNumber of root accounts. A new one gets the largest
      # existing number + 1, but not less than this. Services have their own
      # uidNumberShift.
      uidNumberShift: NUMBER 10000
      # Groups that show the state of a root account by its gidNumber.
      group:
        ANY:
          # gidNumber of the group.
          gidnumber: NUMBER
          # Name of the state in the profile.
          cn: STRING
          # Its colour in the profile: a Bootstrap colour, as danger,
          # warning, info.
          col: STRING
          # Its icon in the profile: a Font Awesome class, as fa-user-xmark.
          ico: STRING
        # Group of blocked accounts. A block puts the account in it.
        blocked:
          gidnumber: NUMBER :mandatory
          cn: STRING disabled
          col: STRING danger
          ico: STRING fa-user-xmark
        # Group of guests.
        occasional:
          gidnumber: NUMBER :mandatory
          cn: STRING guest
          col: STRING warning
          ico: STRING fa-user-clock
        # Group of new root accounts.
        onboardee:
          gidnumber: NUMBER :mandatory
          cn: STRING nxconboarding
          col: STRING info
          ico: STRING fa-person-circle-question
      # An uploaded photo that is larger is made smaller.
      jpegPhoto:
        # Largest size in bytes.
        max_size: NUMBER 51200
        # Largest width and height in pixels.
        max_side: NUMBER 300
        # JPEG quality of the smaller photo, 0 to 100.
        # see: jpeg in GD(3)
        quality: NUMBER 87
    acc_svc_branch:
      # Object classes of a new service branch, the entry above the accounts
      # of one service.
      objectClass: STRING :array account authorizedServiceObject domainRelatedObject
    acc_svc_common:
      # Attribute that names a service account, if
      # ldap.authorizedService.SERVICE.rdn is not set.
      rdn: STRING uid
    group:
      # LDAP base for groups.
      base: STRING :mandatory
      # Object classes of a new group.
      objectClass: STRING :array posixGroup
      # Lowest gidNumber of groups. A new one gets the largest existing
      # number + 1, but not less than this.
      gidNumberShift: NUMBER 10000
    netgroup:
      # LDAP base for netgroups.
      base: STRING :mandatory
      # Object classes of a new netgroup.
      objectClass: STRING :array nisNetgroup
    machines:
      # LDAP base for machines.
      base: STRING :mandatory
      # Object classes of a new machine.
      objectClass: STRING :array domainRelatedObject grayMachine uidObject
    project:
      # LDAP base for projects.
      base: STRING :mandatory
      # Object classes of a new project.
      objectClass: STRING :array domainRelatedObject organizationalRole
      # Teams of a project: name of the role => how it looks.
      role:
        ANY:
          # Icon of the team in the list of projects: a Font Awesome class,
          # as fa-bug.
          ico: STRING
          # Text shown when the mouse is over the team.
          title: STRING
    project_groups:
      # Object classes of a new team, an entry below the project.
      objectClass: STRING :array posixGroup
    pgp:
      # LDAP base for PGP keys.
      base: STRING :mandatory
    system_role:
      # LDAP base for system role objects. The one with the user as a member
      # is the role of the user in Umi.
      base: STRING :mandatory
    system_priv:
      # LDAP base for system privilege objects.
      base: STRING :mandatory
    docker_registry_group:
      # LDAP base for groups of the Docker registry. Needed only if you use
      # them.
      base: STRING
      # Object classes of a new group of the Docker registry.
      objectClass: STRING :array ostiariusGroup
    docker_registry_namespace:
      # LDAP base for namespaces of the Docker registry. Needed only if you
      # use them.
      base: STRING
      # Object classes of a new namespace of the Docker registry.
      objectClass: STRING :array ostiariusNamespace
    sargon:
      # LDAP base for ACLs of Sargon. Needed only if you use them.
      base: STRING
      # Object classes of a new Sargon ACL.
      objectClass: STRING :array sargonACL
    sudo:
      # LDAP base for sudo rules. Needed only if you use them.
      base: STRING
      # Object classes of a new sudo rule.
      # see: sudoRole in sudoers.ldap(5)
      objectClass: STRING :array sudoRole
    mta:
      # LDAP base for the maps of the MTAs, ou=Sendmail. The domains in the
      # map mailer of each MTA are offered for new services. Needed only if
      # you use them.
      base: STRING
    org:
      # LDAP base for organizations.
      base: STRING
    ovpn:
      # LDAP base for OpenVPN servers and their certificates.
      base: STRING
      # Days before a certificate expires, when AUDIT, service, OpenVPN
      # starts to show it in yellow. 0: never.
      expire_soon: NUMBER 30
    rad_groups:
      # LDAP base for RADIUS groups.
      base: STRING
    rad_profiles:
      # LDAP base for RADIUS profiles.
      base: STRING
  # HTML shown instead of an LDAP error: number of the error => HTML.
  # see: Net::LDAP::Constant(3)
  err: 'STRING :free'
  # Services a root account can have: name => settings. The file
  # t/conf/umi.yml has examples.
  authorizedService:
    ANY:
      # Name of the service in the forms and in the profile.
      descr: STRING :mandatory
      # Do not offer the service for new accounts.
      disabled: BOOL 0
      # The accounts have a password, so the profile has a button to change
      # it.
      auth: BOOL 1
      # Icon of the service: Font Awesome classes, as fa-solid fa-envelope.
      icon: STRING
      # Fields of the form for a new account, as login, password. In the
      # name of a binary attribute like userCertificate;binary put _ instead
      # of ;. A service without data_fields is not in the form.
      data_fields: STRING :array
      # Text that a login has to contain, as @ in user@foo.bar. A login
      # without it gets it and the domain at the end.
      login_delim: STRING
      # Attribute that names an account of the service, as uid or cn. If it
      # is not set, ldap.object.acc_svc_common.rdn is used.
      rdn: STRING
      # Lowest uidNumber of the accounts. It has to be set, if an object
      # class of the service needs a uidNumber.
      uidNumberShift: NUMBER
      # LDAP filter: the next uidNumber is counted from the entries it
      # finds. If it is not set, these are all accounts of the service with
      # a uidNumber.
      last_num_filter: STRING
      # Attributes of a new account. %name% in a value is replaced, as
      # %login%, %sn%, %associatedDomain%.
      attr:
        # Value of the LDAP attribute with this name.
        ANY: 'STRING :free'
        # Object classes of a new account.
        objectClass: STRING :array

onboarding:
  # Accounts that onboarding makes: any name, shown on the page => settings.
  services:
    ANY:
      # The service, a key of ldap.authorizedService.
      svc: STRING :mandatory
      # Domains: one account of the service is made for each.
      fqdn: STRING :array :mandatory
      # Icon on the page of onboarding: Font Awesome classes, as fa-solid
      # fa-envelope.
      icon: STRING

tool:
  dns:
    # How Umi asks the name servers.
    # see: Net::DNS::Resolver(3)
    resolver:
      # see: debug in Net::DNS::Resolver(3)
      debug: BOOL 0
      # Ask over IPv4 only.
      # see: IPv4 TRANSPORT in Net::DNS::Resolver(3)
      force_v4: BOOL 1
      # Ask the servers of default_nameservers, not those of the system.
      ns_custom: BOOL 1
      # see: persistent_tcp in Net::DNS::Resolver(3)
      persistent_tcp: BOOL 1
      # see: persistent_udp in Net::DNS::Resolver(3)
      persistent_udp: BOOL 1
      # see: recurse in Net::DNS::Resolver(3)
      recurse: BOOL 1
      # see: retry in Net::DNS::Resolver(3)
      retry: NUMBER 1
      # Seconds.
      # see: tcp_timeout in Net::DNS::Resolver(3)
      tcp_timeout: NUMBER 1
      # Seconds.
      # see: udp_timeout in Net::DNS::Resolver(3)
      udp_timeout: NUMBER 1
    # IP addresses of the name servers that are asked with ns_custom: 1.
    default_nameservers: STRING :array
    # Zones that Umi reads as a whole (AXFR): name of the zone => settings.
    zones:
      ANY:
        # IP addresses of the name servers of the zone. They have to allow
        # AXFR to Umi.
        nameservers: STRING :array
        # Shown after the name of the zone in the list of DNS zones.
        description: STRING
    # The chart of the DNS records.
    chart:
      # Type of the chart: a series type of ECharts. The page is made for
      # pie, which has a hole in the middle; doughnut and bar draw nothing.
      type: STRING pie
      # Number of domains in the chart, the largest ones.
      top_number: NUMBER 15
  pwdgen:
    # Number of passwords selected at first in the form.
    pnum: NUMBER 1
    # Passwords made of words, by Crypt::HSXKPasswd.
    # see: Crypt::HSXKPasswd(3)
    xk:
      cfg:
        # see: MODULE CONFIGURATION in Crypt::HSXKPasswd(3)
        DEBUG: BOOL 0
        # see: MODULE CONFIGURATION in Crypt::HSXKPasswd(3)
        LOG_ERRORS: BOOL 1
        # ALL, BLIND or NONE.
        # see: MODULE CONFIGURATION in Crypt::HSXKPasswd(3)
        ENTROPY_WARNINGS: STRING NONE
        # Bits. The entropy against brute force is red in the form, if its
        # minimum is below this.
        # see: ENTROPY CHECKING in Crypt::HSXKPasswd(3)
        password_entropy_blind_min: NUMBER 150
        # Bits. The entropy against brute force is red in the form, if its
        # maximum is below this.
        # see: ENTROPY CHECKING in Crypt::HSXKPasswd(3)
        password_entropy_blind_max: NUMBER 250
        # Bits. The entropy against somebody who knows the dictionary and
        # the settings is red in the form, if it is not above this.
        # see: ENTROPY CHECKING in Crypt::HSXKPasswd(3)
        password_entropy_seen: NUMBER 52
      # Presets in the form: name of a preset of Crypt::HSXKPasswd =>
      # example shown with it.
      # see: PRESETS in Crypt::HSXKPasswd(3)
      # each: Example shown with this preset in the form.
      preset:
        ANY: STRING
        APPLEID: 'STRING -25,favor,MANY,BEAR,53-'
        NTLM: 'STRING 0=mAYAN=sCART@'
        SECURITYQ: 'STRING Wales outside full month minutes gentle?'
        WEB16: 'STRING tube+NICE+iron+02'
        WEB32: 'STRING +93-took-CASE-money-AHEAD-31+'
        WIFI: 'STRING 2736_ITSELF_PARTIAL_QUICKLY_SCOTLAND_wild_people_7441!!!!!!!!!!'
        XKCD: 'STRING quiet-children-OCTOBER-today-HOPE'
      # Preset for the passwords that Umi makes without the form, as those
      # of onboarding.
      preset_default: STRING XKCD
      # Case transformations in the form: name in Crypt::HSXKPasswd => text
      # shown with it.
      # see: Password Generator Configuration Keys in Crypt::HSXKPasswd(3)
      # each: Text shown with this case transformation in the form.
      case_transforms:
        ALTERNATE: 'STRING alternating WORD case'
        CAPITALISE: 'STRING Capitalise First Letter'
        INVERT: 'STRING cAPITALISE eVERY lETTER eXCEPT tHe fIRST'
        LOWER: 'STRING lower case'
        NONE: 'STRING as is, no case transformation'
        RANDOM: 'STRING EVERY word randomly CAPITALISED or NOT'
        UPPER: 'STRING UPPER CASE'
      # Shortest word the form accepts, in letters.
      word_length_min: NUMBER 4
      # Longest word the form accepts, in letters.
      word_length_max: NUMBER 13
      num_words:
        # Words in the password of a new root account, made by onboarding.
        val: NUMBER 5
        # Fewest words the form accepts.
        min: NUMBER 2
        # Most words the form accepts.
        max: NUMBER 15
      d_padd:
        # Most digits the form accepts before, and after, the words.
        max: NUMBER 5
      s_padd:
        # Most padding characters the form accepts before, and after, the
        # words.
        max: NUMBER 5
      # Characters in the form for separators and padding.
      symbol_alphabet: 'STRING :array ! @ $ % ^ & * - _ + = : | ~ ? / . ;'
  ssh:
    # Type of the SSH keys made by onboarding, and the first one in the
    # form.
    # see: -t in ssh-keygen(1)
    key_type: STRING :one=Ed25519|RSA|ECDSA256|ECDSA384|ECDSA521 Ed25519
    # Text in the comment of new SSH keys. Umi finds its own keys by it:
    # after a change it does not recognize the older ones.
    comment: STRING by umi for
  gpg:
    # Type of the GPG keys made by onboarding, and the first one in the
    # form.
    key_type: STRING :one=eddsa|RSA eddsa
    # When new GPG keys expire: 2y, 6m, 30d, a date as 2028-12-31, or 0 for
    # never.
    expire: STRING 2y
    # Text in the comment of new GPG keys. Umi finds its own keys by it:
    # after a change it does not recognize the older ones.
    comment: STRING by umi
  # How entries are written as LDIF.
  # see: new in Net::LDAP::LDIF(3)
  ldif:
    # Any other option.
    # see: new in Net::LDAP::LDIF(3)
    ANY: STRING
    # see: onerror in Net::LDAP::LDIF(3)
    onerror: STRING warn
    # see: sort in Net::LDAP::LDIF(3)
    sort: BOOL 1
    # see: version in Net::LDAP::LDIF(3)
    version: NUMBER 1
    # Columns of a line. 40 or less: lines are not wrapped.
    # see: wrap in Net::LDAP::LDIF(3)
    wrap: NUMBER 30

ui:
  # Load Bootstrap, Font Awesome and the like from a CDN. 0: from Umi
  # itself.
  cdn: BOOL 1
  icon:
    # Icon of a service that has no icon: Font Awesome classes.
    stub: STRING fa-solid fa-shapes
    attr:
      # Icon of a password: Font Awesome classes.
      userPassword: STRING fa-solid fa-fingerprint
    # Icons in the list of projects: part of an address => Font Awesome
    # classes.
    # each: Icon for addresses that contain this name: Font Awesome classes.
    brands:
      ANY: STRING
      atlas: STRING fa-brands fa-confluence
      github: STRING fa-brands fa-github
      gitlab: STRING fa-brands fa-gitlab
      google: STRING fa-brands fa-google
      jenkins: STRING fa-brands fa-jenkins
      portus: STRING fa-brands fa-docker
      testrail: STRING fa-solid fa-stethoscope
  page:
    header:
      # CSS classes of the headers of the pages, as py-4 of Bootstrap.
      css: STRING py-4
    debug:
      # Colours of the messages.
      # each: Colour of messages of this kind: a Bootstrap colour, as
      # success, warning, danger, info.
      status:
        ok: STRING success
        warn: STRING warning
        error: STRING danger
        debug: STRING info
      # Icons of the messages.
      # each: Icon of messages of this kind: a Font Awesome class without
      # fa-, as circle-check.
      ico:
        ok: STRING circle-check
        warn: STRING triangle-exclamation
        error: STRING circle-exclamation
        debug: STRING circle-info
    profile:
      # Profiles on one page of a list of profiles.
      pagination_size: NUMBER 20
    search:
      # Entries on one page of a search result.
      pagination_size: NUMBER 120
      attr:
        # Attributes with long values that are wrapped anywhere.
        break: STRING :array description mu-sieveOnReceive pgpKey umiUserBackup
        # Attributes with long values that are wrapped at spaces.
        wrap: STRING :array grayPublicKey reqMod sshPublicKey
    # Texts shown instead of values: attribute => value => text.
    subst: 'STRING :free'
  sidebar:
    # Items of the menu NEW in the sidebar.
    # each: Show this item in the sidebar, 0 hides it.
    new:
      dhcp: BOOL 1
      docker-registry: BOOL 1
      group: BOOL 1
      netgroup: BOOL 1
      project: BOOL 1
      sargon: BOOL 1
      sudo: BOOL 1
    # Items of the menu AUDIT in the sidebar.
    # each: Show this item in the sidebar, 0 hides it.
    audit:
      projects: BOOL 1
      server-driven-rows: BOOL 1
      user-driven-rows: BOOL 1
      users-by-server: BOOL 1
    # Items of the menu TOOLS in the sidebar.
    # each: Show this item in the sidebar, 0 hides it.
    tools:
      onboarding: BOOL 1
  # Actions for an entry in a search result.
  menu:
    ANY:
      # Address of the page that does it, or modal, if it is a dialog on the
      # same page.
      act: STRING
      # Kinds of entries that have the action. Not set: all but history.
      affinity: STRING :array :one=root|branch|leaf|other|history
      # More CSS classes. disabled: it is shown, but does nothing.
      class: STRING
      # Colour of the icon: a CSS class, as text-danger of Bootstrap.
      col: STRING
      # Icon: a Font Awesome class, as fa-clone.
      ico: STRING
      # Regular expression that the DN of the entry has to match.
      # see: perlre(1)
      re: STRING
      # Roles that see the action. Not set: everybody.
      role: STRING :array :one=admin|coadmin|hr|operator
    block:
      act: STRING modal
      class: STRING :default=
      col: STRING text-danger
      ico: STRING fa-user-slash
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    clone:
      act: STRING /tool/clone
      class: STRING :default=
      col: STRING umi-text-orange
      ico: STRING fa-clone
      role: STRING :array :one=admin|coadmin|hr|operator admin
    delete:
      act: STRING modal
      class: STRING :default=
      col: STRING text-danger
      ico: STRING fa-skull
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    dhcp:
      act: STRING /tool/dhcp
      affinity: STRING :array :one=root|branch|leaf|other|history root
      class: STRING disabled
      col: STRING text-info
      ico: STRING fa-ethernet
    fire:
      act: STRING modal
      affinity: STRING :array :one=root|branch|leaf|other|history root
      class: STRING :default=
      col: STRING text-danger
      ico: STRING fa-fire
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    group:
      act: STRING /profile/groups
      affinity: STRING :array :one=root|branch|leaf|other|history root
      class: STRING :default=
      col: STRING text-warning
      ico: STRING fa-users-gear
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    history:
      act: STRING /search/common
      class: STRING :default=
      col: STRING text-info
      ico: STRING fa-history
    ldif:
      act: STRING modal
      class: STRING :default=
      col: STRING text-info
      ico: STRING fa-code
      role: STRING :array :one=admin|coadmin|hr|operator admin
    moddn:
      act: STRING modal
      affinity: STRING :array :one=root|branch|leaf|other|history branch leaf other
      class: STRING :default=
      col: STRING text-danger
      ico: STRING fa-recycle
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    modify:
      act: STRING /tool/modify
      class: STRING :default=
      col: STRING text-warning
      ico: STRING fa-screwdriver-wrench
    modify_docker_registry_group:
      act: STRING /docker/registry/group/new
      affinity: STRING :array :one=root|branch|leaf|other|history other
      class: STRING :default=
      col: STRING umi-text-orange
      ico: STRING fa-wand-magic-sparkles
      re: STRING ou=Group,ou=DockerRegistry
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    modify_docker_registry_namespace:
      act: STRING /docker/registry/namespace
      affinity: STRING :array :one=root|branch|leaf|other|history other
      class: STRING :default=
      col: STRING umi-text-orange
      ico: STRING fa-wand-magic-sparkles
      re: STRING ou=Namespace,ou=DockerRegistry
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    modify_netgr:
      act: STRING /netgroup/new
      affinity: STRING :array :one=root|branch|leaf|other|history other
      class: STRING :default=
      col: STRING umi-text-orange
      ico: STRING fa-wand-magic-sparkles
      re: STRING ou=Netgroups
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    new_svc:
      act: STRING /profile/newsvc
      affinity: STRING :array :one=root|branch|leaf|other|history root
      class: STRING :default=
      col: STRING text-success
      ico: STRING fa-file-circle-plus
      role: STRING :array :one=admin|coadmin|hr|operator admin coadmin
    password:
      act: STRING /tool/pwdgen
      affinity: STRING :array :one=root|branch|leaf|other|history root leaf
      class: STRING :default=
      col: STRING text-danger
      ico: STRING fa-fingerprint
    profile:
      act: STRING :default=
      affinity: STRING :array :one=root|branch|leaf|other|history root other
      class: STRING :default=
      col: STRING text-success
      ico: STRING fa-stethoscope
    undo:
      act: STRING /tool/undo
      affinity: STRING :array :one=root|branch|leaf|other|history history
      class: STRING :default=
      col: STRING umi-text-orange
      ico: STRING fa-rotate-left
      role: STRING :array :one=admin|coadmin|hr|operator admin
    vCard:
      act: STRING modal
      affinity: STRING :array :one=root|branch|leaf|other|history root
      class: STRING :default=
      col: STRING text-info
      ico: STRING fa-address-card
  # Fields of the form for a new service account: attribute => how it looks.
  # In the name of a binary attribute like userCertificate;binary put _
  # instead of ;.
  form_fields:
    ANY:
      # text: one line, also if it is not set; textarea: more lines; file:
      # an upload. Umi knows itself which fields are a list to choose from.
      type: STRING :one=text|textarea|file
      # Text shown when the mouse is over the field.
      title: STRING
      # Example shown in the empty field. In homeDirectory and login the uid
      # is added to it.
      ph: STRING
    associatedDomain:
      ph: 'STRING :default='
    description:
      type: 'STRING textarea'
      ph: 'STRING :default='
    homeDirectory:
      title: 'STRING Absolute path to home directory'
      ph: STRING /home/
    login:
      ph: 'STRING :default='
    loginShell:
      title: 'STRING Absolute path to login shell'
      ph: STRING /bin/sh
    radiusGroupName:
      ph: 'STRING :default='
    radiusProfileDn:
      ph: 'STRING :default='
    sshKeyFile:
      type: 'STRING file'
      ph: 'STRING Publick key file'
    sshKeyText:
      type: 'STRING textarea'
      ph: 'STRING ssh-rsa AAAAB3Nza ... sdfKg my key @ my host'
    status:
      ph: 'STRING :default='
    umiOvpnAddDevMake:
      ph: 'STRING :default='
    umiOvpnAddDevModel:
      ph: 'STRING :default='
    umiOvpnAddDevOS:
      ph: 'STRING :default='
    umiOvpnAddDevOSVer:
      ph: 'STRING :default='
    umiOvpnAddDevType:
      ph: 'STRING :default='
    umiOvpnAddStatus:
      ph: 'STRING :default='
    umiOvpnCfgConfig:
      ph: 'STRING :default='
    umiOvpnCfgIfconfigPush:
      ph: 'STRING :default='
    umiOvpnCfgIroute:
      ph: 'STRING :default='
    umiOvpnCfgPush:
      ph: 'STRING :default='
    userCertificate:
      type: 'STRING file'
      ph: 'STRING :default='
    userCertificate_binary:
      type: 'STRING file'
      ph: 'STRING :default='
    userPassword:
      ph: 'STRING :default='
