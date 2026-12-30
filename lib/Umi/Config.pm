package Umi::Config;

# -*- mode: cperl; eval: (follow-mode 1); -*-

use Mojo::Base -strict, -signatures;

use parent 'Config::Parser';

use CPAN::Meta::YAML;
use Encode qw( encode );
use Storable qw( dclone );
use Text::Locus;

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

The file as a new one: with the present names, the comments of the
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

A starting F<umi.yml>: the mandatory keys with their comments. Their
values are C<CHANGE-ME>, C<secrets> gets a random one. With I<$all>
every key is there: those with a default have it, those without are
commented out.

=head2 help

  $text = Umi::Config->help([$key]);

Type, options, default and comment of I<$key> and all keys below it, of
all keys without it. The path of a key can have any name where the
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
  return @list;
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
    $out .= ( defined $off && $e->{indent} > $off ? $pad : ' ' x $e->{indent} ) . '# ' . s{^\s*# ?}{}r . "\n" foreach @{$e->{note}};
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
      $out .= join '', map { $pad . s/^\s+//r . "\n" } $said{$e}++ ? () : @{$e->{note}};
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

sub help ($class, $key = '') {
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
    join( '.', @{$e->{path}} ) . "\n    " . _about($e) . "\n"
      . join '', map { '    ' . s/^\s*# ?//r . "\n" } @{$e->{note}};
  } grep { ! $_->{x}->{section} || @{$_->{note}} } @found;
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
  # caches of Mojolicious::Plugin::CHI, with the options of CHI. Umi uses
  # fs: driver is Memory (then add global: 1) or File (add root_dir)
  CHI:
    ANY: 'STRING :free'
    fs:
      ANY: 'STRING :free'
      driver: STRING :mandatory
  StaticCache:
    even_in_dev: BOOL 0

# read by hypnotoad(1), not by Umi: options of Mojo::Server::Hypnotoad
hypnotoad: 'STRING :free'

# sign (and encrypt) the session cookie; the first one is used for new
# cookies, the others are still accepted
secrets: STRING :array :mandatory
session:
  # seconds
  expiration: NUMBER 86400
  # send the cookie over HTTPS only
  secure: BOOL 1
debug:
  log_level: STRING :one=trace|debug|info|warn|error|fatal debug
  # above 0: debug output on STDERR
  level: NUMBER 0
  # show passwords in the debug output
  log_secrets: BOOL 0
# let the variables UMI_CFG_... change values, see Umi(3), ENVIRONMENT
remap_env: BOOL 1

ldap:
  conn:
    host: STRING :mandatory
    # options of Net::LDAP->new; async and raw are set by Umi
    options:
      # seconds, for the connect. Net::LDAP has 120
      timeout: NUMBER
      # 1 and 2: packets sent and received, 4 and 8: the same decoded, on
      # STDERR, with passwords; add up what you need
      debug: NUMBER
      # keep-alive packets of TCP
      keepalive: BOOL
    # STARTTLS is used, and required, if start_tls is there; without it
    # the connection is NOT encrypted, unless host is ldaps://
    # see start_tls in Net::LDAP(3)
    start_tls:
      verify: STRING
      cafile: STRING
      checkcrl: STRING
      sslversion: STRING
    # read-only account for the check at startup and for /healthcheck
    management:
      binddn: STRING :mandatory
      bindpw: STRING :mandatory
      # /healthcheck: this attribute of this entry has this value
      healthcheck:
        dn: STRING :mandatory
        attr: STRING :mandatory
        value: STRING :mandatory
  # suffix of the directory
  dc: STRING :mandatory
  accesslog: STRING cn=accesslog
  # one section for each kind of request
  action:
    # defaults of a search
    search:
      attrs: STRING :array * createTimestamp creatorsName entryCSN entryDN entryExpireTimestamp entryTtl entryUUID modifiersName modifyTimestamp
      deref: STRING never
      filter: STRING (objectClass=*)
      scope: STRING sub
      sizelimit: NUMBER 0
      timelimit: NUMBER 0
    delete:
      # a delete of more entries than this asks for the DN
      confirm_above: NUMBER 20
  # one section for each kind of entry. base: the DN they are under; each
  # one, except acc_*, is a button of the search menu. objectClass: of a
  # new entry
  object:
    ANY:
      base: STRING
    # root accounts
    acc_root:
      base: STRING :mandatory
      objectClass: STRING :array grayAccount inetLocalMailRecipient inetOrgPerson organizationalPerson person posixAccount umiUser
      # lowest uidNumber: a new entry gets the largest existing number + 1,
      # but not less than this. Services have their own uidNumberShift
      uidNumberShift: NUMBER 10000
      # groups that show the state of a root account by its gidNumber
      group:
        ANY:
          gidnumber: NUMBER
          cn: STRING
          col: STRING
          ico: STRING
        blocked:
          gidnumber: NUMBER :mandatory
          cn: STRING disabled
          col: STRING danger
          ico: STRING fa-user-xmark
        occasional:
          gidnumber: NUMBER :mandatory
          cn: STRING guest
          col: STRING warning
          ico: STRING fa-user-clock
        # new root accounts are in it
        onboardee:
          gidnumber: NUMBER :mandatory
          cn: STRING nxconboarding
          col: STRING info
          ico: STRING fa-person-circle-question
      # bytes, pixels, percent
      jpegPhoto:
        max_size: NUMBER 51200
        max_side: NUMBER 300
        quality: NUMBER 87
    # the entry above the accounts of one service
    acc_svc_branch:
      objectClass: STRING :array account authorizedServiceObject domainRelatedObject
    acc_svc_common:
      # RDN of service accounts, if the service has no rdn
      rdn: STRING uid
    group:
      base: STRING :mandatory
      objectClass: STRING :array posixGroup
      # lowest gidNumber, as uidNumberShift
      gidNumberShift: NUMBER 10000
    netgroup:
      base: STRING :mandatory
      objectClass: STRING :array nisNetgroup
    machines:
      base: STRING :mandatory
      objectClass: STRING :array domainRelatedObject grayMachine uidObject
    project:
      base: STRING :mandatory
      objectClass: STRING :array domainRelatedObject organizationalRole
      # teams of a project
      role:
        ANY:
          ico: STRING
          title: STRING
    project_groups:
      objectClass: STRING :array posixGroup
    pgp:
      base: STRING :mandatory
    system_role:
      base: STRING :mandatory
    system_priv:
      base: STRING :mandatory
    # base is needed only if the feature is used
    docker_registry_group:
      base: STRING
      objectClass: STRING :array ostiariusGroup
    docker_registry_namespace:
      base: STRING
      objectClass: STRING :array ostiariusNamespace
    sargon:
      base: STRING
      objectClass: STRING :array sargonACL
    sudo:
      base: STRING
      objectClass: STRING :array sudoRole
    org:
      base: STRING
    ovpn:
      base: STRING
    rad_groups:
      base: STRING
    rad_profiles:
      base: STRING
  # HTML shown instead of an LDAP error, by its code
  err: 'STRING :free'
  # services of a root account; t/conf/umi.yml has examples
  authorizedService:
    ANY:
      descr: STRING :mandatory
      # not offered for new accounts
      disabled: BOOL 0
      # does it have a password
      auth: BOOL 1
      # Font Awesome classes
      icon: STRING
      # fields of the form for a new account. In the name of a binary
      # attribute like userCertificate;binary put _ instead of ;
      data_fields: STRING :array
      # the login has to contain this, as @ in user@foo.bar: without it,
      # it and the domain are added
      login_delim: STRING
      # RDN of the account, ldap.object.acc_svc_common.rdn if not set
      rdn: STRING
      # lowest uidNumber, required if an objectClass needs a uidNumber
      uidNumberShift: NUMBER
      # accounts the next uidNumber is counted from
      last_num_filter: STRING
      # attributes of a new account, %name% is replaced
      attr:
        ANY: 'STRING :free'
        objectClass: STRING :array

# accounts made by onboarding
onboarding:
  services:
    ANY:
      # a key of ldap.authorizedService
      svc: STRING :mandatory
      fqdn: STRING :array :mandatory
      icon: STRING

tool:
  dns:
    resolver:
      debug: BOOL 0
      force_v4: BOOL 1
      # ask default_nameservers, not those of the system
      ns_custom: BOOL 1
      persistent_tcp: BOOL 1
      persistent_udp: BOOL 1
      recurse: BOOL 1
      retry: NUMBER 1
      # seconds
      tcp_timeout: NUMBER 1
      udp_timeout: NUMBER 1
    default_nameservers: STRING :array
    zones:
      ANY:
        nameservers: STRING :array
        description: STRING
    chart:
      type: STRING pie
      top_number: NUMBER 15
  pwdgen:
    # number of passwords selected at first
    pnum: NUMBER 1
    # Crypt::HSXKPasswd
    xk:
      cfg:
        DEBUG: BOOL 0
        LOG_ERRORS: BOOL 1
        # ALL, BLIND, NONE
        ENTROPY_WARNINGS: STRING NONE
        # bits, for the colours of the form
        password_entropy_blind_min: NUMBER 150
        password_entropy_blind_max: NUMBER 250
        password_entropy_seen: NUMBER 52
      # presets offered, with an example
      preset:
        ANY: STRING
        APPLEID: 'STRING -25,favor,MANY,BEAR,53-'
        NTLM: 'STRING 0=mAYAN=sCART@'
        SECURITYQ: 'STRING Wales outside full month minutes gentle?'
        WEB16: 'STRING tube+NICE+iron+02'
        WEB32: 'STRING +93-took-CASE-money-AHEAD-31+'
        WIFI: 'STRING 2736_ITSELF_PARTIAL_QUICKLY_SCOTLAND_wild_people_7441!!!!!!!!!!'
        XKCD: 'STRING quiet-children-OCTOBER-today-HOPE'
      preset_default: STRING XKCD
      case_transforms:
        ALTERNATE: 'STRING alternating WORD case'
        CAPITALISE: 'STRING Capitalise First Letter'
        INVERT: 'STRING cAPITALISE eVERY lETTER eXCEPT tHe fIRST'
        LOWER: 'STRING lower case'
        NONE: 'STRING as is, no case transformation'
        RANDOM: 'STRING EVERY word randomly CAPITALISED or NOT'
        UPPER: 'STRING UPPER CASE'
      word_length_min: NUMBER 4
      word_length_max: NUMBER 13
      num_words:
        # of the new root account password in onboarding
        val: NUMBER 5
        min: NUMBER 2
        max: NUMBER 15
      # digits, characters of padding
      d_padd:
        max: NUMBER 5
      s_padd:
        max: NUMBER 5
      symbol_alphabet: 'STRING :array ! @ $ % ^ & * - _ + = : | ~ ? / . ;'
  # comments of new keys. Umi finds its own keys by them, those made
  # before a change are not recognized
  ssh:
    # of the keys made by onboarding, and the first one of the form
    key_type: STRING :one=Ed25519|RSA|ECDSA256|ECDSA384|ECDSA521 Ed25519
    comment: STRING by umi for
  gpg:
    # the same
    key_type: STRING :one=eddsa|RSA eddsa
    expire: STRING 2y
    comment: STRING by umi
  # LDIF export: options of Net::LDAP::LDIF
  ldif:
    ANY: STRING
    onerror: STRING warn
    sort: BOOL 1
    version: NUMBER 1
    wrap: NUMBER 30

ui:
  # Bootstrap and the like from a CDN, not from Umi
  cdn: BOOL 1
  # Font Awesome classes
  icon:
    stub: STRING fa-solid fa-shapes
    attr:
      userPassword: STRING fa-solid fa-fingerprint
    # a part of the address => icon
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
      css: STRING py-4
    # look of the messages: Bootstrap colour and Font Awesome icon
    debug:
      status:
        ok: STRING success
        warn: STRING warning
        error: STRING danger
        debug: STRING info
      ico:
        ok: STRING circle-check
        warn: STRING triangle-exclamation
        error: STRING circle-exclamation
        debug: STRING circle-info
    search:
      # entries on one page of a search result
      pagination_size: NUMBER 120
      # attributes with long values: wrapped anywhere, or at spaces
      attr:
        break: STRING :array description mu-sieveOnReceive pgpKey umiUserBackup
        wrap: STRING :array grayPublicKey reqMod sshPublicKey
    # attribute => value => text shown instead of it
    subst: 'STRING :free'
  # items of the sidebar
  sidebar:
    new:
      dhcp: BOOL 1
      docker-registry: BOOL 1
      group: BOOL 1
      netgroup: BOOL 1
      project: BOOL 1
      sargon: BOOL 1
      sudo: BOOL 1
    audit:
      projects: BOOL 1
      server-driven-rows: BOOL 1
      user-driven-rows: BOOL 1
      users-by-server: BOOL 1
    tools:
      onboarding: BOOL 1
  # actions for the selected entry
  #   act       address of the form, or modal
  #   affinity  kinds of entries; empty: all but history
  #   class     more CSS classes, disabled: shown, but does nothing
  #   col, ico  colour and icon, Font Awesome
  #   re        regular expression the DN has to match
  #   role      who sees it; empty: all
  menu:
    ANY:
      act: STRING
      affinity: STRING :array :one=root|branch|leaf|other|history
      class: STRING
      col: STRING
      ico: STRING
      re: STRING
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
  # fields of the form for a new service; ph: placeholder
  form_fields:
    ANY:
      type: STRING
      title: STRING
      ph: STRING
    associatedDomain:
      type: 'STRING select'
      ph: 'STRING :default='
    description:
      type: 'STRING textarea'
      ph: 'STRING :default='
    homeDirectory:
      type: 'STRING text'
      title: 'STRING Absolute path to home directory'
      ph: STRING /home/
    login:
      type: 'STRING text'
      ph: 'STRING :default='
    loginShell:
      type: 'STRING text'
      title: 'STRING Absolute path to login shell'
      ph: STRING /bin/sh
    radiusGroupName:
      type: 'STRING select'
      ph: 'STRING :default='
    radiusProfileDn:
      type: 'STRING select'
      ph: 'STRING :default='
    sshKeyFile:
      type: 'STRING file'
      ph: 'STRING Publick key file'
    sshKeyText:
      type: 'STRING textarea'
      ph: 'STRING ssh-rsa AAAAB3Nza ... sdfKg my key @ my host'
    status:
      type: 'STRING select'
      ph: 'STRING :default='
    umiOvpnAddDevMake:
      type: 'STRING text'
      ph: 'STRING :default='
    umiOvpnAddDevModel:
      type: 'STRING text'
      ph: 'STRING :default='
    umiOvpnAddDevOS:
      type: 'STRING select'
      ph: 'STRING :default='
    umiOvpnAddDevOSVer:
      type: 'STRING text'
      ph: 'STRING :default='
    umiOvpnAddDevType:
      type: 'STRING select'
      ph: 'STRING :default='
    umiOvpnAddStatus:
      type: 'STRING select'
      ph: 'STRING :default='
    umiOvpnCfgConfig:
      type: 'STRING text'
      ph: 'STRING :default='
    umiOvpnCfgIfconfigPush:
      type: 'STRING text'
      ph: 'STRING :default='
    umiOvpnCfgIroute:
      type: 'STRING text'
      ph: 'STRING :default='
    umiOvpnCfgPush:
      type: 'STRING text'
      ph: 'STRING :default='
    userCertificate:
      type: 'STRING file'
      ph: 'STRING :default='
    userCertificate_binary:
      type: 'STRING file'
      ph: 'STRING :default='
    userPassword:
      type: 'STRING text'
      ph: 'STRING :default='
