# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# Umi::Config and script/umi-config: definition and check of umi.yml

use Mojo::Base -strict, -signatures;

use Mojo::File qw( curfile tempdir );
use Test::More;

use lib 'lib';
use Umi::Config;

my $home = curfile->dirname->dirname;
my $dir  = tempdir;
my $good = $home->child('t/conf/umi.yml')->slurp;

sub conf ($yaml) { return Umi::Config->load( $dir->child('umi.yml')->spew($yaml) ) }
sub notes ($c, $kind) { return [ map { s/^\Q$dir\E.umi\.yml//r } $c->$kind ] }
# the good file with one thing changed
sub with ($re, $to) {
  my $yaml = $good =~ s/$re/$to/r;
  isnt $yaml, $good, "changed: $re";
  return conf($yaml);
}
sub run (@args) {
  open my $fh, '-|', $^X, $home->child('script/umi-config'), @args or die "fork: $!";
  local $/;
  my $out = <$fh>;
  close $fh;
  return ( $out, $? >> 8 );
}

subtest 'the config of the tests' => sub {
  my $c = conf($good);
  is_deeply [ $c->errors, $c->warnings ], [], 'nothing to say';
  is $c->hash->{ldap}->{base}->{acc_root}, 'ou=People,dc=example,dc=org', 'a value';
  is_deeply $c->hash->{ldap}->{objectClass}->{netgroup}, ['nisNetgroup'], 'a list';
  is $c->hash->{ldap}->{authorizedService}->{'ssh-acc'}->{attr}->{homeDirectory}, '/usr/local/home/%uid%', 'below :free';
  is_deeply [ sort keys %{ CPAN::Meta::YAML->read_string($good)->[0]->{ldap}->{authorizedService} } ],
    [ sort keys %{ $c->hash->{ldap}->{authorizedService} } ], 'no service is added';
  $c->hash->{debug}->{level} = 7;
  is conf($good)->hash->{debug}->{level}, 0, 'hash is a copy';
};

subtest 'defaults' => sub {
  my $h = conf( $good =~ s/^tool:.*?(?=^  onboarding:)/ui:\n/msr =~ s/^  menu:.*?(?=^  # project)//msr )->hash;
  is_deeply $h->{ui}->{menu}->{block},
    { act => 'modal', class => '', col => 'text-danger', ico => 'fa-user-slash', role => [qw( admin coadmin )] }, 'a menu item';
  is $h->{ui}->{page}->{search}->{pagination_size}, 120, 'a number';
  is $h->{tool}->{pwdgen}->{xk}->{case_transforms}->{UPPER}, 'UPPER CASE', 'a text with spaces';
  ok ! exists $h->{ldap}->{conn}->{start_tls}, 'start_tls is not added: it would change the connection';
  my $c = with( qr/(    vCard:\n.*?affinity:)\n\s+- root/s, '    vCard:' . "\n      affinity: []" );
  is_deeply $c->hash->{ui}->{menu}->{vCard}->{affinity}, [], 'an empty list stays empty';
};

subtest 'an empty section has no defaults' => sub {
  my $c = with( qr/^    vCard:\n(?:      .*\n)+/m, "    vCard: {}\n" );
  is_deeply [ $c->errors, $c->warnings ], [], 'no error';
  is_deeply $c->hash->{ui}->{menu}->{vCard}, {}, 'it is empty';
  is_deeply [ grep { $_->[0] =~ /vCard/ } $c->missing ], [], '... and missing does not list its keys';
  like join( ' ', with( qr/^  conn:\n(?:    .*\n|\n)+/m, "  conn: {}\n" )->errors ), qr/ldap\.conn\.host: is mandatory/, 'mandatory keys are still needed';
};

subtest 'missing' => sub {
  my %m = map { ( $_->[0] => $_->[1] ) } with( qr/^      confirm_above: .*\n/m, '' )->missing;
  is $m{'ldap.action.delete.confirm_above'}, 20, 'a key and its default';
  ok ! exists $m{'debug.level'}, 'not a key that is there';
  my ($out, $rc) = run( diff => '-m', $home->child('t/conf/umi.yml') );
  is $rc, 0, 'exit status';
  like $out, qr/^debug\.log_secrets: '0'$/m, 'umi-config diff -m';
  unlike $out, qr/yours/, '... and nothing else';
};

subtest 'errors' => sub {
  foreach ( [ qr/^    acc_root: .*\n/m, '',       qr/: ldap\.base\.acc_root: is mandatory and not set$/, 'mandatory' ],
	    [ qr/expiration: 86400/, 'expiration: 1 day', qr/^:\d+: session\.expiration: must be a number$/, 'number' ],
	    [ qr/secure: 0 /, 'secure: nope ',    qr/^:\d+: session\.secure: must be yes or no/,           'bool' ],
	    [ qr/(    block:\n.*?role:)\n\s+- admin\n\s+- coadmin/s, "    block:\n      role: [admin, coadmin]",
	      qr/^:\d+: ui\.menu\.block\.role: must be a list/,                                           'short list' ],
	    [ qr/host: ldap\.test/, "host:\n      - a", qr/ldap\.conn\.host: must be a single value/,     'list for a value' ],
	    [ qr/^debug:\n.*\n.*\n/m, "debug: 1\n", qr/^:\d+: debug: must have keys below/,               'value for a section' ],
	    [ qr/(    vCard:\n.*?affinity:)\n\s+- root/s, "    vCard:\n      affinity:\n        - root\n        - coadmin",
	      qr/^:\d+: ui\.menu\.vCard\.affinity: must be a list of: root, branch/,                       'role in affinity' ],
	    [ qr/host: ldap\.test/, 'host: CHANGE-ME', qr/ldap\.conn\.host: is still CHANGE-ME$/,         'template value' ],
	  ) {
    my ($re, $to, $want, $what) = @$_;
    my $e = notes( with($re, $to), 'errors' );
    like $e->[0], $want, $what;
    is @$e - ( $what eq 'list for a value' ), 1, '... and nothing else';
  }
  is_deeply notes( Umi::Config->load("$dir/none"), 'errors' )->[0] =~ /can not be read/, 1, 'no file';
  is conf('')->errors, 1, 'an empty file';
};

subtest 'yes and no' => sub {
  foreach ( [ no => 0 ], [ false => 0 ], [ yes => 1 ], [ on => 1 ] ) {
    my $c = with( qr/secure: 0 /, "secure: $_->[0] " );
    is $c->hash->{session}->{secure}, $_->[1], "$_->[0] is $_->[1]";
  }
};

subtest 'warnings' => sub {
  my $c = with( qr/^  level: 0/m, "  level: 0\n  log_secret: 1" );
  is_deeply $c->errors + 0, 0, 'no error';
  like notes($c, 'warnings')->[0], qr/^:\d+: debug\.log_secret: is unknown, .*did you mean log_secrets\?$/, 'unknown key';
  is $c->hash->{debug}->{log_secret}, 1, '... is kept';
  $c = with( qr/^  level: 0/m, "  level: 0\n  level: 1" );
  like notes($c, 'warnings')->[0], qr/debug\.level: is there twice/, 'twice';
  is conf( $good . "\nhypnotoad:\n  listen:\n    - http://*:8080\n" )->warnings, 0, 'hypnotoad is read by Mojolicious';
  $c = with( qr/^debug:/m, "0: x\ndebug:" );
  is $c->warnings, 1, 'a key 0';
};

subtest 'no secret in the texts' => sub {
  foreach ( 'bindpw: S3cret: x', 'bindpw: &S3cret', "bindpw: x\n     S3cret: 1", 'bindpw: "S3cret', "bindpw:\n        - S3cret" ) {
    my $c = with( qr/bindpw: .*/, $_ );
    my @e = $c->errors;
    ok scalar @e, "an error: $_";
    unlike "@e @{[ $c->warnings ]}", qr/S3cret: 1|S3cret: x|&S3cret|"S3cret|is S3cret/, '... without the value';
    like $e[0], qr/umi\.yml:\d+: /, '... with the line' ;
  }
};

subtest 'umi-config' => sub {
  my $file = $dir->child('umi.yml')->spew( $good =~ s/^      act: modal\n(.*?)(?=^    clone:)/      act: modal\n      class: disabled\n/msr );
  my ($out, $rc) = run( check => $file );
  is $rc, 0, 'check: no errors';
  like $out, qr/: 0 errors, 0 warnings$/, '... count';
  ($out, $rc) = run( diff => $file );
  like $out, qr/ui\.menu\.block\.class\n  yours:   'disabled'\n  default: ''\n/, 'diff: a changed value';
  unlike $out, qr/test-bind-pw|test-secret/, '... no secrets';

  my ($new) = run('new');
  my ($again) = run('new');
  isnt $new, $again, 'new: the secret is random';
  $file->spew($new);
  ($out, $rc) = run( check => $file );
  is $rc, 1, '... has to be filled in';
  unlike $out, qr/not set|must be|warning:/, '... has all mandatory keys';
  $file->spew( $new =~ s/(gidnumber|onboarding): CHANGE-ME/$1: 1/gr =~ s/CHANGE-ME/x/gr );
  is ( ( run( check => $file ) )[1], 0, '... and then it is right' );
  { open my $err, '>&', \*STDERR; open STDERR, '>', '/dev/null';
    is ( ( run('what') )[1], 2, 'wrong usage' );
    open STDERR, '>&', $err; }
};

subtest 'umi-config default' => sub {
  my ($out, $rc) = run('default');
  is $rc, 0, 'exit status';
  unlike $out, qr/^\s*start_tls:/m, 'start_tls is commented out: it would change the connection';
  $out =~ s/(gidnumber|onboarding): CHANGE-ME/$1: 1/g;
  my $c = conf( $out =~ s/CHANGE-ME/x/gr );
  is_deeply [ $c->errors, $c->warnings ], [], 'nothing to say, once it is filled in';
  is_deeply [ grep { ! Umi::Config::same( @$_[1, 2] ) } $c->changed ], [], 'all values are the defaults';
  my $min = conf( ( run('new') )[0] =~ s/(gidnumber|onboarding): CHANGE-ME/$1: 1/gr =~ s/CHANGE-ME/x/gr )->hash;
  my $all = $c->hash;
  delete $_->{secrets} foreach $min, $all;
  is_deeply $all, $min, 'the same as new with the defaults';
};

subtest 'umi-config help' => sub {
  my ($out, $rc) = run( help => 'ldap.action.delete.confirm_above' );
  is $out, "ldap.action.delete.confirm_above\n    number; default: 20\n    a delete of more entries than this asks for the DN\n", 'a key';
  is $rc, 0, '... exit status';
  is ( ( run( help => 'confirm_above' ) )[0], $out, 'its name only' );
  like ( ( run( help => 'ldap.authorizedService.mail.rdn' ) )[0], qr/^ldap\.authorizedService\.ANY\.rdn\n    string\n/, 'below ANY' );
  ($out) = run( help => 'ui.menu.block' );
  like $out, qr/^ui\.menu\.block\.role\n    list: one of .*; default: admin, coadmin$/m, 'a section';
  like $out, qr/^ui\.menu\.ANY\.re\n/m, '... with the other keys it can have';
  unlike $out, qr/^ui\.menu\.(?:ANY\.role|clone)/m, '... and no more';
  is ( ( run( help => 'ldap.nope' ) )[1], 1, 'no such key' );
  ($out) = run('help');
  like $out, qr/^secrets\n.*^ui\.form_fields/ms, 'all keys';
};

# each key that lib/ and templates/ name is defined. Keys in variables
# match any; $cf and the like are followed to what they were set to
subtest 'keys in the code' => sub {
  my $lex = Umi::Config->load( $dir->child('umi.yml')->spew($good) )->lexicon;
  my %seen;
  my $look = sub ($where, @path) {
    my $at = { section => $lex };
    foreach my $i ( 0 .. $#path ) {
      return if ! ref $at || $at->{free} || ! $at->{section};
      return if $path[$i] =~ /^\$/;	# a name known at run time only
      $at = $at->{section}->{ $path[$i] } // $at->{section}->{'*'}
	// return $seen{ join '.', @path[0 .. $i] } //= $where;
    }
  };
  my $keys = qr/(?:\s*->\s*\{\s*(?:'[^']+'|"[^"]+"|\$?[\w-]+)\s*\})+/;
  my $n = 0;
  foreach my $f ( map { $home->child($_)->list_tree->each } qw( lib templates ) ) {
    next if $f !~ /\.(?:pm|ep)\z/ || $f =~ /Config\.pm\z/;
    my ($line, %var) = (0);
    foreach ( split /\n/, $f->slurp ) {
      $line++;
      next if /^\s*%?#/;
      my $path = sub ($s) { map { s/^['"]|['"]$//gr } $s =~ /\{\s*(.+?)\s*\}/g };
      while ( /(?:\{cfg\}|->cfg|->config|\$self->cfg|\bcfg)($keys)/g ) { $n++; $look->( "$f:$line", $path->($1) ) }
      if ( /my \$(\w+)\s*=\s*\S*(?:\{cfg\}|->cfg|->config)($keys)?\s*(?:\/\/.*)?;/ ) { $var{$1} = [ $path->( $2 // '' ) ] }
      elsif ( /my \$(\w+)\s*=/ ) { delete $var{$1} }
      while ( /\$(\w+)($keys)/g ) { $n++, $look->( "$f:$line", @{$var{$1}}, $path->($2) ) if $var{$1} }
    }
  }
  delete @seen{qw( VERSION config_override )};	# set by Umi, by Test::Mojo
  is_deeply \%seen, {}, "$n places read keys that are defined";
  cmp_ok $n, '>', 200, '... the search still works';
};

done_testing;
