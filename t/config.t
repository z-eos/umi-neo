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
  is $c->hash->{ldap}->{object}->{acc_root}->{base}, 'ou=People,dc=example,dc=org', 'a value';
  is_deeply $c->hash->{ldap}->{object}->{netgroup}->{objectClass}, ['nisNetgroup'], 'a list';
  is $c->hash->{ldap}->{authorizedService}->{'ssh-acc'}->{attr}->{homeDirectory}, '/usr/local/home/%uid%', 'below :free';
  is_deeply [ sort keys %{ CPAN::Meta::YAML->read_string($good)->[0]->{ldap}->{authorizedService} } ],
    [ sort keys %{ $c->hash->{ldap}->{authorizedService} } ], 'no service is added';
  $c->hash->{debug}->{level} = 7;
  is conf($good)->hash->{debug}->{level}, 0, 'hash is a copy';
};

subtest 'defaults' => sub {
  my $h = conf( $good =~ s/^tool:.*//msr )->hash;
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

subtest 'start_tls without a value is there: the connection is encrypted' => sub {
  foreach ( '', "\n      verify:", ' {}', "\n      verify: none" ) {
    my $c = with( qr/^    host: ldap\.test/m, "    host: ldap.test\n    start_tls:$_" );
    is_deeply $c->hash->{ldap}->{conn}->{start_tls}, /none/ ? { verify => 'none' } : {}, "start_tls:$_";
  }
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

# the good file with some keys where they were in 0.23.21
my %OLD = ( base        => "    dc: 'dc=old'\n    acc_root: 'ou=People,dc=old'\n    people: 'ou=people,dc=old'\n    acc_svc_common: 'ou=other,dc=old'\n    group: 'ou=group,dc=old'\n    mta: 'ou=mta,dc=old'\n"
	                 . join( '', map { "    $_: 'ou=$_,dc=old'\n" } qw( machines netgroup pgp project system_priv system_role ) ),
	    objectClass => "    group:\n      - posixGroup\n      - top\n    gitacl:\n      - top\n",
	    defaults    => "    group:\n      blocked:\n        gidnumber: 7\n      occasional:\n        gidnumber: 8\n      onboardee:\n        gidnumber: 9\n"
	                 . "    rdn: cn\n    typesonly: 0\n    sizelimit: 5\n    ldif:\n      wrap: 40\n    gidNumberShift: 600\n"
	                 . "    attr:\n      gidNumber:\n        onboarding: 9\n      homeDirectory:\n        val: /usr/home/\n" );
sub old_conf (%o) {
  %o = ( %OLD, %o );
  my $yaml = $good =~ s/^  dc: .*\n//mr =~ s/^    search:\n(?:      .*\n)+//mr =~ s/^  ldif:\n(?:    .*\n)+//mr =~ s/^  object:\n.*?(?=^  err:)/join '', map { "  $_:\n$o{$_}" } sort keys %o/msre
    =~ s/^onboarding:\n.*?(?=^tool:)//msr =~ s/^      healthcheck:\n        dn: (.*)\n        attr: (.*)\n        value: (.*)/      healthcheck_dn: $1\n      healthcheck_attr: $2\n      healthcheck_value: $3/mr
    =~ s/login_delim: '\@'/login_delim: '\@'\n      delim_mandatory: 1/gr =~ s/^    gitlab:\n(?=      )/    gitlab:\n      login_delim: '_'\n/mr
    =~ s/^(    homeDirectory:\n(?:      .*\n)*?      ph:) .*/$1 ''/mr
    =~ s/^ui:\n/ui:\n  onboarding:\n    services:\n      git:\n        svc: gitlab\n        fqdn:\n          - git.old\n  project:\n    team:\n      roles:\n        qa:\n          title: QA\n/mr;
  return conf($yaml);
}

subtest 'names of the old hierarchy' => sub {
  my $c = old_conf();
  is_deeply notes($c, 'errors'), [], 'no errors';
  my ($l, $h) = map { ( $_->{ldap}, $_ ) } $c->hash;
  my $o = $l->{object};
  is_deeply [ $l->{dc}, $o->{acc_root}->{base}, $o->{group}->{base}, $o->{mta}->{base}, $o->{group}->{objectClass}, $o->{group}->{gidNumberShift},
	      $o->{acc_root}->{group}->{blocked}, $o->{acc_svc_common}->{rdn}, $l->{action}->{search}->{sizelimit}, $h->{tool}->{ldif}->{wrap},
	      $l->{conn}->{management}->{healthcheck}->{attr}, $h->{onboarding}->{services}->{git}->{svc}, $o->{project}->{role}->{qa}->{title} ],
    [ 'dc=old', 'ou=People,dc=old', 'ou=group,dc=old', 'ou=mta,dc=old', [qw( posixGroup top )], 600,
      { gidnumber => 7, cn => 'disabled', col => 'danger', ico => 'fa-user-xmark' }, 'cn', 5, 40, 'o', 'gitlab', 'QA' ], 'the values are at the new places';
  ok ! ( grep { exists $l->{$_} } qw( base objectClass defaults ) ) && ! exists $h->{ui}->{project}, '... and not at the old ones';
  is $h->{ui}->{form_fields}->{homeDirectory}->{ph}, '/usr/home/', 'val fills an empty placeholder';
  is $h->{ui}->{form_fields}->{loginShell}->{ph}, '/bin/sh', '... the other one is as it was';
  is $l->{authorizedService}->{mail}->{login_delim}, '@', 'delim_mandatory is login_delim @';
  ok ! exists $l->{authorizedService}->{gitlab}->{login_delim}, 'login_delim alone had no effect, and has none';

  my $re = notes($c, 'renamed');
  ok( ( grep { /^:\d+: ldap\.base\.group: is now ldap\.object\.group\.base$/ } @$re ), 'told, with the line' );
  ok( ( grep { /ldap\.base\.people: is gone, .* is the same/ } @$re ), 'a DN that differs in case only is the same' );
  my @w = @{ notes($c, 'warnings') };
  is_deeply [ sort map { /^:\d+: (\S+): (is \w+)/ ? "$1 $2" : $_ } @w ],
    [ 'ldap.base.acc_svc_common is ignored', 'ldap.defaults.typesonly is unknown', 'ldap.objectClass.gitacl is unknown' ], 'warnings';

  $c = old_conf( defaults => $OLD{defaults} =~ s/onboarding: 9/onboarding: 5/r );
  like join( ' ', $c->warnings ), qr/gidNumber\.onboarding: is ignored, ldap\.object\.acc_root\.group\.onboardee\.gidnumber is used and is different/, 'two different gidNumbers';
  $c = old_conf( defaults => $OLD{defaults} =~ s/gidNumberShift: 600/gidNumberShift: S3cret/r );
  like $c->errors ? ( $c->errors )[0] : '', qr/:\d+: ldap\.object\.group\.gidNumberShift: must be a number$/, 'an error, with the line';
  $c = with( qr/^  err:/m, "  base:\n    group: 'ou=x'\n  err:" );
  is $c->hash->{ldap}->{object}->{group}->{base}, 'ou=group,dc=example,dc=org', 'both names: the new one counts';
  like join( ' ', $c->warnings ), qr/ldap\.base\.group: is ignored/, '... with a warning';
};

subtest 'umi-config convert' => sub {
  old_conf( objectClass => $OLD{objectClass} . "    netgroup: []\n" );
  my $file = $dir->child('umi.yml');
  $file->spew( $file->slurp =~ s/^  err:\n/  err:\n    49: "it's\\n<b class=\\"x\\">: # \x{457}<\/b> "\n/mr, 'UTF-8' );
  my $want = Umi::Config->load($file)->hash;
  delete $want->{ldap}->{object}->{gitacl};
  is $want->{ldap}->{err}->{49}, qq{it's\n<b class="x">: # \x{457}</b> }, 'a value that needs quotes';
  my ($out, $rc) = run( convert => $file );
  is $rc, 0, 'exit status';
  like $out, qr/left out: .*typesonly.*umi\.yml\.new is written/s, 'says what is left out';
  my $new = $dir->child('umi.yml.new');
  is $new->stat->mode & 0777, 0600, 'only the owner can read it';
  my $c = Umi::Config->load($new);
  is_deeply [ $c->errors, $c->warnings, $c->renamed ], [], 'nothing to say about it';
  is_deeply $c->hash, $want, 'the same configuration';
  is_deeply [ grep { Umi::Config::same( @$_[1, 2] ) } $c->changed ], [], 'no value is equal to its default';
  like $new->slurp, qr/^    acc_root:\n      # LDAP base for root accounts, uid=XXX\n/m, 'it has the descriptions';
  open my $err, '>&', \*STDERR; open STDERR, '>', '/dev/null';
  is ( ( run( convert => $file ) )[1], 1, 'it is not written twice' );
  $file->spew("ldap: 1\n"); $new->remove;
  is ( ( run( convert => $file ) )[1], 1, 'errors in the file' );
  open STDERR, '>&', $err;
  ok ! -e $new, '... nothing written';
};

subtest 'errors' => sub {
  foreach ( [ qr/^    acc_root:\n      base: .*\n/m, "    acc_root:\n", qr/: ldap\.object\.acc_root\.base: is mandatory and not set$/, 'mandatory' ],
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

subtest 'type of a form field' => sub {
  my $type = sub ($f, $t) {
    my $c = with( qr/^    \Q$f\E:\n(?:      type: .*\n)?/m, "    $f:\n      type: $t\n" );
    return [ $c->hash->{ui}->{form_fields}->{$f}->{type}, @{ notes($c, 'errors') }, map { s/^:\d+: //r } @{ notes($c, 'warnings') } ];
  };
  is_deeply $type->( login       => $_ ), [undef], "$_ has no effect: it is dropped, nothing is said" foreach qw( text select );
  is_deeply $type->( login       => 'textarea' ), ['textarea'], 'textarea';
  is_deeply $type->( description => $_ ), ['text'], "$_ where the default is textarea: one line, as before" foreach qw( text select );
  is_deeply $type->( login       => 'number' ), [ undef, 'ui.form_fields.login.type: has no effect, use text, textarea or file' ], 'another one: a warning, no error';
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
  like $out, qr/: 0 errors, 0 warnings, 0 old names$/, '... count';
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
  my $file = $dir->child('umi.yml')->spew($good);
  my $help = sub ($key) { run( help => $key, $file ) };
  my ($out, $rc) = $help->('ldap.action.delete.confirm_above');
  is $out, "ldap.action.delete.confirm_above\n    type: number; default: 20\n    in umi.yml: 10\n"
    . "    description: A delete of more entries than this asks to type the DN.\n", 'a key';
  is $rc, 0, '... exit status';
  is ( ( $help->('confirm_above') )[0], $out, 'its name only' );
  is ( ( $help->('ldap.action.search.sizelimit') )[0],
       "ldap.action.search.sizelimit\n    type: number; default: 0\n    see: search, sizelimit in Net::LDAP(3)\n", 'a key of a module' );
  like ( ( $help->('ldap.authorizedService.mail.login_delim') )[0],
	 qr/^ldap\.authorizedService\.ANY\.login_delim\n    type: string\n    in umi\.yml: ldap\.authorizedService\.mail\.login_delim: '\@'\n    desc/, 'below ANY' );
  ($out) = $help->('ui.menu.block');
  like $out, qr/^ui\.menu\.block\.role\n    type: list: one of .*; default: admin, coadmin\n    description: Roles that see/m, 'a section, described in ANY';
  like $out, qr/^ui\.menu\.ANY\.re\n/m, '... with the other keys it can have';
  unlike $out, qr/^ui\.menu\.(?:ANY\.role|clone)/m, '... and no more';
  ($out) = $help->('login_delim');
  like $out, qr/^ldap\.authorizedService\.ANY\.login_delim$/m, 'below ANY, by its name';
  like $out, qr/: ldap\.authorizedService\.$_\.login_delim: /, "... with the value of $_" foreach qw( mail xmpp );
  is ( ( $help->('ldap.nope') )[1], 1, 'no such key' );
  ($out) = $help->('');
  like $out, qr/^secrets\n.*^ui\.form_fields/ms, 'all keys';
  like $out, qr/^ldap\.conn\.management\.bindpw\n.*\n    in umi\.yml: \(set\)\n/m, '... a password is not shown';
  unlike $out, qr/test-bind-pw|test-secret/, '... no other secret either';
  $file->spew( $good =~ s/^    host: ldap\.test/    host: CHANGE-ME/mr );
  { open my $err, '>&', \*STDERR; open STDERR, '>', '/dev/null';
    is ( ( $help->('confirm_above') )[1], 0, 'a file with errors' );
    open STDERR, '>&', $err; }
};

subtest 'each key has a description' => sub {
  my @help = split /^(?=\S)/m, Umi::Config->help;
  cmp_ok scalar @help, '>', 300, 'the keys';
  is_deeply [ map { /^(\S+)/ } grep { ! /^    (?:description|see): \S/m } @help ], [], 'none without';

  # the manuals that are Perl modules and are installed: what is named is there
  my (%pod, @wrong);
  foreach ( map { s/\n\s+/ /gr =~ /^    see: (.*)/mg } @help ) {
    my ($what, $page) = /^(?:(.*) in )?([\w:.-]+)\(\d\)\z/ or push( @wrong, $_ ), next;
    next if $page !~ /::|^GD\z/;
    $pod{$page} //= join '', map { path($_)->slurp } grep { -r } map { my $f = $_; map { "$f/" . $page =~ s{::}{/}gr . $_ } qw( .pm .pod ) } @INC;
    push @wrong, $_ if length $pod{$page} && grep { $pod{$page} !~ /^=(?:head\d|item) .*\Q$_\E/m } split /, /, $what // '';
  }
  is_deeply \@wrong, [], 'the manuals have what "see" names';
};

subtest 'descriptions in a new file' => sub {
  my ($out) = run('default');
  like $out, qr/^ +# A delete of more entries than this asks to type the DN\n +confirm_above: 20$/m, 'a description';
  like $out, qr/^ +# see: search, sizelimit in Net::LDAP\(3\)\n +sizelimit: 0$/m, 'a manual, where there is no other';
  like $out, qr/^ +# LDAP base for system role objects\n +base:/m, 'the first sentence only';
  is_deeply [ grep { length > 80 && /^\s*#/ && ! /: list:/ } split /\n/, $out ], [], 'no long lines';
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

subtest 'options named in the comments of the HTML' => sub {
  my ( $n, @unknown ) = (0);
  foreach my $f ( $home->child('templates')->list_tree->each ) {
    next if $f !~ /\.ep\z/;
    my $text = $f->slurp;
    while ( $text =~ /umi-config help ([\w.-]+)|\boption => '([\w.-]+)'/g ) {
      my $key = $1 // $2;
      $n++;
      push @unknown, $f->basename . ": $key" if $key !~ /\./ || ! length Umi::Config->help($key);
    }
  }
  is_deeply \@unknown, [], "$n comments name options that exist";
  cmp_ok $n, '>', 30, '... the search still works';
};

done_testing;
