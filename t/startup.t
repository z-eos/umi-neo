# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# startup in a fresh process: a failed management bind is reported as
# such. In-process tests can not show this: an app built earlier in
# the same process has already loaded the controllers.

use Mojo::Base -strict, -signatures;

use Mojo::File qw( tempdir path );
use Test::More;

# what a new process prints
sub perl ($code) {
  $code = qq{open STDERR, '>&STDOUT'; use lib 't/lib'; use Test::Umi; use Mojo::Home; use Umi; eval { $code }; print \$@ || "started\\n";};
  open my $fh, '-|', $^X, '-Ilib', '-e', $code or die "fork: $!";
  local $/;
  my $out = <$fh> // '';
  close $fh;
  return $out;
}
sub start (@setup) { return perl("Test::Umi->new(ldap => sub { my \$S = shift; @setup })") }

like start(), qr/^started$/m, 'directory up: starts';

my $out = start('$S->{down} = 1;');
like $out, qr/\[fatal\] LDAP: connect or bind/, 'logged at fatal';
like $out, qr/Umi: refusing to start:\n  LDAP: connect or bind as \S+ failed \(ldap\.conn\.management\)/,
  'LDAP down: refuses to start with the LDAP error';
unlike $out, qr/Can't locate object method "new" via package "Umi::Controller"/,
  '... not with a Umi::Controller crash';

subtest 'conf/umi.yml, through its definition' => sub {
  local $ENV{MOJO_LOG_LEVEL} = 'warn';	# Test::Mojo makes it fatal
  my $home = tempdir;
  my $file = $home->child('conf')->make_path->child('umi.yml');
  my $yaml = path('t/conf/umi.yml')->slurp;
  my $run  = sub ($re, $to, $show = '') {
    $file->spew( $yaml =~ s/$re/$to/mr );
    # Test::Umi puts the fake LDAP in place
    return perl("Test::Umi::fake_ldap()->reset; my \$c = Umi->new(home => Mojo::Home->new('$home'))->cfg; print qq{$show\\n}; ");
  };
  like $run->( qr/^      confirm_above: .*\n/m, '', 'above $c->{ldap}->{action}->{delete}->{confirm_above}' ),
    qr/^above 20\n.*started$/ms, 'a key that is not there has its default';
  like $run->( qr/\z/, "\nnope: s3cret\n" ), qr/\[warn\] Umi: \S+conf\/umi\.yml:\d+: nope: is unknown.*started$/s, 'an unknown key: a warning, Umi starts';

  my $out = $run->( qr/^  expiration: .*/m, '  expiration: s3cret' );
  like $out, qr/\[fatal\] Umi: \S+conf\/umi\.yml:\d+: session\.expiration: must be a number/, 'an error is logged, with its line';
  like $out, qr/^Umi: refusing to start, see script\/umi-config check:\n  \S+conf\/umi\.yml:\d+: session\.expiration/m, '... and Umi does not start';
  unlike $out, qr/started|s3cret/, '... without the value';
  $file->remove;
  $out = perl("Umi->new(home => Mojo::Home->new('$home'))");
  like $out, qr/conf\/umi\.yml: can not be read/, 'no file';
};

done_testing;
