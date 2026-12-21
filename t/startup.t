# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# startup in a fresh process: a failed management bind is reported as
# such. In-process tests can not show this: an app built earlier in
# the same process has already loaded the controllers.

use Mojo::Base -strict, -signatures;

use Test::More;

sub start (@setup) {
  my $code = join ' ', 'open STDERR, ">&STDOUT"; use lib "t/lib"; use Test::Umi;',
    'eval { Test::Umi->new(ldap => sub { my $S = shift;', @setup, '}) };',
    'print $@ || "started\n";';
  open my $fh, '-|', $^X, '-Ilib', '-e', $code or die "fork: $!";
  local $/;
  my $out = <$fh> // '';
  close $fh;
  return $out;
}

like start(), qr/^started$/m, 'directory up: starts';

my $out = start('$S->{down} = 1;');
like $out, qr/\[fatal\] LDAP: connect or bind/, 'logged at fatal';
like $out, qr/Umi: refusing to start:\n  LDAP: connect or bind as \S+ failed \(ldap\.conn\.management\)/,
  'LDAP down: refuses to start with the LDAP error';
unlike $out, qr/Can't locate object method "new" via package "Umi::Controller"/,
  '... not with a Umi::Controller crash';

done_testing;
