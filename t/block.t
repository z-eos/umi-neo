# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# a blocked password is refused by slapd: {!} before the stored value (S21)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $R = "uid=boss,$P";
my $M = "uid=boss\@example.org,authorizedService=mail\@example.org,$R";

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import');
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# the userPassword written: DN => value
sub submit ($path, %f) {
  $S->{calls} = [];
  $t->post_ok($path => form => { %f, csrf_token => $tok })->status_is(302);
  my %w;
  foreach my $m ( @{ fake_ldap->calls('modify') } ) {
    my %c = @{ $m->[2]->{changes} };
    my %r = @{ $c{replace} // [] };
    $w{$m->[1]} = $r{userPassword};
  }
  return \%w;
}

subtest 'h_pwd_block' => sub {
  my $b = sub ($v) { $t->app->h_pwd_block($v) };
  is $b->('{SSHA}x'),     '{!}{SSHA}x', 'hash';
  is $b->('!{SSHA}x'),    '{!}{SSHA}x', 'blocked in the old way';
  is $b->('!!{SSHA}x'),   '{!}{SSHA}x', '... twice';
  is $b->('!'),           '{!}',        '... without a password';
  is $b->('{!}{SSHA}x'),  '{!}{SSHA}x', 'already blocked';
};

subtest 'block' => sub {
  $S->{dir}->{$_}->{userPassword} = '{SSHA}x' foreach $R, $M;
  is_deeply submit('/block', block_dn => $R), { $R => '{!}{SSHA}x', $M => '{!}{SSHA}x' }, 'root and service account';

  $S->{dir}->{$_}->{userPassword} = '!{SSHA}x' foreach $R, $M;
  is_deeply submit('/block', block_dn => $R), { $R => '{!}{SSHA}x', $M => '{!}{SSHA}x' }, 'blocked in the old way: corrected';

  $S->{dir}->{$_}->{userPassword} = '{!}{SSHA}x' foreach $R, $M;
  is_deeply submit('/block', block_dn => $R), { $R => '{!}{SSHA}x' }, 'already blocked: the same';

  delete $S->{dir}->{$R}->{userPassword};
  is_deeply submit('/block', block_dn => $R), { $R => undef }, 'no password: none is set';
};

subtest 'fire' => sub {
  $S->{dir}->{$R}->{userPassword} = '{SSHA}x';
  is submit('/fire', fire_dn => $R, description => 'x')->{$R}, '{!}{SSHA}x', 'root account';
};

subtest 'search result' => sub {
  foreach ( [ '{SSHA}x', 0 ], [ '!{SSHA}x', 1 ], [ '{!}{SSHA}x', 1 ] ) {
    my ($pwd, $n) = @$_;
    $S->{dir}->{$M}->{userPassword} = $pwd;
    $t->get_ok('/search/common' => form => { search_base_case => $M, search_filter => 'uid=*' })->status_is(200)
      ->element_count_is('i[title="password is blocked"]', $n, $pwd);
  }
};

done_testing;
