# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# the search field: filters as typed (B89), LDAP errors on the page
# (B88), a DN without a filter (B91), the searches of the menu (B90)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $D = 'dc=example,dc=org';
my $P = "ou=People,$D";

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'boss', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import')->status_is(200);
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

sub search ($path, %f) {
  $S->{calls} = [];
  return $t->post_ok($path => form => { csrf_token => $tok, %f })->status_is(200);
}
sub common ($base, $filter, %o) { search('/search/common', search_base_case => $base, search_filter => $filter, %o) }
# DNs shown, text of the message above them, filters sent to LDAP
sub dns     () { $t->tx->res->dom->find('#searchresult .card-body > .row:first-child .user-select-all')->map('text')->to_array }
sub problem () { my $e = $t->tx->res->dom->at('#search-problem'); $e ? $e->all_text : undef }
sub sent    () { [ map { $_->[2] } @{ fake_ldap->calls('search') } ] }

subtest 'filter as typed (B89)' => sub {
  foreach my $base ('search_global', $P) {
    common($base, $_) && is_deeply dns(), [ "uid=boss,$P" ], "$_ in $base"
      for '(uid=boss)', '(&(uid=boss)(cn=*))';
    is problem(), undef, '... no message';

    common($base, 'uid=boss');
    is_deeply dns(), [], "no parentheses in $base: nothing found";
    like problem(), qr/uid=boss is not an LDAP filter, nothing is searched. Did you mean \(uid=boss\)\?/, '... the page says why';
    ok ! ( grep { /uid=boss\)?$/ } @{ sent() } ), '... and LDAP is not asked';
  }
  common('search_global', $_) && like problem(), qr/is not an LDAP filter, nothing is searched\.\s*$/, "$_: refused, no guess"
    for '(uid=boss', 'boss', '(boss)';
  common('search_global', '(uid=boss', no_layout => 1);
  like problem(), qr/is not an LDAP filter/, 'without layout too';
  common('search_global', '<b>x</b>');
  ok ! $t->tx->res->dom->at('#search-problem b'), 'shown as text';
};

subtest '"by" searches take a value' => sub {
  common('search_by_name', 'boss');
  is_deeply dns(), [ "uid=boss,$P" ], 'by name';
  is problem(), undef, '... no message';

  # each of the menu has its search (B90): the name is not left as the base DN
  my @by = $t->tx->res->dom->find('button[value^="search_by_"]')->map('attr', 'value')->uniq->each;
  ok @by > 1, 'searches in the menu: ' . scalar @by;
  foreach my $by (@by) {
    common($by, '00:11:22:33:44:55');
    ok ! ( grep { $_->[1] eq $by } @{ fake_ldap->calls('search') } ), "$by: in a real base";
  }

  common('search_by_mac', '00:11:22:33:44:55');
  my ($f) = grep { /dhcpHWAddress/ } @{ sent() };
  is $f, '(|(dhcpHWAddress=ethernet 00:11:22:33:44:55)(&(uid=001122334455)(authorizedService=dot1x*))(&(cn=001122334455)(authorizedService=dot1x*)))',
    'by mac: DHCP and dot1x only (B105)';
};

subtest 'LDAP errors (B88)' => sub {
  my %says = ( 4  => qr/The list is not complete/, 11 => qr/The list is not complete/,
	       32 => qr/No entry \Q$P\E to search in/, 50 => qr/LDAP_INSUFFICIENT_ACCESS/ );
  foreach my $code (sort { $a <=> $b } keys %says) {
    local @$S{qw( fail fail_code )} = ( qr/^\Q$P\E$/, $code );
    common($P, '(uid=boss)');
    like problem(), $says{$code}, "code $code: search field";
    search('/search/advanced', base_dn => $P, search_filter => '(uid=boss)', search_scope => 'sub');
    like problem(), $says{$code}, "code $code: advanced";
  }
  search('/search/advanced', search_filter => '(uid=boss', search_scope => 'sub');
  like problem(), qr/^\(uid=boss is not an LDAP filter/, 'advanced: a wrong filter';
  common($P, '(uid=nobody)');
  is_deeply dns(), [], 'nothing found';
  is problem(), undef, '... is not an error';
};

subtest 'a DN without a filter (B91)' => sub {
  my $host = "cn=host1.example.org,ou=machines,$D";
  search('/search/common', search_base_case => $host);
  is_deeply dns(), [ $host ], 'the machine';

  $t->get_ok("/profile/jdoe")->status_is(200);
  my $b = $t->tx->res->dom->find('form[action="/search/common"] button[data-filter$=",ou=machines,' . $D . '"]');
  ok $b->size, 'server buttons on the profile page';
  unlike $b->first->{onclick}, qr/submit/, '... submit their own form, no script does it';

  search('/search/common', search_base_case => $_ ) && ok ! $t->tx->res->dom->at('#searchresult'), "$_ alone: home page"
    for 'search_global', 'search_by_name', '';
  common($P, '', ldap_subtree => '');
  ok ! $t->tx->res->dom->at('#searchresult'), 'empty filter: home page, as before';
};

done_testing;
