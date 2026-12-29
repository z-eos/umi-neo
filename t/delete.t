# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# a big delete, or that of a root account, asks for the DN first (S32)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $D = 'dc=example,dc=org';
my $P = "ou=People,$D";
my $X = "ou=many,$D";

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
my $tok = $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# $X and $n entries below it
sub many ($n) {
  delete $S->{dir}->{$_} foreach grep { /\Q$X\E$/ } keys %{ $S->{dir} };
  $S->{dir}->{$X} = { objectClass => 'top', ou => 'many' };
  $S->{dir}->{"cn=m$_,$X"} = { objectClass => 'top', cn => "m$_" } foreach 1 .. $n;
}
# number of entries deleted
sub deleted ($dn, @f) {
  $S->{calls} = [];
  $t->post_ok('/delete' => form => { csrf_token => $tok, delete_dn => $dn, @f });
  return scalar @{ fake_ldap->calls('delete') };
}
sub asked ($name) { $t->status_is(200)->element_exists('#delete-confirm', $name) }
sub text () { $t->tx->res->dom->at('#delete-confirm')->previous->all_text =~ s/\s+/ /gr }
my @all = ( delete_recursive => 'on' );

subtest 'number of entries' => sub {
  many(9);
  is deleted($X, @all), 10, 'as many as confirm_above: deleted at once';
  $t->status_is(302);

  many(10);
  is deleted($X, @all), 0, 'one more: nothing deleted';
  asked('... the DN is asked for');
  like text(), qr/deletes 11 entries, root accounts among them: 0\./, '... with the number';
  unlike text(), qr/own account/, '... the own account is not among them';

  is deleted($X, @all, confirm_dn => $D), 0, 'another DN: nothing deleted';
  asked('... asked again')->content_like(qr/This is another DN/);
  is deleted($X, confirm_dn => $X), 1, 'not recursive: one entry, not asked';
};

subtest 'the form of the page' => sub {
  many(10);
  deleted($X, @all, search_back => 'advanced?base_dn=x');
  my $form = $t->tx->res->dom->at('#delete-confirm');
  $t->element_exists('#delete-confirm a[href="/search/advanced?base_dn=x"]', 'back to the search');
  my %f = map { $_->{name} => $_->{value} // '' } $form->find('[name]')->each;
  is_deeply [ sort keys %f ], [qw( confirm_dn csrf_token delete_dn delete_recursive search_back )], 'fields';
  $S->{calls} = [];
  $t->post_ok('/delete' => form => { %f, confirm_dn => " $X " })->status_is(302)->header_is( Location => '/search/advanced?base_dn=x' );
  is scalar @{ fake_ldap->calls('delete') }, 11, 'the DN typed: deleted';
};

subtest 'root accounts' => sub {
  is deleted("uid=plain,$P"), 0, 'a single one: nothing deleted';
  asked('... asked');
  like text(), qr/deletes 1 entry, root accounts among them: 1\./, '... text';
  is deleted("uid=plain,$P", confirm_dn => "uid=plain,$P"), 1, '... deleted with the DN';

  is deleted($P, @all), 0, 'ou=People';
  like text(), qr/Your own account is one of them/, '... the own account is named';
  is deleted("authorizedService=ssh-acc\@example.org,uid=jdoe,$P", @all) > 0, 1, 'services of an account: not asked';
};

subtest 'ldap.action.delete.confirm_above' => sub {
  my $cf = $t->app->{cfg}->{ldap};
  local $cf->{action} = { delete => { confirm_above => 2 } };
  many(2);
  is deleted($X, @all), 0, '2: 3 entries are asked about';
  local $cf->{action} = { delete => { confirm_above => 0 } };
  is deleted("cn=m1,$X"), 0, '0: always';
  local $cf->{action};
  is deleted($X, @all), 3, 'not set: 10';
};

subtest 'the entries can not be counted' => sub {
  many(2);
  local $S->{fail} = qr/^\Q$X\E$/;
  local $S->{fail_code} = 4;
  is deleted($X, @all), 0, 'nothing deleted';
  $t->status_is(200)->content_like(qr/LDAP_SIZELIMIT_EXCEEDED/, '... the error is shown');
};

done_testing;
