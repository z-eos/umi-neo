# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# the entry a form is about does not exist (B13): a message, no error
# 500, nothing written; who created an entry in search results (B32)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $N = "uid=gone,$P";

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import');
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

sub writes () { [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } ] }
sub submit ($path, %f) {
  $S->{calls} = [];
  return $t->post_ok($path => form => { %f, csrf_token => $tok });
}

my %person = ( givenName => 'Big', sn => 'Boss', title => 'CEO', l => 'Kyiv', umiUserDateOfEmployment => '2020-01-01',
	       umiUserGender => 1, umiUserCountryOfResidence => 'UA', mail => 'boss@example.org' );
my @forms = (
  [ '/tool/modify',     dn_to_modify  => $N ],
  [ '/tool/modify',     dn_to_modify  => $N, title => 'x', l => 'y' ],
  [ '/profile/modify',  uid_to_modify => 'gone' ],
  [ '/profile/modify',  uid_to_modify => 'gone', %person ],
  [ '/profile/newsvc',  dn_to_new_svc => $N ],
  [ '/profile/newsvc',  dn_to_new_svc => $N, authorizedService => 'mail', associatedDomain => 'example.org' ],
  [ '/netgroup/new',    dn_to_modify_netgr => "cn=gone,ou=access,ou=Netgroups,dc=example,dc=org" ],
  [ '/docker/registry/namespace/new', dn_to_modify_docker_registry_namespace => $N ],
  [ '/tool/pwdgen',     pwd_vrf => 'x', pwd_chg_dn => $N ],
  [ '/block',           block_dn => $N ],
  [ '/delete',          delete_dn => "uid=x,authorizedService=dot1x-eap-tls\@example.org,$N" ],
);

subtest 'no such entry' => sub {
  foreach ( @forms ) {
    my ($path, %f) = @$_;
    submit($path, %f)->status_is(200)->content_like(qr/No entry <mark>/, "$path: message");
    is_deeply writes(), [], '... nothing written';
  }
  submit('/fire', fire_dn => $N, description => 'x')->status_is(302);
  is_deeply writes(), [], '/fire: nothing written';
  $t->get_ok($t->tx->res->headers->location)->content_like(qr/\Q$N\E/, '... message on the next page');
};

subtest 'onboarding, own root account missing' => sub {
  local $S->{dir} = { %{ $S->{dir} } };
  delete $S->{dir}->{"uid=jdoe,$P"};
  submit('/onboarding')->status_is(200)->content_like(qr/No entry <mark>/);
  is_deeply writes(), [], '... nothing written';
};

subtest 'the entry can not be read: LDAP error' => sub {
  local $S->{fail} = qr/^\Q$N\E$/;
  submit('/profile/newsvc', dn_to_new_svc => $N, authorizedService => 'mail', associatedDomain => 'example.org')
    ->status_is(200)->content_like(qr/error name/, "the LDAP error is shown")->content_unlike(qr/No entry/);
  is_deeply writes(), [], '... nothing written';
};

subtest 'block' => sub {
  submit('/block', block_dn => "uid=boss,$P")->status_is(302);
  is_deeply [ map { $_->[1] } @{ writes() } ], [ "uid=boss,$P", "uid=boss\@example.org,authorizedService=mail\@example.org,uid=boss,$P" ],
    'root account and service account blocked';
  $t->get_ok($t->tx->res->headers->location)->status_is(200)->content_unlike(qr/Not all accounts/);

  # the search was cut: entries and an error; the role is read whole
  no warnings 'redefine';
  local *Test::Umi::FakeLDAP::Search::code = sub { ( caller(1) )[3] =~ /get_role/ ? 0 : 4 };
  submit('/block', block_dn => "uid=boss,$P")->status_is(302);
  is scalar @{ writes() }, 2, 'search cut: what was found is blocked';
  my $next = $t->tx->res->headers->location;
  local *Test::Umi::FakeLDAP::Search::code = sub { 0 };
  $t->get_ok($next)->content_like(qr/Not all accounts of .* are blocked/, '... and the page says so');
};

subtest 'no photo field in the request' => sub {
  submit('/profile/modify', uid_to_modify => 'boss', %person)->status_is(200);
  my $w = writes();
  is scalar @$w, 1, 'profile saved';
  my %c = @{ $w->[0]->[2]->{changes} };
  ok ! ( grep { /jpegPhoto/ } map { ref ? @$_ : () } values %c ), '... photo not touched';
  submit('/profile/new', %person, givenName => 'New', sn => 'Man', umiUserDateOfBirth => '1990-01-01', umiUserCitizenship => 'UA')
    ->status_is(200);
};

subtest 'search result without its root account' => sub {
  my $svc = "uid=x\@example.org,authorizedService=mail\@example.org,$N";
  local $S->{dir}->{$svc} = { objectClass => [ 'authorizedServiceObject', 'posixAccount' ], uid => 'x@example.org',
			      cn => 'x', authorizedService => 'mail@example.org', uidNumber => 1, gidNumber => 1 };
  $t->get_ok("/search/common?search_filter=(uid=x\@example.org)&ldap_subtree=$P")->status_is(200)
    ->content_like(qr/x\@example\.org/);
};

subtest 'search result: who created the entry (B32)' => sub {
  my $boss = "uid=boss,$P";
  foreach ( [ "uid=co,$P", 'co' ], [ 'cn=admin,dc=example,dc=org', 'cn=admi' ], [ undef, 'na' ] ) {
    my ($by, $shown) = @$_;
    local $S->{dir}->{$boss} = { %{ $S->{dir}->{$boss} }, createTimestamp => '20260101000000Z', creatorsName => $by };
    delete $S->{dir}->{$boss}->{creatorsName} unless defined $by;
    $t->get_ok("/search/common?search_filter=(uid=boss)&ldap_subtree=$P")->status_is(200)
      ->element_exists(qq{li[title="created GMT: 20260101 by $shown"]}, $shown);
  }
};

subtest 'contextCSN can not be read' => sub {
  foreach my $csn ( undef, 'garbage' ) {
    local $S->{dir}->{'dc=example,dc=org'}->{contextCSN} = $csn;
    delete $S->{dir}->{'dc=example,dc=org'}->{contextCSN} unless defined $csn;
    $t->get_ok('/profile/boss')->status_is(200)->content_like(qr/boss/);
  }
};

subtest '/public/machines without a valid login' => sub {
  foreach my $auth ( '', 'uid=gone:wrong@' ) {
    $S->{calls} = [];
    my $url = $t->ua->server->url->path('/public/machines');
    $url->userinfo('uid=gone:wrong') if $auth;
    $t->post_ok($url => json => { hostname => 'h' })->status_is(401)->content_is('Authentication required');
    is_deeply writes(), [], '... nothing written';
  }
};

done_testing;
