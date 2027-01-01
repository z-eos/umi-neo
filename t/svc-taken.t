# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# a new service account: LDAP decides if the login is free (slapd,
# slapo-unique), the page says who has it, no empty branch stays (B125)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $W = 'authorizedService=web@example.org';

my $t = Test::Umi->new;
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
$t->get_ok('/tool/pwdgen')->status_is(200);
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# boss has the login x@example.org in web@example.org
sub reset_dir () {
  my $d = $S->{dir} = directory($S);
  $d->{"$W,uid=boss,$P"} = { objectClass => 'account', authorizedService => 'web@example.org', uid => 'web@example.org_boss' };
  $d->{"uid=x\@example.org,$W,uid=boss,$P"} = { objectClass => 'account', authorizedService => 'web@example.org', uid => 'x@example.org' };
  @$S{qw( unique add_fail no_such calls )} = (1, undef, qr/^authorizedService=/, []);
}
sub new_svc ($user, %f) {
  $S->{calls} = [];
  $t->post_ok('/profile/newsvc' => form => { dn_to_new_svc => "uid=$user,$P", authorizedService => 'web', associatedDomain => 'example.org',
					     login => 'x@example.org', csrf_token => $tok, %f })->status_is(200);
}
sub calls ($what) { [ map { $_->[1] } @{ fake_ldap->calls($what) } ] }
sub text ($id) { my $e = $t->tx->res->dom->at("#debug-$id"); $e ? $e->all_text =~ s/\s+/ /gr : undef }

subtest 'this user has it' => sub {
  reset_dir();
  new_svc('boss');
  like text('error'), qr/NOT ADDED uid=x\@example\.org,\Q$W\E,uid=boss,\Q$P\E ?This user already has this account in web\@example\.org/, 'the reason';
  is_deeply calls('add'), [ "uid=x\@example.org,$W,uid=boss,$P" ], 'asked LDAP';
  ok ! ( grep { $_->[0] eq 'search' && $_->[1] =~ /^uid=x/ } @{ $S->{calls} } ), 'no search for the DN';
  is_deeply calls('delete'), [], 'the branch was there and stays';
};

subtest 'another user has it' => sub {
  reset_dir();
  new_svc('plain');
  like text('error'), qr/The login x\@example\.org already exists in web\@example\.org\. It belongs to boss\./, 'the reason and the user';
  $t->element_exists('#debug-error a[href="/profile/boss"]');
  is_deeply calls('delete'), [ "$W,uid=plain,$P" ], 'the new branch is deleted';
  ok ! exists $S->{dir}->{"$W,uid=plain,$P"}, '... and gone';
  is text('ok'), undef, '... and not reported as added';

  reset_dir();
  $S->{dir}->{"$W,uid=plain,$P"} = { objectClass => 'account', authorizedService => 'web@example.org', uid => 'web@example.org_plain' };
  new_svc('plain');
  like text('error'), qr/It belongs to boss/;
  is_deeply calls('delete'), [], 'a branch that was there stays';

  # an entry the user may not read is not found
  reset_dir();
  my $dir_search = \&Test::Umi::FakeLDAP::Conn::_dir_search;
  no warnings 'redefine';
  local *Test::Umi::FakeLDAP::Conn::_dir_search = sub ($dir, %o) {
    return $dir_search->({ %$dir{ grep { ! /uid=x/ } keys %$dir } }, %o);
  };
  new_svc('plain');
  like text('error'), qr/already exists in web\@example\.org\. You are not allowed to see whose it is/, 'not readable';
};

subtest 'a rule for all domains of the service' => sub {
  reset_dir();
  my $d = $S->{dir};
  $d->{"uid=x\@example.org,$W,uid=boss,$P"}->{authorizedService} = 'web@other.org';
  $d->{"uid=x\@example.org,$W,uid=op,$P"} = { objectClass => 'account', authorizedService => 'mail@example.org', uid => 'x@example.org' };
  no warnings 'redefine';
  my $add = \&Test::Umi::FakeLDAP::Conn::add;
  local *Test::Umi::FakeLDAP::Conn::add = sub ($self, $dn, %o) {
    return $add->($self, $dn, %o) if $dn !~ /^uid=/;
    Test::Umi::FakeLDAP::Msg->new(19, '', 'non-unique attributes found with (&(&(authorizedService=web@*)(!(uid=web@*_*)))(|(uid=x@example.org)))');
  };
  new_svc('plain');
  like text('error'), qr/It belongs to boss \(web\@other\.org\)\. *$/, 'the domain is named, another service is not';
};

subtest 'other errors' => sub {
  reset_dir();
  $S->{add_fail} = qr/^uid=/;
  new_svc('plain', login => 'free@example.org');
  like text('error'), qr/LDAP_INSUFFICIENT_ACCESS/, 'shown as they are';
  unlike text('error'), qr/already exists|belongs/;
  is_deeply calls('delete'), [ "$W,uid=plain,$P" ], 'no empty branch';

  my $c = $t->app->build_controller;
  my %a = ( authorizedService => 'web@example.org', uid => 'x' );
  is $c->_svc_taken(undef, { code => 19, text => $_ }, 'uid=x', \%a), undef, "not about the login: $_"
    foreach 'Password fails quality checking policy', 'non-unique attributes found with (&(&(authorizedService=web@*)(!(uid=web@*_*)))(|(uidNumber=1)))';
};

subtest 'free login' => sub {
  reset_dir();
  new_svc('plain', login => 'free@example.org');
  is text('error'), undef, 'no error';
  is_deeply calls('add'), [ "$W,uid=plain,$P", "uid=free\@example.org,$W,uid=plain,$P" ], 'branch and account';
  is_deeply calls('delete'), [], 'nothing deleted';
};

done_testing;
