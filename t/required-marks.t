# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# the "required" mark is on the fields a form is refused without, and only
# on them (B118); a refused form is not written (B119)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $P = 'ou=People,dc=example,dc=org';

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
my $error;
$t->app->hook(after_dispatch => sub ($c) { $error = $c->validation->{error} });
$t->post_ok('/login' => form => { username => 'boss', password => 'secret' })->status_is(302);
my $token = $t->get_ok('/group/new')->tx->res->dom->at('[name=csrf_token]')->val;

# names of the fields with the mark: those beside a marked label; the mark
# of another service is left out
sub marked ($svc = '') {
  my %f;
  $t->tx->res->dom->find('form i.fa-bookmark')->each(sub ($i, $n) {
    my $s = $i->ancestors('[data-required]')->first;
    return if $s && $s->{'data-required'} !~ /^(?:\Q$svc\E)?$/;
    my $row = $i->ancestors('.row, .input-group')->first;
    $f{$_}++ for $row->find('input, select, textarea')->map(attr => 'name')->each;
  });
  return \%f;
}

# names of the fields refused when the form is sent with %f only
sub refused ($path, %f) {
  $t->post_ok($path => form => { %f, csrf_token => $token })->status_is(200);
  return $error;
}

my %none = ( cn => '', description => 'x' );
for ( [ '/group/new',                 {%none} ],
      [ '/netgroup/new',              { %none, 'hosts[0]' => '', 'memberUid[0]' => '' } ],
      [ '/project/new',               {%none} ],
      [ '/sudo/new',                  {%none} ],
      [ '/sargon/new',                {%none} ],
      [ '/docker/registry/group/new', {%none} ],
      [ '/docker/registry/namespace/new', { ns_cn => '', 'gr_cn[0]' => '', 'gr_description[0]' => 'x' } ] ) {
  my ($path, $form) = @$_;
  subtest $path => sub {
    $t->get_ok($path)->status_is(200);
    my @marked = grep { !/^csrf_token$|Meta$/ } sort keys %{ marked() };
    is_deeply \@marked, [ sort keys %{ refused($path, %$form) } ], 'marked: the fields refused when empty';
  };
}

subtest 'sudo: user or group' => sub {
  $t->get_ok('/sudo/new')->element_count_is('i[title*="one of them is enough"]', 2);
};

subtest 'new service' => sub {
  my $svc = $t->app->cfg->{ldap}->{authorizedService};
  for my $s ( sort grep { !$svc->{$_}->{disabled} && $svc->{$_}->{data_fields} } keys %$svc ) {
    my $e = refused('/profile/newsvc', dn_to_new_svc => "uid=jdoe,$P", authorizedService => $s);
    delete $e->{radiusProfileDn};	# refused only together with radiusGroupName
    my %has    = map { $_ => 1 } @{ $svc->{$s}->{data_fields} };
    my @marked = grep { $has{$_} } sort keys %{ marked($s) };
    is_deeply \@marked, [ sort keys %$e ], "$s: @marked";
  }
};

my %text = ( title => 'Title is required', l => 'City is required', mail => 'Email is required',
	     umiUserGender => 'Gender is required', umiUserCountryOfResidence => 'Country is required',
	     umiUserDateOfEmployment => 'Employment date is required, yyyy-MM-dd' );
my %user = ( givenName => 'Ann', sn => 'Lee', title => 'CTO', l => 'Kyiv', mail => 'ann@example.org', umiUserGender => 2,
	     umiUserCountryOfResidence => 'UA', umiUserDateOfEmployment => '2026-12-01' );

for ( [ '/profile/new', 'add' ], [ '/profile/modify', 'modify', uid_to_modify => 'boss' ] ) {
  my ($path, $op, @uid) = @$_;
  subtest $path => sub {
    for my $f ( sort keys %text ) {
      $Test::Umi::FakeLDAP::S{calls} = [];
      is_deeply refused($path, %user, @uid, $f => ''), { $f => [ $text{$f} ] }, "without $f: $text{$f}";
      $t->element_exists("#$f", '... the message has its field');
      is @{ fake_ldap->calls($op) }, 0, '... and nothing is written';
    }
    is_deeply refused($path, %user, @uid) // {}, {}, 'all fields: accepted';
    is @{ fake_ldap->calls($op) }, 1, '... and written';
  };
}

subtest 'netgroup' => sub {
  my %ok = ( cn => 'n1', 'memberUid[0]' => 'jdoe', 'hosts[0]' => 'host1.example.org' );
  my $selected = sub ($name) { $t->tx->res->dom->find(qq{[name="$name"] [selected]})->map(attr => 'value')->to_array };
  for my $f ( sort keys %ok ) {
    $Test::Umi::FakeLDAP::S{calls} = [];
    my %f = %ok;
    delete $f{$f};
    is_deeply [ keys %{ refused('/netgroup/new', %f) } ], [$f], "without $f: refused";
    is @{ fake_ldap->calls('add') }, 0, '... and nothing is written';
    is_deeply $selected->($_), [ $f{$_} // () ], "... $_ as sent" for 'memberUid[0]', 'hosts[0]';
  }
  # the second group was deleted in the form
  refused('/netgroup/new', %ok, cn => '', 'memberUid[2]' => 'boss', 'hosts[2]' => 'host3.example.org');
  is_deeply $selected->('hosts[1]'), ['host3.example.org'], 'refused with two groups: both are shown';
  is_deeply refused('/netgroup/new', %ok) // {}, {}, 'all fields: accepted';
  my $add = fake_ldap->calls('add');
  is @$add, 1, '... and written';
};

done_testing;
