# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# ui.form_fields.*.title is on the fields of the form for a new service
# account, tool.dns.zones.*.description in the list of DNS zones (R31)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi;
use Test::Umi::Dir qw( directory );

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
my $cf = $t->app->cfg;
$t->post_ok('/login' => form => { username => 'boss', password => 'secret' })->status_is(302);
my $token = $t->get_ok('/group/new')->tx->res->dom->at('[name=csrf_token]')->val;

my $form = sub {
  $t->post_ok('/profile/newsvc' => form => { dn_to_new_svc => 'uid=jdoe,ou=People,dc=example,dc=org', csrf_token => $token })->status_is(200);
  return $t->tx->res->dom;
};

subtest 'new service account' => sub {
  my $dom   = $form->();
  my %field = map { ( $_ => 1 ) } map { @{ $_->{data_fields} // [] } } grep { ! $_->{disabled} } values %{ $cf->{ldap}->{authorizedService} };
  is $dom->at('#login')->{title}, undef, 'a field without a title';

  $cf->{ui}->{form_fields}->{$_}->{title} = qq{<b>"$_"</b>} foreach keys %field;
  $dom = $form->();
  foreach my $f ( sort keys %field ) {
    is $dom->at($_)->{title}, qq{<b>"$f"</b>}, "$f: $_"
      foreach $f eq 'userPassword' ? ( "#password1", "#password2" ) : qq{[id="$f"]};
  }
  is_deeply $dom->find('#associatedDomain option')->map( attr => 'title' )->uniq->to_array, ['<b>"associatedDomain"</b>'], 'the options that select2 takes it from';
};

subtest 'DNS zones' => sub {
  $cf->{tool}->{dns}->{zones} = { 'b.example.org' => { description => 'B & <b>' }, 'a.example.org' => {} };
  my $o = $t->get_ok('/audit/dns/zones')->status_is(200)->tx->res->dom->find('#zones option');
  is_deeply $o->map( sub { [ $_->text, $_->val ] } )->to_array,
    [ [ all => 'all' ], [ 'a.example.org' => 'a.example.org' ], [ 'b.example.org (B & <b>)' => 'b.example.org' ] ], 'sorted, with the description';
};

done_testing;
