# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# docker registry namespace: the form is saved, the menu item of a search
# result opens it (B111, B113)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $N = 'ou=Namespace,ou=DockerRegistry,dc=example,dc=org';

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });

sub login ($user) {
  $t->reset_session;
  $t->post_ok('/login' => form => { username => $user, password => 'secret' })->status_is(302);
  return $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
}
sub writes () { [ map { "$_->[0] $_->[1]" } grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } ] }

my $tok = login('boss');
$S->{dir}->{"cn=web,$N"} = { objectClass => 'ostiariusNamespace', cn => 'web', description => 'old',
			     ostiariusNamespace => 'web', ostiariusRepository => 'a' };

subtest 'a new one' => sub {
  my $form = $t->get_ok('/docker/registry/namespace/new')->status_is(200)->tx->res->dom->at('form[action*="registry/namespace"]');
  $S->{calls} = [];
  $t->post_ok( $form->{action} => form => { csrf_token => $tok, ns_cn => 'app', repository => 'a', 'gr_cn[0]' => 'app-ro',
					    'permissions[0]' => 'pull', 'memberUid[0]' => 'jdoe' } )->status_is(200);
  is writes()->[0], "add cn=app,$N", 'saved to the address of the form';
};

subtest 'an existing one, from the menu' => sub {
  my $act = $t->app->{cfg}->{ui}->{menu}->{modify_docker_registry_namespace}->{act};
  $S->{calls} = [];
  $t->post_ok( $act => form => { csrf_token => $tok, dn_to_modify_docker_registry_namespace => "cn=web,$N" } )->status_is(200);
  is_deeply writes(), [], 'opened, nothing written';
  my $form = $t->tx->res->dom->at('form[action*="registry/namespace"]');
  is $form->at('[name=ns_cn]')->{value}, 'web', 'its form';

  $t->post_ok( $form->{action} => form => { csrf_token => $tok, dn_to_modify_docker_registry_namespace => "cn=web,$N",
					    ns_cn => 'web', ns_description => 'new', repository => 'a' } )->status_is(200);
  is_deeply writes(), [ "modify cn=web,$N" ], 'saved';
};

subtest 'roles' => sub {
  my $tok = login('hr1');
  $S->{calls} = [];
  $t->post_ok('/docker/registry/namespace' => form => { csrf_token => $tok, dn_to_modify_docker_registry_namespace => "cn=web,$N" })->status_is(404);
  is_deeply writes(), [], 'not for hr';
};

done_testing;
