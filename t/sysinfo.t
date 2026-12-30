# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# System Info: config secrets and the session password masked on the
# page, live config untouched

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

# secrets that Umi itself does not read any more: an old umi.yml may still
# have them
my $t   = Test::Umi->new(config => sub ($cfg) {
  $cfg->{jwt} = { secret => 'test-jwt-secret' };
  $cfg->{tool}->{pwdgen}->{sha} = { alg => 1, salt => 'test-salt' };
});
my $cfg = $t->app->cfg;

subtest 'h_cfg_redacted' => sub {
  my $r = $t->app->build_controller->h_cfg_redacted;
  is $r->{ldap}->{conn}->{management}->{bindpw}, '***', 'bindpw';
  is_deeply $r->{secrets}, '***', 'secrets';
  is $r->{jwt}->{secret}, '***', 'jwt secret';
  is $r->{tool}->{pwdgen}->{sha}->{salt}, '***', 'password salt';
  is ref $r->{ui}, ref $cfg->{ui}, 'other branches kept';
  is $r->{ldap}->{base}->{dc}, $cfg->{ldap}->{base}->{dc}, 'other values kept';

  my $d = $t->app->build_controller->h_cfg_redacted({
    a => { password => { act => '/tool/pwdgen' }, api_key => 'k', userPassword => '%uid%' },
    l => [ { token => 't' } ] });
  is_deeply $d, { a => { password => { act => '/tool/pwdgen' }, api_key => '***', userPassword => '%uid%' },
		  l => [ { token => '***' } ] }, 'a hash under a secret name is searched, not masked';

  is $cfg->{ldap}->{conn}->{management}->{bindpw}, 'test-bind-pw', 'live config: bindpw untouched';
  is $cfg->{tool}->{pwdgen}->{sha}->{salt}, 'test-salt', 'live config: salt untouched';
};

subtest 'page' => sub {
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  $t->get_ok('/tool/sysinfo')->status_is(200)
    ->content_unlike(qr/test-bind-pw|test-salt|test-jwt-secret|test-secret/, 'no config secret on the page')
    ->content_unlike(qr/&quot;pwd&quot; =&gt; &quot;secret&quot;/, 'no session password on the page')
    ->content_like(qr/&quot;pwd&quot; =&gt; &quot;\*\*\*&quot;/, '... it is masked');
  is $cfg->{tool}->{pwdgen}->{sha}->{salt}, 'test-salt', 'salt still in place after rendering';
  is $cfg->{jwt}->{secret}, 'test-jwt-secret', 'jwt secret still in place';
  is_deeply $cfg->{secrets}, [ 'test-secret' ], 'cookie secrets still in place';
};

done_testing;
