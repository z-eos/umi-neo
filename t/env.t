# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# environment variables UMI_CFG_* set single values of umi.yml, whatever
# the case of the keys; anything else is ignored with a warning (B10)

use Mojo::Base -strict, -signatures;

use Test::More;
use Mojo::Log;
use lib 't/lib';
use Test::Umi;

my @log;
# the configuration of an app started with the variables
sub cfg (%env) {
  delete local @ENV{ grep { /^UMI_CFG_/ } keys %ENV };
  local @ENV{keys %env} = values %env;
  @log = ();
  no warnings 'redefine';
  my $warn = Mojo::Log->can('warn');
  local *Mojo::Log::warn = sub { push @log, $_[1] if $_[1] =~ /^Umi: /; goto &$warn };
  my $cfg = { %{ Test::Umi->new->app->cfg } };
  delete $cfg->{plugin}->{CHI}->{fs}->{namespace};	# added by CHI
  return $cfg;
}

my $def = cfg();
is_deeply \@log, [], 'no variables, no warnings';

subtest 'a value is set' => sub {
  is cfg( UMI_CFG_debug__level => 1 )->{debug}->{level}, 1, 'lower case';
  my $c = cfg( UMI_CFG_DEBUG__LEVEL => 1, UMI_CFG_ldap__object__acc_root__uidnumbershift => 7, UMI_CFG_plugin__chi__fs__expires_in => '1 day',
	       'UMI_CFG_ldap__authorizedService__ssh-acc__disabled' => 1 );
  is_deeply [ $c->{debug}->{level}, $c->{ldap}->{object}->{acc_root}->{uidNumberShift}, $c->{plugin}->{CHI}->{fs}->{expires_in},
	      $c->{ldap}->{authorizedService}->{'ssh-acc'}->{disabled} ], [ 1, 7, '1 day', 1 ], 'any case, several levels, "-"';
  is $c->{debug}->{log_level}, 'fatal', 'the neighbour is as it was';
  is_deeply [ sort keys %{$c->{ldap}->{object}->{acc_root}} ], [ sort keys %{$def->{ldap}->{object}->{acc_root}} ], 'no key is added';
  is_deeply \@log, [], 'no warnings';
  is cfg( UMI_CFG_LDAP__DEFAULTS__UIDNUMBERSHIFT => 8 )->{ldap}->{object}->{acc_root}->{uidNumberShift}, 8, 'a name of the old hierarchy';
  is cfg( UMI_CFG_ldap__base__group => 'ou=g' )->{ldap}->{object}->{group}->{base}, 'ou=g', '... with a name in it';
  is cfg( UMI_CFG_debug__log_secrets => 1 )->{debug}->{log_secrets}, 1, 'a key that is not in the file, but has a default';
  is cfg( UMI_CFG_session__secure => 'false' )->{session}->{secure}, 0, 'false is 0';
};

subtest 'ignored, with a warning' => sub {
  foreach ( [ UMI_CFG_DEBUG            => qr/not a single value/,        'branch' ],
	    [ UMI_CFG_secrets          => qr/not a single value/,        'list' ],
	    [ UMI_CFG__debug__level    => qr/there is no key ''|there is no key '_debug'/, 'two underscores at the start' ],
	    [ UMI_CFG_debug__levl      => qr/there is no key 'levl'/,    'mistyped' ],
	    [ UMI_CFG_debug__level__x  => qr/there is no key 'x'/,       'below a value' ],
	    [ UMI_CFG_debug__          => qr/there is no key ''/,        'no last key' ],
	    [ UMI_CFG_debug__level     => qr/must be a number/,          'wrong type' ],
	    [ UMI_CFG_debug__log_level => qr/must be one of: trace/,     'not one of the words' ],
	    [ UMI_CFG_                 => qr/no key is given/,           'no key' ] ) {
    my ($env, $re, $what) = @$_;
    is_deeply cfg( $env => 's3cret' ), $def, "$what: nothing is changed";
    is scalar @log, 1, '... one warning';
    like $log[0], qr/^Umi: $env is ignored: .*$re/, '... with the reason';
    unlike $log[0], qr/s3cret/, '... without the value';
  }
};

subtest 'keys that differ in case only' => sub {
  my $app = Test::Umi->new->app;
  my $run = sub (%env) {
    $app->cfg({ a => { Key => 1, KEY => 2 } });
    local @ENV{keys %env} = values %env;
    $app->_remap_env( Umi::Config->load('x', {}) );
    return $app->cfg->{a};
  };
  is_deeply $run->( UMI_CFG_a__KEY => 9 ), { Key => 1, KEY => 9 }, 'the same case is taken';
  is_deeply $run->( UMI_CFG_a__key => 9 ), { Key => 1, KEY => 2 }, 'none is taken if there are several';
};

done_testing;
