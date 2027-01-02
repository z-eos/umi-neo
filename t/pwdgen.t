# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# password generator: a failure is tried again; if it lasts, a message
# and nothing written (B55); the settings of the form are used, within
# limits, and kept (B56, B57); presets (B58, B29); several passwords;
# own passwords by role (S22), no caching (S23), both password fields of
# a new service (B59); a disabled service (B38); a salt of its own in
# each hash (S8)

use Mojo::Base -strict, -signatures;
use utf8;

use Test::More;
use Crypt::HSXKPasswd;
use File::Which qw( which );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';

my ($t, $tok);
sub login ($user) {
  $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{no_such} = qr/^authorizedService=/ });
  $t->post_ok('/login' => form => { username => $user, password => 'secret' })->status_is(302);
  $t->get_ok('/tool/pwdgen')->status_is(200);
  $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
}
sub writes () { [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } ] }
sub submit ($path, %f) { $t->post_ok($path => form => { %f, csrf_token => $tok })->status_is(200) }

# the generator dies $fails times, then works
my ($fails, $tries);
my $password = \&Crypt::HSXKPasswd::password;
{
  no warnings 'redefine';
  *Crypt::HSXKPasswd::password = sub {
    $tries++;
    die "random function returned and invalid value (9.0e-05)\n" if $fails-- > 0;
    goto &$password;
  };
}

my %change = ( pwd_alg => 'alg-xkcd', xk_num_words => 5, pwd_chg_dn => "uid=boss,$P" );
login('jdoe');

subtest 'one failure: tried again' => sub {
  ($fails, $tries) = (1, 0);
  submit('/tool/pwdgen', %change)->content_like(qr/new password: /);
  is $tries, 2, 'two tries';
  is scalar @{ writes() }, 1, 'the password is changed';
};

subtest 'it fails every time' => sub {
  ($fails, $tries) = (1000, 0);
  $S->{calls} = [];
  submit('/tool/pwdgen', %change)->content_like(qr/Password generation failure/);
  is_deeply writes(), [], 'password form: nothing written';
  is_deeply $t->app->h_pwdgen({}), { error => 'Password generation failure.' }, 'no password, no hash';

  submit('/profile/newsvc', dn_to_new_svc => "uid=plain,$P", authorizedService => 'web', associatedDomain => 'example.org')
    ->content_like(qr/is not created: Password generation failure/);
  is scalar( grep { $_->[1] =~ /^uid=/ } @{ writes() } ), 0, 'new service: no account';
};

# --- settings of the form

$fails = 0;
sub gen (%f) { my $r = $t->app->h_pwdgen({ pwd_alg => 'alg-xkcd', %f }); $r->{error} // $r->{clear} }

subtest 'settings are used' => sub {
  my %none = ( xk_separator_character => 'sep-none' );
  my %plus = ( xk_separator_character => 'sep-char', xk_separator_character_char => '+' );
  like gen(),                                       qr/^[A-Za-z]{4,8}(?:-[A-Za-z]{4,8}){4}$/, 'preset only';
  like gen(xk_num_words => 2, %plus),               qr/^[A-Za-z]+\+[A-Za-z]+$/,   'number of words, separator';
  like gen(xk_num_words => 2, %none, xk_case_transform => 'UPPER'), qr/^[A-Z]{8,16}$/, 'no separator, case';
  like gen(xk_word_length_min => 5, xk_word_length_max => 5), qr/^\pL{5}(?:-\pL{5}){4}$/, 'word length';
  like gen(%plus, xk_num_words => 2, xk_padding_digits_before => 1, xk_padding_digits_after => 3), qr/^\d\+\pL+\+\pL+\+\d{3}$/, 'digits';
  like gen(xk_separator_character => 'sep-random', xk_separator_alphabet => '= ~', xk_num_words => 2), qr/^\pL+[=~]\pL+$/, 'alphabet, spaces dropped';
  my %fixed = ( xk_padding_type => 'pad-fixed', xk_padding_characters_before => 2, xk_padding_characters_after => 0 );
  like gen(%fixed, xk_padding_character => 'pch-character', xk_padding_character_char => '!'), qr/^!!\pL.*\pL$/, 'fixed padding';
  like gen(%fixed, xk_padding_character => 'pch-separator'), qr/^--\pL.*\pL$/, '... with the separator';
  is length gen(xk_padding_type => 'pad-adaptive', xk_pad_to_length => 50, xk_padding_character => 'pch-random', xk_padding_alphabet => '!?'), 50, 'padding to a length';
  like gen(pwd_alg => 'alg-wifi', xk_padding_type => 'pad-none', xk_padding_digits_after => 0), qr/\pL$/, 'padding of the preset turned off';
  my %f = ( pwd_alg => 'alg-xkcd', %none );
  my %was = %f;
  $t->app->h_pwdgen(\%f);
  is_deeply \%f, \%was, 'parameters are not changed';
};

subtest 'presets' => sub {
  my $presets = $t->app->h_pwdgen_presets;
  foreach ( sort keys %$presets ) {
    my $c = $presets->{$_}->{config};
    my $r = $t->app->h_pwdgen({ pwd_alg => 'alg-' . lc });
    ok length( $r->{clear} // '' ), "$_: $r->{clear}";
    ok @{ $c->{separator_alphabet} // [] } > 1, '... has a separator alphabet' if $c->{separator_character} eq 'RANDOM';
  }
  is length gen(pwd_alg => 'alg-web16'), 16, 'WEB16: 16 characters';
  is gen(pwd_alg => 'alg-foo'), 'Unknown preset: FOO', 'unknown preset';
  is gen(pwd_alg => 'alg-userdefined'), 'The password is empty.', 'USERDEFINED without a password';
};

subtest 'limits' => sub {
  like gen(@$_), qr/^\Q$_->[0]\E|expected|greater|refused|letters long/, "@$_" foreach
    [ xk_num_words => 1 ], [ xk_num_words => 1000 ], [ xk_num_words => 'x' ], [ xk_padding_digits_after => 50000 ],
    [ xk_padding_type => 'pad-adaptive', xk_pad_to_length => 5, xk_padding_character => 'pch-separator' ], [ pwd_num => 11 ], [ pwd_num => 0 ],
    [ xk_word_length_min => 8, xk_word_length_max => 4 ], [ xk_word_length_min => 12, xk_word_length_max => 13 ],
    [ xk_separator_character => 'sep-char', xk_separator_character_char => 'a' ];
  is gen(xk_separator_character => 'sep-char', xk_separator_character_char => 'a'),
    "The generator refused these settings.\nValue 'a' is not a valid value for the config key 'separator_character' - must be a single Symbol or one of the special values: 'NONE' or 'RANDOM'",
    'the reason is told';
};

subtest 'the form' => sub {
  my %f = ( pwd_alg => 'alg-web32', pwd_num => 3, xk_num_words => 7, xk_case_transform => 'UPPER',
	    xk_separator_character => 'sep-char', xk_separator_character_char => '+', xk_padding_type => 'pad-none',
	    xk_padding_digits_before => 0, xk_padding_digits_after => 0 );
  submit('/tool/pwdgen', %f)->element_count_is('.umi-pwd', 3)->element_count_is('.umi-pwd > .user-select-all', 3)
    ->element_count_is('.umi-pwd img', 3)
    ->text_like('.umi-pwd > .user-select-all', qr/^[A-Z]+(?:\+[A-Z]+){6}$/)
    ->element_exists('#pwd_alg option[value="alg-web32"][selected]')->element_exists('#xk_num_words option[value="7"][selected]')
    ->element_exists('#pwd_num option[value="3"][selected]')
    ->element_exists('#xk_separator_character_char[value="+"]')->content_like(qr/var submitted = true/, 'the script keeps them');
  submit('/tool/pwdgen', %f, pwd_num => 1)->element_exists_not('.umi-pwd')->element_exists('#pwd-qr', 'one: as before');
  submit('/tool/pwdgen', %f, pwd_alg => 'alg-foo')->content_like(qr/Unknown preset/);
  $t->get_ok('/tool/pwdgen')->content_like(qr/var submitted = false/);

  $S->{calls} = [];
  submit('/tool/pwdgen', %f, pwd_chg_dn => "uid=boss,$P")->element_exists_not('#pwd_num', 'password of an account: one')
    ->element_exists_not('.umi-pwd');
  is scalar @{ writes() }, 1, '... changed once';
};

subtest 'not cached' => sub {
  $t->get_ok('/tool/pwdgen')->header_isnt('Cache-Control' => 'no-store', 'the empty form may be');
  submit('/tool/pwdgen', @$_)->header_is('Cache-Control' => 'no-store')
    foreach [ pwd_alg => 'alg-xkcd', xk_num_words => 5 ], [ %change ], [ pwd_vrf => 'x', pwd_chg_dn => "uid=boss,$P" ];
};

subtest 'new service, login_delim' => sub {
  my $svc = $t->app->cfg->{ldap}->{authorizedService}->{web};
  my $dn  = sub ($delim, %f) {
    local $svc->{login_delim} = $delim;
    ($S->{dir}, $S->{calls}) = (directory($S), []);
    submit('/profile/newsvc', dn_to_new_svc => "uid=plain,$P", authorizedService => 'web', associatedDomain => 'example.org', %f);
    return ( grep { /^uid=/ && ! /^uid=plain,ou/ } map { $_->[1] } @{ writes() } )[0] =~ s/,.*//r;
  };
  is $dn->( '@', login => 'bob' ),       'uid=bob@example.org', 'a login without it: it and the domain are added';
  is $dn->( '@', login => 'bob@b.org' ), 'uid=bob@b.org',       'a login that has it';
  is $dn->( '%', login => 'bob' ),       'uid=bob%example.org', 'another one';
  is $dn->( '@' ),                       'uid=plain@example.org', 'no login';
  is $dn->( undef, login => 'bob' ),     'uid=bob',             'not set';
};

subtest 'new service, password fields' => sub {
  my %svc = ( dn_to_new_svc => "uid=plain,$P", authorizedService => 'web', associatedDomain => 'example.org' );
  my $new = sub (%f) {
    ($S->{dir}, $S->{calls}) = (directory($S), []);
    submit('/profile/newsvc', %svc, %f);
  };
  foreach ( [ password1 => 'x', password2 => '' ], [ password1 => '', password2 => 'x' ] ) {
    $new->(@$_)->content_like(qr/type the password in both fields/, "one of two: @$_");
    is_deeply writes(), [], '... nothing written';
  }
  $new->(password1 => 'x', password2 => 'y')->content_like(qr/do not match/);
  $new->(password1 => 'Own-1', password2 => 'Own-1')->text_is('#debug-ok .user-select-all' => 'Own-1', 'both: used')
    ->header_is('Cache-Control' => 'no-store');
  $new->(password1 => '', password2 => '')->text_like('#debug-ok .user-select-all' => qr/^\pL+(?:-\pL+){4}$/, 'none: generated');
};

subtest 'new service, disabled' => sub {
  my %svc = ( dn_to_new_svc => "uid=plain,$P", associatedDomain => 'example.org', password1 => 'x', password2 => 'x' );
  foreach (qw( matrix otrs )) {
    ($S->{dir}, $S->{calls}) = (directory($S), []);
    submit('/profile/newsvc', %svc, authorizedService => $_)->content_like(qr/This service is disabled/, $_)
      ->element_exists_not("#authorizedService option[value=$_]", '... not offered');
    is_deeply writes(), [], '... nothing written';
  }
  submit('/profile/newsvc', %svc, authorizedService => 'web')->content_unlike(qr/This service is disabled/, 'web: not disabled');
  ok scalar @{ writes() }, '... created';
};

subtest 'hash and verify' => sub {
  my $a = $t->app;
  my ($h1, $h2) = map { $a->h_pwd_hash('пароль') } 1, 2;
  like $h1, qr/^\{SSHA\}[A-Za-z0-9+\/]{48}$/, 'SHA-1 and 16 bytes of salt';
  isnt $h1, $h2, 'the same password, another hash';

  # stored value => password; made with slappasswd(8), openssl(1), or by Umi before
  my @ok = ( [ $h1, 'пароль' ], [ $h2, 'пароль' ],
	     [ '{SSHA}+nfNvLTYVX4Yber6lvsVOkLC9Bt0ZXN0LXNhbHQ=', 'same', 'Umi before 0.17.2' ],
	     [ '{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=', 'password', 'no salt' ],
	     [ '{SHA256}XohImNooBHFR0OVvjcYpJ3NgPQ1qq73WKhHvch0VQtg=', 'password', 'SHA-256' ],
	     [ 'aa:bb:cc', 'aa:bb:cc', 'clear text' ] );
  foreach (@ok) {
    is scalar( ( $a->h_pwd_check(@$_) )[0] ), 1, $_->[2] // $_->[0];
    is scalar( ( $a->h_pwd_check($_->[0], 'wrong') )[0] ), 0, '... wrong password';
  }
  is_deeply [ $a->h_pwd_check($_, 'same') ], [ undef, 'the password is blocked' ], $_ foreach '{!}{SSHA}x', '!{SSHA}x', '!', '{!}';
  like( ( $a->h_pwd_check('{CRYPT}x', 'x') )[1], qr/\{CRYPT\} can not be verified/, 'unknown scheme' );

  my $B = "uid=boss,$P";
  my $verify = sub ($stored, $plain) {
    $S->{dir}->{$B}->{userPassword} = $stored;
    submit('/tool/pwdgen', pwd_vrf => $plain, pwd_chg_dn => $B);
  };
  $verify->($h1, 'пароль')->text_like('#debug-ok li' => qr/matches/);
  $verify->($h1, 'x')->text_like('#debug-warn li' => qr/does not match/);
  $verify->([ $h1, '{CRYPT}x' ], 'пароль')->text_like('#debug-ok li' => qr/matches/, 'one of two values');
  $verify->("{!}$h1", 'пароль')->text_like('#debug-warn li' => qr/is not verified: the password is blocked/);
  $verify->($h1, '')->content_like(qr/Type the password to verify/);
  delete $S->{dir}->{$B}->{userPassword};
  submit('/tool/pwdgen', pwd_vrf => 'x', pwd_chg_dn => $B)->text_like('#debug-warn li' => qr/has no password/);

  $S->{calls} = [];
  submit('/tool/pwdgen', %change);
  my $clear = $t->tx->res->dom->at('#debug-ok .user-select-all')->text;
  is scalar( ( $a->h_pwd_check(writes()->[0]->[2]->{changes}->[1]->[1], $clear) )[0] ), 1, 'the password shown is the one stored';
};

subtest 'LDAP refuses the new password (B128)' => sub {
  my %own = ( pwd_alg => 'alg-userdefined', pwd_userdefined => 'Own-1', pwd_chg_dn => "uid=boss,$P" );
  $S->{mod_fail} = qr/^uid=boss,/;
  submit('/tool/pwdgen', %own)->element_exists('#debug-error', 'the error')
    ->content_unlike(qr/new password: /, 'no password')->element_exists_not('#debug-error img, #debug-error .user-select-all', '... no QR code');
  $S->{mod_fail} = undef;
  submit('/tool/pwdgen', %own)->text_like('#debug-ok .user-select-all' => qr/^Own-1$/, 'saved: shown')
    ->element_exists('#debug-ok img', '... with a QR code');
};

subtest 'USERDEFINED by role' => sub {
  my %own = ( pwd_alg => 'alg-userdefined', pwd_userdefined => 'Own-1' );
  $S->{calls} = [];
  submit('/tool/pwdgen', %own, pwd_chg_dn => "uid=boss,$P")->content_like(qr/new password: .*Own-1/, 'admin');
  is scalar @{ writes() }, 1, '... changed';
  login('plain');
  foreach my $f ( { %own, pwd_chg_dn => "uid=plain,$P" }, { %own } ) {
    $t->post_ok('/tool/pwdgen' => form => { %$f, csrf_token => $tok })->status_is(403)->content_like(qr/admin and coadmin only/);
  }
  is_deeply writes(), [], 'no role: nothing written';
  submit('/tool/pwdgen', pwd_alg => 'alg-xkcd', xk_num_words => 5, pwd_chg_dn => "uid=plain,$P")->content_like(qr/new password: /, 'generated: allowed');
};

subtest 'onboarding' => sub {
  plan skip_all => 'needs gpg and ssh-keygen' unless which('gpg') && which('ssh-keygen');
  login('plain');
  $fails = 1000;
  submit('/onboarding')->content_like(qr/Nothing is changed/)->content_unlike(qr/BEGIN/);
  is_deeply writes(), [], 'nothing written';
};

done_testing;
