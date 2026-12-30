# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# a blocked password is refused by slapd: {!} before the stored value
# (S21); passwords, keys and OpenVPN status of the chosen entry and those
# below it (B60, B62, S24); who sets a password of a blocked account (S25);
# the own account is refused (B64)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $R = "uid=boss,$P";
my $M = "uid=boss\@example.org,authorizedService=mail\@example.org,$R";

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import');
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# the userPassword written: DN => value
sub submit ($path, %f) {
  $S->{calls} = [];
  $t->post_ok($path => form => { %f, csrf_token => $tok })->status_is(302);
  my %w;
  foreach my $m ( @{ fake_ldap->calls('modify') } ) {
    my %c = @{ $m->[2]->{changes} };
    my %r = @{ $c{replace} // [] };
    $w{$m->[1]} = ref $r{userPassword} ? join('|', @{$r{userPassword}}) : $r{userPassword};
  }
  return \%w;
}

subtest 'h_pwd_block' => sub {
  my $b = sub ($v) { $t->app->h_pwd_block($v) };
  is $b->('{SSHA}x'),     '{!}{SSHA}x', 'hash';
  is $b->('!{SSHA}x'),    '{!}{SSHA}x', 'blocked in the old way';
  is $b->('!!{SSHA}x'),   '{!}{SSHA}x', '... twice';
  is $b->('!'),           '{!}',        '... without a password';
  is $b->('{!}{SSHA}x'),  '{!}{SSHA}x', 'already blocked';
};

subtest 'block' => sub {
  $S->{dir}->{$_}->{userPassword} = '{SSHA}x' foreach $R, $M;
  is_deeply submit('/block', block_dn => $R), { $R => '{!}{SSHA}x', $M => '{!}{SSHA}x' }, 'root and service account';

  $S->{dir}->{$_}->{userPassword} = '!{SSHA}x' foreach $R, $M;
  is_deeply submit('/block', block_dn => $R), { $R => '{!}{SSHA}x', $M => '{!}{SSHA}x' }, 'blocked in the old way: corrected';

  $S->{dir}->{$_}->{userPassword} = '{!}{SSHA}x' foreach $R, $M;
  is_deeply submit('/block', block_dn => $R), { $R => undef }, 'already blocked: only the group';

  delete $S->{dir}->{$R}->{userPassword};
  is_deeply submit('/block', block_dn => $R), { $R => undef }, 'no password: none is set';
};

subtest 'fire' => sub {
  $S->{dir}->{$R}->{userPassword} = '{SSHA}x';
  is submit('/fire', fire_dn => $R, description => 'x')->{$R}, '{!}{SSHA}x', 'root account';
};

subtest 'search result' => sub {
  foreach ( [ '{SSHA}x', 0 ], [ '!{SSHA}x', 1 ], [ '{!}{SSHA}x', 1 ] ) {
    my ($pwd, $n) = @$_;
    $S->{dir}->{$M}->{userPassword} = $pwd;
    $t->get_ok('/search/common' => form => { search_base_case => $M, search_filter => '(uid=*)' })->status_is(200)
      ->element_count_is('i[title="password is blocked"]', $n, $pwd);
  }
};

my $BLOCKED = $t->app->cfg->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber};
my $K = 'ssh-ed25519 AAAAC3 x@y';

# all that is replaced: DN => { attribute => [ values ] }
sub blocked ($dn, $path = '/block', $name = 'block_dn') {
  $S->{calls} = [];
  $t->post_ok($path => form => { $name => $dn, csrf_token => $tok });
  my %w;
  foreach my $m ( @{ fake_ldap->calls('modify') } ) {
    my %c = @{ $m->[2]->{changes} };
    is_deeply [ keys %c ], ['replace'], 'nothing added or deleted' if $path eq '/block';
    $w{$m->[1]} = { @{ $c{replace} } };
  }
  return \%w;
}
# the page after the redirect
sub page () { $t->get_ok($t->tx->res->headers->location)->status_is(200) }
# service account $rdn of boss with its service branch
sub account ($svc, $rdn, %a) {
  my $b = "authorizedService=$svc,$R";
  $S->{dir}->{$b} = { objectClass => ['account'], uid => "${svc}_boss", authorizedService => $svc };
  $S->{dir}->{"$rdn,$b"} = { objectClass => ['account'], %a };
  return "$rdn,$b";
}

subtest 'h_key_block (S24)' => sub {
  my $b = sub ($v) { $t->app->h_key_block($v) };
  foreach my $key ( $K, 'ssh-rsa AAAAB3', 'ecdsa-sha2-nistp256 AAAAE2 x', 'sk-ssh-ed25519@openssh.com AAAAG x',
		    'no-pty,command="ls -l" ssh-rsa AAAAB3 x', 'from="10.0.0.1" ssh-rsa AAAAB3 x' ) {
    is $b->($key), "#{!} $key", $key;
    is $b->("#{!} $key"), "#{!} $key", '... already blocked';
    is $b->(qq{from="0.0.0.0" $key}), "#{!} $key", '... blocked before 0.18.4';
  }
  is $b->("$K\nssh-rsa AAAAB3 z\n"), "#{!} $K\n#{!} ssh-rsa AAAAB3 z\n", 'two keys in one value';
};

subtest 'one service account (B60)' => sub {
  my $ssh = account('ssh-acc@.x.org', 'uid=s', gidNumber => 1, userPassword => '{SSHA}x', sshPublicKey => [ $K, 'ecdsa-sha2-nistp256 AAAAE2 x' ]);
  is_deeply blocked($ssh), { $ssh => { gidNumber => [$BLOCKED], userPassword => ['{!}{SSHA}x'], sshPublicKey => [ "#{!} $K", '#{!} ecdsa-sha2-nistp256 AAAAE2 x' ] } },
    'ssh-acc: password, all keys, group';

  my $web = account('web@x.org', 'uid=w', userPassword => '{SSHA}x');
  is_deeply blocked($web), { $web => { userPassword => ['{!}{SSHA}x'] } }, 'web: no gidNumber, none is set';

  my $ovpn = account('ovpn@x.org', 'cn=o', umiOvpnAddStatus => 'enabled');
  is_deeply blocked($ovpn), { $ovpn => { umiOvpnAddStatus => ['disabled'] } }, 'ovpn: status';

  my $gray = account('git@x.org', 'uid=g', grayPublicKey => 'no-pty ssh-rsa AAAAB3 x');
  is_deeply blocked($gray), { $gray => { grayPublicKey => ['#{!} no-pty ssh-rsa AAAAB3 x'] } }, 'grayPublicKey';

  is_deeply blocked("authorizedService=web\@x.org,$R"), { $web => { userPassword => ['{!}{SSHA}x'] } }, 'service branch: the account in it';
};

subtest 'root account (B62, S24)' => sub {
  $S->{dir}->{$R} = { %{ $S->{dir}->{$R} }, gidNumber => 1, userPassword => '{SSHA}r', sshPublicKey => $K };
  my $two = account('web@x.org', 'uid=w', userPassword => [ '{!}{SSHA}a', '{SSHA}b' ]);
  my $ssh = account('ssh-acc@.x.org', 'uid=s', gidNumber => 1, sshPublicKey => [ qq{from="0.0.0.0" $K}, 'no-pty ssh-rsa AAAAB3 x' ]);
  my $off = account('ovpn@x.org', 'cn=o', umiOvpnAddStatus => '0');
  my $w = blocked($R);
  is_deeply $w->{$R},   { gidNumber => [$BLOCKED], userPassword => ['{!}{SSHA}r'], sshPublicKey => ["#{!} $K"] }, 'root account';
  is_deeply $w->{$two}, { userPassword => [ '{!}{SSHA}a', '{!}{SSHA}b' ] }, 'every password';
  is_deeply $w->{$ssh}, { sshPublicKey => [ "#{!} $K", '#{!} no-pty ssh-rsa AAAAB3 x' ] }, 'every key; the group stays';
  is $w->{$off}, undef, 'already blocked: not written';
};

subtest 'nothing to do' => sub {
  my $done = account('web@x.org', 'uid=w', userPassword => '{!}{SSHA}a');
  is_deeply blocked($done), {}, 'blocked already';
  page()->content_like(qr/is blocked already/);
  my ($g) = grep { /^cn=devs,/ } keys %{ $S->{dir} };
  $S->{dir}->{$g}->{objectClass} = ['posixGroup'];
  $S->{dir}->{$g}->{gidNumber} = 2000;
  is_deeply blocked($g), {}, 'a group keeps its gidNumber';
  page()->content_like(qr/Nothing to block/);
};

subtest 'own account (B64)' => sub {
  foreach ( "uid=jdoe,$P", "UID=jdoe, $P", $P ) {
    is_deeply blocked($_), {}, "block $_: nothing changed";
    $t->status_is(403)->content_like(qr/your own account/);
  }
  is_deeply blocked("uid=jdoe,$P", '/fire', 'fire_dn'), {}, 'fire: nothing changed';
  $t->status_is(403);
  is_deeply fake_ldap->calls('delete'), [], '... nothing deleted';
  my $svc = "uid=jdoe_ssh,authorizedService=ssh-acc\@example.org,uid=jdoe,$P";
  is_deeply [ keys %{ blocked($svc) } ], [$svc], 'an own service account can be blocked';
};

subtest 'search result: blocked keys' => sub {
  foreach ( [ $K, 0 ], [ "#{!} $K", 1 ], [ qq{from="0.0.0.0" $K}, 1 ] ) {
    my $a = account('ssh-acc@.x.org', 'uid=s', uid => 's', sshPublicKey => [ 'ssh-rsa AAAAB3 first', $_->[0] ]);
    $t->get_ok('/search/common' => form => { search_base_case => $a, search_filter => '(uid=*)' })->status_is(200);
    is $t->tx->res->dom->find('.row.text-bg-danger')->grep(sub { $_->all_text =~ /sshPublicKey/ })->size, $_->[1], $_->[0];
  }
};

subtest 'password of a blocked account (S25)' => sub {
  my $me = "uid=plain,$P";
  my $a  = "uid=w,authorizedService=web\@x.org,$me";
  my $new = sub ($user, $status, $changed, $what, %attr) {
    my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{dir}->{$a} = { objectClass => ['account'], uid => 'w', %attr } });
    $t->post_ok('/login' => form => { username => $user, password => 'secret' })->status_is(302);
    my $tok = $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
    $S->{calls} = [];
    $t->post_ok('/tool/pwdgen' => form => { csrf_token => $tok, pwd_chg_dn => $a, pwd_alg => 'WEB32', xk_num_words => 4 })->status_is($status, $what);
    is scalar @{ fake_ldap->calls('modify') }, $changed, "... password changed: $changed";
    $t->content_like(qr/This account is blocked/) if $status == 403;
  };
  $new->( plain => 200, 1, 'owner, not blocked', userPassword => '{SSHA}x' );
  $new->( plain => 403, 0, 'owner, password blocked', userPassword => '{!}{SSHA}x' );
  $new->( plain => 403, 0, 'owner, in the blocked group', userPassword => '{SSHA}x', gidNumber => $BLOCKED );
  $new->( hr1   => 403, 0, 'hr', userPassword => '{!}{SSHA}x' );
  $new->( co    => 200, 1, 'coadmin', userPassword => '{!}{SSHA}x' );
};

done_testing;
