# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# colour, indent and badges of search results: the tables (B94, B96, B99,
# B100, B102, B103), the page, normal and advanced (B101)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Net::LDAP::Entry;
use Umi::SearchLook;

my $S = \%Test::Umi::FakeLDAP::S;
my $D = 'dc=example,dc=org';
my $P = "ou=People,$D";
my $M = "authorizedService=mail\@example.org,uid=u,$P";
my $O = "authorizedService=ovpn\@example.org,uid=u,$P";
my %x = ( people => $P, accesslog => 'cn=accesslog', blocked_gid => 10198, now => '20261229120000' );

subtest 'tables' => sub {
  my $look = sub ($dn, $attrs = {}, %more) { Umi::SearchLook::look(Net::LDAP::Entry->new($dn, %$attrs), { %x, %more }) };
  my $is = sub ($l, $kind, $color, $indent, $states, $rows, $name) {
    is_deeply [ @$l{qw( kind color indent )}, [ map { $_->{text} } @{$l->{states}} ], [ sort keys %{$l->{rows}} ] ],
      [ $kind, $color, $indent, $states, $rows ], $name;
  };
  $is->($look->("uid=u,$P", { gidNumber => 10012 }), 'root', 'info', '', [], [], 'root account');
  $is->($look->($M), 'branch', 'warning', 'ms-4', [], [], 'service branch');
  $is->($look->("uid=a,$M", { userPassword => '{SSHA}x' }), 'leaf', 'success', 'ms-5', [], [], 'service account');
  $is->($look->("cn=a,$O"), 'leaf', 'success', 'ms-5', [], [], '... with cn');
  $is->($look->('reqStart=1,cn=accesslog', { reqResult => $_ }), 'history', 'light', '', [], [], "access log: result $_") for 0, 6;
  $is->($look->('reqStart=1,cn=accesslog', { reqResult => $_->[0] }), 'history', 'danger', '', [ $_->[1] ], [ 'reqresult' ],
	"access log: result $_->[0] (B102)")
    for [ 1, 'LDAP_OPERATIONS_ERROR' ], [ 50, 'LDAP_INSUFFICIENT_ACCESS' ], [ 12345, 'LDAP error 12345' ];
  $is->($look->("cn=m,ou=machines,$D"), 'other', 'secondary', '', [], [], 'anything else');

  my $l = $look->("uid=u,$P", { gidNumber => 10198 }, blocked => 1);
  $is->($l, 'root', 'danger', '', [ 'account blocked' ], [ 'gidnumber' ], 'blocked root account');
  $is->($look->($M, {}, blocked => 1), 'branch', 'danger', 'ms-4', [ 'account blocked' ], [], '... and what is below it');
  $is->($look->("uid=a,$M", { gidNumber => 10198 }), 'leaf', 'danger', 'ms-5', [ 'account blocked' ], [ 'gidnumber' ], 'a service account blocked alone');
  $is->($look->("cn=disabled,ou=group,$D", { gidNumber => 10198 }), 'other', 'secondary', '', [], [], 'the blocked group itself is fine');

  $is->($look->("uid=a,$M", { userPassword => $_ }), 'leaf', 'danger', 'ms-5', [ 'password blocked' ], [ 'userpassword' ], "password $_")
    for '{!}{SSHA}x', '!x';
  $is->($look->("uid=a,$M", { grayPublicKey => [ 'ssh-rsa A', $_ ] }), 'leaf', 'danger', 'ms-5', [ 'key blocked' ], [ 'graypublickey' ], "key $_")
    for '#{!} ssh-rsa B', 'from="0.0.0.0" ssh-rsa B';
  $is->($look->("cn=a,$O", { umiOvpnAddStatus => $_ }), 'leaf', 'danger', 'ms-5', [ 'disabled' ], [ 'umiovpnaddstatus' ], "OpenVPN status $_")
    for 'disabled', '0';
  $is->($look->("cn=a,$O", { umiOvpnAddStatus => 'enabled', umiUserCertificateNotAfter => '20270101000000' }), 'leaf', 'success', 'ms-5', [], [], 'valid');
  $is->($look->("cn=a,$O", { umiUserCertificateNotAfter => '20261229115959' }), 'leaf', 'danger', 'ms-5', [ 'expired' ], [ 'umiusercertificatenotafter' ], 'expired certificate');
  $is->($look->("pgpCertID=1,ou=PGP,$D", { pgpKeyExpireTime => '20200101000000Z' }), 'other', 'danger', '', [ 'expired' ], [ 'pgpkeyexpiretime' ], 'expired PGP key');
  $is->($look->("pgpCertID=1,ou=PGP,$D", { pgpKeyExpireTime => 'never' }), 'other', 'secondary', '', [], [], 'not a time: no state');
  $is->($look->("cn=m,ou=machines,$D", { grayStatus => 'down' }), 'other', 'danger', '', [ 'down' ], [ 'graystatus' ], 'machine down');
  $is->($look->("cn=a,$O", { 'userCertificate;binary' => 'C', umiOvpnAddStatus => 'disabled' }, wrong_ca => sub ($c) { $c eq 'C' }),
	'leaf', 'danger', 'ms-5', [ 'disabled', 'wrong CA' ], [ 'umiovpnaddstatus', 'usercertificate;binary' ], 'two states');
};

subtest 'certificates of one CA or two' => sub {
  my $other = \&Umi::SearchLook::other_ca;
  my $c = sub ($serial, $key) { return { 'AKI keyid' => $serial // { error => 'none' }, 'AKI serial' => $key // { error => 'none' } } };
  ok ! $other->($c->('1', 'A'), $c->('1', 'A')), 'the same';
  ok   $other->($c->('1', 'A'), $c->('2', 'B')), 'different serial number';
  ok ! $other->($c->('1', 'A'), $c->(undef, 'A')), 'no serial number in one: the same key';
  ok   $other->($c->(undef, 'A'), $c->(undef, 'B')), '... another key';
  is $other->(undef, $c->('1', 'A')), undef, 'no server certificate: nothing to compare';
  is $other->($c->('1', 'A'), { error => 'x' }), undef, '... nor in one that can not be read';
};

my $J  = "uid=jdoe,$P";
my $JM = "authorizedService=mail\@example.org,$J";
my $B  = "uid=boss,$P";
my $t = Test::Umi->new(ldap => sub ($S) {
  $S->{dir} = directory($S);
  $S->{dir}->{"uid=jdoe\@example.org,$JM"}->{userPassword} = '{!}{SSHA}x';
  $S->{dir}->{"uid=plain,$P"}->{gidNumber} = 10198;
  $S->{dir}->{"authorizedService=nosuch\@example.org,$B"} = { objectClass => 'account', authorizedService => 'nosuch@example.org' };
});
$t->post_ok('/login' => form => { username => 'boss', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import')->status_is(200);
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# DN => { kind, color, edge, states, below, attrs }
sub cards ($path, %f) {
  $S->{calls} = [];
  $t->post_ok($path => form => { csrf_token => $tok, %f })->status_is(200);
  return { map {
    my $c = $_;
    my $b = $c->at('.umi-below');
    ( $c->at('.user-select-all')->text => {
       kind   => $c->{'data-kind'},
       color  => ( $c->{class} =~ /border-(\w+)-subtle/ )[0],
       edge   => ( $c->parent->{class} =~ /border-([a-z]+)/g )[-1],
       states => $c->find('.umi-state')->map('all_text')->join(', ')->to_string,
       below  => $b ? $b->{title} : '',
       attrs  => [ grep { $_ ne 'dn' } @{ $c->find('.card-body > .row > .col-3')->map('text')->to_array } ] } )
  } $t->tx->res->dom->find('#searchresult > div > .card')->each };
}
sub note_text () { my $n = $t->tx->res->dom->at('#search-note'); $n ? $n->all_text : undef }

subtest 'page' => sub {
  my $c = cards('/search/common', search_base_case => 'search_by_name', search_filter => 'jdoe');
  is_deeply [ @{$c->{$J}}{qw( kind color states below )} ], [ 'root', 'info', '', '1 problem below' ],
    'root account alone in the list: a problem below it is shown';

  $c = cards('/search/common', ldap_subtree => $J);
  is_deeply [ @{$c->{$JM}}{qw( kind color states below )} ], [ 'branch', 'warning', '', '1 problem below' ], 'service branch';
  is_deeply [ @{$c->{"uid=jdoe\@example.org,$JM"}}{qw( kind color states below )} ], [ 'leaf', 'danger', 'password blocked', '' ], 'service account';

  is_deeply [ map { $c->{$_}->{edge} } sort keys %$c ], [ map { $c->{$_}->{color} } sort keys %$c ],
    'the edge has the colour of the card (B123)';

  $c = cards('/search/common', ldap_subtree => $B);
  is $c->{$B}->{below}, '', 'nothing wrong below: no triangle';
  ok $t->tx->res->dom->at('button.fw-bold i.fa-shapes'), 'a service not in the config has the stub icon';
  ok ! exists $t->app->{cfg}->{ldap}->{authorizedService}->{nosuch}, '... and is not added to it';
};

subtest 'advanced is the same' => sub {
  my %f = ( search_filter => '(|(uid=plain)(uid=jdoe*))', search_scope => 'sub' );
  my $full = cards('/search/advanced', %f);
  is_deeply $full, cards('/search/common', search_base_case => 'search_global', search_filter => $f{search_filter}), 'as the normal search';
  is $full->{"uid=plain,$P"}->{states}, 'account blocked', 'a blocked root account';

  my $some = cards('/search/advanced', %f, show_attr => 'cn');
  is_deeply $some->{$_}->{attrs}, [ 'cn' ], "$_: only the attribute asked for" for "uid=plain,$P", $J;
  is_deeply { map { $_ => [ @{$some->{$_}}{qw( kind color states below )} ] } keys %$some },
    { map { $_ => [ @{$full->{$_}}{qw( kind color states below )} ] } keys %$full }, '... and the same colours and badges';
  unlike $t->tx->res->dom->at('#searchresult')->parent->at('.btn-group')->to_string, qr/show_attr=[^"&]*gidNumber/, 'LDIF: as asked for';
};

subtest 'many root accounts' => sub {
  my $c = cards('/search/common', search_base_case => $P, search_filter => '(&(uid=*)(uidNumber<=10100))', search_scope => 'one');
  is note_text(), undef, keys(%$c) . ' root accounts: no note';
  is $c->{$J}->{below}, '1 problem below', '... what is below is read';
  is $c->{"uid=plain,$P"}->{states}, 'account blocked', '... blocked accounts are shown';
};

# the menu items of an entry, by role
my $LOG = 'reqStart=20260101000000Z,cn=accesslog';
my %E = ( root => $J, branch => $JM, leaf => "uid=jdoe\@example.org,$JM", group => "cn=web_dev,ou=group,$D", people => $P,
	  project => "cn=web,ou=Project,$D", namespace => "cn=n,ou=Namespace,ou=DockerRegistry,$D", log => $LOG );
sub menu ($user) {
  my $t = Test::Umi->new(ldap => sub ($S) {
    $S->{dir} = directory($S);
    $S->{dir}->{$_} //= { objectClass => 'top', cn => 'n' } foreach $P, @E{qw( group project namespace )};
    $S->{dir}->{$_}->{userPassword} = '{SSHA}x' foreach @E{qw( root leaf )};
    $S->{dir}->{$LOG} = { objectClass => 'auditModify', reqType => 'modify', reqDN => $J, reqResult => 0 };
  });
  $t->post_ok('/login' => form => { username => $user, password => 'secret' })->status_is(302);
  my $tok = $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  return ( $t, { map {
    $t->post_ok('/search/common' => form => { csrf_token => $tok, search_base_case => $E{$_}, search_filter => '(objectClass=*)', search_scope => 'base' })
      ->status_is(200);
    ( $_ => join ' ', map { $_->all_text =~ s/^\s+|\s+$//gr =~ tr/ /_/r }
      $t->tx->res->dom->find('#searchresult > div:first-child .dropdown-item button')->each )
  } sort keys %E } );
}

subtest 'action menu: affinity and role (B109, B110)' => sub {
  my ($t, $m) = menu('boss');
  is_deeply $m, {
    root      => 'block clone delete dhcp fire group history ldif modify new_svc password profile vCard',
    branch    => 'block clone delete history ldif moddn modify',
    leaf      => 'block clone delete history ldif moddn modify password',
    group     => 'block clone delete history ldif moddn modify',
    people    => 'block clone delete history ldif moddn modify',
    project   => 'block clone delete history ldif moddn modify profile',
    namespace => 'block clone delete history ldif moddn modify modify_docker_registry_namespace',
    log       => 'undo',
  }, 'admin';
  (undef, $m) = menu('co');
  is $m->{root}, 'block delete dhcp fire group history modify new_svc password profile vCard', 'coadmin: no clone, ldif';
  is $m->{log},  '', '... no undo';
  (undef, $m) = menu('hr1');
  is $m->{root},      'dhcp history modify password profile vCard', 'hr: what has an address for the role';
  is $m->{namespace}, 'history modify', '... registry entry';
};

subtest 'password: the first one of a root account (B127)' => sub {
  my $pwd = sub ($kind, $role, @attr) {
    scalar Umi::SearchLook::items( Net::LDAP::Entry->new($E{$kind} // $J, objectClass => 'top', @attr), $kind,
				   { password => { ico => 'fa-key' } }, { role => $role, project => 'ou=x' } ) };
  is $pwd->('root', $_), 1, "no password yet: $_" foreach qw( admin coadmin );
  is $pwd->('root', $_), 0, '... not ' . ( $_ || 'without a role' ) foreach qw( hr operator ), '';
  is $pwd->($_, 'admin'), 0, "... nor on a $_" foreach qw( branch leaf other );
  is $pwd->($_, 'hr', userPassword => '{SSHA}x'), 1, "with a password, $_: as before" foreach qw( root leaf );

  # from the menu to the new password
  my $N = "uid=plain,$P";
  my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); delete $S->{dir}->{$N}->{userPassword} });
  $t->post_ok('/login' => form => { username => 'co', password => 'secret' })->status_is(302);
  my $tok = $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $t->post_ok('/search/common' => form => { csrf_token => $tok, search_base_case => $N, search_filter => '(objectClass=*)', search_scope => 'base' })
    ->element_exists(qq{button[name=pwd_chg_dn][value="$N"]}, 'coadmin: the item is there');
  $t->post_ok('/tool/pwdgen' => form => { csrf_token => $tok, pwd_chg_dn => $N, pwd_alg => 'alg-xkcd', xk_num_words => 5 })
    ->status_is(200)->content_like(qr/new password: /);
  my ($m) = grep { $_->[0] eq 'modify' && $_->[1] eq $N } @{$S->{calls}};
  is $m->[2]->{changes}->[1]->[0], 'userPassword', 'the password is written' or diag explain $m;
};

subtest 'keys of an item' => sub {
  my $e = Net::LDAP::Entry->new($J, objectClass => 'top');
  my $shown = sub ($kind, %i) { scalar Umi::SearchLook::items($e, $kind, { x => { ico => 'fa-x', %i } }, { role => 'hr', project => 'ou=x' }) };
  is scalar Umi::SearchLook::items($e, 'root', { x => {} }, { role => 'hr', project => 'ou=x' }), 0, 'an empty item: never shown';
  is $shown->('root'), 1, 'none: shown';
  is $shown->('history'), 0, '... but not in the access log';
  is $shown->('other', affinity => [qw( root branch )]), 0, 'several kinds, not this one';
  is $shown->('branch', affinity => [qw( root branch )]), 1, '... this one';
  is $shown->('root', affinity => 'root', role => 'hr'), 1, 'a word instead of a list';
  is $shown->('root', role => [qw( admin coadmin )]), 0, 'another role';
  is $shown->('root', role => [], affinity => []), 1, 'empty lists';
  is $shown->('root', re => 'ou=Group'), 0, 're';
};

done_testing;
