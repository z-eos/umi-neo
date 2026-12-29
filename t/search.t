# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# the search field: filters as typed (B89), LDAP errors on the page
# (B88), a DN without a filter (B91), the searches of the menu (B90),
# by ip, jid, mac (B97, B98), limit, order and history (B93),
# the copy buttons (B92), the way back after an action (B95),
# pages (B106), the advanced form (B107)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $D = 'dc=example,dc=org';
my $P = "ou=People,$D";

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'boss', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import')->status_is(200);
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

sub search ($path, %f) {
  $S->{calls} = [];
  return $t->post_ok($path => form => { csrf_token => $tok, %f })->status_is(200);
}
sub common ($base, $filter, %o) { search('/search/common', search_base_case => $base, search_filter => $filter, %o) }
# DNs shown, text of the message above them, filters sent to LDAP
sub dns     () { $t->tx->res->dom->find('#searchresult .card-body > .row:first-child .user-select-all')->map('text')->to_array }
sub problem () { my $e = $t->tx->res->dom->at('#search-problem'); $e ? $e->all_text : undef }
sub sent    () { [ map { $_->[2] } @{ fake_ldap->calls('search') } ] }

subtest 'filter as typed (B89)' => sub {
  foreach my $base ('search_global', $P) {
    common($base, $_) && is_deeply dns(), [ "uid=boss,$P" ], "$_ in $base"
      for '(uid=boss)', '(&(uid=boss)(cn=*))';
    is problem(), undef, '... no message';

    common($base, 'uid=boss');
    is_deeply dns(), [], "no parentheses in $base: nothing found";
    like problem(), qr/uid=boss is not an LDAP filter, nothing is searched. Did you mean \(uid=boss\)\?/, '... the page says why';
    ok ! ( grep { /uid=boss\)?$/ } @{ sent() } ), '... and LDAP is not asked';
  }
  common('search_global', $_) && like problem(), qr/is not an LDAP filter, nothing is searched\.\s*$/, "$_: refused, no guess"
    for '(uid=boss', 'boss', '(boss)';
  common('search_global', '(uid=boss', no_layout => 1);
  like problem(), qr/is not an LDAP filter/, 'without layout too';
  common('search_global', '<b>x</b>');
  ok ! $t->tx->res->dom->at('#search-problem b'), 'shown as text';
};

subtest '"by" searches take a value' => sub {
  common('search_by_name', 'boss');
  is_deeply dns(), [ "uid=boss,$P" ], 'by name';
  is problem(), undef, '... no message';

  # each of the menu has its search (B90): the name is not left as the base DN
  my @by = $t->tx->res->dom->find('button[value^="search_by_"]')->map('attr', 'value')->uniq->each;
  ok @by > 1, 'searches in the menu: ' . scalar @by;
  foreach my $by (@by) {
    common($by, '00:11:22:33:44:55');
    ok ! ( grep { $_->[1] eq $by } @{ fake_ldap->calls('search') } ), "$by: in a real base";
  }

  common('search_by_mac', '00:11:22:33:44:55');
  my ($f) = grep { /dhcpHWAddress/ } @{ sent() };
  is $f, '(|(dhcpHWAddress=ethernet 00:11:22:33:44:55)(&(uid=001122334455)(authorizedService=dot1x*))(&(cn=001122334455)(authorizedService=dot1x*)))',
    'by mac: DHCP and dot1x only (B105)';
};

subtest 'LDAP errors (B88)' => sub {
  my %says = ( 4  => qr/The list is not complete/, 11 => qr/The list is not complete/,
	       32 => qr/No entry \Q$P\E to search in/, 50 => qr/LDAP_INSUFFICIENT_ACCESS/ );
  foreach my $code (sort { $a <=> $b } keys %says) {
    local @$S{qw( fail fail_code )} = ( qr/^\Q$P\E$/, $code );
    common($P, '(uid=boss)');
    like problem(), $says{$code}, "code $code: search field";
    search('/search/advanced', base_dn => $P, search_filter => '(uid=boss)', search_scope => 'sub');
    like problem(), $says{$code}, "code $code: advanced";
  }
  search('/search/advanced', search_filter => '(uid=boss', search_scope => 'sub');
  like problem(), qr/^\(uid=boss is not an LDAP filter/, 'advanced: a wrong filter';
  common($P, '(uid=nobody)');
  is_deeply dns(), [], 'nothing found';
  is problem(), undef, '... is not an error';
};

subtest 'a DN without a filter (B91)' => sub {
  my $host = "cn=host1.example.org,ou=machines,$D";
  search('/search/common', search_base_case => $host);
  is_deeply dns(), [ $host ], 'the machine';

  $t->get_ok("/profile/jdoe")->status_is(200);
  my $b = $t->tx->res->dom->find('form[action="/search/common"] button[data-filter$=",ou=machines,' . $D . '"]');
  ok $b->size, 'server buttons on the profile page';
  unlike $b->first->{onclick}, qr/submit/, '... submit their own form, no script does it';

  search('/search/common', search_base_case => $_ ) && ok ! $t->tx->res->dom->at('#searchresult'), "$_ alone: home page"
    for 'search_global', 'search_by_name', '';
  common($P, '', ldap_subtree => '');
  ok ! $t->tx->res->dom->at('#searchresult'), 'empty filter: home page, as before';
};

my ($V, $H) = ( "ou=OpenVPN,$D", "ou=DHCP,$D" );
my %ip = ( "cn=one,$V"    => { umiOvpnCfgIfconfigPush => '10.0.1.1 10.0.1.2' },
	   "cn=ten,$V"    => { umiOvpnCfgIfconfigPush => '10.0.1.10 10.0.1.9' },
	   "cn=lan16,$V"  => { umiOvpnCfgIroute => [ '10.20.0.0 255.255.0.0', '10.0.2.7' ] },
	   "cn=lan29,$V"  => { umiOvpnCfgIroute => '10.30.0.8 255.255.255.248' },
	   "cn=all,$V"    => { umiOvpnCfgIroute => '0.0.0.0 0.0.0.0' },
	   "cn=dhcp1,$H"  => { dhcpStatements => 'fixed-address 10.0.1.1', dhcpHWAddress => 'ethernet 00:11:22:33:44:55' },
	   "cn=dhcp11,$H" => { dhcpStatements => 'fixed-address 10.0.1.11' },
	   "cn=named,$H"  => { dhcpStatements => 'fixed-address h.example.org' },
	   "cn=srv1,$H"   => { ipHostNumber => '10.0.1.1' },
	   "cn=srv12,$H"  => { ipHostNumber => '10.0.12.1' } );
$S->{dir}->{$_} = { objectClass => 'top', %{$ip{$_}} } foreach keys %ip;
sub names () { join ' ', sort map { /^\w+=([^,]+)/ } @{ dns() } }

subtest 'by ip (B97)' => sub {
  my %found = ( '10.0.1.1'   => 'dhcp1 one srv1',
		'10.0.1.2'   => 'one',		# the other end
		'10.0.1.12'  => '',
		'10.20.5.5'  => 'lan16',
		'10.0.2.7'   => 'lan16',	# without a netmask
		'10.30.0.15' => 'lan29',
		'10.30.0.16' => '',
		'10.0.1'     => 'dhcp1 dhcp11 one srv1 ten',
		'10.0.1.*'   => 'dhcp1 dhcp11 one srv1 ten',
		'10.20.5.'   => 'lan16',
		'10.30'      => 'lan29',
		'h.example.org' => 'named' );
  foreach (sort keys %found) {
    common('search_by_ip', $_);
    is names(), $found{$_}, $_;
    is problem(), undef, '... no message';
  }
};

subtest 'by jid, by mac (B98)' => sub {
  my $X = "authorizedService=xmpp\@example.org,uid=jdoe,$P";
  $S->{dir}->{"uid=$_\@example.org,$X"} = { objectClass => 'account', uid => "$_\@example.org", authorizedService => 'xmpp@example.org' }
    foreach qw( john johnny );
  my %found = ( ohn => 2, 'john*' => 2, 'john@*' => 1, '*ny@*' => 1, 'ohn*' => 0 );
  common('search_by_jid', $_) && is scalar @{ dns() }, $found{$_}, "jid $_" foreach sort keys %found;

  common('search_by_mac', $_) && is names(), 'dhcp1', "mac $_"
    foreach '00:11:22:33:44:55', '00-11-22-33-44-55', '0011.2233.4455', '001122334455';
  foreach ( '00:11:22', '00:11:22:33:44:5x', '0011*' ) {
    common('search_by_mac', $_);
    like problem(), qr/^\Q$_\E is not a MAC address, nothing is searched/, "$_: the page says so";
    is_deeply [ grep { /dhcpHW/ } @{ sent() } ], [], '... and LDAP is not asked';
  }
};

subtest 'advanced: limit, order, history (B93)' => sub {
  my %uid = ( alpha => 1000, beta => 999, gamma => 20000 );
  $S->{dir}->{"cn=$_,ou=sort,$D"} = { objectClass => 'top', cn => $_, uidNumber => $uid{$_} } foreach keys %uid;
  $S->{dir}->{"cn=$_,ou=sort,$D"} = { objectClass => 'top', cn => $_ } foreach qw( Delta zeta );
  $S->{dir}->{"ou=sort,$D"} = { objectClass => 'top' };
  my $adv = sub (%f) {
    search('/search/advanced', base_dn => "ou=sort,$D", search_filter => '(cn=*)', search_scope => 'sub', %f);
    return join ' ', map { /^cn=([^,]+)/ } @{ dns() };
  };
  is $adv->(order_by => 'uidNumber'), 'beta alpha gamma Delta zeta', 'by a number, without it last';
  is $adv->(order_by => 'cn'), 'alpha beta Delta gamma zeta', 'by a name';
  is $adv->(order_by => 'uidNumber', show_attr => 'cn'), 'beta alpha gamma Delta zeta', 'by an attribute that is not shown';
  ok ! $t->tx->res->dom->find('#searchresult .col-3')->grep( sub { $_->text eq 'uidNumber' } )->size, '... it is not';

  $adv->(search_results => 2);
  is scalar @{ dns() }, 2, 'no more than asked for';
  like problem(), qr/not complete: no more than 2 entries were asked for/, '... the page says so';
  $adv->(search_results => $_) && is scalar @{ dns() }, 5, "limit $_: all" foreach 0, 5;
  is problem(), undef, '... no message';
  $adv->(search_results => 'x');
  like problem(), qr/x is not a number, nothing is searched/, 'a wrong limit';

  my $L = 'cn=accesslog';
  $S->{dir}->{$L} = { objectClass => 'top' };
  my %h = ( reqAuthzID => 'uid=boss', reqDN => 'uid=jdoe', reqEnd => '20260101000001Z', reqEntryUUID => 'a14f0795-6ab6-4b73-8510-40a6c6baa49e',
	    reqMessage => 'msg', reqMod => 'mail:+ x', reqOld => 'mail: y', reqResult => 0, reqStart => '20260101000000Z', reqType => 'modify' );
  $S->{dir}->{"reqStart=20260101000000Z,$L"} = { objectClass => 'auditModify', %h };
  foreach my $f (sort keys %h) {
    search('/search/advanced', search_history => 1, search_scope => 'sub', ( $f eq 'reqDN' ? 'reqDn' : $f ) => $h{$f});
    is scalar @{ dns() }, 1, "history by $f alone";
  }
  search('/search/advanced', search_history => 1, search_scope => 'sub');
  ok ! $t->tx->res->dom->at('#searchresult'), 'no field: the form only';
};

subtest 'copy and download take their own value (B92)' => sub {
  my $K = "ou=Keys,ou=PGP,$D";
  search('/search/common', search_base_case => $K, search_filter => '(pgpKey=*)');
  my $dom = $t->tx->res->dom;
  my @pre = $dom->find('#searchresult pre')->each;
  ok @pre > 1, 'several values: ' . scalar @pre;
  my %n; $n{ $_->{id} }++ foreach @pre;
  is scalar( grep { $_ > 1 } values %n ), 0, 'each has its own id';
  is_deeply [ map { $_->parent->find('#' . $_->{id})->size && $_->previous->at('button')->{onclick} } @pre ],
    [ map { "copyToClipboard('#$_->{id}')" } @pre ], 'the buttons before it use this id';
};

subtest 'after an action: the same search (B95)' => sub {
  my $X = "ou=sort,$D";
  my %go = ( '/search/common'   => { search_base_case => $X, search_filter => '(cn=*a)' },
	     '/search/advanced' => { base_dn => $X, search_filter => '(|(cn=beta)(cn=gamma)(cn=a b&c))', search_scope => 'one', order_by => 'uidNumber' } );
  my %act = ( '/block' => 'block_dn', '/fire' => 'fire_dn', '/delete' => 'delete_dn', '/tool/moddn' => 'src_dn' );
  foreach my $path (sort keys %go) {
    search($path, %{$go{$path}});
    my $list  = dns();
    my @forms = $t->tx->res->dom->find('form')->grep( sub { $act{ $_->{action} // '' } } )->each;
    ok @$list && @forms, "$path: entries with dialogs";
    foreach my $a (sort keys %act) {
      my ($form) = grep { $_->{action} eq $a } @forms;
      my $back = $form->at('[name=search_back]')->{value};
      unlike $back, qr/csrf/, "$a: no token in it";
      $t->post_ok($a => form => { csrf_token => $tok, search_back => $back, $act{$a} => 'cn=beta,' . $X, newrdn => 'cn=b' })->status_is(302);
      $t->get_ok( $t->tx->res->headers->location )->status_is(200);
      is_deeply dns(), $list, '... the same list';
    }
  }
  $t->post_ok('/delete' => form => { csrf_token => $tok, search_back => $_, delete_dn => "cn=beta,$X" })->status_is(302)
    ->header_is( Location => '/search/common' ) foreach '//example.com/?x', 'https://example.com/', '';
};

subtest 'one dialog of each kind (R16)' => sub {
  my $X = "ou=sort,$D";
  search('/search/common', search_base_case => $X, search_filter => '(cn=*a)');
  ok @{ dns() } > 1, 'several entries';
  my $dom = $t->tx->res->dom;
  is_deeply [ map { $_->{id} } $dom->find('.modal')->each ], [ map { "modal_$_" } qw( fire delete block moddn ldif vCard ) ], 'the dialogs';
  is_deeply [ map { ( exists $_->{disabled} ? '' : 'on ' ) . $_->{value} } $dom->find('.modal button[type=submit]')->each ], [ ('') x 5 ],
    'the acting buttons have no DN and are off';
  my @item = $dom->find('button[data-bs-toggle=modal]')->each;
  is_deeply [ sort keys %{{ map { $_->{value} => 1 } @item }} ], [ sort @{ dns() } ], 'the menu items have it';
  is_deeply [ grep { ! $dom->at($_->{'data-bs-target'}) } @item ], [], '... and open an existing dialog';
};

subtest 'one form for the menus (R20)' => sub {
  my $J   = "uid=jdoe,ou=People,$D";
  my $svc = "uid=jdoe\@example.org,authorizedService=mail\@example.org,$J";
  local $S->{dir}->{$_}->{userPassword} = '{SSHA}x' foreach $J, $svc;
  search('/search/common', ldap_subtree => $J);
  my $dom = $t->tx->res->dom;
  my %id;
  $id{$_}++ foreach grep { /^dropdownMenuActions/ } @{ $dom->find('[id]')->map( attr => 'id' ) };
  ok keys %id > 1 && ! ( grep { $_ > 1 } values %id ), 'ids of the menus are not repeated';
  is $dom->find('#searchresult form')->size, 0, 'the entries have no forms';
  is $dom->find('form#search-item [name=csrf_token]')->size, 1, 'one form with one token';

  # the button of an entry, sent as a browser does
  my $press = sub ($dn, $name) {
    my ($b) = grep { $_->{value} eq $dn } $dom->find("button[form=search-item][name=$name]")->each;
    return $t->post_ok( $b->{formaction} // $dom->at('#search-item')->{action}, form => { csrf_token => $tok, $name => $dn } )->status_is(200);
  };
  $press->($svc, 'dn_to_modify')->element_exists(qq{[name=dn_to_modify][value="$svc"]}, 'modify: this entry');
  $press->($svc, 'ldap_subtree');
  is_deeply dns(), [$svc], 'subtree: from this entry down';
  $press->($svc, 'pwd_chg_dn')->element_exists(qq{[name=pwd_chg_dn][value="$svc"]}, 'password: this entry');
  $t->element_exists('[name=pwd_chg_rdn][value="jdoe@example.org"]', '... its login')
    ->element_exists('[name=pwd_chg_svc][value="mail@example.org"]', '... its service');
};

subtest 'Modify DN with empty fields (B108)' => sub {
  my $E = "cn=a\\,b,ou=sort,$D";
  my @case = ( [ { newrdn => 'cn=n', newsuperior => '' },        [ 'cn=n',     undef ], 'the place stays' ],
	       [ { newrdn => ' ',    newsuperior => " ou=x,$D" }, [ 'cn=a\,b', "ou=x,$D" ], 'the name stays' ],
	       [ { newrdn => 'cn=n', newsuperior => "ou=x,$D" }, [ 'cn=n',     "ou=x,$D" ], 'both given' ] );
  foreach ( @case ) {
    my ($f, $want, $name) = @$_;
    $S->{calls} = [];
    $t->post_ok('/tool/moddn' => form => { csrf_token => $tok, src_dn => $E, %$f })->status_is(302);
    my %o = map { ref $_ eq 'HASH' ? %$_ : $_ } @{ fake_ldap->calls('moddn')->[0] }[ 2 .. $#{ fake_ldap->calls('moddn')->[0] } ];
    is_deeply [ @o{qw( newrdn newsuperior )} ], $want, $name;
  }
};

subtest 'pages (B106)' => sub {
  my $X = "ou=many,$D";
  $S->{dir}->{$X} = { objectClass => 'top' };
  $S->{dir}->{ sprintf 'cn=m%02d,%s', $_, $X } = { objectClass => 'top', cn => sprintf('m%02d', $_), uidNumber => 100 - $_ } foreach 1 .. 23;
  my $cf = $t->app->{cfg}->{ui}->{page}->{search};
  local $cf->{pagination_size} = 5;
  my @f = ( search_base_case => $X, search_filter => '(cn=m*)' );
  my $range = sub { my $e = $t->tx->res->dom->at('#search-page'); $e ? $e->text : undef };
  my $count = sub { $t->tx->res->dom->at('h3 > span')->text };
  my $names = sub { join ' ', map { /^cn=([^,]+)/ } @{ dns() } };
  # the form of the links above the list, sent with one of its buttons
  my $go = sub ($title) {
    my $form = $t->tx->res->dom->at('form:has(.pagination)');
    my $b    = $form->at(qq{button[title="$title"]});
    return 0 if ! $b || exists $b->{disabled};
    $t->post_ok( $form->{action} => form => { ( map { $_->{name} => $_->{value} } $form->find('input')->each ), page => $b->{value} } )->status_is(200);
  };

  search('/search/common', @f);
  is $names->(), 'm01 m02 m03 m04 m05', 'first page';
  is $count->(), 23, '... the number of all entries';
  is $range->(), '1 to 5, page 1 of 5', '... what is shown';
  is $t->tx->res->dom->find('.pagination')->size, 2, '... links above and below';
  is $t->tx->res->dom->at('.pagination')->find('button:not([disabled]) > .ratio')->map('all_text')->map( sub { s/\s+//gr } )->grep( qr/\d/ )->join(' '),
    '1 2 3', '... to the near pages';
  ok ! $go->('previous page'), '... nothing before it';
  my $read = grep { $_->[1] =~ /^cn=m/ } @{ fake_ldap->calls('search') };
  is $read, 5, '... only its entries are read';

  $go->('next page');
  is $names->(), 'm06 m07 m08 m09 m10', 'next page';
  $go->('last page: 5');
  is $names->(), 'm21 m22 m23', 'last page';
  is $range->(), '21 to 23, page 5 of 5', '... what is shown';
  ok ! $go->('next page'), '... nothing after it';

  my $form = $t->tx->res->dom->find('form[action="/delete"]')->first;
  my $back = $form->at('[name=search_back]')->{value};
  $t->post_ok('/delete' => form => { csrf_token => $tok, search_back => $back, delete_dn => "cn=m21,$X" })->status_is(302);
  $t->get_ok( $t->tx->res->headers->location )->status_is(200);
  is $range->(), '21 to 23, page 5 of 5', 'after an action: the same page';

  foreach ( [ 99, 5 ], [ 0, 1 ], [ 'x', 1 ], [ '', 1 ] ) {
    search('/search/common', @f, page => $_->[0]);
    like $range->(), qr/page $_->[1] of 5/, "page '$_->[0]': $_->[1]";
  }
  search('/search/advanced', base_dn => $X, search_filter => '(cn=m*)', search_scope => 'sub', order_by => 'uidNumber', page => 2);
  is $names->(), 'm18 m17 m16 m15 m14', 'advanced: the order is that of all entries';
  $go->('next page');
  is $names->(), 'm13 m12 m11 m10 m09', '... on the next page too';
  search('/search/advanced', base_dn => $X, search_filter => '(cn=m*)', search_scope => 'sub', search_results => 7);
  is $range->(), '1 to 5, page 1 of 2', 'Search Results limits all pages';

  search('/search/common', @f, no_layout => 1);
  ok ! $t->tx->res->dom->at('form:has(.pagination) [name=no_layout]'), 'from the trees: the next page has the layout';
  unlike $t->tx->res->dom->at('[name=search_back]')->{value}, qr/no_layout/, '... and the page after an action';

  foreach ( undef, 0, 'x' ) {
    local $cf->{pagination_size} = $_;
    search('/search/common', @f);
    is scalar @{ dns() }, 23, 'pagination_size ' . ( $_ // 'not set' ) . ': 100';
    is $range->(), undef, '... one page has no links';
  }
  $S->{dir}->{"reqStart=2026010100000${_}Z,cn=accesslog"} = { objectClass => 'auditModify', reqDN => $X, reqResult => 0 } foreach 1 .. 7;
  search('/search/common', dn_to_history => $X);
  is_deeply [ map { /^reqStart=(\d+)/ } @{ dns() } ], [ map { "2026010100000$_" } 7, 6, 5, 4, 3 ], 'history: the newest first';
};

subtest 'the advanced form (B107)' => sub {
  search('/search/advanced', base_dn => $P, search_filter => '(uid=boss)', search_scope => 'sub');
  my $b = $t->tx->res->body;
  my ($form, $js, $res) = map { index $b, $_ } 'name="search_history"', 'toggleSearchHistoryVisibility()', 'id="searchresult"';
  ok $form < $js && $js < $res, 'its script is between the form and the result';
};

done_testing;
