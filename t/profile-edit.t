# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# phone numbers, IM (B8) and email addresses (B119) in the profile edit
# form, OpenVPN iroute in the new service form (B7)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $R = 'uid=boss,ou=People,dc=example,dc=org';

my $t = Test::Umi->new(ldap => sub ($S) {
  $S->{dir} = directory($S);
  %{ $S->{dir}->{$R} } = ( %{ $S->{dir}->{$R} }, givenName => 'Big', sn => 'Boss', title => 'CEO', l => 'Kyiv',
			   mail => 'boss@example.org',
			   umiUserGender => 1, umiUserCountryOfResidence => 'UA',
			   umiUserDateOfEmployment => '20200101000000Z' );
});
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);

# the edit form as opened, its fields as a browser would send them, with
# changes; returns what is written: { add|delete|replace => { attr => value } }
sub edit ($phones, $im, %change) {
  my $e = $S->{dir}->{$R};
  delete @$e{qw( telephoneNumber umiUserIm )};
  $e->{telephoneNumber} = $phones if $phones;
  $e->{umiUserIm}       = $im     if $im;
  $t->get_ok('/profile/modify/boss')->status_is(200);
  my %f;
  $t->tx->res->dom->find('form.single-new-modify-template [name]')->each(sub ($i, $n) {
    return if ($i->{type} // '') =~ /^(?:file|submit)$/;
    my $v = $i->val;
    $f{ $i->{name} } = ( ref $v ? $v->[0] : $v ) // '';
  });
  $S->{calls} = [];
  $t->post_ok('/profile/modify' => form => { %f, %change, jpegPhoto => { content => '', filename => '' } })->status_is(200);
  my $m = fake_ldap->calls('modify');
  return undef unless @$m;
  my %c = @{ $m->[0]->[2]->{changes} };
  $c{$_} = { @{ $c{$_} } } for keys %c;
  for my $o ( values %c ) { ref && ( $_ = [ sort @$_ ] ) for values %$o }
  return \%c;
}

my ($A, $B, $C) = qw( +380441234567 +12034567899 +4930123456 );
my ($X, $Y)     = qw( https://t.me/boss xmpp://boss@example.org );

subtest 'phone numbers' => sub {
  is_deeply edit([ $A, $B ], undef, telephoneNumber => $A), { replace => { telephoneNumber => [ $A ] } }, 'one removed';
  is_deeply edit([ $A ], undef, telephoneNumber => "$A, $B"), { replace => { telephoneNumber => [ $B, $A ] } }, 'one added';
  is_deeply edit([ $A, $B ], undef, telephoneNumber => "$A, $C"), { replace => { telephoneNumber => [ $A, $C ] } },
    'one replaced';
  is_deeply edit(undef, undef, telephoneNumber => $A), { add => { telephoneNumber => [ $A ] } }, 'the first one';
  is_deeply edit([ $A, $B ], undef, telephoneNumber => ''), { delete => { telephoneNumber => [] } }, 'field cleared: all removed';
  is_deeply edit([ $A, $B ], undef, telephoneNumber => "$B, $A"), undef, 'other order: no change';
  is_deeply edit([ '+38 044 1234567' ], undef, telephoneNumber => "+38 044 1234567, $B"),
    { replace => { telephoneNumber => [ $B, $A ] } }, 'old format: rewritten when the field is changed';
};

subtest 'wrong phone numbers: nothing saved' => sub {
  for ( [ "$A, +1-203-456", 'Invalid characters' ], [ "$A, 123", 'Must be between 7 and 15' ] ) {
    my ($in, $msg) = @$_;
    is edit([ $A, $B ], undef, telephoneNumber => $in, title => 'x'), undef, "$in: nothing written";
    $t->content_like(qr/\Q$msg\E/, '... the form shows the error')
      ->element_exists("input[name=\"telephoneNumber\"][value=\"$in\"]", '... and what was typed');
  }
};

subtest 'untouched phone field' => sub {
  is_deeply edit([ '+38-044', '12 34' ], undef, title => 'x'), { replace => { title => 'x' } },
    'numbers in another format: not checked, not rewritten';
};

subtest 'IM addresses' => sub {
  is_deeply edit(undef, [ $X, $Y ], umiUserIm => $X), { replace => { umiUserIm => [ $X ] } }, 'one removed';
  is_deeply edit(undef, [ $X ], umiUserIm => "$X, $Y"), { replace => { umiUserIm => [ $X, $Y ] } }, 'one added';
  is_deeply edit(undef, [ $X, $Y ], umiUserIm => ''), { delete => { umiUserIm => [] } }, 'field cleared: all removed';
  is_deeply edit(undef, [ $X ], umiUserIm => ", $X,, $Y ,"), { replace => { umiUserIm => [ $X, $Y ] } }, 'empty items ignored';
  is_deeply edit(undef, [ $X ], umiUserIm => $X), undef, 'untouched';
};

subtest 'email addresses' => sub {
  my ($M, $N) = qw( boss@example.org big.boss@example.org );
  my $e = $S->{dir}->{$R};
  for ( [ [ $M ], $N => [ $N ], 'changed' ], [ [ $M ], "$M, $N" => [ $N, $M ], 'one added' ],
	[ [ $M, $N ], $N => [ $N ], 'one removed' ], [ [ $M, $N ], "$M, $N" => undef, 'untouched' ],
	[ [ $M, $N ], ' , ' => undef, 'none: refused' ] ) {
    my ($was, $in, $want, $name) = @$_;
    $e->{mail} = $was;
    is_deeply edit(undef, undef, mail => $in), $want && { replace => { mail => $want } }, $name;
  }
  $t->content_like(qr/Email is required/, '... with the message');
  $e->{mail} = [ $M, $N ];
  $t->get_ok('/profile/modify/boss')->element_exists(qq{input[name="mail"][value="$M, $N"]}, 'the form shows all of them');
  $e->{mail} = $M;
};

subtest 'OpenVPN iroute' => sub {
  $t->get_ok('/tool/ldif-import');
  my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  my $try = sub ($iroute) {
    $t->post_ok('/profile/newsvc' => form => { dn_to_new_svc => $R, authorizedService => 'ovpn', associatedDomain => 'example.org',
					       umiOvpnCfgIfconfigPush => '10.0.0.1 10.0.0.2', umiOvpnCfgIroute => $iroute,
					       csrf_token => $tok })->status_is(200);
    return $t->tx->res->body =~ /wrong network address/ ? 0 : 1;
  };
  ok   $try->($_), "accepted: $_" for '10.1.2.0', '10.1.2.0 255.255.255.0';
  ok ! $try->($_), "refused: $_"  for '10.1.2', '10.1.2.0/24', '10.1.2.0 255.255.255', '10.1.2.0 255.255.255.0 1', 'x';
};

done_testing;
