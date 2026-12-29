# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# vCard of a user: Umi::VCard, h_vcard, GET /profile/vcard, the window of
# the search page and the profile page (B120)

use Mojo::Base -strict, -signatures;
use utf8;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Umi::VCard qw( vcard );

sub lines ($text) { [ split /\r\n/, $text ] }

subtest 'Umi::VCard' => sub {
  is vcard({ given => 'Іван', family => 'Мельник' }),
    join("\r\n", 'BEGIN:VCARD', 'VERSION:3.0', 'N:Мельник;Іван;;;', 'FN:Іван Мельник', 'END:VCARD', ''),
    'names only';
  is_deeply lines(vcard({ given => 'A;b', family => 'C,d\\e', title => "Head\r\nof IT\n", org => 'X, Y; Z',
			  city => 'Київ', country => 'Ukraine',
			  phone => [ '+380 1', "2\nTEL:3" ], mobile => [ '+3805', '', undef ],
			  mail => [ 'a@b.c', 'A@b.c', 'd@b.c' ] })),
    [ 'BEGIN:VCARD', 'VERSION:3.0', 'N:C\\,d\\\\e;A\\;b;;;', 'FN:A\\;b C\\,d\\\\e', 'TITLE:Head\\nof IT',
      'ORG:X\\, Y\\; Z', 'TEL;TYPE=WORK:+380 1', 'TEL;TYPE=WORK:2TEL:3', 'TEL;TYPE=CELL:+3805',
      'EMAIL;TYPE=INTERNET:a@b.c', 'EMAIL;TYPE=INTERNET:d@b.c', 'ADR;TYPE=WORK:;;;Київ;;;Ukraine', 'END:VCARD' ],
    'escaped, a line break makes no new line, twice is once';
  is_deeply [ grep { /IMPP|URL|NOTE/ } @{lines(vcard({ name => 'x', im => [
    'xmpp://a@b.c', 'xmpp:A@b.c', 'https://t.me/a', 'skype:a', 'ask Ann' ] }))} ],
    [ 'IMPP:xmpp:a@b.c', 'URL:https://t.me/a', 'IMPP:skype:a', 'NOTE:ask Ann' ], 'messengers';
  like vcard({ name => 'jdoe' }), qr/^FN:jdoe\r$/m, 'always a full name';
};

my $D = 'dc=example,dc=org';
my $J = "uid=jdoe,ou=People,$D";
my $t = Test::Umi->new(ldap => sub ($S) {
  my $d = $S->{dir} = directory($S);
  $d->{"ou=horns,ou=Organizations,$D"} = { objectClass => 'organizationalUnit', ou => 'horns',
					   physicalDeliveryOfficeName => 'Horns & Hooves' };
  $d->{$J} = { %{ $d->{$J} }, givenName => 'John', sn => 'Doe', gecos => 'Old Name', title => "Head\nof IT",
	       o => "ou=horns,ou=Organizations,$D", l => 'Kyiv', umiUserCountryOfResidence => 'UA',
	       telephoneNumber => '+380441', mobile => '+380501', mail => 'JDoe@example.org',
	       jpegPhoto => 'xxPHOTOxx', umiUserIm => [ 'https://t.me/jdoe', 'xmpp://jdoe@im.example.org' ] };
  my $x = "authorizedService=xmpp\@example.org,$J";
  $d->{"uid=$_,$x"} = { objectClass => 'authorizedServiceObject', uid => $_,
			authorizedService => 'xmpp@example.org' } foreach qw( jdoe@im.example.org jdoe2 );
});

my @want = ( 'BEGIN:VCARD', 'VERSION:3.0', 'N:Doe;John;;;', 'FN:John Doe', 'TITLE:Head\\nof IT',
	     'ORG:Horns & Hooves', 'TEL;TYPE=WORK:+380441', 'TEL;TYPE=CELL:+380501',
	     'EMAIL;TYPE=INTERNET:JDoe@example.org', 'ADR;TYPE=WORK:;;;Kyiv;;;Ukraine',
	     'URL:https://t.me/jdoe', 'IMPP:xmpp:jdoe@im.example.org', 'IMPP:xmpp:jdoe2@example.org', 'END:VCARD' );

$t->get_ok('/profile/vcard' => form => { dn => $J })->status_is(302, 'not without a login');

foreach my $who (qw( boss plain )) {
  subtest "asked by $who" => sub {
    $t->get_ok('/logout');
    $t->post_ok('/login' => form => { username => $who, password => 'secret' })->status_is(302);
    $t->get_ok('/profile/vcard' => form => { dn => $J })->status_is(200)->json_is('/file' => 'jdoe.vcf')
      ->json_like('/qr' => qr/^iVBOR/);
    is_deeply [ sort @{lines($t->tx->res->json->{vcard})} ], [ sort @want ], 'vCard';
  };
}

$t->get_ok('/logout');
$t->post_ok('/login' => form => { username => 'boss', password => 'secret' });
$t->get_ok('/profile/vcard' => form => { dn => $_ })->status_is(400)->json_is('/vcard' => undef)
  foreach '', $D, "ou=People,$D", "authorizedService=mail\@example.org,$J", "cn=admins,ou=group,$D";
$t->get_ok('/profile/vcard' => form => { dn => "uid=nobody,ou=People,$D" })->status_is(404)->json_has('/error');

{
  local $Test::Umi::FakeLDAP::S{dir}->{$J}->{title} = 'x' x 4000;
  $t->get_ok('/profile/vcard' => form => { dn => $J })->status_is(200)->json_like('/vcard' => qr/xxx/)
    ->json_is('/qr' => undef)->json_like('/error' => qr/too long/);
}

$t->get_ok('/profile/jdoe')->status_is(200);
my $text = $t->tx->res->dom->at('textarea[id^=vcard_]')->text =~ s/\r?\n/\r\n/gr;
is_deeply [ sort grep { length } @{lines($text)} ], [ sort @want ], 'the profile page has the same vCard';

$t->get_ok('/search/common' => form => { search_filter => '(uid=jdoe)', ldapsearch_base => "ou=People,$D",
					ldapsearch_scope => 'sub' })->status_is(200)
  ->element_exists(qq{button[name=vCard][value="$J"][data-bs-target="#modal_vCard"]:not(.disabled)})
  ->element_count_is('#modal_vCard', 1);

done_testing;
