# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# QR codes of a text, a vCard, a Wi-Fi network, an email and a phone
# number (S33)

use Mojo::Base -strict, -signatures;
use utf8;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Umi::QRText qw( qr_text );
use Umi::Redact qw( redact );

subtest 'Umi::QRText' => sub {
  my @t = (
    [ text  => { toqr => " a\nб " }, " a\nб " ],
    [ wifi  => { ssid => 'Guest', encryption => 'WPA', wifi_password => 'secret12' }, 'WIFI:T:WPA;S:Guest;P:secret12;;' ],
    [ wifi  => { ssid => 'a;b:c', encryption => 'WEP', wifi_password => 'x\\,"y ', hidden => 1 },
      'WIFI:T:WEP;S:a\\;b\\:c;P:x\\\\\\,\\"y ;H:true;;' ],
    [ wifi  => { ssid => 'Open', encryption => 'nopass', wifi_password => 'left' }, 'WIFI:T:nopass;S:Open;;' ],
    [ email => { mail_to => ' ann@example.org ' }, 'mailto:ann@example.org' ],
    [ email => { mail_to => 'a?b@example.org', subject => 'Hi & bye', body => "Привіт\nx=1" },
      'mailto:a%3Fb@example.org?subject=Hi%20%26%20bye&body=%D0%9F%D1%80%D0%B8%D0%B2%D1%96%D1%82%0D%0Ax%3D1' ],
    [ phone => { number => '+380 (44) 123-45-67' }, 'tel:+380441234567' ] );
  is qr_text($_->[0], $_->[1]), $_->[2], $_->[2] foreach @t;
  is qr_text('sms', {}), undef, 'no such type';
  my $v = qr_text(vcard => { givenName => 'Ann', sn => 'Lee', mobile => '+1, +2', mail => 'a@b.c, d@b.c',
			     umiUserIm => "https://t.me/a\r\nxmpp://a\@b.c" });
  is_deeply [ grep { /^(?:FN|TEL|EMAIL|URL|IMPP)/ } split /\r\n/, $v ],
    [ 'FN:Ann Lee', 'TEL;TYPE=CELL:+1', 'TEL;TYPE=CELL:+2', 'EMAIL;TYPE=INTERNET:a@b.c', 'EMAIL;TYPE=INTERNET:d@b.c',
      'URL:https://t.me/a', 'IMPP:xmpp:a@b.c' ], 'vCard: several phones, addresses, messengers';
};

subtest 'the password is masked in the debug output' => sub {
  my %w = ( ssid => 'P:x;y', encryption => 'WPA', wifi_password => 'S3c;r\\et' );
  is redact(qr_text(wifi => \%w)), 'WIFI:T:WPA;S:P\\:x\\;y;P:***;;', 'in the text';
  is redact(\%w)->{wifi_password}, '***', 'in the fields';
  is redact(qr_text(wifi => { ssid => 'Open', encryption => 'nopass' })), 'WIFI:T:nopass;S:Open;;', 'no password';
};

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'plain', password => 'secret' })->status_is(302);
my $token = $t->get_ok('/tool/qrcode')->status_is(200)->element_exists('#pane_text.active')
  ->element_count_is('.tab-pane', 5)->element_count_is('.tab-pane.active', 1)->element_exists_not('#result')
  ->tx->res->dom->at('[name=csrf_token]')->val;

sub send_form (%f) { $t->post_ok('/tool/qrcode' => form => { %f, csrf_token => $token })->status_is(200) }
sub text () { my $e = $t->tx->res->dom->at('#result pre'); $e ? $e->text : undef }

my %ok = ( text  => { toqr => 'Hello' },
	   vcard => { sn => 'Lee' },
	   wifi  => { ssid => 'Guest', encryption => 'WPA', wifi_password => 'S3cret12' },
	   email => { mail_to => 'ann@example.org' },
	   phone => { number => '+380441234567' } );
foreach my $type ( sort keys %ok ) {
  subtest $type => sub {
    my %f = %{ $ok{$type} };
    send_form(type => $type, %f, mod => 7)->element_exists("#pane_$type.active")->element_exists('#result img')
      ->element_exists_not('.is-invalid');
    is text(), qr_text($type, \%f) =~ s/\r\n/\n/gr, 'the text' if $type ne 'vcard';
    is $t->tx->res->dom->at("#pane_$type [name=mod]")->val, 7, 'the size is kept';
    # a browser drops the line break right after <textarea>
    is $t->tx->res->dom->at("#pane_$type [name=$_]")->val =~ s/^\n//r, $f{$_}, "$_ is kept" foreach sort keys %f;

    my @marked = sort map { $_->ancestors('.row')->first->at('input, select, textarea')->{name} }
      $t->tx->res->dom->find("#pane_$type i.fa-bookmark")->each;
    is_deeply \@marked, [ sort keys %f ], "marked: @marked";
    foreach my $n (@marked) {
      send_form(type => $type, %f, $n => '')->element_exists_not('#result')
	->element_exists("#pane_$type.active [name=$n].is-invalid ~ .invalid-feedback");
      is $t->tx->res->dom->find('.is-invalid')->size, 1, "refused without $n only";
    }
  };
}

send_form(type => 'wifi', ssid => 'Open', encryption => 'nopass');
is text(), 'WIFI:T:nopass;S:Open;;', 'no encryption, no password';
send_form(type => 'email', mail_to => 'nobody')->element_exists('#mail_to.is-invalid');
send_form(type => 'phone', number => 'call me')->element_exists('#number.is-invalid');
send_form(toqr => 'x' x 5000)->element_exists('#result.alert-danger');
send_form(toqr => 'x', mod => 100000)->element_exists('#mod_text[value="5"]');
send_form(toqr => '<b>"x"</b>')->element_exists_not('#result b');
is text(), '<b>"x"</b>', 'markup is text';

subtest 'links' => sub {
  $t->get_ok('/tool/qrcode?toqr=Hi%20there&mod=5')->status_is(200)->element_exists('#result img');
  is text(), 'Hi there', 'a text can be in the address';
  my ($href) = $t->app->build_controller->h_btns_cp_save_from_element('x', 'x.vcf', undef, undef, undef, "Привіт\n& bye")
    =~ /href="([^"]+)"/;
  $t->get_ok($href)->status_is(200);
  is text(), "Привіт\n& bye", 'the QR button beside a text';
  $t->get_ok('/tool/qrcode?type=wifi&ssid=Guest&encryption=WPA&wifi_password=S3cret12')->status_is(200)
    ->element_exists('#pane_wifi.active')->element_exists_not('#result')->content_unlike(qr/S3cret12/);
};

done_testing;
