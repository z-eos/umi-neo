# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# output escaping: LDAP values and request input are text; only markup
# built with Umi::Html (h_html) is printed as is

use Mojo::Base -strict, -signatures;

use Mojo::JSON qw( decode_json encode_json );
use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );

use Umi::Html;

my $S     = \%Test::Umi::FakeLDAP::S;
my $P     = 'ou=People,dc=example,dc=org';
my $IMG   = '<img src=x onerror=alert(1)>';
my $IMG_E = '&lt;img src=x onerror=alert(1)&gt;';

sub admin {
  my $t = Test::Umi->new;
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  return $t;
}

subtest 'Umi::Html' => sub {
  my $h = Umi::Html->fmt('<mark>%s</mark> %s', $IMG, Umi::Html->new('<b>ok</b>'));
  is "$h", "<mark>$IMG_E</mark> <b>ok</b>", 'arguments escaped, markup arguments kept';
  is Umi::Html::esc(undef), '', 'undef is empty';
  isa_ok $h, 'Mojo::ByteStream', 'printed as is by <%= %>';
  my $d = Umi::Html::freeze({ ok => [ $h, 'text' ] });
  is_deeply decode_json(encode_json($d)), { ok => [ { html => "$h" }, 'text' ] }, 'freeze: markup survives JSON';
};

subtest 'h_msg' => sub {
  my $c = Test::Umi->new->app->build_controller;
  my $m = Umi::Html->new('<b>x</b>');
  is $c->h_msg($IMG), $IMG, 'text stays text (escaped by <%= %>)';
  ok !ref $c->h_msg($IMG), '... not marked';
  is $c->h_msg($m), $m, 'markup kept';
  isa_ok $c->h_msg({ html => '<b>x</b>' }), 'Mojo::ByteStream', 'markup back from the session';
  is $c->h_msg({ html => $m }), $m, 'Ldap result hash: its html';
  like $c->h_msg({ a => 1 }), qr/a.*1/s, 'other structures dumped as text';
};

subtest 'helpers' => sub {
  my $c = Test::Umi->new->app->build_controller;

  my $dn = $c->h_rewrite_dn("uid=<b>x</b>,$P", '<i></i>');
  is "$dn", '&lt;b&gt;x&lt;/b&gt;<i></i>People', 'h_rewrite_dn: values escaped';
  is "" . $c->h_rewrite_dn("cn=a,uid=b,$P", '<i></i>'), 'a<i></i>b<i></i>People', 'h_rewrite_dn: delimiter kept';

  is $c->h_subst_attr_value('x', $IMG, {}), $IMG, 'h_subst_attr_value: no substitute: text';
  my $s = $c->h_subst_attr_value('st', '<1>', { st => { '<1>' => '<on>' } });
  like "$s", qr/^&lt;on&gt; <span .*&lt;1&gt;<\/span>$/, 'h_subst_attr_value: substitute and value escaped';

  isa_ok $c->h_as_struct_decode({}, 'title'), 'Mojo::ByteStream', 'h_as_struct_decode: placeholder is markup';
  is $c->h_as_struct_decode({ title => [ $IMG ] }, 'title'), $IMG, 'h_as_struct_decode: value is text';

  my $b = $c->h_btns_cp_save_from_element("x');alert(1);//", "a'b\".vcf");
  unlike $b, qr/alert\(1\)|a'b/, 'h_btns_cp_save_from_element: no quote breaks out of onclick';

  like "" . $c->h_np('<x>'), qr{^<pre class="">[^<]*&lt;x&gt;[^<]*</pre>$}, 'h_np: dump escaped';
};

subtest 'Ldap error block' => sub {
  my $l = Umi::Ldap->new(Test::Umi->new->app, 'jdoe', 'secret');
  my $m = Test::Umi::FakeLDAP::Msg->new(68, 'exists');
  $m->{server_error} = $IMG;
  $m->{matchedDN}    = $IMG;
  my $e = $l->err($m, 0, $IMG)->{html};
  isa_ok $e, 'Mojo::ByteStream';
  unlike "$e", qr/<img/, 'DN, matchedDN and server error escaped';
};

subtest 'search result' => sub {
  my $t = admin();
  $S->{users}->{"uid=plain,$P"}->{attrs}->{description} = $IMG;
  $t->get_ok('/search/common' => form => { search_filter => '(uid=plain)', search_base_case => $P })
    ->status_is(200)
    ->element_exists_not('img[onerror]', 'attribute value not rendered as markup')
    ->content_like(qr/\Q$IMG_E\E/, 'attribute value shown as text');

  $S->{users}->{"uid=<b>x</b>,$P"} = { pwd => 'x', attrs => { uid => '<b>x</b>', gidNumber => 10012 } };
  $t->get_ok('/search/common' => form => { search_filter => '(uid=<b>x</b>)', search_base_case => $P })
    ->status_is(200)
    ->content_unlike(qr{<b>x</b>}, 'DN not rendered as markup')
    ->content_like(qr{&lt;b&gt;x&lt;/b&gt;}, 'DN shown as text');
};

subtest 'profile' => sub {
  my $t = admin();
  my $a = $S->{users}->{"uid=plain,$P"}->{attrs};
  $a->{title}           = '<script>alert("t")</script>';
  $a->{mail}            = '"><svg onload=alert(2)>@example.org';
  $a->{telephoneNumber} = [ '+1', $IMG ];
  $t->get_ok('/profile/plain')->status_is(200)
    ->content_unlike(qr/<script>alert\("t"\)/, 'title escaped')
    ->element_exists_not('svg[onload]', 'mail escaped')
    ->element_exists_not('img[onerror]', 'telephone numbers escaped')
    ->element_exists('a[href^="mailto:"]', 'mail is still a link');
};

subtest 'reflected input in messages' => sub {
  my $t = admin();
  $t->get_ok('/tool/pwdgen' => form => { pwd_alg => 'alg-userdefined', pwd_userdefined => $IMG,
					 q => '<script>alert(3)</script>' })
    ->status_is(200)
    ->element_exists_not('img[onerror]', 'password echoed as text')
    ->content_unlike(qr/<script>alert\(3\)/, 'query dump escaped')
    ->element_exists('#message span.badge', 'message markup still rendered')
    ->text_is('#message span.badge' => $IMG, 'with the value inside as text');
};

subtest 'markup in a message across a redirect' => sub {
  my $t = admin();
  $t->app->routes->get('/_t/flash' => sub ($c) {
			 $c->flash(debug => { ok => [ $c->h_html('<b id="m">%s</b>', '<i>'), '<u>text</u>' ] });
			 $c->redirect_to('/');
		       });
  my $ch = $t->app->routes->children;
  unshift @$ch, pop @$ch;   # before the catch-all 404 route
  $t->get_ok('/_t/flash')->status_is(302);
  $t->get_ok('/')->status_is(200)
    ->text_is('#message b#m' => '<i>', 'markup kept, its value text')
    ->element_exists_not('#message u', 'plain item still text');
};

done_testing;
