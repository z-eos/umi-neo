# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# transliteration of names (B122): the official table for Ukrainian ones

use Mojo::Base -strict, -signatures;

use Test::More;
use Mojo::Util qw( encode );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

binmode Test::More->builder->$_, ':utf8' foreach qw( output failure_output );

my $S = \%Test::Umi::FakeLDAP::S;
my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
my $c = $t->app->build_controller;

sub name (@parts) { join ' ', $c->h_translit_name(@parts) }

subtest 'examples of the official table' => sub {
  my %is = ( 'Алушта' => 'Alushta', 'Гадяч' => 'Hadiach', 'Згурський' => 'Zghurskyi', 'Розгон' => 'Rozghon',
	     'Ґалаґан' => 'Galagan', 'Єнакієве' => 'Yenakiieve', 'Гаєвич' => 'Haievych', 'Житомир' => 'Zhytomyr',
	     'Їжакевич' => 'Yizhakevych', 'Кадиївка' => 'Kadyivka', "Мар'їне" => 'Marine', 'Йосипівка' => 'Yosypivka',
	     'Стрий' => 'Stryi', 'Харків' => 'Kharkiv', 'Щербухи' => 'Shcherbukhy', 'Юрій' => 'Yurii',
	     'Корюківка' => 'Koriukivka', 'Яготин' => 'Yahotyn', 'Костянтин' => 'Kostiantyn', "Знам'янка" => 'Znamianka',
	     'Феодосія' => 'Feodosiia' );
  is name($_), $is{$_}, $_ foreach sort keys %is;
};

subtest 'whose name is it' => sub {
  is name('Григорій', 'Гнатюк'), 'Hryhorii Hnatiuk', 'Ukrainian';
  is name('Дмитро', 'Кличко'), 'Dmytro Klychko', '... without a letter that only Ukrainian has';
  is name('Основа', 'Квітка-Яценко'), 'Osnova Kvitka-Yatsenko', '... with a dash';
  is name("Мар\x{2019}яна", 'Коваль2'), 'Mariana Koval2', '... with another apostrophe and a number';
  is name(map { encode 'UTF-8', $_ } 'Сергій', 'Гриб'), 'Serhii Hryb', '... as bytes';
  is name('Сергей', 'Рыжов'), 'Sergey Ryzhov', 'ы in one part: the whole name as before';
  is name('Пётр', 'Гагарин'), 'Pyotr Gagarin', 'ё';
  is name('Јован', 'Гашић'), $c->h_translit('Јован Гашић'), 'letters of another alphabet';
  is name('Jürgen', 'Groß'), $c->h_translit('Jürgen Groß'), 'no Cyrillic at all';
  is $c->h_translit('Гнатюк'), 'Gnatyuk', 'h_translit itself is as before';
};

subtest 'new user' => sub {
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  $t->get_ok('/tool/ldif-import');
  my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
  $t->post_ok('/profile/new' => form => { givenName => 'Григорій', sn => 'Гнатюк', title => 'CEO', l => 'Kyiv', mail => 'h@example.org',
					  umiUserDateOfEmployment => '2020-01-01', umiUserDateOfBirth => '1990-01-01', umiUserGender => 1,
					  umiUserCountryOfResidence => 'UA', csrf_token => $tok })->status_is(200);
  my ($add) = grep { $_->[0] eq 'add' } @{ fake_ldap->calls };
  ok $add, 'added' or return;
  like $add->[1], qr/^uid=hryhorii\.hnatiuk,/, 'DN';
  my %a = @{ $add->[2]->{attrs} // $add->[2]->{attr} };
  is_deeply [ @a{qw( uid cn gecos homeDirectory givenName )} ],
    [ 'hryhorii.hnatiuk', ('Hryhorii Hnatiuk') x 2, '/usr/local/home/hryhorii.hnatiuk', 'Григорій' ], 'attributes';
};

done_testing;
