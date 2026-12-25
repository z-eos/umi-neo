# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# GPG key generator: "replace keys" deletes only the keys Umi made for the
# logged in user before (B61)

use Mojo::Base -strict, -signatures;

use Test::More;
use File::Temp qw( tempdir );
use File::Which qw( which );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

plan skip_all => 'needs gpg' unless which('gpg');

my $S   = \%Test::Umi::FakeLDAP::S;
my $ME  = 'uid=plain,ou=People,dc=example,dc=org';
my $PGP = 'ou=Keys,ou=PGP,dc=example,dc=org';
my $ON  = 'by umi on 20250102030405';
my %pgp = ( A1 => "Plain Test ($ON) <plain\@example.org>",
	    A2 => 'Plain Test (by umi on 20250602030405) <plain@example.org>',
	    B1 => 'Plain Test (work) <plain@example.org>',
	    B2 => "Complain Tester ($ON) <plain\@example.org>",
	    B3 => "Plain Test ($ON) <other\@example.org>",
	    B4 => "Plain Test ($ON)",
	    B5 => "Some Other ($ON) <no email>",
	    B6 => "Test ($ON)" );
my ($t, $tok);

# a new session, keys %pgp in LDAP
sub login (%attr) {
  $t = Test::Umi->new(ldap => sub ($S) {
			$S->{dir} = directory($S);
			$S->{dir}->{"pgpCertID=$_,$PGP"} = { objectClass => ['pgpKeyInfo'], pgpCertID => $_, pgpUserID => $pgp{$_} } foreach keys %pgp;
			my $me = $S->{dir}->{$ME};
			defined $attr{$_} ? ( $me->{$_} = $attr{$_} ) : delete $me->{$_} foreach keys %attr;
		      });
  $t->post_ok('/login' => form => { username => 'plain', password => 'secret' })->status_is(302);
  $tok = $t->get_ok('/tool/keygen/gpg')->status_is(200)->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
}
sub generate (%f) { $t->post_ok('/tool/keygen/gpg' => form => { key_type => 'eddsa', %f, csrf_token => $tok })->status_is(200) }
sub writes  () { [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } ] }
sub deleted () { [ sort map { $_->[1] =~ /^pgpCertID=(\w+)/ } grep { $_->[0] eq 'delete' } @{ writes() } ] }
sub user_id () { my ($w) = grep { $_->[0] eq 'add' } @{ writes() }; my %a = @{ $w->[2]->{attrs} }; ref $a{pgpUserID} ? $a{pgpUserID}->[0] : $a{pgpUserID} }

subtest 'replace keys' => sub {
  login( mail => 'plain@example.org' );
  generate( replace_keys => 'on' )->content_like(qr/BEGIN PGP PRIVATE KEY BLOCK/);
  is_deeply deleted(), [qw( A1 A2 )], 'only those of the user made by Umi';
  is_deeply [ map { $_->[0] } @{ writes() } ], [qw( add delete delete )], 'the new one is added first';
  like user_id(), qr/^Plain Test \(by umi on \d{14}\) <plain\@example\.org>$/, 'the new key';
};

subtest 'the new key is refused' => sub {
  login( mail => 'plain@example.org' );
  $S->{add_fail} = qr/^pgpCertID=/;
  generate( replace_keys => 'on' )->content_like(qr/pgpCertID=\w+,\Q$PGP\E.*admin note/s, 'error shown');
  is_deeply deleted(), [], 'none deleted';
};

subtest 'the new key can not be made' => sub {
  login( mail => 'plain@example.org' );
  local $ENV{PATH} = tempdir(CLEANUP => 1);	# no gpg there
  generate( replace_keys => 'on' )->content_like(qr/The key could not be made. Nothing is changed/)->content_unlike(qr/BEGIN PGP/);
  is_deeply writes(), [], 'nothing written';
};

subtest 'no mail' => sub {
  login( mail => undef );
  generate( replace_keys => 'on' )->content_like(qr/can not be told from those of a namesake.*pgpCertID=B4/s);
  is_deeply deleted(), [], 'none deleted';
  like user_id(), qr/^Plain Test \(by umi on \d{14}\)$/, 'the new key has the name only';
};

subtest 'no givenName' => sub {
  login( mail => undef, givenName => undef );
  generate( replace_keys => 'on' )->content_like(qr/namesake.*pgpCertID=B6/s);
  like user_id(), qr/^Test \(by umi on \d{14}\)$/, 'sn only';
};

subtest 'keys not to be replaced' => sub {
  foreach my $f ( { replace_keys => 'off' }, {} ) {
    login( mail => 'plain@example.org' );
    generate(%$f)->content_like(qr/BEGIN PGP PRIVATE KEY BLOCK/);
    is_deeply writes(), [], 'nothing written';
  }
};

done_testing;
