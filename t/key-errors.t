# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# a service account without an SSH key (B16); errors of ssh-keygen and of
# its temporary files are told (B20)

use Mojo::Base -strict, -signatures;

# undef: the real one
our $unlink;
BEGIN { *CORE::GLOBAL::unlink = sub { $main::unlink ? $main::unlink->(@_) : CORE::unlink(@_) } }

use Test::More;
use File::Temp qw( tempdir );
use File::Which qw( which );
use Mojo::File qw( path );
use Mojo::Util qw( dumper );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $t = Test::Umi->new(ldap => sub ($S) {
  $S->{dir} = directory($S);
  push @{$S->{schema}->{objectclasses}}, { name => 'ldapPublicKey', sup => ['top'], may => [qw( sshPublicKey uid )] };
});
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
my $tok = $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
sub files () { [ sort glob '/tmp/.umi-ssh.*' ] }

subtest 'a service with an SSH key, which is not given (B16)' => sub {
  my $as = $t->app->cfg->{ldap}->{authorizedService};
  local $as->{git} = { %{ $as->{'ssh-acc'} }, descr => 'Git', uidNumberShift => 40000 };
  my $add = sub (%f) {
    $S->{calls} = [];
    $t->post_ok('/profile/newsvc' => form => { csrf_token => $tok, dn_to_new_svc => "uid=plain,$P", authorizedService => 'git',
					       associatedDomain => 'example.org', login => 'k1', %f })->status_is(200);
    my ($a) = grep { $_->[1] =~ /^uid=/ } @{ fake_ldap->calls('add') };
    return { @{ $a->[2]->{attrs} } };
  };
  my $a = $add->();
  ok $a->{uid}, 'the account is added';
  ok ! exists $a->{sshPublicKey}, '... without sshPublicKey';
  unlike dumper($a), qr/ARRAY\(0x/, '... and no ARRAY(0x...)';
  is_deeply $add->( sshKeyText => 'ssh-rsa AAA x' )->{sshPublicKey}, ['ssh-rsa AAA x'], 'a given key is written';
};

SKIP: {
  skip 'ssh-keygen not found', 1 if ! which('ssh-keygen');
  my $key = qr/BEGIN OPENSSH PRIVATE KEY/;
  my $before = files();

  subtest 'ssh-keygen' => sub {
    $t->get_ok('/tool/keygen/ssh?key_type=Ed25519')->status_is(200)->content_like($key)->element_exists_not('#debug-error');
    is_deeply files(), $before, 'no file stays';
    $t->get_ok('/tool/keygen/ssh?key_type=nosuch')->status_is(200)->content_unlike($key)
      ->text_like('#debug-error code' => qr/ssh-keygen .*nosuch/, 'it fails: the error, not a page 500');

    my $bin = tempdir( CLEANUP => 1 );
    path($bin, 'ssh-keygen')->spew(qq{#!/bin/sh\nwhile [ "\$1" != -f ]; do shift; done\n: > "\$2"\nexit 3\n})->chmod(0755);
    local $ENV{PATH} = "$bin:$ENV{PATH}";
    $t->get_ok('/tool/keygen/ssh?key_type=Ed25519')->status_is(200)->content_unlike($key)->element_exists('#debug-error', 'it fails silently: an error too');
    is_deeply files(), $before, '... what it has made is deleted';
  };

  subtest 'a temporary file can not be deleted' => sub {
    my @kept;
    local $unlink = sub (@f) { if ( grep { /umi-ssh/ } @f ) { push @kept, @f; $! = 1; return 0 } CORE::unlink(@f) };
    $t->get_ok('/tool/keygen/ssh?key_type=Ed25519')->status_is(200)->content_like($key, 'the key is good')
      ->content_like(qr/\Q$kept[0]\E<\/code> is not deleted: .*Delete it by hand/, 'the file is named');
    is scalar @kept, 2, 'both files';
    CORE::unlink(@kept);
  };
}

done_testing;
