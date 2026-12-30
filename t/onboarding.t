# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# onboarding: only for the logged in user (S14), keys before any change
# (B49), the page shows what was done (B50) and is not cached (S20), each
# FQDN on its own (B51), SSH key to the accounts found (B21), no givenName
# or mail (B53), keys made by Umi before are replaced (B66), no account
# for a disabled service (B71)

use Mojo::Base -strict, -signatures;

use Test::More;
use File::Temp qw( tempdir );
use File::Which qw( which );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

plan skip_all => 'needs gpg and ssh-keygen' unless which('gpg') && which('ssh-keygen');

my $S  = \%Test::Umi::FakeLDAP::S;
my $P  = 'ou=People,dc=example,dc=org';
my $ME = "uid=plain,$P";

my ($t, $tok);
# a new session of an employee without service accounts; onboarding ends it
sub login () {
  $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{no_such} = qr/^authorizedService=/ });
  $t->post_ok('/login' => form => { username => 'plain', password => 'secret' })->status_is(302);
  $t->get_ok('/onboarding')->status_is(200)->element_exists('form[action="/onboarding"]')
    ->element_exists_not('[name="dn_to_onboard"]', 'the form names no account');
  $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
}
sub writes () { [ grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{ fake_ldap->calls } ] }
sub onboard (%f) { $t->post_ok('/onboarding' => form => { %f, csrf_token => $tok })->status_is(200) }

subtest 'the logged in user' => sub {
  login();
  onboard()->content_like(qr/Complete successfully/);
  my @dn = map { $_->[1] } @{ writes() };
  is_deeply [ sort grep { /^uid=plain,auth/ } @dn ],
    [ map { "uid=plain,authorizedService=$_,$ME" }
      qw( gitlab@gitlab.example.org ssh-acc@.example.org web@jenkins.example.org web@tools.example.org ) ],
    'service accounts created';
  is scalar( grep { $_ eq $ME } @dn ), 1, 'password of the root account changed';
  is scalar( grep { /^pgpCertID=/ } @dn ), 1, 'GPG key added';
};

subtest 'what the form says is ignored' => sub {
  login();
  onboard( dn_to_onboard => "uid=boss,$P", login => 'root', homeDirectory => '/root', password2 => 'known' );
  my @w = @{ writes() };
  is scalar( grep { $_->[1] =~ /uid=boss/ } @w ), 0, 'nothing under another root account';
  my %a = map { ( $_->[1] => { @{ $_->[2]->{attrs} } } ) } grep { $_->[0] eq 'add' } @w;
  my $ssh = $a{"uid=plain,authorizedService=ssh-acc\@.example.org,$ME"};
  is $ssh->{uid}, 'plain', 'own login';
  is $ssh->{homeDirectory}, '/usr/local/home/plain', 'own home directory';
  my %pwd = map { ( $_->{userPassword} => 1 ) } grep { $_->{userPassword} } values %a;
  is scalar( keys %pwd ), 4, 'a password of its own for each account';
};

subtest 'GET only shows the form' => sub {
  login();
  $t->get_ok('/onboarding?x=1')->status_is(200)->element_exists('form[action="/onboarding"]')
    ->content_unlike(qr/BEGIN PGP/);
  is_deeply writes(), [], 'nothing written';
};

subtest 'all done' => sub {
  login();
  onboard()->content_like(qr/Complete successfully/)->content_like(qr/password has been changed/)
    ->header_is('Cache-Control' => 'no-store');
  is scalar( () = $t->tx->res->body =~ /BEGIN PGP MESSAGE/g ), 5, 'passwords: root account and four services';
  is writes()->[-1]->[1], $ME, 'password of the root account is changed last';
  $t->get_ok('/profile')->status_is(302, 'the session is over');
};

subtest 'keys can not be made: nothing changed' => sub {
  my $dir = tempdir(CLEANUP => 1);
  foreach my $have ( [ 'ssh-keygen' ], [ 'gpg' ] ) {
    login();
    symlink which($_), "$dir/$_" foreach @$have;
    {
      local $ENV{PATH} = $dir;
      onboard()->content_like(qr/Nothing is changed/, "only @$have there")->content_unlike(qr/BEGIN/);
    }
    unlink "$dir/$_" foreach @$have;
    is_deeply writes(), [], '... nothing written';
    $t->get_ok('/profile')->status_is(200, '... still logged in');
  }
};

subtest 'root account password refused' => sub {
  login();
  $S->{mod_fail} = qr/^\Q$ME\E$/;
  onboard()->content_unlike(qr/Complete successfully/)->content_unlike(qr/password has been changed/)
    ->content_like(qr/Completed with errors/)->content_like(qr/not changed, the old one is still valid/);
  is scalar( () = $t->tx->res->body =~ /BEGIN PGP MESSAGE/g ), 4, 'only the passwords in use are shown';
  $t->get_ok('/profile')->status_is(200, 'still logged in');
};

subtest 'service account refused' => sub {
  login();
  $S->{add_fail} = qr/^uid=plain,authorizedService=gitlab/;
  onboard()->content_like(qr/Completed with errors/)->content_like(qr/no account was created/);
  is scalar( () = $t->tx->res->body =~ /BEGIN PGP MESSAGE/g ), 4, 'no password for it';
};

# onboarding.services for one onboarding
sub services ($services, $code) {
  my $c = $t->app->cfg->{ui}->{onboarding};
  local $c->{services} = $services;
  $code->();
}
# a service branch of the user with the accounts named
sub branch ($svc, %acc) {
  my $b = "authorizedService=$svc,$ME";
  $S->{dir}->{$b} = { objectClass => ['account'], uid => "${svc}_plain", authorizedService => $svc };
  $S->{dir}->{"uid=$_,$b"} = { objectClass => ['posixAccount'], uid => $_, userPassword => '{SSHA}x', %{ $acc{$_} } } foreach keys %acc;
}
sub added () { [ sort map { $_->[1] } grep { $_->[0] eq 'add' && $_->[1] =~ /authorizedService=/ } @{ writes() } ] }
sub attrs ($dn) { my ($w) = grep { $_->[0] eq 'add' && $_->[1] =~ $dn } @{ writes() }; +{ @{ $w->[2]->{attrs} } } }

my $gitlab = { gitlab => { svc => 'gitlab', fqdn => [qw( a.example.org b.example.org )], icon => '' } };
my $ssh    = { 'ssh-acc' => { svc => 'ssh-acc', fqdn => [qw( .a.org .b.org )], icon => '' } };

subtest 'each FQDN on its own (B51)' => sub {
  foreach ( [ 'a', 'b' ], [ 'b', 'a' ] ) {
    my ($has, $new) = @$_;
    login();
    branch( "gitlab\@$has.example.org", plain => {} );
    services( $gitlab, sub { onboard() } );
    is_deeply added(), [ "authorizedService=gitlab\@$new.example.org,$ME", "uid=plain,authorizedService=gitlab\@$new.example.org,$ME" ],
      "account on $has: one created on $new";
    $t->content_like(qr/Complete successfully/)->content_like(qr/You already have account/);
    is scalar( () = $t->tx->res->body =~ /BEGIN PGP MESSAGE/g ), 2, 'passwords: root account and the new one';
  }
};

subtest 'service branch without an account (B51)' => sub {
  login();
  branch( 'gitlab@a.example.org' );
  branch( 'gitlab@b.example.org', plain => {} );
  services( $gitlab, sub { onboard() } );
  is_deeply added(), [ "uid=plain,authorizedService=gitlab\@a.example.org,$ME" ], 'account created in it';
};

subtest 'search error (B51)' => sub {
  login();
  $S->{fail} = qr/^authorizedService=gitlab\@a/;
  services( $gitlab, sub { onboard() } );
  delete $S->{fail};
  is_deeply added(), [ "authorizedService=gitlab\@b.example.org,$ME", "uid=plain,authorizedService=gitlab\@b.example.org,$ME" ],
    'nothing created there';
  $t->content_like(qr/Completed with errors/)->content_like(qr/no account was created/)->content_like(qr/authorizedService=gitlab\@a\.example\.org.*admin note/s, 'the page tells which search');
};

subtest 'SSH key goes to all ssh-acc accounts found (B21)' => sub {
  login();
  branch( 'ssh-acc@.a.org', plain => {}, robot => {} );
  branch( 'ssh-acc@.b.org', other => {},
	  gone => { userPassword => '{!}{SSHA}x' },
	  off  => { gidNumber => $t->app->cfg->{ldap}->{object}->{acc_root}->{group}->{blocked}->{gidnumber} } );
  services( $ssh, sub { onboard() } );
  my @m = grep { $_->[0] eq 'modify' && $_->[1] ne $ME } @{ writes() };
  is_deeply [ sort map { $_->[1] } @m ],
    [ "uid=other,authorizedService=ssh-acc\@.b.org,$ME", map { "uid=$_,authorizedService=ssh-acc\@.a.org,$ME" } qw( plain robot ) ],
    'accounts of both FQDNs, the blocked ones left out';
  like $m[0]->[2]->{changes}->[1]->[1], qr/^ssh-/, 'the public key';
  is $m[0]->[2]->{changes}->[0], 'add', 'old keys stay';
  is_deeply added(), [], 'no account created';
  $t->content_like(qr/uid=$_,.*is blocked, the new SSH key is not added/) foreach qw( gone off );
};

subtest 'disabled service (B71)' => sub {
  login();
  my $cf = $t->app->{cfg}->{ldap}->{authorizedService};
  local $cf->{web}->{disabled} = 1;
  onboard()->content_like(qr/Complete successfully/)->content_unlike(qr/jenkins\.example\.org|tools\.example\.org/);
  is_deeply [ sort grep { /authorizedService=/ } map { $_->[1] } @{ writes() } ],
    [ sort map { ( "authorizedService=$_,$ME", "uid=plain,authorizedService=$_,$ME" ) } qw( gitlab@gitlab.example.org ssh-acc@.example.org ) ],
    'no account and no service branch for it, the others are created';

  login();
  $cf = $t->app->{cfg}->{ldap}->{authorizedService};
  local $cf->{'ssh-acc'}->{disabled} = 1;
  my $br = "authorizedService=ssh-acc\@.example.org,$ME";
  $S->{dir}->{$br} = { objectClass => 'account', uid => 'x' };
  $S->{dir}->{"uid=plain,$br"} = { objectClass => 'posixAccount', uid => 'plain', userPassword => 'x' };
  onboard()->content_like(qr/Complete successfully/);
  is_deeply [ grep { $_->[1] =~ /ssh-acc/ } @{ writes() } ]->[0]->[0], 'modify', 'an account there is gets the new key';
};

subtest 'no givenName, no mail (B53)' => sub {
  login();
  $t->post_ok('/logout');
  $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{no_such} = qr/^authorizedService=/;
					 delete @{ $S->{dir}->{$ME} }{qw( givenName mail )} });
  $t->post_ok('/login' => form => { username => 'plain', password => 'secret' })->status_is(302);
  my @warn;
  local $SIG{__WARN__} = sub { push @warn, @_ };
  $tok = $t->get_ok('/onboarding')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
  services( { gitlab => { %{ $gitlab->{gitlab} }, fqdn => ['a.example.org'] } }, sub { onboard() } );
  is attrs(qr/^authorizedService=/)->{uid}, 'gitlab@a.example.org_test', 'uid of the service branch';
  my $id = attrs(qr/^pgpCertID=/)->{pgpUserID};
  $id = $id->[0] if ref $id;
  like $id, qr/^Test \([^)]+\)$/, 'GPG key without an address';
  is_deeply [ grep { /uninitialized/ } @warn ], [], 'no warnings';
};

my $UMI = 'by umi for Plain Test (plain@example.org) on 20250102030405';
my $PGP = 'ou=Keys,ou=PGP,dc=example,dc=org';

subtest 'h_key_made_by_umi (B66)' => sub {
  my $a = $t->app;
  foreach ( [ "ssh-ed25519 AAAAC3 $UMI",                    1, 'made by Umi' ],
	    [ "ssh-ed25519 AAAAC3 $UMI\n",                  1, '... with a newline' ],
	    [ "ecdsa-sha2-nistp256 AAAAE2 $UMI",            1, '... ECDSA' ],
	    [ 'ssh-rsa AAAAB3 by umi for noname noname (noemail) on 20250102030405', 1, '... without name and mail' ],
	    [ "#{!} ssh-ed25519 AAAAC3 $UMI",               1, '... blocked' ],
	    [ qq{from="0.0.0.0" ssh-ed25519 AAAAC3 $UMI},   1, '... blocked before 0.18.4' ],
	    [ "#{!} no-pty ssh-ed25519 AAAAC3 $UMI",  'options', '... blocked, with options' ],
	    [ qq{from="10.0.0.1" ssh-ed25519 AAAAC3 $UMI}, 'options', '... with options' ],
	    [ qq{from="0.0.0.0",no-pty ssh-ed25519 AAAAC3 $UMI}, 'options', '... other options' ],
	    [ 'ssh-ed25519 AAAAC3',                         0, 'no comment' ],
	    [ 'ssh-ed25519 AAAAC3 plain@home',              0, 'other comment' ],
	    [ "ssh-ed25519 AAAAC3 $UMI laptop",             0, 'text after the date' ],
	    [ "ssh-ed25519 AAAAC3 not $UMI",                0, 'text before' ],
	    [ 'ssh-ed25519 AAAAC3 by umi for Plain Test (p@x) on 2025', 0, 'date too short' ] ) {
    is $a->h_key_made_by_umi( ssh => $_->[0] ), $_->[1], $_->[2];
  }
  my $new = 'Ann Lee (by umi on 20261224000000) <ann@x.org>';
  foreach ( [ 'Ann Lee (by umi on 20250102030405) <ann@x.org>',    1, 'GPG: same user' ],
	    [ 'Joann Lee (by umi on 20250102030405) <ann@x.org>',  0, '... other name' ],
	    [ 'Ann Lee (by umi on 20250102030405) <joann@x.org>',  0, '... other mail' ],
	    [ 'Ann Lee (by umi on 20250102030405)',                0, '... no mail' ],
	    [ 'Ann Lee (work) <ann@x.org>',                        0, '... other comment' ],
	    [ 'Ann Lee <ann@x.org>',                               0, '... no comment' ] ) {
    is $a->h_key_made_by_umi( gpg => $_->[0], $new ), $_->[1], $_->[2];
  }
};

subtest 'SSH key made by Umi is replaced (B66)' => sub {
  login();
  my @keep = ( 'ssh-rsa AAAAB3 plain@home', "ssh-rsa AAAAB4 $UMI laptop", qq{from="10.0.0.1" ssh-rsa AAAAB5 $UMI} );
  my @old  = ( "ssh-ed25519 AAAAC3 $UMI", qq{from="0.0.0.0" ssh-ed25519 AAAAC4 $UMI} );
  branch( 'ssh-acc@.a.org', plain => { sshPublicKey => [ $keep[0], @old, @keep[1,2] ] } );
  branch( 'ssh-acc@.b.org', other => { sshPublicKey => [ $keep[0] ] } );
  services( $ssh, sub { onboard() } );
  my %m = map { ( $_->[1] => $_->[2]->{changes} ) } grep { $_->[0] eq 'modify' && $_->[1] ne $ME } @{ writes() };
  my $c = $m{"uid=plain,authorizedService=ssh-acc\@.a.org,$ME"};
  is_deeply [ @$c[0,1,2] ], [ delete => [ sshPublicKey => \@old ], 'add' ], 'old ones deleted, the new one added, in one modify';
  like $c->[3]->[1], qr/^ssh-ed25519 .* by umi for .* on \d{14}$/, 'the new key would be recognized next time';
  is $t->app->h_key_made_by_umi( ssh => $c->[3]->[1] ), 1, '... it is';
  is $m{"uid=other,authorizedService=ssh-acc\@.b.org,$ME"}->[0], 'add', 'none made by Umi: only added';
  $t->content_like(qr/has options before it and is left as it is/);
};

# GPG keys in LDAP: pgpCertID => pgpUserID
sub pgp (%k) { $S->{dir}->{"pgpCertID=$_,$PGP"} = { objectClass => ['pgpKeyInfo'], pgpCertID => $_, pgpUserID => $k{$_} } foreach keys %k }
sub deleted () { [ sort map { $_->[1] =~ /^pgpCertID=(\w+)/ } grep { $_->[0] eq 'delete' } @{ writes() } ] }
my %pgp = ( A1 => 'Plain Test (by umi on 20250102030405) <plain@example.org>',
	    A2 => 'Plain Test (by umi on 20250602030405) <plain@example.org>',
	    B1 => 'Plain Test (work) <plain@example.org>',
	    B2 => 'Complain Test (by umi on 20250102030405) <plain@example.org>',
	    B3 => 'Plain Test (by umi on 20250102030405) <other@example.org>',
	    B4 => 'Plain Test (by umi on 20250102030405)' );
# with a mail or without one
sub login_mail ($mail) {
  $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S); $S->{no_such} = qr/^authorizedService=/;
					 $S->{dir}->{$ME}->{mail} = $mail; delete $S->{dir}->{$ME}->{mail} unless $mail });
  $t->post_ok('/login' => form => { username => 'plain', password => 'secret' })->status_is(302);
  $tok = $t->get_ok('/onboarding')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  pgp(%pgp);
  $S->{calls} = [];
}

subtest 'GPG key made by Umi is replaced (B66)' => sub {
  login_mail('plain@example.org');
  onboard()->content_like(qr/Complete successfully/);
  is_deeply deleted(), [qw( A1 A2 )], 'only those of the user made by Umi';
  my @o = map { $_->[0] } grep { $_->[1] =~ /^pgpCertID=/ } @{ writes() };
  is_deeply \@o, [qw( add delete delete )], 'the new one is added first';

  login_mail('plain@example.org');
  $S->{add_fail} = qr/^pgpCertID=/;
  onboard()->content_like(qr/Completed with errors/);
  is_deeply deleted(), [], 'the new one refused: none deleted';

  login_mail('');
  onboard()->content_like(qr/can not be told from those of a namesake.*pgpCertID=B4/s);
  is_deeply deleted(), [], 'no mail: none deleted';
};

done_testing;
