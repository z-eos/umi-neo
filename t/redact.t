# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# secrets in the debug output (S12): masked, unless debug.log_secrets is 1

use Mojo::Base -strict, -signatures;

use Test::More;
use File::Temp;
use Mojo::File qw( path );
use Net::LDAP::Entry;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Umi::Html;
use Umi::Redact qw( redact );

my $H = '{SSHA}+nfNvLTYVX4Yber6lvsVOkLC9Bt0ZXN0LXNhbHQ=';

subtest 'redact' => sub {
  my $in = { password1 => 'S3cret', password2 => 'S3cret', userPassword => [ 'S3cret' ], uid => 'jdoe', pwd_num => 3,
	     pwd_chg_dn => 'uid=x', empty => undef, password => '', n => [ { bindpw => 'S3cret' }, 1 ],
	     clear => 'S3cret', ssha => $H, all => [ 'S3cret' ] };
  my $copy = { %$in };
  is_deeply redact($in),
    { password1 => '***', password2 => '***', userPassword => '***', uid => 'jdoe', pwd_num => 3,
      pwd_chg_dn => 'uid=x', empty => undef, password => '', n => [ { bindpw => '***' }, 1 ],
      clear => '***', ssha => '***', all => '***' }, 'hash';
  is_deeply $in, $copy, 'the original is not touched';
  is_deeply redact([ replace => [ gidNumber => 1, userPassword => 'S3cret', cn => 'x' ] ]),
    [ replace => [ gidNumber => 1, userPassword => '***', cn => 'x' ] ], 'LDAP changes';

  my %text = ( "old $H, new {SSHA256}abc="                => 'old {SSHA}***, new {SSHA256}***',
	       "{!}$H"                                    => '{!}{SSHA}***',
	       "cn: x\nuserPassword: S3cret\nsn: y"       => "cn: x\nuserPassword: ***\nsn: y",
	       "userPassword:: UzNj\n cmV0\nsn: y"        => "userPassword:: ***\nsn: y",
	       "attr: userPassword = S3cret"              => 'attr: userPassword = ***',
	       "-----BEGIN OPENSSH PRIVATE KEY-----\nS3cret\n-----END OPENSSH PRIVATE KEY-----"
		 => '-----BEGIN OPENSSH PRIVATE KEY----- *** -----END OPENSSH PRIVATE KEY-----',
	       "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx"  => "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx",
	       'password: too short'                      => 'password: ***',
	       'uid=jdoe changed the password'            => 'uid=jdoe changed the password' );
  is redact($_), $text{$_}, $_ =~ s/\n/ /gr foreach sort keys %text;

  my $msg = redact( Umi::Html->fmt('password: <span class="badge">%s</span>', 'S3cret') );
  is "$msg", 'password: <span class="badge">***</span>', 'message';
  isa_ok $msg, 'Mojo::ByteStream';

  my $e = redact( Net::LDAP::Entry->new( 'uid=x', userPassword => 'S3cret', cn => 'x' ) );
  unlike Mojo::Util::dumper($e), qr/S3cret/, 'LDAP entry';
  like   Mojo::Util::dumper($e), qr/Net::LDAP::Entry/, '... the class is shown';
  my $loop = { a => 1 };
  $loop->{self} = $loop;
  is_deeply redact($loop), { a => 1, self => '(seen above)' }, 'a loop';
};

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
my $tok = $t->get_ok('/tool/pwdgen')->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# what a new service with a password of one's own writes to STDERR
sub logged (%debug) {
  $S->{dir} = directory($S);
  local $t->app->cfg->{debug} = { %{ $t->app->cfg->{debug} }, %debug };
  my $tmp = File::Temp->new;
  open my $save, '>&', \*STDERR or die $!;
  open STDERR, '>', $tmp->filename or die $!;
  $t->ua->post('/profile/newsvc' => form =>
	       { csrf_token => $tok, dn_to_new_svc => "uid=plain,$P", authorizedService => 'web',
		 associatedDomain => 'example.org', password1 => 'S3cret-1', password2 => 'S3cret-1' });
  open STDERR, '>&', $save or die $!;
  return path($tmp->filename)->slurp;
}

subtest 'h_log' => sub {
  my $log = logged( level => 1 );
  like   $log, qr/associatedDomain/, 'debug output is there';
  unlike $log, qr/S3cret-1|\{SSHA\}[^*]/, '... without the password and its hash';
  like logged( level => 1, log_secrets => 1 ), qr/S3cret-1.*\{SSHA\}[^*]/s, 'log_secrets: 1: with them';
  unlike logged( level => 1, log_secrets => 0 ), qr/S3cret-1/, 'log_secrets: 0: without';
  unlike logged( level => 0, log_secrets => 1 ), qr/S3cret-1/, 'level 0: no debug output';
};

done_testing;
