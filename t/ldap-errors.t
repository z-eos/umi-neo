# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# LDAP errors are shown: recursive delete (B11), Delete and Fire (B14),
# get_cert (B31), pages whose users, groups or hosts can not be loaded
# (B46)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Umi::Ldap;

my $S  = \%Test::Umi::FakeLDAP::S;
my $R  = 'uid=jdoe,ou=People,dc=example,dc=org';	# root account, 5 entries below it
my $SB = "authorizedService=ssh-acc\@example.org,$R";	# service branch
my $SA = "uid=jdoe_ssh,$SB";				# service account

my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import')->status_is(200);
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# the DNs, with their reasons, listed under a header of a delete report
sub listed ($html, $header) {
  my ($n, $ul) = "$html" =~ m{<b>\Q$header\E: (\d+)</b></p><ul[^>]*>(.*?)</ul>} or return undef;
  my @li = $ul =~ m{<li>(.*?)</li>}g;
  is scalar @li, $n, "$header: as many entries as it says";
  return [ map { s/<[^>]+>//gr } @li ];
}

sub writes () { [ map { "$_->[0] $_->[1]" } grep { $_->[0] =~ /^(?:add|modify|delete|moddn)$/ } @{fake_ldap->calls} ] }

# run $sub while LDAP answers $code to $method on the DNs matching $re
sub failing ($method, $re, $code, $sub) {
  no strict 'refs';
  no warnings 'redefine';
  my $name = "Test::Umi::FakeLDAP::Conn::$method";
  my $orig = \&$name;
  local *$name = sub ($self, $dn, @a) {
    my $m = $self->$orig($dn, @a);
    return $dn =~ $re ? Test::Umi::FakeLDAP::Msg->new($code, 'fake') : $m;
  };
  return $sub->();
}

subtest 'recursive delete' => sub {
  my $l   = Umi::Ldap->new($t->app, 'jdoe', 'secret');
  my $del = sub (@a) { $S->{calls} = []; $l->delete(@a) };

  my $r = $del->($R, 1);
  is_deeply [ @$r{qw( status code )} ], [ 'ok', 0 ], 'all deleted';
  like $r->{message}, qr/^DN: <b>\Q$R\E</, 'the DN asked to delete';
  my $l6 = listed($r->{message}, 'DELETED');
  is scalar @$l6, 6, 'all six entries listed';
  is $l6->[-1], $R, '... the root account last';
  is_deeply listed($r->{message}, 'NOT DELETED'), [], 'none under NOT DELETED';
  unlike $r->{message}, qr/ALREADY GONE/, 'ALREADY GONE only when needed';
  is writes()->[-1], "delete $R", 'the root account last';

  $r = failing(delete => qr/^uid=jdoe_ssh,/, 50, sub { $del->($R, 1) });
  is_deeply [ @$r{qw( status code )} ], [ 'error', 50 ], 'one entry fails: error, although it is not the last one';
  is scalar @{ listed($r->{message}, 'DELETED') }, 3, '... three deleted';
  is_deeply listed($r->{message}, 'NOT DELETED'),
    [ "$SA: Insufficient access", map { "$_: kept, an entry below it could not be deleted" } $SB, $R ],
    '... the others listed with the reason';
  like $r->{message}, qr/<dd[^>]*>\Q$SA\E</, '... its DN with the LDAP error';
  ok !grep( { $_ eq "delete $R" || $_ eq "delete $SB" } @{writes()} ), '... entries above it not tried';

  $r = failing(delete => qr/^uid=/, 50, sub { $del->($R, 1, 'children') });
  is scalar( () = $r->{message} =~ /call from/g ), 2, 'two entries fail: both errors';
  like $r->{message}, qr/^Entries below DN: <b>\Q$R\E</, '... scope children is named';
  is scalar @{ listed($r->{message}, 'NOT DELETED') }, 4, '... four not deleted';

  $r = failing(delete => qr/^uid=jdoe_ssh,/, 32, sub { $del->($R, 1) });
  is_deeply [ @$r{qw( status code )} ], [ 'warn', 32 ], 'an entry already gone: warn';
  is_deeply listed($r->{message}, 'ALREADY GONE'), [ $SA ], '... listed';
  is scalar @{ listed($r->{message}, 'DELETED') }, 5, '... the other five deleted';

  foreach my $code ( 4, 50 ) {
    local $S->{fail} = qr/^\Q$R\E$/;
    local $S->{fail_code} = $code;
    $r = $del->($R, 1);
    is_deeply [ @$r{qw( status code )} ], [ 'error', $code ], "search ends with code $code: error";
    is_deeply writes(), [], '... nothing deleted';
  }
};

subtest 'Delete: the result is on the next page' => sub {
  my %f = ( delete_dn => $R, delete_recursive => 'on', csrf_token => $tok );
  $t->post_ok('/delete' => form => \%f)->status_is(302);
  $t->get_ok($t->tx->res->headers->location)->status_is(200)
    ->content_like(qr/>DELETED: 6</)->content_like(qr/>NOT DELETED: 0</);
  failing(delete => qr/^uid=jdoe_ssh,/, 50, sub { $t->post_ok('/delete' => form => \%f)->status_is(302) });
  $t->get_ok($t->tx->res->headers->location)->status_is(200)
    ->content_like(qr/>DELETED: 3</)->content_like(qr/>NOT DELETED: 3</)->content_like(qr/<dd[^>]*>\Q$SA\E</);
  $t->get_ok('/tool/ldif-import')->content_unlike(qr/DELETED:/, 'shown once');
};

subtest 'Fire' => sub {
  my %f    = ( fire_dn => $R, description => 'x', csrf_token => $tok );
  my $fire = sub { $S->{calls} = []; $t->post_ok('/fire' => form => \%f)->status_is(302) };
  my $next = sub { $t->get_ok($t->tx->res->headers->location)->status_is(200) };

  $fire->();
  is scalar @{fake_ldap->calls('delete')}, 5, 'everything below deleted';
  $next->()->content_like(qr/successfully modified/)
    ->content_like(qr/Entries below DN: <b>\Q$R\E</)->content_like(qr/>DELETED: 5</);

  failing(delete => qr/^uid=jdoe_ssh,/, 50, $fire);
  $next->()->content_like(qr/successfully modified/)
    ->content_like(qr/>DELETED: 3</)->content_like(qr/>NOT DELETED: 2</)
    ->content_like(qr/<dd[^>]*>\Q$SA\E</, 'the service account that stayed');

  failing(modify => qr/^\Q$R\E$/, 50, $fire);
  is_deeply fake_ldap->calls('delete'), [], 'root account not blocked: nothing deleted';
  $next->()->content_like(qr/Insufficient access/, '... error shown');

  {
    local $S->{fail} = qr/^\Q$R\E$/;
    local $S->{fail_code} = 4;
    $fire->();
  }
  is_deeply writes(), [], 'incomplete backup: nothing changed';
  $next->()->content_like(qr/LDAP_SIZELIMIT_EXCEEDED/, '... error shown');
};

subtest 'get_cert' => sub {
  my $l = Umi::Ldap->new($t->app, 'jdoe', 'secret');
  local $S->{fail} = qr/^cn=ovpn,/;
  my ($crt, $err) = @{ $l->get_cert('cn=ovpn,dc=example,dc=org') };
  ok !defined $crt, 'no certificate';
  like $err, qr/ERROR: LDAP_FAKE_ERROR/, 'error returned, does not die';
};

subtest 'a list can not be loaded: error, no form, nothing written' => sub {
  my $P = qr/^ou=People,/;
  my $D = 'ou=DockerRegistry,dc=example,dc=org';
  my @page = (
    # what         path                            search that fails   fields of a filled in form
    [ 'service',   '/profile/newsvc',              qr/^ou=machines,/,  { dn_to_new_svc => $R } ],
    [ 'group',     '/group/new',                   $P,                 { cn => 'g1' } ],
    [ 'netgroup, users', '/netgroup/new',          $P,                 { cn => 'n1' } ],
    [ 'netgroup, hosts', '/netgroup/new',          qr/^ou=machines,/,  { cn => 'n1' } ],
    [ 'project',   '/project/new',                 $P,                 { cn => 'p1' } ],
    [ 'project, edit', '/project/modify/web',      $P ],
    [ 'project, save', '/project/modify',          $P,                 { proj_to_modify => 'web', description => 'x' } ],
    [ 'sudo, users',   '/sudo/new',                $P,                 { cn => 's1' } ],
    [ 'sudo, groups',  '/sudo/new',                qr/^ou=group,dc/,   { cn => 's1' } ],
    [ 'sudo, hosts',   '/sudo/new',                qr/^ou=machines,/,  { cn => 's1' } ],
    [ 'sargon, users',  '/sargon/new',             $P,                 { cn => 's1' } ],
    [ 'sargon, groups', '/sargon/new',             qr/^ou=group,dc/,   { cn => 's1' } ],
    [ 'sargon, hosts',  '/sargon/new',             qr/^ou=machines,/,  { cn => 's1' } ],
    [ 'docker group',     '/docker/registry/group/new',     $P,        { cn => 'd1', members => 'jdoe', permissions => 'pull' } ],
    [ 'docker namespace', '/docker/registry/namespace/new', $P,        { cn => 'd1' } ],
  );
  my $chi = $t->app->chi('fs');
  foreach (@page) {
    my ($what, $path, $fail, $form) = @$_;
    local $S->{fail} = $fail;
    foreach my $m ( $path eq '/project/modify' ? () : 'get', $form ? 'post' : () ) {
      $chi->remove('all_hosts');
      $S->{calls} = [];
      $t->get_ok($path) if $m eq 'get';
      $t->post_ok($path => form => { %$form, csrf_token => $tok }) if $m eq 'post';
      $t->status_is(200)->content_like(qr/ERROR: LDAP_FAKE_ERROR/, "$what, $m: error shown")
	->element_exists_not('main form[method="POST"] input[name="cn"], select[name^="memberUid"], select[name^="team"], select[multiple]',
			     "$what, $m: no form");
      is_deeply writes(), [], "$what, $m: nothing written";
    }
  }
  $chi->remove('all_hosts');
};

subtest 'a new netgroup, then the hosts can not be loaded' => sub {
  $t->app->chi('fs')->remove('all_hosts');
  my $n = 0;
  no warnings 'redefine';
  my $orig = \&Umi::Ldap::all_hosts;
  local *Umi::Ldap::all_hosts = sub { $n++ ? ( undef, [ 'hosts failed (fake)' ] ) : $orig->(@_) };
  $t->post_ok('/netgroup/new' => form => { cn => 'n1', 'memberUid[0]' => 'jdoe', 'hosts[0]' => 'host1.example.org',
					   csrf_token => $tok })
    ->status_is(200)->content_like(qr/cn=n1,\S+ has been successfully added/, 'the result')
    ->content_like(qr/hosts failed \(fake\)/, '... and the error')
    ->element_exists('option[value="host1.example.org"]', '... and the hosts loaded before');
};

done_testing;
