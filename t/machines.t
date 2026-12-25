# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# POST /public/machines: each field lands in its own attribute, one that
# is not known in description; the reply does not change (B36)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Mojo::Util qw( b64_encode );

my $S    = \%Test::Umi::FakeLDAP::S;
my $M    = 'ou=machines,dc=example,dc=org';
my $auth = { Authorization => 'Basic ' . b64_encode('uid=jdoe,ou=People,dc=example,dc=org:secret', '') };
my $host = { hostname => 'h1', ipaddr => '10.0.0.5', cpu_count => 4, ram_size => 8192 };

sub attrs ($call) {		# add: { attrs => {...} or [...] }
  my $a = $call->[2]->{attrs};
  return ref $a eq 'HASH' ? $a : { @$a };
}

subtest 'new machine' => sub {
  my $t = Test::Umi->new;
  $t->post_ok('/public/machines' => $auth => json => $host)->status_is(200);
  my $add = fake_ldap->calls('add');
  is scalar @$add, 1, 'added';
  my $a = attrs($add->[0]);
  is $a->{ipHostNumber}, '10.0.0.5', 'ipaddr -> ipHostNumber';
  is $a->{grayCPUCount}, '4', 'cpu_count -> grayCPUCount';
  is $a->{grayRAMSize}, '8192', 'ram_size -> grayRAMSize';
};

subtest 'IP address overwritten earlier is repaired' => sub {
  my $t = Test::Umi->new;
  $S->{tree}->{$M} = [ [ "cn=h1,$M", { cn => 'h1', ipHostNumber => '4', grayRAMSize => '8192' } ] ];
  $t->post_ok('/public/machines' => $auth => json => $host)->status_is(200);
  my $mod = fake_ldap->calls('modify');
  is scalar @$mod, 1, 'modified';
  my %ch = @{ $mod->[0]->[2]->{changes} // [] };
  is_deeply { @{ $ch{replace} // [] } }->{ipHostNumber}, '10.0.0.5', 'ipHostNumber replaced with the address'
    or diag explain $mod;
  is_deeply { @{ $ch{add} // [] } }->{grayCPUCount}, '4', 'grayCPUCount added';
};

# the report $json for a host that is new, or has %$old: the attributes
# added, or { attribute => new value } of the modify, undef if none
sub report ($json, $old = undef) {
  my $t = Test::Umi->new;
  $S->{tree}->{$M} = [ [ "cn=h1,$M", { cn => 'h1', grayHostName => 'h1', %$old } ] ] if $old;
  my $log = '';
  $t->app->log->level('warn');
  $t->app->log->unsubscribe('message')->on(message => sub ($l, $level, @m) { $log .= "$level @m\n" });
  $t->post_ok('/public/machines' => $auth => json => { hostname => 'h1', %$json })->status_is(200);
  my $done = $old ? 'modified' : 'added';
  my ($w) = @{ fake_ldap->calls( $old ? 'modify' : 'add' ) };
  $t->json_is('/result' => { status => 'ok', code => 0, message => $w ? "DN: cn=h1,$M has been successfully $done." : 'Host data is intact. No changes made.' },
	      'the reply: nothing but this');
  return ( undef, $log ) unless $w;
  return ( attrs($w), $log ) unless $old;
  my @c = @{ $w->[2]->{changes} };
  my %c;
  while ( my ($op, $l) = splice @c, 0, 2 ) { %c = ( %c, @$l ) }
  return ( \%c, $log );
}

subtest 'fields not known (B36)' => sub {
  my ($a, $log) = report({ cpu_count => 4, extra => 1, os => { name => 'Linux', kernel => '6.1' }, disks => [ 'a', { b => 2 } ] });
  is_deeply $a->{description}, [ 'unknown field disks: ["a",{"b":2}]', 'unknown field extra: 1', 'unknown field os.kernel: 6.1' ], 'new host: in description';
  is_deeply [ @$a{qw( grayCPUCount grayOSName )} ], [ 4, 'Linux' ], '... the rest is saved';
  ok ! exists $a->{''}, '... no attribute without a name';
  like $log, qr/warn .*host h1: .*: disks, extra, os\.kernel$/m, '... named in the log';

  my %cpu = ( grayCPUCount => '4' );
  ($a) = report({ cpu_count => 4, extra => 2 }, { %cpu, description => [ 'rack 7', 'unknown field extra: 1', 'unknown field old: x' ] });
  is_deeply $a, { description => [ 'rack 7', 'unknown field extra: 2' ] }, 'known host: ours are replaced, that of an admin stays';
  ($a) = report({ cpu_count => 4 }, { %cpu, description => [ 'rack 7', 'unknown field extra: 1' ] });
  is_deeply $a, { description => 'rack 7' }, '... no longer sent';
  ($a) = report({ cpu_count => 4 }, { %cpu, description => 'unknown field extra: 1' });
  is_deeply $a, { description => [] }, '... nothing left';
  ($a) = report({ cpu_count => 4, b => 1, a => 1 }, { %cpu, description => [ 'unknown field b: 1', 'rack 7', 'unknown field a: 1' ] });
  is $a, undef, '... the same, in another order: nothing is written';
  ($a, $log) = report({ cpu_count => 4 }, { %cpu, description => 'rack 7' });
  is $a, undef, '... description of an admin only: nothing is written';
  is $log, '', '... nor logged';
};

subtest 'empty values, fields of the wrong kind (B36)' => sub {
  my ($a) = report({ status => undef, location => '', devices => [], os => {}, extra => undef });
  is_deeply [ sort keys %$a ], [qw( cn grayHostName objectClass uid )], 'empty: as if not sent';

  ($a) = report({ os => 'Linux', cpu_count => 'four', status => ['up'], type => { a => 1 }, ram_size => 1 },
		{ grayOSName => 'BSD', grayCPUCount => 2, grayStatus => 'down', grayInstanceType => 't3', grayRAMSize => 1 });
  is_deeply $a, { description => [ 'unknown field cpu_count: four', 'unknown field os: Linux', 'unknown field status: ["up"]', 'unknown field type: {"a":1}' ] },
    'wrong kind: in description, the old values stay';
};

done_testing;
