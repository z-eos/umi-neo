# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# undo of an accesslog entry (B12). The entries are as slapd 2.6 with
# olcAccessLogOld: (objectClass=*) writes them.

use Mojo::Base -strict, -signatures;
use utf8;

use Test::More;
use Mojo::Util qw( b64_encode encode );
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $R = 'uid=a,ou=People,dc=example,dc=org';
my $D = 'reqStart=20261224131744.000011Z,cn=accesslog';

my @stamp_mod = ( 'entryCSN:= 20261224131744.666387Z#000000#000#000000', 'modifiersName:= cn=admin,dc=example,dc=org',
		  'modifyTimestamp:= 20261224131744Z' );
my @stamp_old = ( 'entryCSN: 20261224131744.661812Z#000000#000#000000', 'modifiersName: cn=admin,dc=example,dc=org',
		  'modifyTimestamp: 20261224131744Z' );

my $t = Test::Umi->new(ldap => sub ($S) {
  $S->{dir} = directory($S);
  $S->{schema}->{attributes} = [
    ( map { +{ name => $_, equality => 'caseIgnoreMatch' } } qw( title mail l cn telephoneNumber memberUid ) ),
    { name => 'jpegPhoto' },
    { name => 'pwdChangedTime', equality => 'generalizedTimeMatch', 'no-user-modification' => 1 },
  ];
});
$t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
$t->get_ok('/tool/ldif-import');
my $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};

# the LDIF in the import form after undo of the accesslog entry
sub undo ($type, %a) {
  $S->{dir}->{'cn=accesslog'} = { objectClass => 'auditContainer', cn => 'accesslog' };
  $S->{dir}->{$D} = { objectClass => 'auditObject', reqType => $type, reqDN => $R, reqResult => 0, %a };
  $S->{calls} = [];
  $t->post_ok('/tool/undo' => form => { dn_to_undo => $D, csrf_token => $tok })->status_is(200);
  is scalar @{ fake_ldap->calls($_) }, 0, "nothing written ($_)" foreach qw( add modify delete moddn );
  return $t->tx->res->dom->at('#keyLdif')->text =~ s/\s+\z//r;
}
sub modify ($mod, $old) { undo( modify => reqMod => [ @$mod, @stamp_mod ], ( $old ? ( reqOld => [ @$old, @stamp_old ] ) : () ) ) }
sub ldif (@l) { join("\n", "dn: $R", @l) }

subtest 'modify' => sub {
  is modify([ 'title:= t2' ], [ 'title: t1' ]), ldif('changetype: modify', 'replace: title', 'title: t1'),
    'replaced: the old value is back';
  is modify([ 'telephoneNumber:= 1' ], [ 'telephoneNumber: 1', 'telephoneNumber: 2' ]),
    ldif('changetype: modify', 'replace: telephoneNumber', 'telephoneNumber: 1', 'telephoneNumber: 2'), '... all old values';
  is modify([ 'l:= Kyiv' ], []), ldif('changetype: modify', 'replace: l'), 'replaced, not there before: removed';
  is modify([ 'memberUid:+ a', 'memberUid:+ b' ], [ 'memberUid: c' ]),
    ldif('changetype: modify', 'delete: memberUid', 'memberUid: a', 'memberUid: b'), 'added: only these values are deleted';
  is modify([ 'mail:- b@x' ], [ 'mail: a@x', 'mail: b@x' ]), ldif('changetype: modify', 'add: mail', 'mail: b@x'),
    'deleted value: added';
  is modify([ 'mail:-' ], [ 'mail: a@x', 'mail: b@x' ]), ldif('changetype: modify', 'replace: mail', 'mail: a@x', 'mail: b@x'),
    'attribute deleted as a whole: all old values';
  is modify([ 'title:- t1', 'title:+ t2', 'mail:+ c@x' ], [ 'title: t1' ]),
    ldif('changetype: modify', 'delete: mail', 'mail: c@x', '-', 'delete: title', 'title: t2', '-', 'add: title', 'title: t1'),
    'several changes: undone in reverse order';
};

subtest 'values not plain text' => sub {
  my ($jpg, $cn) = ( "\xFF\xD8\xFF\xE0\0\x10JFIF", encode('UTF-8', 'Зевс') );
  is modify([ "jpegPhoto:+ \xFF\xD8" ], [ "jpegPhoto: $jpg" ]),
    ldif('changetype: modify', 'replace: jpegPhoto', 'jpegPhoto:: ' . b64_encode($jpg, '')),
    'jpegPhoto: replaced (no equality rule), not decoded';
  is modify([ 'cn:= x' ], [ "cn: $cn" ]), ldif('changetype: modify', 'replace: cn', 'cn:: ' . b64_encode($cn, '')), 'UTF-8';
  is modify([ 'title:= x' ], [ "title: two\nlines" ]),
    ldif('changetype: modify', 'replace: title', 'title:: ' . b64_encode("two\nlines", '')), 'newline';
};

subtest 'add, delete, modrdn' => sub {
  is undo( add => reqMod => [ 'objectClass:+ inetOrgPerson', 'uid:+ a' ] ), ldif('changetype: delete'), 'added: deleted';
  is undo( delete => reqOld => [ 'objectClass: inetOrgPerson', 'uid: a', 'mail: a@x', 'mail: b@x', 'pwdChangedTime: 20260101000000Z',
				 'structuralObjectClass: inetOrgPerson', @stamp_old ] ),
    ldif('changetype: add', 'mail: a@x', 'mail: b@x', 'objectClass: inetOrgPerson', 'uid: a'),
    'deleted: added, without what the server maintains';
  is undo( modrdn => reqNewRDN => 'uid=b', reqDeleteOldRDN => 'TRUE' ),
    "dn: uid=b,ou=People,dc=example,dc=org\nchangetype: modrdn\nnewrdn: uid=a\ndeleteoldrdn: 1", 'renamed: renamed back';
  is undo( modrdn => reqNewRDN => 'uid=a', reqDeleteOldRDN => 'TRUE', reqNewSuperior => 'ou=Old,dc=example,dc=org' ),
    "dn: uid=a,ou=Old,dc=example,dc=org\nchangetype: modrdn\nnewrdn: uid=a\ndeleteoldrdn: 1\n"
    . 'newsuperior: ou=People,dc=example,dc=org', 'moved: moved back';
};

subtest 'no undo: no LDIF, and the reason' => sub {
  is modify([ 'title:= t2', 'mail:-', 'l:+ Kyiv' ], undef), '', 'no old values: no partial undo';
  $t->content_like(qr/no old values of mail, title,/, '... attributes named');
  is undo( 'delete' ), '', 'deleted entry without old values';
  $t->content_like(qr/can not be restored/);
  is modify([], []), '', 'only what the server maintains';
  $t->content_like(qr/nothing to undo/);
  is undo( modify => reqMod => [ 'title:= t2' ], reqOld => [ 'title: t1' ], reqResult => 50 ), '', 'the write had failed';
  $t->content_like(qr/failed \(code 50\)/);
  is undo( 'bind' ), '', 'not a write';
  $t->content_like(qr/can not be undone/);
  $t->post_ok('/tool/undo' => form => { dn_to_undo => 'reqStart=nope,cn=accesslog', csrf_token => $tok })->status_is(200)
    ->content_like(qr/is not in the access log/);
  $t->post_ok('/tool/undo' => form => { csrf_token => $tok })->status_is(200)->content_like(qr/no accesslog entry given/);
};

subtest 'new group: a wrong name is not saved (B34)' => sub {
  my %ok = map { $_ => 1 } qw( devs2 web-dev web_dev web.dev _svc Dev ), 'a' x 32;
  foreach ( sort( keys %ok ), 'a b', '-a', '.a', '1a', '123', "a\n", 'a/b', "\x{444}", 'a' x 33 ) {
    $S->{calls} = [];
    $t->post_ok('/group/new' => form => { cn => $_, memberUid => 'jdoe', csrf_token => $tok })->status_is(200);
    my $ok = $ok{$_};
    is scalar @{ fake_ldap->calls('add') }, $ok ? 1 : 0, encode('UTF-8', "$_: ") . ( $ok ? 'added' : 'not added' );
    $t->content_like(qr/Up to 32 characters/, '... the form shows the error') unless $ok;
  }
};

done_testing;
