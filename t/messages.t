# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# the message of a single write is a card: what was done, and for a
# modify the old and the new values (R13)

use Mojo::Base -strict, -signatures;
use utf8;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );
use Mojo::DOM;
use Mojo::File;
use Mojo::Util qw( html_unescape );
use Umi::Ldap;

binmode Test::More->builder->$_, ':encoding(UTF-8)' foreach qw( output failure_output );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $R = "uid=boss,$P";
my $t = Test::Umi->new(ldap => sub ($S) { $S->{dir} = directory($S) });
my $l = Umi::Ldap->new($t->app, 'jdoe', 'secret');

# a card as text: { head, open, rows => { attribute => value }, dom }
sub card ($r) {
  my $c = Mojo::DOM->new("$r->{message}")->at('.umi-write-report') or return { head => 'no card' };
  my $squish = sub ($e) { $e->all_text =~ s/\s+/ /gr =~ s/^ | $//gr };
  return { dom => $c, head => $squish->($c->at('.accordion-header')), open => $c->at('.collapse.show') ? 1 : 0,
	   rows => { map { ( $squish->($_) =~ s/:$//r => html_unescape( $_->next->content ) =~ s/\s+/ /gr =~ s/^ | $//gr ) }
		     map { $_->next->content( $_->next->content =~ s/<[^>]*>/ /gr ); $_ }
		     $c->find('.collapse dl:last-child dt')->each } };
}

# modify the entry that has %$old; the rows of the card
sub rows ($old, @changes) {
  local $S->{dir}->{$R} = { objectClass => ['account'], uid => 'boss', %$old };
  return card( $l->modify($R, \@changes) )->{rows};
}

subtest 'modify: old and new' => sub {
  is_deeply rows({ title => 'Engineer' }, replace => [ title => 'Boss' ]), { title => 'Engineer Boss' }, 'one value: old, new';
  is_deeply rows({}, add => [ title => 'Boss' ]), { title => '+ Boss' }, 'added';
  is_deeply rows({ title => 'Boss' }, delete => [ title => [] ]), { title => '− Boss' }, 'deleted as a whole';
  is_deeply rows({ mail => [qw( a@x b@x c@x )] }, delete => [ mail => ['b@x'] ], add => [ mail => 'd@x' ]), { mail => '+ d@x − b@x' },
    'several values: only the difference';
  is_deeply rows({ mail => [qw( a@x b@x )] }, replace => [ mail => [qw( b@x c@x )] ]), { mail => '+ c@x − a@x' }, '... replaced as a whole';
  is_deeply rows({ title => 'Boss' }, replace => [ Title => 'Boss' ]), { Title => 'not changed' }, 'the same value';
  is_deeply rows({ title => 'x', sn => 'y' }, replace => [ title => 'X', sn => 'Y' ]), { title => 'x X', sn => 'y Y' }, 'two attributes';
  is_deeply rows({ cn => 'Ян' }, replace => [ cn => '<b>Яна</b>' ]), { cn => 'Ян <b>Яна</b>' }, 'UTF-8, markup is text';
};

subtest 'modify: the card' => sub {
  my $r = $l->modify($R, [ replace => [ title => 'x' ] ]);
  my $c = card($r);
  is $c->{head}, "MODIFIED $R 1", 'what, which entry, how many attributes';
  is $c->{open}, 1, 'open';
  is $r->{text}, "DN: $R has been successfully modified.", 'text';
};

subtest 'old values can not be read' => sub {
  local $S->{fail} = qr/^\Q$R\E$/;
  my $r = $l->modify($R, [ replace => [ title => 'x' ], delete => [ mail => ['a@x'], sn => [] ] ]);
  is $r->{status}, 'ok', 'modified all the same';
  is_deeply card($r)->{rows}, { title => '+ x', mail => '− a@x', sn => 'removed' }, 'what was asked for';
};

subtest 'secrets are not shown' => sub {
  my @case = ( [ { userPassword => '{SSHA}old' }, [ replace => [ userPassword => '{SSHA}new' ] ], 'changed' ],
	       [ { userPassword => '{SSHA}old' }, [ replace => [ userPassword => '{!}{SSHA}old' ] ], 'blocked' ],
	       [ {},                              [ add => [ userPassword => '{SSHA}new' ] ], 'set' ],
	       [ { userPassword => '{SSHA}old' }, [ delete => [ userPassword => [] ] ], 'removed' ],
	       [ { userPassword => 'old' },       [ replace => [ userPassword => 'new' ] ], 'changed' ],
	       [ { description => 'x' },          [ replace => [ description => '{SSHA}new' ] ], 'changed' ] );
  foreach (@case) {
    my ($old, $changes, $shown) = @$_;
    local $S->{dir}->{$R} = { objectClass => ['account'], %$old };
    my $r = $l->modify($R, $changes);
    is_deeply [ values %{ card($r)->{rows} } ], [$shown], "$shown";
    unlike "$r->{message} $r->{text}", qr/\{SSHA\}|\bnew\b|\bold\b/, '... no value';
  }
  my $r = $l->add("cn=x,$P", { cn => 'x', userPassword => '{SSHA}new', sambaNTPassword => 'ABCDEF' });
  unlike $r->{message}, qr/SSHA|ABCDEF/, 'new entry';
};

subtest 'binary and long values' => sub {
  is_deeply rows({ jpegPhoto => "\xff\xd8" . 'x' x 2046 }, replace => [ jpegPhoto => "\xff\xd8" . 'y' x 5118 ]), { jpegPhoto => 'photo, 2 KB photo, 5 KB' }, 'photo';
  is_deeply rows({}, add => [ 'userCertificate;binary' => "\x30\x82" . 'x' x 98 ]), { 'userCertificate;binary' => '+ binary data, 100 bytes' }, 'certificate';
  my $k = 'no-pty ssh-rsa AAAAB3' . 'x' x 300 . '12345678 joe@host';
  is_deeply rows({}, add => [ sshPublicKey => "#{!} $k" ]), { sshPublicKey => '+ #{!} no-pty ssh-rsa AAAA…12345678 joe@host' }, 'SSH key: mark, options, comment';
  like rows({}, add => [ description => 'long ' x 100 ])->{description}, qr/^\+ long .{100,180} … .*\(500 characters\)$/, 'long text';
};

subtest 'add, delete, rename' => sub {
  my $c = card( $l->add("cn=x,$P", { cn => 'x', objectClass => [qw( top device )], description => '' }) );
  is $c->{head}, "ADDED cn=x,$P 3", 'added';
  is $c->{open}, 0, '... folded';
  is_deeply { %{ $c->{rows} }{qw( cn objectClass )} }, { cn => '+ x', objectClass => '+ top + device' }, '... attributes';

  $c = card( $l->delete("cn=x,$P") );
  is $c->{head}, "DELETED cn=x,$P", 'deleted';
  ok ! $c->{dom}->at('button'), '... nothing to fold';

  is_deeply card( $l->moddn({ src_dn => "cn=x\\,y,$P", newrdn => 'cn=z' }) )->{rows}, { RDN => 'cn=x\,y cn=z' }, 'renamed';
  is_deeply card( $l->moddn({ src_dn => "cn=x,$P", newrdn => 'cn=x', newsuperior => 'dc=org' }) )->{rows},
    { RDN => 'not changed', 'entry above' => "$P dc=org" }, 'moved';
};

subtest 'not done' => sub {
  local $S->{mod_fail} = local $S->{add_fail} = qr/./;
  foreach ( [ 'NOT MODIFIED' => $l->modify($R, [ replace => [ title => 'x' ] ]) ], [ 'NOT ADDED' => $l->add($R, { title => 'x' }) ] ) {
    my ($what, $r) = @$_;
    my $c = card($r);
    is $r->{status}, 'error', $what;
    like $c->{head}, qr/^$what \Q$R\E Insufficient access/, '... and why';
    is $c->{open}, 1, '... open';
    like $c->{dom}->at('dl')->all_text, qr/50, LDAP/, '... the LDAP error';
    ok exists $c->{rows}->{title}, '... what was to be done';
    like $r->{text}, qr/^DN: \Q$R\E has not been \w+: Insufficient access/, '... text';
  }
};

subtest 'LDIF import' => sub {
  local $S->{dir}->{$R} = { objectClass => ['account'], title => 'Engineer' };
  my $r = $l->ldif_read("dn: $R\nchangetype: modify\nreplace: title\ntitle: Boss\n\ndn: cn=n,$P\nchangetype: add\nobjectClass: device\ncn: n\n\ndn: cn=n,$P\nchangetype: delete\n");
  my @c = map { card({ message => $_ }) } @{ $r->{debug}->{ok} };
  is_deeply [ map { $_->{head} =~ s/ .*//r } @c ], [qw( MODIFIED ADDED DELETED )], 'a card for each record';
  is_deeply $c[0]->{rows}, { title => 'Engineer Boss' }, 'old and new value';
};

subtest 'LDIF import: malformed, refused (B24)' => sub {
  my $add = sub (@n) { join "\n", map { "dn: cn=$_,$P\nchangetype: add\nobjectClass: device\ncn: $_\n" } @n };
  my $run = sub ($ldif) {
    my @w;
    no warnings 'redefine';
    # the entry itself is given to add()
    local *Test::Umi::FakeLDAP::Conn::add = sub ($self, $e, %o) {
      push @w, $e->dn;
      return Test::Umi::FakeLDAP::Msg->new( $e->dn =~ /^cn=bad,/ ? ( 50, 'refused (fake)' ) : 0 );
    };
    return ( $l->ldif_read($ldif)->{debug}, scalar @w );
  };

  my ($d, $n) = $run->( $add->('a') . "\ndn: cn=x,$P\nobjectClass device\ncn: <x>\n\n" . $add->('c') );
  is $n, 0, 'a malformed record: nothing is written';
  is_deeply [ keys %$d ], ['error'], '... only an error';
  like "@{$d->{error}}", qr/nothing is written.*objectClass device\ncn: &lt;x&gt;/s, '... with the lines';

  ($d, $n) = $run->( $add->(qw( a b bad c d )) );
  is $n, 3, 'a refused record: the rest is not tried';
  is_deeply [ map { card({ message => $_ })->{head} } @{$d->{ok}} ], [ "ADDED cn=a,$P 2", "ADDED cn=b,$P 2" ], '... what is written';
  my @e = map { card({ message => $_ }) } @{$d->{error}};
  like $e[0]->{head}, qr/^NOT ADDED cn=bad,/, '... what is refused';
  is $e[1]->{head}, 'NOT TRIED 2', '... what is not tried';
  like $e[1]->{dom}->all_text, qr/add:.*cn=c,.*add:.*cn=d,/s, '... each record';

  ($d, $n) = $run->( $add->(qw( a bad )) );
  is scalar @{$d->{error}}, 1, 'the last one refused: no such list';

  foreach ( [ "# a comment\n\n\n" . $add->('a') . "\n\n# b\n\n" . $add->('b') . "\n\n# end\n", 2, 'comments, empty lines' ],
	    [ $add->(qw( a b )) =~ s/\n/\r\n/gr, 2, 'CRLF' ], [ $add->('Ян'), 1, 'characters' ],
	    [ do { my $b = $add->('Ян'); utf8::encode($b); $b }, 1, 'UTF-8 bytes' ] ) {
    ($d, $n) = $run->($_->[0]);
    is $n, $_->[1], $_->[2];
    is $d->{error}, undef, '... no error';
  }
  like card({ message => ( $run->("dn: cn=n,$P\nobjectClass: device\ncn:: 0K/QvQ==\n") )[0]->{ok}->[0] })->{rows}->{cn}, qr/Ян/, 'base64 is shown as text';
  ($d, $n) = $run->("# nothing\n");
  like "@{$d->{error}}", qr/no records/, 'no records';
};

subtest 'LDIF import: no files or URLs of the server (S28)' => sub {
  my $f = Mojo::File::tempfile->spew('cn=secret');
  no warnings 'redefine';
  eval { require LWP::UserAgent };
  my $got = 0;
  no warnings 'once';
  local *LWP::UserAgent::get = sub { $got++; die "fetched\n" };
  my $rec = "dn: cn=n,$P\nobjectClass: device\ncn: n\n";
  foreach ( [ "${rec}description:< file://$f\n",                      'file' ],
	    [ "${rec}description:<$f\n",                              'no file:' ],
	    [ "${rec}description:< http://127.0.0.1:1/x\n",           'URL' ],
	    [ "${rec}descr\n iption:\n\n < file://$f\n",              'wrapped' ],
	    [ "${rec}description;binary:< file://$f\n",               'option' ],
	    [ "dn: cn=n,$P\nchangetype: modify\nreplace: description\ndescription:< file://$f\n", 'modify' ],
	    [ "dn: cn=n,$P\ncontrol: 1.2.3 true:< file://$f\nchangetype: delete\n", 'control' ],
	    [ "$rec\n${rec}description:< file://$f\n",                'second record' ] ) {
    my ($ldif, $what) = @$_;
    $S->{calls} = [];
    my $d = $l->ldif_read($ldif)->{debug};
    is_deeply [ keys %$d ], ['error'], "$what: refused";
    unlike "@{$d->{error}}", qr/secret/, '... not read';
    is_deeply [ grep { $_->[0] =~ /^(?:add|modify|delete)$/ } @{ $S->{calls} } ], [], '... nothing written';
  }
  is $got, 0, 'no URL is fetched';
  like $l->ldif_read("${rec}description:< file://$f\n")->{debug}->{error}->[0], qr/a value from a file or URL/, 'the reason';
  ok $l->ldif_read("${rec}description: a:< b\n")->{debug}->{ok}, '":<" inside a value is fine';
};

subtest 'on the page: many are folded' => sub {
  $t->post_ok('/login' => form => { username => 'jdoe', password => 'secret' })->status_is(302);
  my $tok = $t->get_ok('/tool/ldif-import')->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  my $open = sub ($n) {
    $t->post_ok('/tool/ldif-import' => form => { csrf_token => $tok, ldif => join "\n", map { "dn: cn=$_,$P\nchangetype: modify\nreplace: cn\ncn: $_\n" } 1 .. $n })->status_is(200);
    $t->element_count_is('.umi-write-report', $n)->tx->res->dom->find('.umi-write-report .collapse.show')->size;
  };
  is $open->(3), 3, 'three: open';
  is $open->(4), 0, 'four: folded';
  $t->element_count_is('.umi-write-report .accordion-button.collapsed[aria-expanded="false"]', 4, '... and the buttons say so');
};

done_testing;
