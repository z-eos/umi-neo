# -*- mode: cperl; eval: (follow-mode 1); -*-
#
# LDIF export: for the role admin only (S16); a DN with spaces, and the
# reason on the page if there is nothing to export (B70)

use Mojo::Base -strict, -signatures;

use Test::More;
use lib 't/lib';
use Test::Umi qw( fake_ldap );
use Test::Umi::Dir qw( directory );

my $S = \%Test::Umi::FakeLDAP::S;
my $P = 'ou=People,dc=example,dc=org';
my $JOHN = 'cn=John Smith,ou=group,dc=example,dc=org';

my ($t, $tok);
sub login ($user) {
  $t = Test::Umi->new(ldap => sub ($S) {
    $S->{dir} = directory($S);
    $S->{dir}->{$JOHN} = { objectClass => 'device', cn => 'John Smith' };
  });
  $t->post_ok('/login' => form => { username => $user, password => 'secret' })->status_is(302);
  $t->get_ok('/tool/pwdgen')->status_is(200);
  $tok = $t->tx->res->dom->at('meta[name="csrf-token"]')->{content};
  $S->{calls} = [];
}
sub export (%f) { $t->post_ok('/tool/ldif-export' => form => { scope => 'base', %f, csrf_token => $tok }) }

subtest 'roles' => sub {
  my %search = ( base_dn => "uid=plain,$P", search_scope => 'base', ldap_subtree => "uid=plain,$P", search_filter => '(uid=plain)' );
  foreach ( [ jdoe => 1 ], [ co => 0 ], [ hr1 => 0 ], [ op => 0 ], [ plain => 0 ] ) {
    my ($user, $may) = @$_;
    my $status = $may ? 200 : 404;
    login($user);
    export( dn => "uid=plain,$P" )->status_is($status, "$user: entry");
    is scalar @{ fake_ldap->calls('search') } > 0, !!$may, '... searched' if ! $may;
    $t->get_ok("/tool/ldif-export?scope=base&dn=uid=plain,$P")->status_is($status, "$user: GET");
    $t->get_ok('/tool/ldif-export-searchresult' => form => \%search)->status_is($status, "$user: search result");
    $t->get_ok('/search/common' => form => \%search);
    next if $t->tx->res->code != 200;
    $t->element_exists('#searchresult', "$user: search page");
    my $n = () = $t->tx->res->body =~ m{/tool/ldif-export|modal_ldif}g;
    is $n > 0, !!$may, '... offers the export only to admin';
  }
};

login('jdoe');

subtest 'spaces in the DN' => sub {
  export( dn => $JOHN )->status_is(200)->text_like('#ldif' => qr/^dn: cn=John Smith,/m);
  is fake_ldap->calls('search')->[-1]->[1], $JOHN, 'searched as given';
};

subtest 'nothing to export' => sub {
  export( dn => "uid=nobody,$P" )->status_is(200)->content_like(qr/No entry <mark>uid=nobody/)->element_exists_not('#ldif');
  export( dn => $JOHN, scope => 'children' )->content_like(qr/no entries below <mark>cn=John Smith/)->element_exists_not('#ldif');
  export( dn => '' )->status_is(200)->content_like(qr/No DN to export/);
  $t->get_ok('/tool/ldif-export')->status_is(200)->content_like(qr/No DN to export/);
  local $S->{fail} = qr/^cn=John/;
  export( dn => $JOHN )->status_is(200)->content_like(qr/LDAP_OPERATIONS_ERROR/)->element_exists_not('#ldif');
};

done_testing;
