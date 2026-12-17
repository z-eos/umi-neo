# -*- mode: cperl; eval: (follow-mode 1); -*-

use Mojo::Base -strict;
use Test::More;
use lib q(t/lib);
use Test::Umi;

my $t = Test::Umi->new;

$t->get_ok('/public')->status_is(200)->content_like(qr/Login/i);

done_testing;
