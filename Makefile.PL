#!/usr/bin/env perl
# IMPORTANT: if you delete this file your app will not work as
# expected.  You have been warned.
use lib '.';
use inc::Module::Install 1.02;

name 'Umi';
all_from 'lib/Umi.pm';

#--- umi related stuff ------------------------------------------------

requires 'Mojolicious';
requires 'Mojolicious::Plugin::Authentication';
# probably you may need 'cpan -f -i Mojolicious::Plugin::Authorization'
requires 'Mojolicious::Plugin::Authorization';
requires 'Mojolicious::Plugin::StaticCache';
requires 'Mojolicious::Plugin::CHI';
requires 'Config::AST';
requires 'Config::Parser';
requires 'CPAN::Meta::YAML';
requires 'Crypt::HSXKPasswd';
requires 'CryptX';	# encrypted session cookie (S2)
requires 'Crypt::X509';
requires 'Crypt::X509::CRL';
requires 'Data::Printer';
requires 'Digest::SHA';
requires 'File::Path';
requires 'File::Temp';
requires 'File::Which';
requires 'GD';
requires 'GD::Barcode::QRcode';
requires 'IPC::Run';
requires 'Math::BigInt';
requires 'Net::CIDR::Set';
requires 'Net::DNS';
requires 'Net::LDAP';
requires 'Text::Locus';
requires 'Try::Tiny';
requires 'Unicode::Collate';

test_requires 'Test::More';
test_requires 'Test::Mojo';

install_script glob('script/*.pl');
auto_install;
WriteAll;
