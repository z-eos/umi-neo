# -*- mode: cperl; eval: (follow-mode) -*-

package Umi::Authentication;

use Mojo::Base qw( -base -signatures );
use Scalar::Util qw( blessed );

sub new {
    my ($class, $app) = @_;
    my $self = bless {}, $class;
    $self->{app} = $app;
    return $self;
}

sub load_user ($self, $uid) {
    # $self->{app}->h_log("Authentication.pm: load_user() HAS BEEN CALLED");
    return $uid
}

=head1 METHODS

=head2 validate_user

  $uid = $auth->validate_user($username, $password, { ldap => $ldap });

Return I<$username> if I<$ldap> is a bound L<Umi::Ldap> object,
otherwise C<undef>. The bind itself is done by L<Umi::Ldap/new>, which
returns C<undef> on failure.

=cut

sub validate_user ($self, $username, $password, $extra) {
  return $username
    if blessed($extra->{ldap}) && $extra->{ldap}->isa('Umi::Ldap');

  $self->{app}->h_log('Authentication.pm: validate_user(): no bound LDAP connection');
  return undef;
}

1;
