# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Newsvc;

use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util qw(b64_encode dumper trim);
use Mojo::JSON qw(decode_json encode_json to_json);

use Mojolicious::Validator;

use IO::Compress::Gzip qw(gzip $GzipError);
use POSIX qw(strftime);
use Encode qw(decode_utf8);
use Net::LDAP::Constant qw(
			    LDAP_SUCCESS
			    LDAP_PROTOCOL_ERROR
			    LDAP_NO_SUCH_OBJECT
			    LDAP_INVALID_DN_SYNTAX
			    LDAP_INSUFFICIENT_ACCESS
			    LDAP_CONTROL_SORTRESULT
			 );


sub newsvc ($self) {
  my (%debug, $p); #, $err);
  my $par = $self->req->params->to_hash;
  %$p = map { $_ => $par->{$_} } grep { defined $par->{$_} && $par->{$_} ne '' } keys %$par;
  $self->h_log($p);

  my $ldap = $self->ldap;
  my %schema_all_attributes = map { $_->{name} => $_ } $ldap->schema->all_attributes;

  my ($domains, $err) = $ldap->all_hosts;
  return $self->h_render_err(@$err) if defined $err;

  ########################
  # RADIUS related stuff #
  ########################
  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{rad_groups}->{base},
		  filter => '(cn=*)' };
  # $self->h_log($search_arg);
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code && $search->code != LDAP_NO_SUCH_OBJECT;

  my $rad_groups;
  %$rad_groups = map { $_->dn => $_->exists('description') ? $_->get_value('description') : $_->get_value('cn') } $search->entries;
  # $self->h_log($rad_groups);

  $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{rad_profiles}->{base},
		  filter => '(cn=*)' };
  # $self->h_log($search_arg);
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code && $search->code != LDAP_NO_SUCH_OBJECT;

  my $rad_profiles;
  %$rad_profiles = map { $_->dn => $_->exists('description') ? $_->get_value('description') : $_->get_value('cn') } $search->entries;
  # $self->h_log($rad_profiles);

  $search_arg = { base => $p->{dn_to_new_svc}, scope => 'base', };
  $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code && $search->code != LDAP_NO_SUCH_OBJECT;
  return $self->h_render_no_entry($search, $p->{dn_to_new_svc}) unless $search->count;
  my $root = $search->entry;
  return $self->render(template => 'not_allowed', status => 403,
		       debug => { warn => [ 'attempt to add a service to dn: ' . $root->dn ] })
    unless $self->h_is_authorized($root->dn, $ldap);


  $self->stash( dn_to_new_svc => $p->{dn_to_new_svc},
		root => $root,
		schema => \%schema_all_attributes,
		domains => $domains,
		rad_groups => $rad_groups,
		rad_profiles => $rad_profiles );


  my $uploads = $self->req->uploads;
  # $self->h_log($uploads);
  if ( @$uploads ) {
    foreach ( @$uploads ) {
      next unless $_->size;
      my $n = $_->name;
      $n =~ s/_binary/;binary/;
      $p->{$n} = $_->slurp;
    }
  }

  ##########################
  # form fields validation #
  ##########################
  # $self->h_log($self->{app}->{cfg}->{ldap}->{authorizedService}->{$p->{authorizedService}}->{data_fields});
  my $v = $self->validation;
  return $self->render(template => 'protected/profile/newsvc') unless exists $p->{authorizedService};
  # the form does not offer it, but the request may come from an old page (B38)
  if ( $self->{app}->{cfg}->{ldap}->{authorizedService}->{$p->{authorizedService}}->{disabled} ) {
    $v->error( authorizedService => [ 'This service is disabled, choose another one.' ] );
    return $self->render(template => 'protected/profile/newsvc');
  }
  foreach (@{$self->{app}->{cfg}->{ldap}->{authorizedService}->{$p->{authorizedService}}->{data_fields}}) {
    next if $_ eq 'description';
    if ( $_ eq 'associatedDomain' ) {
      $v->error(associatedDomain  => ['Domain is not set, it is mandatory!']) unless exists $p->{associatedDomain};
    } elsif ( $_ eq 'userPassword' ) {
      # both empty: a password is generated
      $v->error( password1 => [ 'type the password in both fields, or in none to get a generated one' ] )
	if exists $p->{password1} xor exists $p->{password2};
      $v->error( password1 => [ 'new password and its confirmation do not match' ] )
	if exists $p->{password1} && exists $p->{password2} && $p->{password1} ne $p->{password2};
    } elsif ( $_ eq 'umiOvpnCfgIfconfigPush' ) {
      my ($l, $r) = split / /, $p->{umiOvpnCfgIfconfigPush};
      $v->error( umiOvpnCfgIfconfigPush => [ 'wrong ip address/es' ] )
	if exists $p->{umiOvpnCfgIfconfigPush} && (! $self->h_is_ip($l) || ! $self->h_is_ip($r) );
    } elsif ( $_ eq 'umiOvpnCfgIroute' ) {
      # OpenVPN option --iroute network [netmask]
      my $iroute = $p->{umiOvpnCfgIroute};
      $v->error( umiOvpnCfgIroute => [ 'wrong network address and/or netmask' ] )
	if defined $iroute && ! $self->h_is_ip($iroute) && ! $self->h_is_ip_pair($iroute);
    } else {
      # # $self->h_log($_);
      # $v->required($_);
      # # $v->error( $_ => ['reuired'] ) if $v->error($_);
      # $v->error( $_ => [ 'field ' . $_ . ' is required'] ) if ! exists $p->{$_};
    }
  }

  ##############################
  # service related validation #
  ##############################
  if ( $p->{authorizedService} eq 'gitlab' && ! $root->exists('mail') ) {
    # gitlab service depends on mail attribute root object
    $v->error( login => [ 'Missing required attribute mail in root object, fix before proceeding.' ] );
  } elsif ( $p->{authorizedService} eq 'ssh-acc' && ! exists $p->{sshKeyText} && ! exists $p->{sshKeyFile} ) {
    $v->error( sshKeyFile => [ 'At least ssh key file or ssh key string is expected.' ] );
    $v->error( sshKeyText => [ 'At least ssh key file or ssh key string is expected.' ] );
  } elsif ( $p->{authorizedService} eq 'ovpn' ) {
    $v->error( userCertificate_binary => [ 'Certificate is mandatory.' ] ) unless exists $p->{'userCertificate;binary'};
    $v->error( umiOvpnCfgIfconfigPush => [ 'IP endpoints for client tunnel are mandatory.' ] ) unless exists $p->{umiOvpnCfgIfconfigPush};
    $v->error( umiOvpnAddDevOS => [ 'OS of device is expected.' ] ) unless exists $p->{umiOvpnAddDevOS};
    $v->error( umiOvpnAddDevType => [ 'Type of device is expected.' ] ) unless exists $p->{umiOvpnAddDevType};
  } elsif ( $p->{authorizedService} =~ /^dot1x-eap-.*/ ) {
    $v->error( userCertificate_binary => [ 'Certificate is mandatory.' ] )
      if $p->{authorizedService} eq 'dot1x-eap-tls' && ! exists $p->{'userCertificate;binary'};
    $v->error( radiusGroupName => [ 'radiusGroupName is mandatory' ] ) unless exists $p->{radiusGroupName};
    $v->error( radiusProfileDn => [ 'neither radiusGroupName no radiusGroupName are provided, at least first one is expected' ] )
      unless exists $p->{radiusGroupName} || exists $p->{radiusProfileDn};
  }

  if ( ! $v->has_error ) {

    $self->res->headers->cache_control('no-store');	# the page shows the new password

    #################
    # newsvc branch #
    #################
    my $br = $self->h_branch_add_if_not_exists($p, $ldap, $root, \%debug);
    # $self->h_log(\%debug);

    ##################
    # newsvc account #
    ##################
    my $svc = $self->h_service_add_if_not_exists($p, $ldap, $root, $br, \%debug);
    # $self->h_log(\%debug);
  }

  $self->stash( debug => \%debug );

  $self->render(template => 'protected/profile/newsvc');
}

1;
