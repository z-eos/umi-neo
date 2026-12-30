# -*- mode: cperl; eval: (follow-mode 1); -*-

package Umi::Controller::Machines;

use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojolicious::Validator;
use Mojo::JSON 'to_json';
use Mojo::Util 'b64_decode';

use Net::LDAP::Constant qw(
			    LDAP_SUCCESS
			    LDAP_PROTOCOL_ERROR
			    LDAP_NO_SUCH_OBJECT
			    LDAP_INVALID_DN_SYNTAX
			    LDAP_INSUFFICIENT_ACCESS
			    LDAP_CONTROL_SORTRESULT
			 );
use Net::LDAP::Util qw( escape_dn_value escape_filter_value );

use Umi::Ldap;

=head1 create_or_update

  POST /public/machines

Create or update the machine I<hostname> from a JSON object sent by the
host, see the example. The reply is C<{ "result": { status, code,
message } }>.

An attribute whose field is not sent, or is empty (null, "" or []), is
deleted. A field that is not known, or is of the wrong kind, does not
stop the rest from being saved. It is kept as a value of description,

  unknown field os.kernel: 6.1.0-28

an object or a list as JSON, and named in the log; the reply does not
tell of it. Each report replaces these values; any other description is left
as it is. The attribute of a field of the wrong kind keeps its value.

EXAMPLE

curl -X POST -u uid=john,ou=People,dc=foo,dc=bar:*** http://10.0.0.1:3000/public/machines -H "Content-Type: application/json" -d @FILE.json -s | jq

foo-create.json

    {
      "hostname": "foo.norse.digital",
      "domain": [ "jobastre.norse.digital",
		  "cretin.norse.digital",
		  "lampiste.norse.co" ],
      "ipaddr": "192.0.2.1",
      "status": "up",
      "cpu_count": 24000001,
      "ram_size": 32731636,
      "devices": [ "/dev/sdd=vol-0e91bf61c401abe38 32G",
		   "/dev/sda1=vol-032c8367041821f3c 8G" ],
	    "os": {
		    "name": "Linux",
		    "version": "5.4.0-1088",
		    "arch": "x86_64",
		    "distro-name": "debian",
		    "distro-version": "12",
		    "distro-family": "debian"
	    },
	    "id": "i-deadbeef",
	    "type": "s3.verylarge",
	    "location": "moon-copernicus-1",
	    "account_id": "OUCH3158206",
	    "hosting_id": "CloudAssHole"
    }


foo-update.json

    {
      "hostname": "foo.norse.digital",
      "domain": [ "jobastre.norse.digital",
		  "cretin.norse.digital",
		  "lampiste.norse.co" ],
      "ipaddr": "10.173.95.111",
      "status": "up",
      "cpu_count": 2,
      "ram_size": 32731636,
      "devices": [ "/dev/sdz9=vol-0e938 32E",
		   "/dev/sda1=vol-0323c 8Z" ],
	    "os": {
		    "name": "Linux",
		    "version": "5.4.0-1088",
		    "arch": "x86_64",
		    "distro-name": "debian",
		    "distro-version": "17",
		    "distro-family": "debian"
	    },
	    "id": "i-deadpork",
	    "type": "s3.notverylarge",
	    "location": "moon-copernicus-1",
	    "account_id": "OUCH3158206",
	    "hosting_id": "CloudAssHole"
    }


=cut

sub create_or_update ($self) {
  my $ldap = $self->h_auth_basic;
  return unless defined $ldap;	# 401 is rendered
  # my $auth = $self->req->headers->authorization || '';
  # # Expect "Basic <base64encoded>"
  # unless ( $auth && $auth =~ /^Basic\s+(.+)$/ ) {
  #   $self->res->headers->www_authenticate('Basic realm="Protected Area"');
  #   $self->render(text => 'Authentication required', status => 401);
  #   return;
  # }

  # my $encoded = $1;
  # my $decoded = b64_decode($encoded) || '';
  # # Expect decoded string to be "username:password"
  # my ($user, $pass) = split /:/, $decoded, 2;

  # my $ldap = Umi::Ldap->new( $self->{app}, $user, $pass, 1 );
  # # $self->h_log(ref($ldap->ldap));
  # unless ( ref($ldap->ldap) eq 'Net::LDAP' ) {
  #   $self->res->headers->www_authenticate('Basic realm="Protected Area"');
  #   $self->render(text => 'Authentication required', status => 401);
  #   return;
  # }

  my $data = $self->req->json;
  # $self->h_log($data);

  return $self->render(json => { error => "Invalid data" })
    unless defined $data && exists $data->{hostname};

  my $attrmap = {
		 hostname => 'grayHostName',
		 domain => 'associatedDomain',
		 ipaddr => 'ipHostNumber',
		 status => 'grayStatus',
		 cpu_count => 'grayCPUCount',
		 ram_size => 'grayRAMSize',
		 devices => 'grayDeviceMapping',
		 os => {
			name => 'grayOSName',
			version => 'grayOSVersion',
			arch => 'grayOSArchitecture',
			'distro-name' => 'grayOSDistribution',
			'distro-version' => 'grayOSDistributionVersion',
			'distro-family' => 'grayOSDistributionFamily',
		       },
		 id => 'grayInstanceID',
		 type => 'grayInstanceType',
		 location => 'grayInstanceRegion',
		 account_id => 'grayMasterAccount',
		 hosting_id => 'grayHostingID'
		};

  # value(s) of a known field as LDAP takes them, undef if of the wrong kind
  my $value = sub ($attr, $v) {
    my $list = ref $v eq 'ARRAY';
    return undef if $list && $attr !~ /^(?:associatedDomain|ipHostNumber|grayDeviceMapping)$/;	# the rest is single-valued
    my @v = $list ? @$v : ($v);
    return undef if grep { ! defined || ref || ! length } @v;
    return undef if $attr =~ /^gray(?:CPUCount|RAMSize)$/ && $v !~ /^-?\d+\z/;
    return $list ? [ map { "$_" } @v ] : "$v";
  };
  my $empty = sub ($v) { ! defined $v || ( ref $v eq 'ARRAY' ? ! @$v : ref $v eq 'HASH' ? ! %$v : ! length $v ) };

  my ($host_data, %unknown, @keep);
  my $take = sub ($name, $attr, $v) {
    return if $empty->($v);
    if ( defined $attr && ! ref $attr ) {
      my $val = $value->($attr, $v);
      return $host_data->{$attr} = $val if defined $val;
      push @keep, $attr;
    }
    $unknown{$name} = ref $v ? to_json($v) : $v;
  };
  foreach my $f (keys %$data) {
    if ( $f eq 'os' && ref $data->{os} eq 'HASH' ) {
      $take->("os.$_", $attrmap->{os}->{$_}, $data->{os}->{$_}) foreach keys %{$data->{os}};
    } else {
      push @keep, values %{$attrmap->{os}} if $f eq 'os';
      $take->($f, $attrmap->{$f}, $data->{$f});
    }
  }
  # description ignores case and has no equal values
  my %seen;
  my @unknown = grep { ! $seen{ lc s/\s+/ /gr }++ }
    map { substr( "unknown field $_: $unknown{$_}", 0, 1000 ) } sort keys %unknown;
  $self->log->warn(sprintf('host %s: fields not known, or of the wrong kind: %s', $data->{hostname}, join(', ', sort keys %unknown)))
    if %unknown;

  my $search_arg = { base => $self->{app}->{cfg}->{ldap}->{object}->{machines}->{base},
		     filter => sprintf("(cn=%s)", escape_filter_value($data->{hostname})),
		     attrs => [qw(
				   associatedDomain
				   description
				   grayDeviceMapping
				   grayHostName
				   grayHostingID
				   grayInstanceID
				   grayInstanceRegion
				   grayInstanceType
				   grayMasterAccount
				   grayOSArchitecture
				   grayOSDistribution
				   grayOSDistributionFamily
				   grayOSDistributionVersion
				   grayOSName
				   grayOSVersion
				   grayCPUCount
				   grayRAMSize
				   grayStatus
				   ipHostNumber
				)]};
  my $search = $ldap->search( $search_arg );
  $self->h_log( $self->h_ldap_err($search, $search_arg) ) if $search->code && $search->code != LDAP_NO_SUCH_OBJECT;
  $self->h_log($search->error);

  my ($msg, $diff, $add, $delete, $replace, $changes, $e_orig, $e_tmp);
  my $dn = sprintf("cn=%s,%s", escape_dn_value($data->{hostname}), $self->{app}->{cfg}->{ldap}->{object}->{machines}->{base});
  if ($search->count) {
    foreach ($search->entry->attributes) {
      next if $_ eq $self->h_get_rdn($dn);
      $e_tmp = $search->entry->get_value($_, asref => 1);
      if ( scalar @$e_tmp == 1 ) {
	$e_orig->{$_} = $e_tmp->[0];
      } else {
	$e_orig->{$_} = $e_tmp;
      }
    }

    foreach (@keep) { $host_data->{$_} = $e_orig->{$_} if exists $e_orig->{$_} }

    # descriptions that are not ours stay, and nothing is written if all are the same
    my @old = @{ $search->entry->get_value('description', asref => 1) // [] };
    my @new = ( ( grep { ! /^unknown field / } @old ), @unknown );
    $host_data->{description} = join("\0", sort @old) eq join("\0", sort @new) ? $e_orig->{description}
      : @new == 1 ? $new[0] : \@new if @new;

    $diff = $self->h_hash_diff( $e_orig, $host_data);
    # $self->h_log($diff);

    if ( %{$diff->{added}} ) {
      push @$add, $_ => $diff->{added}->{$_} foreach (keys(%{$diff->{added}}));
      push @$changes, add => $add;
    }
    if ( %{$diff->{removed}} ) {
      push @$delete, $_ => [] foreach (keys(%{$diff->{removed}}));
      push @$changes, delete => $delete;
    }
    if ( %{$diff->{changed}} ) {
      push @$replace, $_ => $diff->{changed}->{$_}->{new} foreach (keys(%{$diff->{changed}}));
      push @$changes, replace => $replace;
    }

    if ($changes) {
      $msg = $ldap->modify($dn, $changes);
    } else {
      $msg = { status => 'ok', code => 0, message => 'Host data is intact. No changes made.' };
    }
  } else {

    $host_data->{description} = \@unknown if @unknown;
    $host_data->{objectClass} = $self->{app}->{cfg}->{ldap}->{object}->{machines}->{objectClass};
    $host_data->{cn} = $data->{hostname};
    $host_data->{uid} = $data->{hostname};
    $msg = $ldap->add($dn, $host_data);
    $self->h_log( $msg );

  }

  # NB: if a client of this endpoint breaks on the reply, look here.
  # Before R1 (one result shape) result.message of an updated host was an
  # object, { html => TEXT, and on error also code, name, text, desc, ... };
  # now it is text, as it always was for a new host. A client that reads
  # result.message.html must read result.message, and result.code for the
  # LDAP result code.
  # The message itself is the plain text of the result, not the card shown
  # on the pages (R13).
  $msg->{message} = delete $msg->{text} if exists $msg->{text};
  $self->render(json => { result => $msg });
}

1;
