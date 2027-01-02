# -*- mode: cperl; eval: (follow-mode 1); -*-
#

package Umi;

use Umi::Authentication;
use Umi::Config;
use Umi::Constants qw(COUNTRIES);
use Umi::Html;
use Umi::Ldap;
use Umi::Controller ();	# controller_class; helpers called on the app during
			# startup build one before warmup loads the controllers

use Mojo::Base qw( Mojolicious -signatures );
use Mojo::JSON ();
use Mojo::Util qw( dumper scope_guard sha1_sum );
use Scalar::Util qw( blessed );

use Net::CIDR::Set;

use Umi::Redact qw( redact );

# ?? # use Mojolicious::Plugin::Syslog;
use Data::Printer {
  caller_info => 1,
    hash_max => 0,
    array_max => 0,
    theme => 'Monokai',
    filters => [{
		 SCALAR => sub {
		   my ($scalar, $ddp) = @_;
		   return 'undef' unless defined $$scalar;
		   # text is shown decoded; binary is what is not valid
		   # UTF-8 (U+FFFD: Net::LDAP decoded it anyway), or has
		   # control characters other than \t, \n and \r
		   my $str  = $$scalar;
		   my $text = utf8::is_utf8($str) || utf8::decode($str);
		   if ( ! $text || $str =~ /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\x{FFFD}]/ ) {
		     return '=' x 10 . ' [ BINARY DATA ] ' . '=' x 10;
		   }
		   return $str;
		 },
		}],
  };

our $VERSION = '0.23.32';

has 'cfg' => sub { {} };

=head2 startup

Loads the config, helpers and plugins, sets up the routes and the
session, then checks the services against the LDAP schema
(L<Umi::Ldap/check_services>). Dies, so Umi does not start, when the
config has errors, when LDAP can not be reached as
ldap.conn.management, or when a service that is not disabled needs
uidNumber or gidNumber and is not configured for it. This applies to
every C<script/umi> command, C<routes> included.

=cut

sub startup ($self) {

  $self->_startup_config;
  $self->secrets($self->cfg->{secrets});
  $self->log->level($self->cfg->{debug}->{log_level});
  $self->log->warn('Umi: debug.log_secrets is on, passwords are written to the debug output')
    if $self->cfg->{debug}->{log_secrets} && $self->cfg->{debug}->{level} > 0;

  $self->plugin('Umi::Helpers');
  $self->plugin('Umi::Helpers::Common');
  $self->plugin('Umi::Helpers::Dns');
  $self->plugin('Umi::Helpers::SearchResult');
  $self->plugin('Umi::Helpers::Management');

  # handling authentication calls.
  my $authn = Umi::Authentication->new($self->app);
  ######################################################################
  # we use this class to provide the two callbacks required by the     #
  # Authentication plugin, namely load_user and validate_user. The two #
  # subs close on lexical variable $authn, keeping it alive after we   #
  # exit from this "startup" method.				       #
  ######################################################################

  ######################################################################
  # NB: authentication is performed in lib/Umi/Controller/Public.pm    #
  ######################################################################
  $self->plugin( Authentication =>
		 # Mojolicious::Plugin::Authentication
		 {
		  load_user     => sub ($app, $uid) { $authn->load_user($uid) },
		  validate_user => sub ($c, @A) { $authn->validate_user(@A)   },
		 });

  $self->plugin( Authorization =>
		 # Mojolicious::Plugin::Authorization
		 {
		  has_priv => sub {
		    my ($self, $priv, $extradata) = @_;
		    return 0 unless ($self->session('role'));
		    my $privileges = $self->session('privileges');
		    my @privs = split(/,/, $priv);
		    # p $priv; p $extradata; p $privileges; p @privs;
		    if ( scalar(@privs) == 1 ) {
		      return 1 if exists $privileges->{$priv};
		    } elsif ( $extradata->{cmp} eq 'or' ) {
		      foreach (@privs) {
			return 1 if exists $privileges->{$_};
		      }
		    } elsif ( $extradata->{cmp} eq 'and' ) {
		      my $i;
		      foreach (@privs) {
			$i++ if exists $privileges->{$_};
		      }
		      return 1 if $i == scalar(@privs);
		    }
		    #my $err = 'Privivege is not authorized';
		    #p $err;
		    return 0;
		  },
		  is_role => sub {
		    my ($self, $role, $extradata) = @_;
		    return 0 unless ($self->session('role'));
		    my $r = $self->session('role');
		    my @roles = split(/,/, $role);

		    # my ($package, $filename, $line) = caller(1);
		    # my $debug = sprintf("check user %s role/s (%s) against roles %s with extra data: %s",
		    #			$self->session('uid'),
		    #			$role,
		    #			np(@roles, caller_info => 0),
		    #			np($extradata, caller_info => 0));
		    # p $debug, caller_message => "$package $filename:$line";

		    if ( scalar(@roles) == 1 ) {
		      return 1 if $roles[0] eq $r;
		    } elsif ( $extradata->{cmp} eq 'or' ) {
		      foreach (@roles) {
			return 1 if $_ eq $r;
		      }
		    } elsif ( $extradata->{cmp} eq 'and' ) {
		      my $i;
		      foreach (@roles) {
			$i++ if $_ eq $r;
		      }
		      return 1 if $i == scalar(@roles);
		    }
		    #my $err = 'Role is not authorized';
		    #p $err;
		    return 0;
		  },
		  user_privs => sub {
		    my ($self, $extradata) = @_;
		    return [] unless ($self->session('role'));
		    return keys(%{$self->session('privileges')});
		  },
		  user_role => sub {
		    my ($self, $extradata) = @_;
		    return $self->session('role');
		  },
		  ### doesn't work # 'fail_render' => { status => 401, text => 'not authorized' },
		  #'fail_render' => { status => 401, template => 'not_found' },
		 });

  # $self->plugin( CHI =>
  #		 {
  #		  fs => {
  #			 driver => 'File',
  #			 root_dir => '/tmp/umi-sessions',
  #			 expires_in => '7 days',
  #			},
  #		 });

  $self->plugin( CHI => $self->config->{plugin}->{CHI} );

  $self->_startup_routes;

  # the session cookie holds the LDAP password (S2): encrypted when
  # Mojolicious (9.39+) and CryptX allow it, and sent only over HTTPS
  # unless session.secure is 0
  my $sessions = $self->sessions;
  $sessions->default_expiration($self->cfg->{session}->{expiration});
  $sessions->secure( $self->cfg->{session}->{secure} );
  if ( $sessions->can('encrypted') && Mojo::Util->can('CRYPTX') && Mojo::Util->CRYPTX ) {
    $sessions->encrypted(1);
  } else {
    $self->log->warn('Umi: session cookie is signed, not encrypted (needs Mojolicious 9.39+ and CryptX)');
  }
  $self->_startup_session;

  # services whose objectClasses need uid/gid numbers must be configured
  # for them; Umi does not start without LDAP
  if ( my @problems = Umi::Ldap->check_services($self) ) {
    $self->log->fatal($_) foreach @problems;
    die "Umi: refusing to start:\n" . join('', map { "  $_\n" } @problems);
  }

  return $self;
}

sub _startup_session ($self) {
  ## ?? # Mojolicious::Plugin::ServerSession
  # debug output, if debug.level is above 0. Secrets are masked, see
  # Umi::Redact, unless debug.log_secrets is 1
  $self->helper(
		h_log => sub {
		  my ($self, $val, $name) = @_;
		  if ($self->app->cfg->{debug}->{level} > 0) {
		    $name = defined $name ? sprintf("\n%s = ", $name) : '';
		    $val = redact($val) unless $self->app->cfg->{debug}->{log_secrets};
		    my ($package, $filename, $line) = caller(1);
		    # a copy of STDERR: Mojo::Log encodes what it writes there
		    open(my $err, '>&', \*STDERR) or return;
		    binmode $err, ':utf8';
		    # not "output => $err": Data::Printer has no colors then
		    local *STDERR = $err;
		    p $val, caller_message => "$package $filename:$line$name";
		  }
		});

  $self->helper(
		h_np => sub {
		  my ($self, $data, $html, $class) = @_;
		  $html  = $html  //= 1;
		  $class = $class //= ''; # 'umi-text-tiny';
		  my $ret;
		  my $np = np $data, caller_info => 0, show_dualvar => 'off';
		  if ( $html == 1 ) {
		    $ret = Umi::Html->fmt('<pre class="%s">%s</pre>', $class, $np );
		  } else {
		    $ret = $np;
		  }
		  return $ret;
		});

  # markup with escaped arguments, see Umi::Html
  $self->helper( h_html => sub ($c, @a) { Umi::Html->fmt(@a) } );

  # safe methods must not change anything: a link, an <img>, a page load
  # (S5). Umi::Ldap refuses writes while the flag is set.
  $self->hook( around_action => sub ($next, $c, $action, $last) {
		 local $Umi::Ldap::READ_ONLY = $c->req->method =~ /^(?:GET|HEAD|OPTIONS)$/ ? 1 : 0;
		 return $next->();
	       });

  # the LDAP connection of this request, bound with the session
  # credentials: opened on first use (the protected routes' guard),
  # then shared by the action and the helpers. undef if the bind fails.
  # The stash holds it in a sub: System Info and Mojolicious' error
  # pages dump the stash, and the object has the password and the config.
  $self->helper( ldap => sub ($c) {
		   my $get = $c->stash->{'umi.ldap'};
		   return $get->() if defined $get;
		   my $ldap = Umi::Ldap->new( $c->app, $c->session('uid'), $c->session('pwd') );
		   $c->stash('umi.ldap' => sub { $ldap }) if defined $ldap;
		   return $ldap;
		 });

  # ... closed when the request is over, also when the action dies
  $self->hook( around_dispatch => sub ($next, $c) {
		 my $guard = scope_guard sub {
		   my $get = delete $c->stash->{'umi.ldap'};
		   $get->()->ldap->disconnect if defined $get;
		 };
		 return $next->();
	       });

  # markup in messages kept for the next request would become text in
  # the JSON session cookie: keep it as { html => ... } (see h_msg)
  $self->hook( after_dispatch => sub ($c) {
		 my $s = $c->session;
		 Umi::Html::freeze($s->{debug}) if $s->{debug};
		 Umi::Html::freeze($s->{new_flash}->{debug})
		   if ref $s->{new_flash} eq 'HASH' && $s->{new_flash}->{debug};
	       });

  # debug messages for the next page of this session, after a redirect:
  # in the flash, or, if too big for the session cookie, in the cache
  # under a random key that travels in the flash (S11). The next page
  # shows them and removes them (templates/message.html.ep).
  $self->helper(
		h_flash_debug => sub ($c, $debug) {
		  if ( length( Mojo::JSON::encode_json($debug) ) < 1000 ) {
		    $c->flash( debug => $debug );
		    return;
		  }
		  my $key = sha1_sum( join ':', $$, time, rand, $c->session('uid') // '' );
		  $c->chi('fs')->set( "debug_$key" => $debug, '10 minutes' );
		  $c->flash( debug_key => $key );
		});

  # one debug message item, ready for <%= %>: markup stays markup
  # (Umi::Html, or { html => ... } after a trip through the session),
  # anything else is text
  $self->helper(
		h_msg => sub ($c, $item) {
		  return $item if blessed $item && $item->isa('Mojo::ByteStream');
		  if ( ref $item eq 'HASH' && defined $item->{html} ) {
		    my $h = $item->{html};
		    return $h if blessed $h && $h->isa('Mojo::ByteStream');
		    return Umi::Html->new($h) unless ref $h;
		  }
		  return ref $item ? dumper($item) : $item // '';
		});

  # the same, a card of Umi::Ldap folded: for a page with many of them
  $self->helper(
		h_msg_folded => sub ($c, $item) {
		  my $m = $c->h_msg($item);
		  return $m unless ref $m && $m =~ /\bumi-write-report\b/;
		  return Umi::Html->new( $m =~ s/ collapse show"/ collapse"/gr
					 =~ s/"accordion-button /"accordion-button collapsed /gr
					 =~ s/ aria-expanded="true"/ aria-expanded="false"/gr );
		});

  # Helper to set user session after successful authentication
  $self->helper(
		set_user_session => sub {
		  my ($self, $data_to_session) = @_;
		  my ($k, $v);
		  $self->session($k => $v) while (($k, $v) = each %$data_to_session);
		  $self->session(last_seen => time());
		});

  $self->helper(
		get_pwd => sub {
		  my $self = shift;
		  return $self->session('pwd');
		});

  # Helper to check if user is authenticated
  $self->helper(
		is_user_authenticated => sub {
		  my $self = shift;
		  return $self->session('uid') ? 1 : 0;
		});

  $self->helper(
		constant => sub {
		  my ($c, $name) = @_;
		  return Umi::Constants->can($name) ? Umi::Constants->$name() : undef;
		});

  # Middleware to check session expiration
  $self->hook(
	      before_dispatch => sub {
		my $self = shift;

		if ($self->is_user_authenticated) {
		  my $last_seen = $self->session('last_seen');
		  if (time() - $last_seen > $self->app->cfg->{session}->{expiration}) {
		    # Session expired, clear it
		    $self->session(expires => 1);
		    $self->redirect_to('/');
		    return 0;
		  } else {
		    # Update last_seen
		    $self->session(last_seen => time());
		  }
		}
		return 1;
	      });
}

=head2 startup_config

Reads the configuration file F<conf/umi.yml> through its definition,
L<Umi::Config>: a key that is not in the file has its default. All
errors go to the log with their lines, then Umi dies; warnings (a key
that Umi does not read) only go to the log. B<umi-config>(1) shows the
same without a start.

Unless C<remap_env> is 0, settings can be changed for one start by
environment variables, see L</ENVIRONMENT>.

=cut

sub _startup_config ($self) {
  # config_override: a hash given to the constructor, as Test::Mojo does
  my $own = delete $self->config->{config_override} ? { %{$self->config} } : undef;
  my $c   = Umi::Config->load( $self->home->child('conf/umi.yml'), $own );
  $self->log->warn("Umi: $_") foreach $c->warnings;
  if ( my @old = $c->renamed ) {
    $self->log->warn( sprintf 'Umi: %d keys of conf/umi.yml have old names, see script/umi-config check and convert', scalar @old );
  }
  if ( my @errors = $c->errors ) {
    $self->log->fatal("Umi: $_") foreach @errors;
    die "Umi: refusing to start, see script/umi-config check:\n" . join('', map { "  $_\n" } @errors);
  }
  $self->config($c->hash);
  $self->cfg($self->config);
  $self->_remap_env($c) if $self->cfg->{remap_env};

  $self->app->cfg->{VERSION} = $VERSION;

  # $self->plugin('StaticCache' => { even_in_dev => 0 });
  $self->plugin('StaticCache' => $self->config->{plugin}->{StaticCache});
  return $self;
}

=head1 ENVIRONMENT

=over 4

=item B<UMI_CFG_>I<key>[B<__>I<key>...]

Sets one value of F<conf/umi.yml>, until Umi is stopped; the file is not
changed. Does not work with C<remap_env: 0> in the file.

The name is the path to the value: C<UMI_CFG_>, one underscore at the
end, then the keys from the top of the file, with two underscores
between them. Upper and lower case are the same.

  variable                                 sets in umi.yml
  UMI_CFG_debug__level=1                   debug.level
  UMI_CFG_DEBUG__LOG_LEVEL=info            debug.log_level
  UMI_CFG_ldap__conn__host=ldap.foobar     ldap.conn.host
  UMI_CFG_ldap__conn__options__timeout=9   ldap.conn.options.timeout

Only a single value that is in the file or has a default can be set. A
variable that names a branch (C<UMI_CFG_DEBUG>), a list, or any other
key, or has a value of the wrong type, is ignored, with a warning in the
log. The log has the name of the variable only: the value may be a
password. The file has to be without errors by itself, a mandatory key
can not be left to a variable. A name of the hierarchy before 0.23.22
still works.

A shell can not assign to a name with C<-> in it, as for a key like
C<ssh-acc>; env(1) can:

  env UMI_CFG_debug__level=1 \
      UMI_CFG_ldap__authorizedService__ssh-acc__disabled=1 \
      script/umi daemon

Any user who can see the environment of the process can see the values,
passwords too; in the file they are safer.

=back

=cut

# apply the variables of ENVIRONMENT, see above, to the configuration
sub _remap_env ($self, $c) {
  foreach my $env ( sort grep { /^UMI_CFG_/ } keys %ENV ) {
    my ($at, $leaf, $why, @path) = ($self->cfg);
    my @name = split /__/, substr($env, length 'UMI_CFG_'), -1;
    if ( my @new = $c->new_path(@name) ) { @name = @new }
    foreach my $name ( @name ) {
      $at = $at->{$leaf} if defined $leaf;
      # the name as it is, or the only one that differs in case
      my @key = ref $at ne 'HASH' ? () : exists $at->{$name} ? $name : grep { lc eq lc $name } keys %$at;
      $why = @key > 1 ? "several keys match '$name'" : "there is no key '$name'" if @key != 1;
      last if $why;
      push @path, $leaf = $key[0];
    }
    $why //= 'no key is given' if ! defined $leaf;
    $why = 'it is not a single value' if ! $why && ref($at->{$leaf}) =~ /^(?:HASH|ARRAY)\z/;
    $why .= ' in conf/umi.yml' if $why;
    ( my $value, $why ) = $c->single( \@path, $ENV{$env} ) if ! $why;
    if ( $why ) {
      $self->log->warn("Umi: $env is ignored: $why");
    } else {
      $at->{$leaf} = $value;
    }
  }
}

sub _startup_routes ($self) {
  my $root = $self->routes;

  ## MANAGEMENT
  $root->get( '/healthcheck')
    ->to( cb => sub {
	    my $self = shift;
	    my $hc = $self->h_healthcheck;
	    return $self->render( text => $hc->{message},
				  status => $hc->{status} );
	  });

  ################################################################
  # public routes: a home page and some other page		 #
  # IMPORTANT: all public routes must be prefixed with `/public` #
  ################################################################
  my $public_root = $root->any('/public');
  $public_root->get('/')->to('public#homepage')->name('public_root');
  $public_root->get('/other')->to('public#other');

  ## GPG keys
  $public_root->get('/gpg/:key/:scope' => [ key => qr/[[:graph:]]+/ ])->to('public#get_gpg_key', scope => 'valid');
  #$public_root->get('/gpg/*key/:scope')->to('public#get_gpg_key', scope => 'valid');

  ## MACHINES
  $public_root->get( '/machines')->to('machines#list');
  $public_root->post('/machines')->to('machines#create_or_update');
  $public_root->put('/machines/:id')->to('machines#update');
  $public_root->delete('/machines/:id')->to('machines#delete');

  $self->_authentication_routes($root);

  # everything else under '/' will be protected. We make sure this will
  # be the case by attaching any following route "under" a common
  # ancestor that will perform the authentication check and redirect to
  # the homepage if it has not been performed correctly.
  my $protected_root = $root->
    under('/' => sub ($c) {
	    if ($c->is_user_authenticated) {
	      # session credentials must still bind (password may have
	      # been changed or the account locked since login); the action
	      # goes on with this connection, see the ldap helper
	      if ( ! defined $c->ldap ) {
		$c->log->info(sprintf("=== connect from %s, user %s: session credentials rejected by LDAP, session closed",
				      $c->tx->remote_address, $c->session('uid')));
		$c->session(expires => 1);
		$c->redirect_to('public_root');
		return 0;
	      }

	      $c->stash(is_user_authenticated => 1);

	      # requests that may change something carry the session's CSRF
	      # token: csrf_field in forms, X-CSRF-Token header from JS
	      if ( $c->req->method !~ /^(?:GET|HEAD|OPTIONS)$/ ) {
		# csrf_protect reads the csrf_token field or the X-CSRF-Token
		# header and accepts any masked form of the session token
		# (Mojolicious 9.48+ masks it afresh on every call)
		if ( $c->validation->csrf_protect->has_error('csrf_token') ) {
		  $c->log->warn(sprintf("=== connect from %s, user %s: %s %s refused: bad CSRF token",
					$c->tx->remote_address, $c->session('uid'),
					$c->req->method, $c->req->url->path));
		  $c->render(template => 'not_allowed', status => 403,
			     debug => { error => [ 'The form has expired or did not come from this site. Reload the page and submit it again.' ] });
		  return 0;
		}
		# checked, and not form data: actions tell "opened" from
		# "submitted" by the number of parameters, or turn each one
		# into an attribute (B47)
		$c->req->params->remove('csrf_token');
	      }
	      $self->log->info("Successfull authentication occured, protected routes are available.");
	      return 1;
	    }

	    $c->log->debug('User is not authenticated, bouncing to public home');
	    $self->stash({ debug => { error => ['Authentication failed'] }});
	    $c->stash(is_user_authenticated => 0);
	    $c->redirect_to('public_root');
	    return 0;
	  }
	 );

  $protected_root->get('/')->to('protected#homepage')->name('protected_root');
  $protected_root->get('/other')->to('protected#other');


  ##########################################################################
  # mod Authorization start only with v.1.0.6                              #
  # $...->requires(has_priv => ['r-people,r-group', {cmp => 'and'}])->...; #
  ##########################################################################

  ## PROFILE
  $protected_root
    ->get( '/profile/new')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#profile_new');

  $protected_root
    ->post('/profile/new')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#profile_new');

  $protected_root
    ->get( '/profile/newsvc')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('newsvc#newsvc');
  $protected_root
    ->post('/profile/newsvc')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('newsvc#newsvc');

  $protected_root
    ->get( '/profile/groups')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#groups');
  $protected_root
    ->post('/profile/groups')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#groups');

  $protected_root
    ->get( '/profile/modify/:uid' => [ uid => qr/[^\/]+/ ])
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#profile_modify', uid => '');

  $protected_root
    ->post('/profile/modify')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#profile_modify');

  $protected_root
    ->get( '/profile/vcard')
    ->to('protected#profile_vcard');

  # profile lists are for every employee, like POST /profile; what each
  # one sees is up to the LDAP ACLs (Umi binds as the logged-in user)
  $protected_root
    ->get( '/profile/:uid' => [ uid => qr/[^\/]+/ ])
    ->to('protected#profile', uid => '');
  $protected_root
    ->post('/profile/:uid' => [ uid => qr/[^\/]+/ ])
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#profile', uid => '');

  $protected_root
    ->get( '/profile')
    ->to('protected#profile');

  $protected_root
    ->post('/profile')
    ->to('protected#profile');

  ## NET/GROUPs
  $protected_root
    ->get( '/group/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('group#new_grp');
  $protected_root
    ->post('/group/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('group#new_grp');

  $protected_root
    ->get( '/netgroup/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('group#new_netgrp');
  $protected_root
    ->post('/netgroup/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('group#new_netgrp');

  ## DOCKER REGISTRY
  $protected_root
    ->get( '/docker/registry/namespace/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_namespace');
  $protected_root
    ->post('/docker/registry/namespace/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_namespace');
  # saves the form of both pages above and below, opens it from the menu of
  # a search result
  $protected_root
    ->post('/docker/registry/namespace')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_namespace');
  $protected_root
    ->get( '/docker/registry/namespace/modify/:mod_cn' => [ mod_cn => qr/[^\/]+/ ])
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_namespace', mod_cn => '');

  $protected_root
    ->get( '/docker/registry/group/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_group');
  $protected_root
    ->post('/docker/registry/group/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_group');
  $protected_root
    ->get( '/docker/registry/group/modify/:mod_cn' => [ mod_cn => qr/[^\/]+/ ])
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_group', mod_cn => '');
  $protected_root
    ->post('/docker/registry/group/modify')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#docker_registry_group_modify');

  ## SARGON
  $protected_root
    ->get( '/sargon/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#sargon');
  $protected_root
    ->post('/sargon/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#sargon');

  ## SUDO
  $protected_root
    ->get( '/sudo/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#sudo');
  $protected_root
    ->post('/sudo/new')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#sudo');

  # ## MACHINES
  # $protected_root
  #   ->get( '/machines')
  #   ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
  #   ->to('machines#list');
  # $protected_root
  #   ->post('/machines')
  #   ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
  #   ->to('machines#new');
  # $protected_root
  #   ->put('/machines/:id')
  #   ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
  #   ->to('machines#update');
  # $protected_root
  #   ->delete('/machines/:id')
  #   ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
  #   ->to('machines#delete');

  ## PROJECT
  $protected_root
    ->get( '/project/new')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#project_new');
  $protected_root
    ->post('/project/new')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#project_new');

  $protected_root
    ->get( '/project/modify/:proj' => [ proj => qr/[^\/]+/ ])
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#project_modify', proj => '');

  $protected_root
    ->post('/project/modify')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#project_modify');

  $protected_root
    ->get( '/project/:proj' => [ proj => qr/[^\/]+/ ])
    ->to('search#search_projects', proj => '*');
  $protected_root
    ->post('/project/:proj')
    ->to('search#search_projects', proj => '*');

  ## SEARCH
  $protected_root
    ->get( '/search/common')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('search#search_common');
  $protected_root
    ->post('/search/common')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('search#search_common')->name('search_common');

  $protected_root
    ->get( '/search/advanced')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('search#advanced');
  $protected_root
    ->post('/search/advanced')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('search#advanced')->name('advanced');

  ## DELETE
  $protected_root
    ->post('/delete')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#delete');

  ## FIRE
  $protected_root
    ->post('/fire')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#fire');

  ## BLOCK
  $protected_root
    ->post('/block')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#block');

  ## AUDIT
  ### users
  $protected_root
    ->get( '/audit/users/:type') # => [ type => qr/[^a-z\-]+$/ ] )
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#profile', type => 'user-driven-rows');
  $protected_root
    ->get( '/audit/users')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#profile');
#    ->to('audit#users');
  $protected_root
    ->get( '/audit/service/ovpn')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('audit#service_ovpn');
  $protected_root
    ->get( '/audit/dns/zones')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#audit_dns_zones');
  $protected_root
    ->get( '/audit/gpg/:key')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#audit_gpg_keys', key => 'all');
  $protected_root
    ->get( '/audit/dns/charts')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#audit_dns_chart');
  $protected_root
    ->get( '/audit/profile/charts/:state')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#audit_ages_chart', state => 'active');
  $protected_root
    ->get( '/audit/profile/services/:service')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#audit_services_chart', service => 'all');

  ## TOOLs
  ### aside
  $protected_root
    ->get( '/tool/ldap-tree')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('ldaptree#obj');

  $protected_root
    ->get( '/tool/ipa-tree')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('ldaptree#ipa');

  $protected_root
    ->get( '/tool/resolve')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#resolve');

  ### sidebar
  $protected_root
    ->get( '/tool/ldif-export')
    ->requires(is_role => 'admin')
    ->to('protected#ldif_export');
  $protected_root
    ->post('/tool/ldif-export')
    ->requires(is_role => 'admin')
    ->to('protected#ldif_export');
  $protected_root
    ->get( '/tool/ldif-export-searchresult')
    ->requires(is_role => 'admin')
    ->to('protected#ldif_export_searchresult')
    ->name('get_searchresult_ldif');

  $protected_root
    ->get( '/tool/ldif-import')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#ldif_import');
  $protected_root
    ->post('/tool/ldif-import')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#ldif_import');

  $protected_root
    ->post('/tool/clone')
    ->requires(is_role => ['admin', {cmp => 'or'}])
    ->to('protected#ldif_clone');

  $protected_root
    ->get( '/tool/undo')
    ->requires(is_role => ['admin', {cmp => 'or'}])
    ->to('protected#undo_al');
  $protected_root
    ->post('/tool/undo')
    ->requires(is_role => ['admin', {cmp => 'or'}])
    ->to('protected#undo_al');

  $protected_root
    ->get( '/tool/modify')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#modify')->name('modify');
  $protected_root
    ->post('/tool/modify')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#modify')->name('modify');

  $protected_root
    ->post('/tool/moddn')
    ->requires(is_role => ['admin,coadmin', {cmp => 'or'}])
    ->to('protected#moddn');

  $protected_root->get( '/onboarding')->to('protected#onboarding');
  $protected_root->post('/onboarding')->to('protected#onboarding');

  $protected_root->get( '/tool/pwdgen')->to('protected#pwdgen');
  $protected_root->post('/tool/pwdgen')->to('protected#pwdgen');

  $protected_root->get( '/tool/qrcode')->to('protected#qrcode');
  $protected_root->post('/tool/qrcode')->to('protected#qrcode');

  $protected_root->get( '/tool/keygen/ssh')->to('protected#keygen_ssh');
  $protected_root->post('/tool/keygen/ssh')->to('protected#keygen_ssh');

  $protected_root->get( '/tool/keygen/gpg')->to('protected#keygen_gpg');
  $protected_root->post('/tool/keygen/gpg')->to('protected#keygen_gpg');
  $protected_root->get( '/tool/keyimport/gpg')->to('protected#keyimport_gpg');
  $protected_root->post('/tool/keyimport/gpg')->to('protected#keyimport_gpg');

  $protected_root->get( '/tool/translit')->to('protected#translit');
  $protected_root->post('/tool/translit')->to('protected#translit');

  $protected_root
    ->get( '/tool/sysinfo')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#sysinfo');

  $protected_root
    ->get( '/tool/version')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#version');

  $protected_root
    ->post('/chi')
    ->requires(is_role => ['admin,coadmin,hr', {cmp => 'or'}])
    ->to('protected#manage_chi', command => '', key => '');


  #######################################################################
  # Default to 404 for anything that has not been handled explicitly.   #
  # This is probably reinventing a wheel already present in Mojolicious #
  # Without this 404 is returned even on auth expiration		#
  #######################################################################
  my $nf = sub ($c) {$c->render(template => 'not_found', status => 404)};
  $public_root->any($_ => $nf) for qw< * / >;
  $protected_root->any($_ => $nf) for qw< * / >;

  # $self->app->reverse_proxy(1);
  $self->controller_class('Umi::Controller');
  $self->defaults(layout => 'default');
  $self->log->info('='x25 . ' [ STARTUP COMPLETE ] ' . '='x25);

  return $self;
}

# Routes for authentication, without the need to check credentials
# before they are accessed.
sub _authentication_routes ($self, $root) {
  my %ctr = (controller => 'Controller::Public');
  # $root->get('/login'  )->to(%ctr, action => 'show_login');
  $root->post('/login' )->to(%ctr, action => 'do_login');
  $root->get('/logout' )->to(%ctr, action => 'do_logout');
  $root->post('/logout')->to(%ctr, action => 'do_logout');
  return $self;
}

sub _default_to_403 ($self, $root) {
  my $nf = sub ($c) {$c->render(template => 'not_allowed', status => 403)};
  $root->any($_ => $nf) for qw< * / >;
  return $self;
}

sub _default_to_404 ($self, $root) {
  my $nf = sub ($c) {$c->render(template => 'not_found', status => 404)};
  $root->any($_ => $nf) for qw< * / >;
  return $self;
}

1;
