# Multiplexes stream connections, listeners and udp sockets over frames on stdin and stdout.
# A frame is u32 length of what follows, u8 type, u32 id and payload, all big-endian; see mux.go.
use strict;
use warnings;
use Socket qw(:DEFAULT :addrinfo inet_ntop pack_sockaddr_in6 unpack_sockaddr_in6 pack_sockaddr_un unpack_sockaddr_un sockaddr_family SOL_SOCKET SO_ERROR SO_REUSEADDR SOMAXCONN IPPROTO_IPV6 IPV6_V6ONLY);
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK);

my $WINDOW = 262144;
my $CHUNK = 32768;
my $MAX = 70000;
my $next = 0x80000000;
my (%s, %l, %u, %paths); # streams, listeners, udp sockets, and the socket files listeners made

$SIG{PIPE} = 'IGNORE';

sub bye {
	unlink $_ for values %paths;
	exit $_[0];
}

sub raw {
	my ($out) = @_;
	while (length $out) {
		my $n = syswrite(STDOUT, $out);
		if (!defined $n) {
			next if $!{EINTR};
			bye(0);
		}
		substr($out, 0, $n) = '';
	}
}

sub put {
	my ($type, $id, $data) = @_;
	$data = '' unless defined $data;
	raw(pack('N a N', 5 + length($data), $type, $id) . $data);
}

sub nb {
	my $fl = fcntl($_[0], F_GETFL, 0);
	fcntl($_[0], F_SETFL, $fl | O_NONBLOCK);
}

# hostport is the host, or socket path, and port a socket address carries.
sub hostport {
	my ($addr) = @_;
	return ('', 0) unless defined $addr && length($addr) >= 2;
	my $f = sockaddr_family($addr);
	if ($f == AF_INET6) {
		my ($p, $ip, $scope) = unpack_sockaddr_in6($addr);
		my $h = inet_ntop(AF_INET6, $ip);
		$h .= "%$scope" if $scope;
		return ($h, $p);
	}
	if ($f == AF_INET) {
		my ($p, $ip) = unpack_sockaddr_in($addr);
		return (inet_ntoa($ip), $p);
	}
	if ($f == AF_UNIX) {
		my $path = eval { unpack_sockaddr_un($addr) };
		$path = '' unless defined $path;
		$path =~ s/\0.*//s;
		return ($path, 0);
	}
	return ('', 0);
}

# name is a socket address as a frame carries it: u16 port and the host.
sub name {
	my ($h, $p) = hostport($_[0]);
	return pack('n', $p) . $h;
}

sub resolve {
	my ($type, $fam, $host, $port, $passive) = @_;
	my %hints = (socktype => $type);
	$hints{flags} = AI_PASSIVE if $passive;
	$hints{family} = $fam eq '4' ? AF_INET : AF_INET6 if $fam eq '4' || $fam eq '6';
	my ($err, @found) = getaddrinfo($host eq '' ? undef : $host, $port, \%hints);
	return ($err ? "$err" : 'no address found') if $err || !@found;
	return (undef, $found[0]);
}

sub bound {
	my ($type, $af, $addr, $only) = @_;
	socket(my $x, $af, $type, 0) or return (undef, "socket: $!");
	setsockopt($x, SOL_SOCKET, SO_REUSEADDR, pack('i', 1)) if $type == SOCK_STREAM;
	if ($af == AF_INET6 && defined $only) {
		setsockopt($x, IPPROTO_IPV6, IPV6_V6ONLY, pack('i', $only)) or return (undef, "setsockopt: $!");
	}
	bind($x, $addr) or return (undef, "bind: $!");
	return ($x);
}

# bind_inet binds a socket of type at host and port in family; an unspecified host on no family binds both, where the system has IPv6.
sub bind_inet {
	my ($type, $fam, $host, $port) = @_;
	if ($fam eq '0' && ($host eq '' || $host eq '0.0.0.0' || $host eq '::')) {
		my ($x) = bound($type, AF_INET6, pack_sockaddr_in6($port, "\0" x 16), 0);
		return ($x) if $x;
		return bound($type, AF_INET, pack_sockaddr_in($port, INADDR_ANY));
	}
	my ($err, $ai) = resolve($type, $fam, $host, $port, 1);
	return (undef, "lookup $host: $err") if defined $err;
	return bound($type, $ai->{family}, $ai->{addr}, $fam eq '6' ? 1 : undef);
}

my %cache;

# target is the socket address of host and port in the family of a udp socket, resolved here and remembered for a while.
sub target {
	my ($v6, $h, $p) = @_;
	my $now = time;
	my $key = ($v6 ? '6' : '4') . $h;
	my $hit = $cache{$key};
	if (!$hit || $hit->[0] < $now) {
		%cache = () if keys(%cache) > 1024;
		my ($err, @found) = getaddrinfo($h, undef, {socktype => SOCK_DGRAM, family => $v6 ? AF_UNSPEC : AF_INET});
		my ($pick) = grep { $_->{family} == AF_INET } @found;
		$pick ||= $found[0];
		$hit = $cache{$key} = [$now + ($err || !$pick ? 5 : 60), $err ? undef : $pick];
	}
	my $pick = $hit->[1] or return;
	if ($pick->{family} == AF_INET) {
		my (undef, $ip) = unpack_sockaddr_in($pick->{addr});
		return $v6 ? pack_sockaddr_in6($p, "\0" x 10 . "\xff\xff" . $ip) : pack_sockaddr_in($p, $ip);
	}
	my (undef, $ip, $scope) = unpack_sockaddr_in6($pick->{addr});
	return pack_sockaddr_in6($p, $ip, $scope);
}

sub drop {
	my ($id, $msg) = @_;
	my $c = delete $s{$id} or return;
	close($c->{sock});
	put('C', $id, $msg) unless $c->{quiet};
}

# settle shuts the socket's writing once the peer's end has been written, and ends the stream once both ends are done.
sub settle {
	my ($id) = @_;
	my $c = $s{$id} or return;
	return unless $c->{st} eq 'o';
	if ($c->{ein} && !$c->{shut} && !length $c->{out}) {
		shutdown($c->{sock}, 1);
		$c->{shut} = 1;
	}
	drop($id) if $c->{shut} && $c->{eout};
}

sub stream {
	my ($id, $sock, $st) = @_;
	$s{$id} = {sock => $sock, st => $st, out => '', credit => $WINDOW, acked => 0, ein => 0, eout => 0, shut => 0, quiet => 0};
}

sub taken {
	my ($id) = @_;
	return exists $s{$id} || exists $l{$id} || exists $u{$id};
}

sub open_conn {
	my ($id, $fam, $port, $host) = @_;
	my $sock;
	if ($fam eq 'u') {
		socket($sock, AF_UNIX, SOCK_STREAM, 0) or return put('C', $id, "socket: $!");
		connect($sock, pack_sockaddr_un($host)) or return put('C', $id, "connect: $!");
		nb($sock);
		stream($id, $sock, 'o');
		return put('K', $id, pack('n', 0));
	}
	my ($err, $ai) = resolve(SOCK_STREAM, $fam, $host, $port, 0);
	return put('C', $id, "lookup $host: $err") if defined $err;
	socket($sock, $ai->{family}, SOCK_STREAM, 0) or return put('C', $id, "socket: $!");
	nb($sock);
	if (connect($sock, $ai->{addr})) {
		stream($id, $sock, 'o');
		return put('K', $id, name(getsockname($sock)));
	}
	return put('C', $id, "connect: $!") unless $!{EINPROGRESS} || $!{EAGAIN};
	stream($id, $sock, 'c');
}

sub open_listener {
	my ($id, $fam, $port, $host) = @_;
	my ($x, $err);
	if ($fam eq 'u') {
		socket($x, AF_UNIX, SOCK_STREAM, 0) or return put('C', $id, "socket: $!");
		bind($x, pack_sockaddr_un($host)) or return put('C', $id, "bind: $!");
		$paths{$id} = $host;
	} else {
		($x, $err) = bind_inet(SOCK_STREAM, $fam, $host, $port);
		return put('C', $id, $err) unless $x;
	}
	if (!listen($x, SOMAXCONN)) {
		$err = "listen: $!";
		unlink(delete $paths{$id}) if exists $paths{$id};
		return put('C', $id, $err);
	}
	nb($x);
	$l{$id} = $x;
	put('K', $id, $fam eq 'u' ? pack('n', 0) . $host : name(getsockname($x)));
}

sub open_udp {
	my ($id, $fam, $port, $host) = @_;
	my ($x, $err) = bind_inet(SOCK_DGRAM, $fam, $host, $port);
	return put('C', $id, $err) unless $x;
	nb($x);
	my $addr = getsockname($x);
	$u{$id} = {sock => $x, v6 => sockaddr_family($addr) == AF_INET6};
	put('K', $id, name($addr));
}

sub frame {
	my ($type, $id, $p) = @_;
	if ($type eq 'O' || $type eq 'L' || $type eq 'U') {
		return if taken($id) || length($p) < 3;
		my ($fam, $port) = unpack('a n', $p);
		my $host = substr($p, 3);
		return open_conn($id, $fam, $port, $host) if $type eq 'O';
		return open_listener($id, $fam, $port, $host) if $type eq 'L';
		return open_udp($id, $fam, $port, $host);
	}
	if (my $x = $l{$id}) {
		if ($type eq 'C') {
			delete $l{$id};
			close($x);
			unlink(delete $paths{$id}) if exists $paths{$id};
		}
		return;
	}
	if (my $x = $u{$id}) {
		if ($type eq 'C') {
			delete $u{$id};
			close($x->{sock});
		} elsif ($type eq 'G' && length($p) >= 3) {
			my $hlen = ord($p);
			return if $hlen < 1 || 3 + $hlen > length($p);
			my $to = target($x->{v6}, substr($p, 1, $hlen), unpack('n', substr($p, 1 + $hlen, 2)));
			send($x->{sock}, substr($p, 3 + $hlen), 0, $to) if defined $to;
		}
		return;
	}
	my $c = $s{$id} or return;
	if ($type eq 'D') {
		$c->{out} .= $p unless $c->{ein};
	} elsif ($type eq 'E') {
		$c->{ein} = 1;
		settle($id);
	} elsif ($type eq 'C') {
		# What was written before the close still reaches the socket, as a close of the socket itself would send it.
		if ($c->{st} eq 'o' && length $c->{out}) {
			@$c{qw(ein eout quiet)} = (1, 1, 1);
			settle($id);
		} else {
			delete $s{$id};
			close($c->{sock});
		}
	} elsif ($type eq 'W') {
		$c->{credit} += unpack('N', $p) if length($p) == 4;
	} else {
		bye(1);
	}
}

raw("\0PPMUX2\n");
put('H', 0, '');

my $in = '';
while (1) {
	my ($rin, $win) = ('', '');
	vec($rin, fileno(STDIN), 1) = 1;
	# Each socket polled, so that one opened below on the descriptor of one closed below is not served on its readiness.
	my (%ps, %pl, %pu);
	for my $id (keys %l) {
		$pl{$id} = $l{$id};
		vec($rin, fileno($l{$id}), 1) = 1;
	}
	for my $id (keys %u) {
		$pu{$id} = $u{$id};
		vec($rin, fileno($u{$id}{sock}), 1) = 1;
	}
	for my $id (keys %s) {
		my $c = $s{$id};
		my $fd = fileno($c->{sock});
		$ps{$id} = $c;
		vec($win, $fd, 1) = 1 if $c->{st} eq 'c' || length $c->{out};
		vec($rin, $fd, 1) = 1 if $c->{st} eq 'o' && !$c->{eout} && $c->{credit} > 0;
	}
	my ($rout, $wout) = ($rin, $win);
	if (select($rout, $wout, undef, undef) < 0) {
		next if $!{EINTR};
		bye(1);
	}
	my %fds;
	$fds{$_} = fileno($pl{$_}) for keys %pl;
	$fds{$_} = fileno($pu{$_}{sock}) for keys %pu;
	$fds{$_} = fileno($ps{$_}{sock}) for keys %ps;
	if (vec($rout, fileno(STDIN), 1)) {
		my $n = sysread(STDIN, $in, 65536, length $in);
		if (!defined $n) {
			bye(0) unless $!{EINTR};
		} elsif ($n == 0) {
			bye(0);
		}
		while (length($in) >= 4) {
			my $n = unpack('N', $in);
			bye(1) if $n < 5 || $n > $MAX;
			last if length($in) < 4 + $n;
			my ($type, $id) = unpack('x4 a N', $in);
			frame($type, $id, substr($in, 9, $n - 5));
			substr($in, 0, 4 + $n) = '';
		}
	}
	for my $lid (keys %pl) {
		my $x = $l{$lid};
		next unless $x && $x == $pl{$lid} && vec($rout, $fds{$lid}, 1);
		my $peer = accept(my $sock, $x) or next;
		nb($sock);
		my $id = $next;
		$next = $next >= 0xffffffff ? 0x80000000 : $next + 1;
		stream($id, $sock, 'o');
		put('A', $id, pack('N', $lid) . name($peer));
	}
	for my $id (keys %pu) {
		my $x = $u{$id};
		next unless $x && $x == $pu{$id} && vec($rout, $fds{$id}, 1);
		my $from = recv($x->{sock}, my $data, 65535, 0);
		next unless defined $from;
		my ($h, $p) = hostport($from);
		put('G', $id, pack('C a* n', length $h, $h, $p) . $data);
	}
	for my $id (keys %ps) {
		my $c = $s{$id};
		next unless $c && $c == $ps{$id};
		my $fd = $fds{$id};
		if (vec($wout, $fd, 1)) {
			if ($c->{st} eq 'c') {
				my $e = unpack('i', getsockopt($c->{sock}, SOL_SOCKET, SO_ERROR) // pack('i', 0));
				if ($e) {
					$! = $e;
					drop($id, "connect: $!");
					next;
				}
				$c->{st} = 'o';
				put('K', $id, name(getsockname($c->{sock})));
			}
			if (length $c->{out}) {
				my $n = syswrite($c->{sock}, $c->{out});
				if (defined $n) {
					substr($c->{out}, 0, $n) = '';
					$c->{acked} += $n;
					if ($c->{acked} >= $WINDOW / 4 || !length $c->{out}) {
						put('W', $id, pack('N', $c->{acked})) unless $c->{quiet};
						$c->{acked} = 0;
					}
				} elsif (!$!{EAGAIN} && !$!{EWOULDBLOCK} && !$!{EINTR}) {
					drop($id, "write: $!");
					next;
				}
			}
			settle($id);
			$c = $s{$id} or next;
		}
		if (vec($rout, $fd, 1) && $c->{st} eq 'o' && !$c->{eout}) {
			my $want = $c->{credit} < $CHUNK ? $c->{credit} : $CHUNK;
			my $n = sysread($c->{sock}, my $buf, $want);
			if (!defined $n) {
				drop($id, "read: $!") unless $!{EAGAIN} || $!{EWOULDBLOCK} || $!{EINTR};
			} elsif ($n == 0) {
				$c->{eout} = 1;
				put('E', $id);
				settle($id);
			} else {
				$c->{credit} -= $n;
				put('D', $id, $buf);
			}
		}
	}
}
