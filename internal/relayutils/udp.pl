# Relays datagrams between one UDP socket and frames on stdin and stdout; argv is family (0, 4 or 6), bind host and bind port.
# A frame is u32 length, u8 host length, host, u16 port and payload, all big-endian.
use strict;
use warnings;
use Socket qw(:DEFAULT :addrinfo inet_pton inet_ntop pack_sockaddr_in6 unpack_sockaddr_in6 IPPROTO_IPV6 IPV6_V6ONLY);

my ($family, $host, $port) = @ARGV;
my $max = 1 + 255 + 2 + 65507;
my ($sock, $v6);

sub bound {
	my ($af, $addr, $only) = @_;
	socket(my $s, $af, SOCK_DGRAM, 0) or return;
	if ($af == AF_INET6 && defined $only) {
		setsockopt($s, IPPROTO_IPV6, IPV6_V6ONLY, pack('i', $only)) or return;
	}
	bind($s, $addr) or return;
	($sock, $v6) = ($s, $af == AF_INET6);
	return 1;
}

# An unspecified host on no family binds both, where the system has IPv6.
if ($family == 0 && ($host eq '' || $host eq '0.0.0.0' || $host eq '::')) {
	bound(AF_INET6, pack_sockaddr_in6($port, "\0" x 16), 0)
		or bound(AF_INET, pack_sockaddr_in($port, INADDR_ANY))
		or exit 1;
} else {
	my %hints = (flags => AI_PASSIVE, socktype => SOCK_DGRAM);
	$hints{family} = $family == 4 ? AF_INET : AF_INET6 if $family;
	my ($err, @found) = getaddrinfo($host eq '' ? undef : $host, $port, \%hints);
	exit 1 if $err || !@found;
	bound($found[0]{family}, $found[0]{addr}, $family == 6 ? 1 : undef) or exit 1;
}

# name is the host and port a socket address carries.
sub name {
	my ($addr) = @_;
	if ($v6) {
		my ($p, $ip, $scope) = unpack_sockaddr_in6($addr);
		my $h = inet_ntop(AF_INET6, $ip);
		$h .= "%$scope" if $scope;
		return ($h, $p);
	}
	my ($p, $ip) = unpack_sockaddr_in($addr);
	return (inet_ntoa($ip), $p);
}

sub put {
	my ($h, $p, $data) = @_;
	my $out = pack('N C a* n', 3 + length($h) + length($data), length($h), $h, $p) . $data;
	while (length $out) {
		my $n = syswrite(STDOUT, $out);
		if (!defined $n) {
			next if $!{EINTR};
			exit 0;
		}
		substr($out, 0, $n) = '';
	}
}

my %cache;

# target is the socket address of host and port in the socket's family, resolved here and remembered for a while.
sub target {
	my ($h, $p) = @_;
	my $now = time;
	my $hit = $cache{$h};
	if (!$hit || $hit->[0] < $now) {
		%cache = () if keys(%cache) > 1024;
		my ($err, @found) = getaddrinfo($h, undef, {socktype => SOCK_DGRAM, family => $v6 ? AF_UNSPEC : AF_INET});
		my ($pick) = grep { $_->{family} == AF_INET } @found;
		$pick ||= $found[0];
		$hit = $cache{$h} = [$now + ($err || !$pick ? 5 : 60), $err ? undef : $pick];
	}
	my $pick = $hit->[1] or return;
	if ($pick->{family} == AF_INET) {
		my (undef, $ip) = unpack_sockaddr_in($pick->{addr});
		return $v6 ? pack_sockaddr_in6($p, "\0" x 10 . "\xff\xff" . $ip) : pack_sockaddr_in($p, $ip);
	}
	my (undef, $ip, $scope) = unpack_sockaddr_in6($pick->{addr});
	return pack_sockaddr_in6($p, $ip, $scope);
}

$SIG{PIPE} = 'IGNORE';
syswrite(STDOUT, "\0PPUDP1\n");
put(name(getsockname($sock)), '');

my $in = '';
while (1) {
	my $rin = '';
	vec($rin, fileno(STDIN), 1) = 1;
	vec($rin, fileno($sock), 1) = 1;
	my $ready = $rin;
	next if select($ready, undef, undef, undef) < 0;
	if (vec($ready, fileno(STDIN), 1)) {
		my $n = sysread(STDIN, $in, 65536, length $in);
		if (!defined $n) {
			exit 0 unless $!{EINTR};
		} elsif ($n == 0) {
			exit 0;
		}
		while (length($in) >= 4) {
			my $n = unpack('N', $in);
			exit 1 if $n < 4 || $n > $max;
			last if length($in) < 4 + $n;
			my $hlen = ord(substr($in, 4, 1));
			exit 1 if $hlen < 1 || 3 + $hlen > $n;
			my $h = substr($in, 5, $hlen);
			my $p = unpack('n', substr($in, 5 + $hlen, 2));
			my $to = target($h, $p);
			send($sock, substr($in, 7 + $hlen, $n - 3 - $hlen), 0, $to) if defined $to;
			substr($in, 0, 4 + $n) = '';
		}
	}
	if (vec($ready, fileno($sock), 1)) {
		my $from = recv($sock, my $data, 65535, 0);
		put(name($from), $data) if defined $from;
	}
}
