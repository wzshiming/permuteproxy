# Relays datagrams between one UDP socket and frames on stdin and stdout; argv is family (0, 4 or 6), bind host and bind port.
# A frame is u32 length, u8 host length, host, u16 port and payload, all big-endian.
import os
import select
import socket
import struct
import sys
import time

family, host, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
LIMIT = 1 + 255 + 2 + 65507


def bound(af, addr, only):
    try:
        s = socket.socket(af, socket.SOCK_DGRAM)
        if af == socket.AF_INET6 and only is not None:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, only)
        s.bind(addr)
        return s
    except OSError:
        return None


# An unspecified host on no family binds both, where the system has IPv6.
if family == 0 and host in ("", "0.0.0.0", "::"):
    sock = bound(socket.AF_INET6, ("::", port), 0) or bound(socket.AF_INET, ("0.0.0.0", port), None)
else:
    want = {0: socket.AF_UNSPEC, 4: socket.AF_INET, 6: socket.AF_INET6}[family]
    try:
        found = socket.getaddrinfo(host or None, port, want, socket.SOCK_DGRAM, 0, socket.AI_PASSIVE)
    except OSError:
        found = []
    sock = bound(found[0][0], found[0][4], 1 if family == 6 else None) if found else None
if sock is None:
    sys.exit(1)
v6 = sock.family == socket.AF_INET6


def put(addr, data):
    h = addr[0].encode()
    out = struct.pack(">IB", 3 + len(h) + len(data), len(h)) + h + struct.pack(">H", addr[1]) + data
    while out:
        try:
            out = out[os.write(1, out):]
        except InterruptedError:
            pass
        except OSError:
            sys.exit(0)


cache = {}


def target(h, p):
    """The socket address of h and p in the socket's family, resolved here and remembered for a while."""
    now = time.time()
    hit = cache.get(h)
    if hit is None or hit[0] < now:
        if len(cache) > 1024:
            cache.clear()
        try:
            found = socket.getaddrinfo(h, None, socket.AF_UNSPEC if v6 else socket.AF_INET, socket.SOCK_DGRAM)
        except (OSError, UnicodeError):
            found = []
        pick = next((f for f in found if f[0] == socket.AF_INET), found[0] if found else None)
        hit = cache[h] = (now + (60 if pick else 5), pick)
    pick = hit[1]
    if pick is None:
        return None
    if pick[0] == socket.AF_INET:
        return ("::ffff:" + pick[4][0], p) if v6 else (pick[4][0], p)
    return (pick[4][0], p) + tuple(pick[4][2:])


os.write(1, b"\0PPUDP1\n")
put(sock.getsockname(), b"")

buf = b""
while True:
    try:
        ready = select.select([0, sock], [], [])[0]
    except InterruptedError:
        continue
    if 0 in ready:
        chunk = os.read(0, 65536)
        if not chunk:
            sys.exit(0)
        buf += chunk
        while len(buf) >= 4:
            n = struct.unpack(">I", buf[:4])[0]
            if n < 4 or n > LIMIT:
                sys.exit(1)
            if len(buf) < 4 + n:
                break
            hlen = buf[4]
            if hlen < 1 or 3 + hlen > n:
                sys.exit(1)
            h = buf[5:5 + hlen].decode("ascii", "replace")
            p = struct.unpack(">H", buf[5 + hlen:7 + hlen])[0]
            to = target(h, p)
            if to is not None:
                try:
                    sock.sendto(buf[7 + hlen:4 + n], to)
                except (OSError, ValueError, OverflowError):
                    pass
            buf = buf[4 + n:]
    if sock in ready:
        try:
            data, addr = sock.recvfrom(65535)
        except OSError:
            continue
        put(addr, data)
