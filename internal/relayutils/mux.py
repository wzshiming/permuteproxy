# Multiplexes stream connections, listeners and udp sockets over frames on stdin and stdout.
# A frame is u32 length of what follows, u8 type, u32 id and payload, all big-endian; see mux.go.
import errno
import os
import select
import signal
import socket
import struct
import sys
import time

WINDOW = 262144
CHUNK = 32768
LIMIT = 70000
AGAIN = (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR)
streams, listeners, udps, paths = {}, {}, {}, {}
state = {"next": 0x80000000}
signal.signal(signal.SIGPIPE, signal.SIG_IGN)


def bye(code):
    for path in paths.values():
        try:
            os.unlink(path)
        except OSError:
            pass
    sys.exit(code)


def raw(out):
    while out:
        try:
            out = out[os.write(1, out):]
        except InterruptedError:
            pass
        except OSError:
            bye(0)


def put(kind, sid, data=b""):
    raw(struct.pack(">IcI", 5 + len(data), kind, sid) + data)


def hostport(addr):
    """The host, or socket path, and port a socket address carries."""
    if isinstance(addr, tuple):
        return addr[0].encode(), addr[1]
    if isinstance(addr, str):
        addr = addr.encode("utf-8", "surrogateescape")
    if isinstance(addr, bytes):
        return addr.split(b"\0", 1)[0], 0
    return b"", 0


def name(addr):
    """A socket address as a frame carries it: u16 port and the host."""
    h, p = hostport(addr)
    return struct.pack(">H", p) + h


def text(prefix, err):
    if isinstance(err, OSError) and err.strerror:
        err = err.strerror
    return (prefix + str(err)).encode("utf-8", "replace")


def resolve(kind, fam, host, port, passive):
    want = {"4": socket.AF_INET, "6": socket.AF_INET6}.get(fam, socket.AF_UNSPEC)
    found = socket.getaddrinfo(host or None, port, want, kind, 0, socket.AI_PASSIVE if passive else 0)
    if not found:
        raise OSError(errno.EADDRNOTAVAIL, "no address found")
    return found[0]


def bound(kind, af, addr, only):
    x = socket.socket(af, kind)
    try:
        if kind == socket.SOCK_STREAM:
            x.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if af == socket.AF_INET6 and only is not None:
            x.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, only)
        x.bind(addr)
    except OSError:
        x.close()
        raise
    return x


def bind_inet(kind, fam, host, port):
    """Binds a socket of kind at host and port in fam; an unspecified host on no family binds both, where the system has IPv6."""
    if fam == "0" and host in ("", "0.0.0.0", "::"):
        try:
            return bound(kind, socket.AF_INET6, ("::", port), 0)
        except OSError:
            return bound(kind, socket.AF_INET, ("0.0.0.0", port), None)
    ai = resolve(kind, fam, host, port, True)
    return bound(kind, ai[0], ai[4], 1 if fam == "6" else None)


cache = {}


def target(v6, h, p):
    """The socket address of h and p in the family of a udp socket, resolved here and remembered for a while."""
    now = time.time()
    key = (v6, h)
    hit = cache.get(key)
    if hit is None or hit[0] < now:
        if len(cache) > 1024:
            cache.clear()
        try:
            found = socket.getaddrinfo(h, None, socket.AF_UNSPEC if v6 else socket.AF_INET, socket.SOCK_DGRAM)
        except (OSError, UnicodeError):
            found = []
        pick = next((f for f in found if f[0] == socket.AF_INET), found[0] if found else None)
        hit = cache[key] = (now + (60 if pick else 5), pick)
    pick = hit[1]
    if pick is None:
        return None
    if pick[0] == socket.AF_INET:
        return ("::ffff:" + pick[4][0], p) if v6 else (pick[4][0], p)
    return (pick[4][0], p) + tuple(pick[4][2:])


class Stream:
    def __init__(self, sock, st):
        self.sock, self.st = sock, st
        self.out = b""
        self.credit, self.acked = WINDOW, 0
        self.ein = self.eout = self.shut = self.quiet = False


class Udp:
    def __init__(self, sock):
        self.sock = sock
        self.v6 = sock.family == socket.AF_INET6


def drop(sid, msg=b""):
    c = streams.pop(sid, None)
    if c is not None:
        c.sock.close()
        if not c.quiet:
            put(b"C", sid, msg)


def settle(sid):
    """Shuts the socket's writing once the peer's end has been written, and ends the stream once both ends are done."""
    c = streams.get(sid)
    if c is None or c.st != "o":
        return
    if c.ein and not c.shut and not c.out:
        try:
            c.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        c.shut = True
    if c.shut and c.eout:
        drop(sid)


def open_conn(sid, fam, port, host):
    try:
        if fam == "u":
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(host)
            except OSError:
                sock.close()
                raise
            sock.setblocking(False)
            streams[sid] = Stream(sock, "o")
            put(b"K", sid, b"\0\0")
            return
        ai = resolve(socket.SOCK_STREAM, fam, host.decode("ascii", "replace"), port, False)
        sock = socket.socket(ai[0], socket.SOCK_STREAM)
    except (OSError, UnicodeError) as err:
        put(b"C", sid, text("connect: ", err))
        return
    sock.setblocking(False)
    code = sock.connect_ex(ai[4])
    if code == 0:
        streams[sid] = Stream(sock, "o")
        put(b"K", sid, name(sock.getsockname()))
    elif code in (errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
        streams[sid] = Stream(sock, "c")
    else:
        sock.close()
        put(b"C", sid, b"connect: " + os.strerror(code).encode())


def open_listener(sid, fam, port, host):
    try:
        if fam == "u":
            x = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                x.bind(host)
            except OSError:
                x.close()
                raise
            paths[sid] = host
        else:
            x = bind_inet(socket.SOCK_STREAM, fam, host.decode("ascii", "replace"), port)
        try:
            x.listen(socket.SOMAXCONN)
        except OSError:
            x.close()
            if sid in paths:
                os.unlink(paths.pop(sid))
            raise
    except (OSError, UnicodeError) as err:
        put(b"C", sid, text("listen: ", err))
        return
    x.setblocking(False)
    listeners[sid] = x
    put(b"K", sid, b"\0\0" + host if fam == "u" else name(x.getsockname()))


def open_udp(sid, fam, port, host):
    try:
        x = bind_inet(socket.SOCK_DGRAM, fam, host.decode("ascii", "replace"), port)
    except (OSError, UnicodeError) as err:
        put(b"C", sid, text("bind: ", err))
        return
    x.setblocking(False)
    udps[sid] = Udp(x)
    put(b"K", sid, name(x.getsockname()))


def frame(kind, sid, p):
    if kind in (b"O", b"L", b"U"):
        if sid in streams or sid in listeners or sid in udps or len(p) < 3:
            return
        fam = p[:1].decode("ascii", "replace")
        port = struct.unpack(">H", p[1:3])[0]
        {b"O": open_conn, b"L": open_listener, b"U": open_udp}[kind](sid, fam, port, p[3:])
        return
    x = listeners.get(sid)
    if x is not None:
        if kind == b"C":
            del listeners[sid]
            x.close()
            if sid in paths:
                try:
                    os.unlink(paths.pop(sid))
                except OSError:
                    pass
        return
    x = udps.get(sid)
    if x is not None:
        if kind == b"C":
            del udps[sid]
            x.sock.close()
        elif kind == b"G" and len(p) >= 3:
            hlen = p[0]
            if hlen < 1 or 3 + hlen > len(p):
                return
            to = target(x.v6, p[1:1 + hlen].decode("ascii", "replace"), struct.unpack(">H", p[1 + hlen:3 + hlen])[0])
            if to is not None:
                try:
                    x.sock.sendto(p[3 + hlen:], to)
                except (OSError, ValueError, OverflowError):
                    pass
        return
    c = streams.get(sid)
    if c is None:
        return
    if kind == b"D":
        if not c.ein:
            c.out += p
    elif kind == b"E":
        c.ein = True
        settle(sid)
    elif kind == b"C":
        # What was written before the close still reaches the socket, as a close of the socket itself would send it.
        if c.st == "o" and c.out:
            c.ein = c.eout = c.quiet = True
            settle(sid)
        else:
            streams.pop(sid, None)
            c.sock.close()
    elif kind == b"W":
        if len(p) == 4:
            c.credit += struct.unpack(">I", p)[0]
    else:
        bye(1)


raw(b"\0PPMUX2\n")
put(b"H", 0)

buf = b""
while True:
    rlist, wlist = [0], []
    # Each socket polled, by identity, so that one opened below is not served on the readiness of one closed below.
    pl, pu, ps = dict(listeners), dict(udps), dict(streams)
    rlist.extend(pl.values())
    rlist.extend(x.sock for x in pu.values())
    for c in ps.values():
        if c.st == "c" or c.out:
            wlist.append(c.sock)
        if c.st == "o" and not c.eout and c.credit > 0:
            rlist.append(c.sock)
    try:
        rout, wout, _ = select.select(rlist, wlist, [])
    except InterruptedError:
        continue
    rset, wset = set(map(id, rout)), set(map(id, wout))
    if 0 in rout:
        try:
            chunk = os.read(0, 65536)
        except InterruptedError:
            chunk = None
        except OSError:
            bye(0)
        if chunk is not None:
            if not chunk:
                bye(0)
            buf += chunk
            while len(buf) >= 4:
                n = struct.unpack(">I", buf[:4])[0]
                if n < 5 or n > LIMIT:
                    bye(1)
                if len(buf) < 4 + n:
                    break
                kind, sid = struct.unpack(">cI", buf[4:9])
                frame(kind, sid, buf[9:4 + n])
                buf = buf[4 + n:]
    for lid, x in pl.items():
        if listeners.get(lid) is not x or id(x) not in rset:
            continue
        try:
            sock, peer = x.accept()
        except OSError:
            continue
        sock.setblocking(False)
        sid = state["next"]
        state["next"] = 0x80000000 if sid >= 0xFFFFFFFF else sid + 1
        streams[sid] = Stream(sock, "o")
        put(b"A", sid, struct.pack(">I", lid) + name(peer))
    for uid, x in pu.items():
        if udps.get(uid) is not x or id(x.sock) not in rset:
            continue
        try:
            data, addr = x.sock.recvfrom(65535)
        except OSError:
            continue
        h, p = hostport(addr)
        put(b"G", uid, struct.pack(">B", len(h)) + h + struct.pack(">H", p) + data)
    for sid, c in ps.items():
        if streams.get(sid) is not c:
            continue
        if id(c.sock) in wset:
            if c.st == "c":
                code = c.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if code:
                    drop(sid, b"connect: " + os.strerror(code).encode())
                    continue
                c.st = "o"
                put(b"K", sid, name(c.sock.getsockname()))
            if c.out:
                try:
                    n = c.sock.send(c.out)
                except OSError as err:
                    if err.errno not in AGAIN:
                        drop(sid, text("write: ", err))
                        continue
                    n = 0
                if n:
                    c.out = c.out[n:]
                    c.acked += n
                    if c.acked >= WINDOW // 4 or not c.out:
                        if not c.quiet:
                            put(b"W", sid, struct.pack(">I", c.acked))
                        c.acked = 0
            settle(sid)
            if streams.get(sid) is not c:
                continue
        if id(c.sock) in rset and c.st == "o" and not c.eout:
            try:
                data = c.sock.recv(min(c.credit, CHUNK))
            except OSError as err:
                if err.errno not in AGAIN:
                    drop(sid, text("read: ", err))
                continue
            if not data:
                c.eout = True
                put(b"E", sid)
                settle(sid)
            else:
                c.credit -= len(data)
                put(b"D", sid, data)
