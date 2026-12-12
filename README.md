# Permute Proxy

Permute Proxy is a permuting proxy engine that combines multiple protocols into a single proxy protocol.

[![GoDoc](https://godoc.org/github.com/wzshiming/permuteproxy?status.svg)](https://godoc.org/github.com/wzshiming/permuteproxy)
[![GitHub license](https://img.shields.io/github/license/wzshiming/permuteproxy.svg)](https://github.com/wzshiming/permuteproxy/blob/master/LICENSE)

This project is to add protocol support for the [Bridge](https://github.com/wzshiming/bridge), or it can be used alone

The following is the implementation of other proxy protocols

- [HTTP Proxy](https://github.com/wzshiming/httpproxy)
- [Socks4](https://github.com/wzshiming/socks4)
- [Socks5](https://github.com/wzshiming/socks5)
- [Shadow Socks](https://github.com/wzshiming/shadowsocks)
- [SSH Proxy](https://github.com/wzshiming/sshproxy)
- [Any Proxy](https://github.com/wzshiming/anyproxy)

## Usage

A proxy is written as a URI whose scheme joins layers with `+`, outermost first, down to the network that carries them:

```
socks5+snappy+tls://user:pass@127.0.0.1:1080
│      │      │
│      │      └─ encrypted by TLS, over tcp
│      └──────── compressed by snappy
└─────────────── spoken as SOCKS5
```

Any proxy protocol can be stacked on any adapters and network that fit it, so one URI names a combination no single protocol offers:

| URI | Proxy |
| --- | --- |
| `socks5://127.0.0.1:1080` | SOCKS5 over tcp |
| `https://127.0.0.1:8443` | HTTP proxy over TLS, an alias of `http+tls` |
| `socks5+snappy+tls://127.0.0.1:1080` | SOCKS5, compressed by snappy, over TLS |
| `socks5+lz4+tls://127.0.0.1:1080` | SOCKS5, compressed by LZ4, over TLS |
| `socks5+zstd+tls://127.0.0.1:1080` | SOCKS5, compressed by zstd, over TLS |
| `http+snappy+quic://127.0.0.1:8443` | HTTP proxy, compressed, over QUIC streams on udp |
| `ssh+unix:///run/proxy.sock` | SSH over a unix socket |
| `cmd:ssh -W %h:%p jump` | a command run per dial as the client, also written `command:` |
| `nc:ssh jump` | netcat run per dial as the client, here on `jump` through ssh |
| `exec:docker exec -i ctr` | relays run in a container as the client, also `exec:kubectl exec -i pod --` |

A command client fills `%h` with the host, or the socket path of a unix address, `%p` with the port and `%n` with the network, anywhere in the line, quotes included, as in `cmd:sh -c 'nc %h %p'`. Its `Listen` runs the command once per connection, so `cmd:nc -l %h %p` accepts at an address. A host or path with a character a shell would not read as plain text is refused.

`nc:` is the command client of netcat over tcp, udp and unix sockets, stream or datagram, run behind what follows the scheme, so `nc:ssh jump` runs it on `jump`.

`exec:` reaches and accepts connections where its command runs a program with the connection as its stdin and stdout, such as `docker exec -i ctr` or `kubectl exec -i pod --`. In place of netcat it runs a small relay there, under perl or, where there is no perl, python3, and runs it only once: every dial, listener and udp socket of the client is multiplexed over that one command. tcp and unix connections have flow control and half-close. A listener accepts many connections at once and hands each one over as soon as it arrives. A udp socket reaches and hears any peer and keeps each datagram whole. When the relay ends, everything it carried ends with it, and the next call starts a new one. The command must pass the relay's arguments through unchanged, as `docker exec` and `kubectl exec` do; `ssh` joins them into one line for a shell, so `exec:ssh host docker exec -i ctr` fails to start the relay. To reach a container on a machine behind ssh, build the `exec:` client over the `ssh` client, which hands the command over whole:

```go
host, err := permuteproxy.NewClient("ssh://user@host?identity_file=/home/user/.ssh/id_ed25519")
if err != nil {
	log.Fatal(err)
}
chain, err := permuteproxy.ParseURI("exec:docker exec -i ctr")
if err != nil {
	log.Fatal(err)
}
ctr, err := permuteproxy.ClientEngine{Base: host}.Client(chain)
if err != nil {
	log.Fatal(err)
}
// ctr dials, listens and binds udp sockets in the container, through one docker exec run over ssh.
```

An SSH server has no channel for udp, so the `ssh` client carries it through commands it runs on the server. It first runs one relay per socket, under perl or, where there is no perl, python3: the relay binds a single udp socket that reaches and hears any peer and keeps each datagram whole. A server that runs no relay is reached through netcat instead, `nc -u -w 30 %h %p` once per peer, whose output keeps no datagram boundaries; since the client cannot tell which it gets before it connects, no layer is carried over its udp. `udp_relay=auto`, as in `ssh://user@host?udp_relay=auto`, asks for the relay alone (`udp_relay=perl` and `udp_relay=python3` pick its interpreter) and fails where there is none, so SOCKS5 associations and QUIC run over it; `udp_command` names the command run per peer and tries no relay. Both work against a stock OpenSSH server that lets the user run commands.

The same URI serves the proxy on one side and dials through it on the other:

```go
package main

import (
	"context"
	"log"

	"github.com/wzshiming/permuteproxy"
	_ "github.com/wzshiming/permuteproxy/protocols/all"
)

func main() {
	ctx := context.Background()

	// Server: SOCKS5, compressed by snappy, over TLS with a self-signed certificate.
	go func() {
		log.Fatal(permuteproxy.ListenAndServe(ctx, "socks5+snappy+tls://user:pass@127.0.0.1:1080?tls_self_signed=true"))
	}()

	// Client: the same layers, trusting the self-signed certificate.
	client, err := permuteproxy.NewClient("socks5+snappy+tls://user:pass@127.0.0.1:1080?tls_skip_verify=true")
	if err != nil {
		log.Fatal(err)
	}

	conn, err := client.DialContext(ctx, "tcp", "example.com:80")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
}
```

### Options

A layer's options go in the URI's query, and its username and password, where it takes them, in the URI's userinfo. An option belongs to the outermost layer that accepts it.

| Layer | Option | Meaning |
| --- | --- | --- |
| `http`, `socks4`, `socks4a`, `socks5`, `socks5h`, `any` | `username`, `password` | the credentials the client sends and the server requires; written as `user:pass@`; SOCKS4 has no password, so `socks4` and `socks4a` discard one |
| `ss`, `shadowsocks` | `encrypto`, `password` | the cipher and its password, written as `method:password@`; with no cipher the traffic is **not encrypted** (`dummy`) |
| `ssh` | `username`, `password` | the login, written as `user:pass@` |
| | `identity_file`, `identity_data` | the client's private key, as a path or as base64 |
| | `hostkey_file`, `hostkey_data` | on the client, the server's public host keys to verify, in `authorized_keys` format: **without them the client accepts any host key**; on the server, its private host key: without it the server makes a new one each time it starts |
| | `authorized_file`, `authorized_data` | on the server, the public keys allowed to log in, in `authorized_keys` format |
| | `udp_relay` | `auto`, `perl` or `python3`: carry udp through the relay alone, under that interpreter |
| | `udp_command` | the command the client runs per udp peer, in place of the relay |
| | `allow_exec` | `true` lets the server run the commands its clients' sessions ask for, as an `exec:` client and the udp relay of an `ssh` client need; refused without a password or authorized keys |
| `tls`, `quic` | `tls_server_name` | the name the client verifies the server as; filled from the endpoint's host |
| | `tls_ca_file` | the PEM certificates the client trusts, in place of the system's |
| | `tls_skip_verify` | `true` has the client accept any certificate |
| | `tls_cert_file`, `tls_key_file` | the server's certificate and key |
| | `tls_self_signed` | `true` has the server make a certificate of its own |
| `tls` | `tls_acme_host` | the hosts, separated by commas, the server gets certificates for through ACME |
| | `tls_acme_cache_dir` | where the ACME certificates are kept |

`snappy`, `lz4`, `zstd` and the `dgram` layer take no options.

`NewServer` returns the server instead of running it, and `ClientEngine`, `ServerEngine` and `TransportEngine` build a chain over networks of your own. A network an engine is not given is `DefaultNetwork`, which reaches every registered network by its name, as `DefaultNetwork.DialContext(ctx, "cmd", "ssh -W host:22 jump")` runs a command; use it directly, or wrap it as the base of an engine.

## License

Licensed under the MIT License. See [LICENSE](https://github.com/wzshiming/permuteproxy/blob/master/LICENSE) for the full license text.
