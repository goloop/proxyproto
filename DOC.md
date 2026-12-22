# proxyproto

## Trust boundary

Use a private listener behind a firewall. Allow only proxies operated by
the same administrator. A PROXY header is an assertion by that peer, not an
authentication mechanism. Never expose this listener to untrusted senders
or share it with clients that omit the preface. The loopback example assumes
a single trusted host. Restrict local access on multi-user machines.

## Receiving TCP

`NewListener` checks the network peer before reading. Pass the resulting
listener to the TCP server before any TLS wrapping. It closes untrusted,
malformed and timed-out clients independently. `Close` also ends pending
handshakes. The application owns each connection returned by `Accept`.
The default timeout is five seconds and the default pending limit is 64.

`Conn.RemoteAddr` reports the forwarded source. `ProxyAddr` retains the real
peer. `Header` includes the original destination. `LocalAddr` continues to
describe the backend. A nonzero `DestinationPort` checks the public port.
Use `Config.Accept` for a server with its own connection loop.

## Supported profile

`ReadV2` parses a TCP PROXY command for IPv4 or IPv6. It reads at most 4096
bytes and validates the lengths and any CRC32C field. That checksum detects
transmission errors only. Other TLVs are skipped. UDP, Unix sockets, LOCAL,
v1 and optional headers are outside this profile. Use a separate endpoint
for direct health checks.

[PROXY protocol specification](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt)
