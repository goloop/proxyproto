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
A passing accept failure, such as a lack of file descriptors, is retried
with a growing pause of up to one second and does not close the listener.

`Conn.RemoteAddr` reports the forwarded source. `ProxyAddr` retains the real
peer. `Header` includes the original destination. `LocalAddr` continues to
describe the backend. A nonzero `DestinationPort` checks the public port.
Use `Config.Accept` for a server with its own connection loop. `Conn`
forwards `ReadFrom` and `WriteTo`, so `io.Copy` keeps the fast path of the
backend socket.

## Supported profile

`ReadV2` parses a TCP PROXY command for IPv4 or IPv6. It reads at most 4096
bytes and validates the lengths and any CRC32C field. That checksum detects
transmission errors only. Other TLVs are skipped. IPv4-mapped IPv6
addresses, which a proxy on a dual-stack socket reports for IPv4 clients,
are returned as plain IPv4. UDP, Unix sockets, v1 and optional headers are
outside this profile.

## Health checks

LOCAL is refused by default and `ReadV2` always refuses it. Use a separate
endpoint for direct health checks, or set `Config.AllowLocal` when the proxy
probes the same port with LOCAL. The address block of a LOCAL header is
ignored. `Conn.Local` reports true, `RemoteAddr` is the proxy itself,
`Header` holds the endpoints of the backend socket and `DestinationPort` is
not checked. Treat such a connection as a probe: an address-based policy
must not give the proxy the rights of a client.

[PROXY protocol specification](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt)
