[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fproxyproto) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/proxyproto/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/proxyproto) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# proxyproto

`proxyproto` accepts TCP connections behind a trusted load balancer. It reads a mandatory PROXY protocol v2 header before the application sees the connection.

## Features

- **Explicit trust** with allowlisted upstream addresses and an optional destination port.
- **IPv4 and IPv6** with bounded binary headers and CRC32C validation.
- **Concurrent handshakes** with a deadline and a limit on pending clients.
- **Standard interfaces** with net.Listener and net.Conn for SMTP, IMAP, TLS and other TCP servers.

## Installation

```sh
go get github.com/goloop/proxyproto
```

```go
import "github.com/goloop/proxyproto"
```

Requires Go 1.24 or newer. The package has no third-party dependencies.

## Quick start

```go
package main

import (
    "fmt"
    "net"
    "net/netip"

    "github.com/goloop/proxyproto"
)

func main() {
    base, err := net.Listen("tcp", "127.0.0.1:2525")
    if err != nil {
        panic(err)
    }
    ln, err := proxyproto.NewListener(base, proxyproto.Config{
        Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
        DestinationPort: 25,
    })
    if err != nil {
        base.Close()
        panic(err)
    }
    defer ln.Close()
    fmt.Println(ln.Addr())
}
```

## Documentation

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/proxyproto](https://pkg.go.dev/github.com/goloop/proxyproto)
- [CHANGELOG.md](CHANGELOG.md)

## Contributing

Before submitting a change, run `go test -race ./...`, `go vet ./...` and `gofmt -l .`.

## License

MIT - [LICENSE](LICENSE).

## Release v1.0.0

First release.
