[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fproxyproto) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/proxyproto/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/proxyproto) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# proxyproto

`proxyproto` приймає TCP-з'єднання за довіреним балансувальником. Обов'язковий заголовок PROXY v2 читається до передавання з'єднання застосунку.

## Можливості

- Явний перелік адрес проксі та необов'язкова перевірка порту призначення.
- Підтримка IPv4, IPv6, обмеження довжини заголовка, перевірка CRC32C, адреси IPv4 у формі IPv6 повертаються як IPv4.
- Перевірки стану командою LOCAL за окремим дозволом.
- Одночасне читання заголовків з лімітом часу і кількості з'єднань та повтором після тимчасових помилок приймання.
- Стандартні інтерфейси net.Listener і net.Conn для SMTP, IMAP, TLS та інших серверів TCP.

## Встановлення

```sh
go get github.com/goloop/proxyproto
```

```go
import "github.com/goloop/proxyproto"
```

Потрібен Go 1.24 або новіший. Пакет використовує лише стандартну бібліотеку.

## Швидкий старт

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

## Документація

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/proxyproto](https://pkg.go.dev/github.com/goloop/proxyproto)
- [CHANGELOG.md](CHANGELOG.md)

## Як долучитися

Перед змінами перевірте `go test -race ./...`, `go vet ./...` та `gofmt -l .`.

## Ліцензія

MIT - [LICENSE](LICENSE).

## Реліз v1.1.0

Приймаються адреси IPv4 у формі IPv6 та, за окремим дозволом, перевірки стану LOCAL; listener не закривається після тимчасових помилок приймання.
