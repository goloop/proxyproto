package proxyproto

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Config applies to a single dedicated TCP listener. The default waits
// five seconds for a header, with up to 64 pending connections.
type Config struct {
	Trusted []netip.Prefix
	// DestinationPort optionally requires the proxy's original public port.
	DestinationPort uint16
	Timeout         time.Duration
	MaxPending      int
	// AllowLocal accepts the LOCAL command that proxies send for their own
	// health checks. Such a connection reports the proxy as its remote
	// address and skips the DestinationPort check. Never give it the rights
	// of a forwarded client.
	AllowLocal bool
}

func (cfg Config) prepare() (Config, error) {
	if len(cfg.Trusted) == 0 || len(cfg.Trusted) > 256 || cfg.Timeout < 0 || cfg.MaxPending < 0 || cfg.MaxPending > 65536 {
		return Config{}, ErrConfig
	}
	if cfg.MaxPending == 0 {
		cfg.MaxPending = 64
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	cfg.Trusted = slices.Clone(cfg.Trusted)
	for _, p := range cfg.Trusted {
		if !p.IsValid() || p.Bits() == 0 || p.Addr().Is4In6() || p.Masked() != p {
			return Config{}, ErrConfig
		}
	}
	return cfg, nil
}

// Conn keeps the original backend socket and exposes the client address
// through RemoteAddr, including when wrapped by crypto/tls.
type Conn struct {
	net.Conn
	header Header
	local  bool
}

func (c *Conn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.header.Source) }

// ReadFrom lets io.Copy use the fast path of the backend socket.
func (c *Conn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}

// WriteTo lets io.Copy use the fast path of the backend socket.
func (c *Conn) WriteTo(w io.Writer) (int64, error) {
	if wt, ok := c.Conn.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(w, struct{ io.Reader }{c.Conn})
}

// ProxyAddr returns the actual network peer.
func (c *Conn) ProxyAddr() net.Addr { return c.Conn.RemoteAddr() }

// Header returns the original public connection endpoints. For a LOCAL
// connection these are the endpoints of the backend socket itself.
func (c *Conn) Header() Header { return c.header }

// Local reports whether the proxy opened the connection on its own behalf
// with the LOCAL command, for example as a health check.
func (c *Conn) Local() bool { return c.local }

// Accept validates an already accepted connection and reads its header.
// The caller owns the connection and must close it on failure. A read
// deadline is installed temporarily and then cleared.
func (cfg Config) Accept(c net.Conn) (*Conn, error) {
	cfg, e := cfg.prepare()
	if e != nil || c == nil {
		return nil, ErrConfig
	}
	return cfg.accept(c)
}
func (cfg Config) accept(c net.Conn) (*Conn, error) {
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || peer == nil {
		return nil, ErrUntrusted
	}
	ip := peer.AddrPort().Addr().Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !slices.ContainsFunc(cfg.Trusted, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		return nil, ErrUntrusted
	}
	if e := c.SetReadDeadline(time.Now().Add(cfg.Timeout)); e != nil {
		return nil, e
	}
	h, local, e := readV2(c)
	if e != nil {
		return nil, e
	}
	switch {
	case local && !cfg.AllowLocal:
		return nil, ErrHeader
	case local:
		h.Source = netip.AddrPortFrom(ip, peer.AddrPort().Port())
		if own, ok := c.LocalAddr().(*net.TCPAddr); ok && own != nil {
			h.Destination = netip.AddrPortFrom(own.AddrPort().Addr().Unmap(), own.AddrPort().Port())
		}
	case cfg.DestinationPort != 0 && cfg.DestinationPort != h.Destination.Port():
		return nil, ErrPort
	}
	if e = c.SetReadDeadline(time.Time{}); e != nil {
		return nil, e
	}
	return &Conn{Conn: c, header: h, local: local}, nil
}

// Listener runs bounded header reads before handing connections to servers.
// Invalid connections are closed without passing bytes to the application.
type Listener struct {
	base   net.Listener
	ready  chan *Conn
	ctx    context.Context
	cancel context.CancelCauseFunc
	once   sync.Once
}

// NewListener takes ownership of base on success. Its accept loop starts
// immediately. Close the returned listener to stop pending handshakes.
func NewListener(base net.Listener, cfg Config) (*Listener, error) {
	opts, e := cfg.prepare()
	if e != nil || base == nil {
		return nil, ErrConfig
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	l := &Listener{base: base, ready: make(chan *Conn), ctx: ctx, cancel: cancel}
	go l.serve(opts)
	return l, nil
}
func (l *Listener) serve(cfg Config) {
	slots := make(chan struct{}, cfg.MaxPending)
	var delay time.Duration
	for {
		select {
		case <-l.ctx.Done():
			return
		case slots <- struct{}{}:
		}
		sock, e := l.base.Accept()
		if e != nil {
			<-slots
			if !temporary(e) {
				l.closeWith(e)
				return
			}
			// Out of descriptors or a similar passing condition: wait and
			// accept again instead of closing the listener for good.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			select {
			case <-l.ctx.Done():
				return
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		go func() {
			defer func() { <-slots }()
			stop := context.AfterFunc(l.ctx, func() { _ = sock.Close() })
			c, err := cfg.accept(sock)
			if !stop() || err != nil {
				_ = sock.Close()
				return
			}
			select {
			case <-l.ctx.Done():
				_ = sock.Close()
			case l.ready <- c:
			}
		}()
	}
}

// temporary reports whether a failed accept may succeed when repeated.
// An expired listener deadline stays expired and is not retried.
func temporary(err error) bool {
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return false
	}
	var passing interface{ Temporary() bool }
	return errors.As(err, &passing) && passing.Temporary()
}
func (l *Listener) closeWith(reason error) error {
	err := net.ErrClosed
	l.once.Do(func() {
		l.cancel(reason)
		err = l.base.Close()
		if errors.Is(err, net.ErrClosed) {
			err = nil
		}
	})
	return err
}
func (l *Listener) Close() error   { return l.closeWith(net.ErrClosed) }
func (l *Listener) Addr() net.Addr { return l.base.Addr() }
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case <-l.ctx.Done():
		return nil, context.Cause(l.ctx)
	case c := <-l.ready:
		if err := context.Cause(l.ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
}
