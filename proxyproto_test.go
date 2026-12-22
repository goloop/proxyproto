package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func preface(src, dst string, port uint16, tlvs ...byte) []byte {
	p := append([]byte(signature), 0x21, 0x11, 0, 0)
	a, b := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	if a.Is6() {
		p[13] = 0x21
	}
	p = append(p, a.AsSlice()...)
	p = append(p, b.AsSlice()...)
	p = binary.BigEndian.AppendUint16(p, 52714)
	p = binary.BigEndian.AppendUint16(p, port)
	p = append(p, tlvs...)
	binary.BigEndian.PutUint16(p[14:], uint16(len(p)-16))
	return p
}
func v4() []byte { return preface("192.0.2.12", "192.0.2.22", 25) }
func TestHeader(t *testing.T) {
	for _, addr := range []string{"192.0.2.19", "2001:db8::19"} {
		data := preface(addr, addr, 443, 0xea, 0, 2, 1, 2, 3, 0, 4, 0, 0, 0, 0)
		binary.BigEndian.PutUint32(data[len(data)-4:], crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
		input := bytes.NewBuffer(append(bytes.Clone(data), "EHLO example.org\r\n"...))
		h, err := ReadV2(input)
		if err != nil || h.Source.Addr().String() != addr || h.Source.Port() != 52714 || h.Destination.Port() != 443 || input.String() != "EHLO example.org\r\n" {
			t.Fatal(h, err)
		}
		for cut := 0; cut < len(data); cut++ {
			if _, err = ReadV2(bytes.NewReader(data[:cut])); err == nil {
				t.Fatal("truncated", cut)
			}
		}
		data[len(data)-1] ^= 1
		if _, err = ReadV2(bytes.NewReader(data)); !errors.Is(err, ErrHeader) {
			t.Fatal(err)
		}
	}
}
func TestRefusals(t *testing.T) {
	for i, newByte := range map[int]byte{0: ' ', 12: 0x20, 13: 0x12, 14: 255, 15: 3, 16: 224, 27: 0} {
		b := v4()
		b[i] = newByte
		if _, e := ReadV2(bytes.NewReader(b)); !errors.Is(e, ErrHeader) {
			t.Fatal(i, e)
		}
	}
	for _, extra := range [][]byte{{0}, {0, 0, 2, 1}, {3, 0, 2, 1, 2}, {3, 0, 4, 0, 0, 0, 0, 3, 0, 4, 0, 0, 0, 0}} {
		if _, e := ReadV2(bytes.NewReader(preface("192.0.2.1", "192.0.2.2", 25, extra...))); !errors.Is(e, ErrHeader) {
			t.Fatal(e)
		}
	}
	for _, src := range []string{"::", "::ffff:192.0.2.1", "ff02::1"} {
		if _, e := ReadV2(bytes.NewReader(preface(src, "2001:db8::2", 25))); !errors.Is(e, ErrHeader) {
			t.Fatal(e)
		}
	}
}
func loopback() Config {
	return Config{Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, DestinationPort: 25}
}
func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}
func client(t *testing.T, addr string, data []byte) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", addr, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if len(data) > 0 {
		if _, e = c.Write(data); e != nil {
			t.Fatal(e)
		}
	}
	return c
}
func TestTrust(t *testing.T) {
	ln := listen(t)
	cfg := loopback()
	for _, p := range []netip.Prefix{{}, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("192.0.2.5/24")} {
		if _, e := NewListener(ln, Config{Trusted: []netip.Prefix{p}}); !errors.Is(e, ErrConfig) {
			t.Fatal(p, e)
		}
	}
	if _, e := cfg.Accept(nil); !errors.Is(e, ErrConfig) {
		t.Fatal(e)
	}
	c, _ := net.Pipe()
	_ = c.Close()
	if _, e := cfg.Accept(c); !errors.Is(e, ErrUntrusted) {
		t.Fatal(e)
	}
	for _, reason := range []error{ErrUntrusted, ErrPort} {
		client(t, ln.Addr().String(), v4())
		conn, e := ln.Accept()
		if e != nil {
			t.Fatal(e)
		}
		cfg = loopback()
		if reason == ErrPort {
			cfg.DestinationPort = 993
		} else {
			cfg.Trusted[0] = netip.MustParsePrefix("192.0.2.1/32")
		}
		if _, e = cfg.Accept(conn); !errors.Is(e, reason) {
			t.Fatal(reason, e)
		}
		_ = conn.Close()
	}
}

func TestConcurrent(t *testing.T) {
	src := listen(t)
	cfg := loopback()
	ln, err := NewListener(src, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg.Trusted[0] = netip.Prefix{}
	addr := ln.Addr().String()
	stalled := client(t, addr, nil)
	client(t, addr, []byte("NOT PROXY PROTOCOL\r\n"))
	good := client(t, addr, append(v4(), "one"...))
	done := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); done <- c }()
	var conn net.Conn
	select {
	case conn = <-done:
		if conn == nil {
			t.Fatal("accept failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled header blocked second connection")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	c := conn.(*Conn)
	if c.ProxyAddr().String() != good.LocalAddr().String() || c.RemoteAddr().String() != "192.0.2.12:52714" || c.Header().Destination.String() != "192.0.2.22:25" {
		t.Fatal(c.Header())
	}
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, e := ln.Accept(); !errors.Is(e, net.ErrClosed) {
		t.Fatal(e)
	}
	b := make([]byte, 3)
	if _, e := io.ReadFull(c, b); e != nil || string(b) != "one" {
		t.Fatal(e)
	}
	if _, e := stalled.Read(b); !errors.Is(e, io.EOF) {
		t.Fatal("pending header not closed", e)
	}
}

func TestTimeout(t *testing.T) {
	cfg := loopback()
	cfg.Timeout = 50 * time.Millisecond
	cfg.MaxPending = 1
	base := listen(t)
	ln, e := NewListener(base, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	waiting := client(t, ln.Addr().String(), nil)
	if _, e = waiting.Read(make([]byte, 1)); !errors.Is(e, io.EOF) {
		t.Fatal(e)
	}
	_ = base.Close()
	if _, e = ln.Accept(); e == nil {
		t.Fatal("listener failure hidden")
	}
}

func FuzzRead(f *testing.F) {
	f.Add(v4())
	f.Add(preface("2001:db8::123", "2001:db8::222", 993, 1, 0, 1, 42))
	f.Add([]byte("PROXY UNKNOWN\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		h, e := ReadV2(r)
		if e == nil && (h.Source.Port() == 0 || h.Destination.Port() == 0 || len(data)-r.Len() > 4096) {
			t.Fatal(h)
		}
	})
}
