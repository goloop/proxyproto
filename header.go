// Package proxyproto reads mandatory PROXY protocol v2 headers on trusted
// TCP connections. It is intended for dedicated, access-controlled backends.
// The protocol carries addresses without authenticating them.
package proxyproto

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net/netip"
)

var (
	ErrHeader    = errors.New("proxyproto: invalid or unsupported TCP header")
	ErrConfig    = errors.New("proxyproto: invalid listener configuration")
	ErrUntrusted = errors.New("proxyproto: untrusted proxy")
	ErrPort      = errors.New("proxyproto: wrong public destination port")
)

const signature = "\r\n\r\n\x00\r\nQUIT\n"
const maxHeader = 4096

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Header carries the public source and destination of a TCP connection.
// TLVs never grant trust in client certificates, identity or encryption.
type Header struct {
	Source, Destination netip.AddrPort
}

// ReadV2 reads one PROXY command for IPv4 or IPv6 TCP. It consumes the
// preface only, even when protocol data arrived in the same packet. It
// rejects LOCAL, datagram, unknown families and headers above 4 KiB.
// Check the proxy's actual address before calling this function.
func ReadV2(r io.Reader) (Header, error) {
	var h Header
	var head [16]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return h, err
	}
	if string(head[:12]) != signature || head[12] != 0x21 {
		return h, ErrHeader
	}
	size := int(binary.BigEndian.Uint16(head[14:]))
	var width int
	switch head[13] {
	case 0x11:
		width = 4
	case 0x21:
		width = 16
	default:
		return h, ErrHeader
	}
	addrLen := 2*width + 4
	if size < addrLen || size > maxHeader-len(head) {
		return h, ErrHeader
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return h, err
	}
	src, _ := netip.AddrFromSlice(payload[:width])
	dst, _ := netip.AddrFromSlice(payload[width : width*2])
	sport := binary.BigEndian.Uint16(payload[width*2:])
	dport := binary.BigEndian.Uint16(payload[width*2+2:])
	if sport == 0 || dport == 0 || !unicast(src) || !unicast(dst) {
		return h, ErrHeader
	}
	var checksum []byte
	for tlvs := payload[addrLen:]; len(tlvs) > 0; {
		if len(tlvs) < 3 {
			return h, ErrHeader
		}
		kind, n := tlvs[0], int(binary.BigEndian.Uint16(tlvs[1:3]))
		if n > len(tlvs)-3 {
			return h, ErrHeader
		}
		if kind == 0x03 {
			if n != 4 || checksum != nil {
				return h, ErrHeader
			}
			checksum = tlvs[3:7]
		}
		tlvs = tlvs[3+n:]
	}
	if checksum != nil {
		supplied := binary.BigEndian.Uint32(checksum)
		clear(checksum)
		sum := crc32.Update(0, castagnoli, head[:])
		if crc32.Update(sum, castagnoli, payload) != supplied {
			return h, ErrHeader
		}
	}
	return Header{Source: netip.AddrPortFrom(src, sport), Destination: netip.AddrPortFrom(dst, dport)}, nil
}

func unicast(a netip.Addr) bool {
	return !a.Is4In6() && (a.IsGlobalUnicast() || a.IsLoopback() || a.IsLinkLocalUnicast())
}
