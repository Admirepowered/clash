package vless

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/Dreamacro/clash/common/pool"
	"github.com/gofrs/uuid/v5"
)

// Conn implements VLESS v0 stream framing with 0-RTT request header Piggybacking.
type Conn struct {
	net.Conn
	uuid       uuid.UUID
	addons     []byte
	dst        *DstAddr
	sentHeader bool
	recvHeader bool
	wMux       sync.Mutex
	rMux       sync.Mutex
}

func newConn(c net.Conn, id uuid.UUID, addons []byte, dst *DstAddr) *Conn {
	return &Conn{
		Conn:   c,
		uuid:   id,
		addons: addons,
		dst:    dst,
	}
}

func (c *Conn) buildHeader(payload []byte) []byte {
	// Version(1) + UUID(16) + AddonsLen(1) + Addons + Command(1)
	headerLen := 1 + 16 + 1 + len(c.addons) + 1
	if !c.dst.Mux {
		// Port(2) + AddrType(1) + Addr
		headerLen += 2 + 1 + len(c.dst.Addr)
	}

	buf := make([]byte, 0, headerLen+len(payload))
	buf = append(buf, Version)
	buf = append(buf, c.uuid[:]...)
	buf = append(buf, byte(len(c.addons)))
	buf = append(buf, c.addons...)

	switch {
	case c.dst.Mux:
		buf = append(buf, CommandMux)
	case c.dst.UDP:
		buf = append(buf, CommandUDP)
	default:
		buf = append(buf, CommandTCP)
	}

	if !c.dst.Mux {
		buf = binary.BigEndian.AppendUint16(buf, c.dst.Port)
		buf = append(buf, c.dst.AddrType)
		buf = append(buf, c.dst.Addr...)
	}

	buf = append(buf, payload...)
	return buf
}

func (c *Conn) Write(p []byte) (int, error) {
	c.wMux.Lock()
	defer c.wMux.Unlock()

	if !c.sentHeader {
		c.sentHeader = true
		packet := c.buildHeader(p)
		if _, err := c.Conn.Write(packet); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *Conn) Read(p []byte) (int, error) {
	c.rMux.Lock()
	defer c.rMux.Unlock()

	if !c.recvHeader {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		if hdr[0] != Version {
			return 0, fmt.Errorf("vless: unexpected response version %d", hdr[0])
		}
		if addonsLen := int(hdr[1]); addonsLen > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(addonsLen)); err != nil {
				return 0, err
			}
		}
		c.recvHeader = true
	}
	return c.Conn.Read(p)
}

// PacketConn wraps a VLESS UDP stream connection (CommandUDP) into net.PacketConn.
type PacketConn struct {
	net.Conn
	rAddr net.Addr
	rMux  sync.Mutex
	wMux  sync.Mutex
}

// NewPacketConn creates a length-prefixed VLESS UDP PacketConn.
func NewPacketConn(c net.Conn, rAddr net.Addr) *PacketConn {
	return &PacketConn{
		Conn:  c,
		rAddr: rAddr,
	}
}

func (pc *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > 0xffff {
		return 0, errors.New("vless udp: payload too large")
	}
	pc.wMux.Lock()
	defer pc.wMux.Unlock()

	buf := pool.Get(2 + len(b))
	defer pool.Put(buf)
	binary.BigEndian.PutUint16(buf[:2], uint16(len(b)))
	copy(buf[2:], b)
	if _, err := pc.Conn.Write(buf[:2+len(b)]); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (pc *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	pc.rMux.Lock()
	defer pc.rMux.Unlock()

	var lenBuf [2]byte
	if _, err := io.ReadFull(pc.Conn, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(lenBuf[:]))
	if length <= len(b) {
		if _, err := io.ReadFull(pc.Conn, b[:length]); err != nil {
			return 0, nil, err
		}
		return length, pc.rAddr, nil
	}

	tmp := pool.Get(length)
	defer pool.Put(tmp)
	if _, err := io.ReadFull(pc.Conn, tmp[:length]); err != nil {
		return 0, nil, err
	}
	n := copy(b, tmp[:length])
	return n, pc.rAddr, nil
}
