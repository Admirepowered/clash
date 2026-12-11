package vless

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/Dreamacro/clash/common/pool"
)

const (
	xudpStatusNew       byte = 0x01
	xudpStatusKeep      byte = 0x02
	xudpStatusEnd       byte = 0x03
	xudpStatusKeepAlive byte = 0x04

	xudpOptData byte = 0x01
	xudpNetUDP  byte = 0x02
)

// XUDPPacketConn implements the Xray XUDP (Mux v2) client framing over a stream net.Conn.
// It is shared by VLESS and VMess when packet-encoding is set to "xudp".
type XUDPPacketConn struct {
	net.Conn
	rMux      sync.Mutex
	wMux      sync.Mutex
	sessionID uint16
	globalID  [8]byte
	sentFirst bool
	lastAddr  *net.UDPAddr
}

// NewXUDPPacketConn creates a minimal XUDP PacketConn over stream c.
func NewXUDPPacketConn(c net.Conn) *XUDPPacketConn {
	x := &XUDPPacketConn{
		Conn:      c,
		sessionID: 1,
	}
	_, _ = rand.Read(x.globalID[:])
	return x
}

func (x *XUDPPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > 0xffff {
		return 0, errors.New("xudp: payload too large")
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("xudp: destination must be *net.UDPAddr")
	}

	x.wMux.Lock()
	defer x.wMux.Unlock()

	buf := pool.GetBytesBuffer()
	defer pool.PutBytesBuffer(buf)

	ip4 := udpAddr.IP.To4()
	var atyp byte
	var ipBytes []byte
	if ip4 != nil {
		atyp = AtypIPv4
		ipBytes = ip4
	} else {
		atyp = AtypIPv6
		ipBytes = udpAddr.IP.To16()
	}

	var status byte
	includeGlobalID := false
	if !x.sentFirst {
		status = xudpStatusNew
		includeGlobalID = true
		x.sentFirst = true
	} else {
		status = xudpStatusKeep
	}

	// Metadata: sessionID(2) + status(1) + opt(1) + net(1) + port(2) + atyp(1) + ip + [globalID(8)]
	metaLen := 2 + 1 + 1 + 1 + 2 + 1 + len(ipBytes)
	if includeGlobalID {
		metaLen += len(x.globalID)
	}

	buf.PutUint16be(uint16(metaLen))
	buf.PutUint16be(x.sessionID)
	buf.PutUint8(status)
	buf.PutUint8(xudpOptData)
	buf.PutUint8(xudpNetUDP)
	buf.PutUint16be(uint16(udpAddr.Port))
	buf.PutUint8(atyp)
	buf.PutSlice(ipBytes)
	if includeGlobalID {
		buf.PutSlice(x.globalID[:])
	}
	buf.PutUint16be(uint16(len(b)))
	buf.PutSlice(b)

	if _, err := x.Conn.Write(buf.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (x *XUDPPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	x.rMux.Lock()
	defer x.rMux.Unlock()

	for {
		var metaLenBuf [2]byte
		if _, err := io.ReadFull(x.Conn, metaLenBuf[:]); err != nil {
			return 0, nil, err
		}
		metaLen := int(binary.BigEndian.Uint16(metaLenBuf[:]))
		if metaLen < 4 {
			return 0, nil, errors.New("xudp: invalid metadata length")
		}

		meta := pool.Get(metaLen)
		if _, err := io.ReadFull(x.Conn, meta[:metaLen]); err != nil {
			pool.Put(meta)
			return 0, nil, err
		}

		status := meta[2]
		opt := meta[3]
		rAddr := x.lastAddr

		if metaLen > 4 && (status == xudpStatusNew || status == xudpStatusKeep) {
			// meta[4] = network, meta[5:7] = port, meta[7] = atyp
			if metaLen >= 8 {
				port := int(binary.BigEndian.Uint16(meta[5:7]))
				atyp := meta[7]
				switch atyp {
				case AtypIPv4:
					if metaLen >= 8+net.IPv4len {
						ip := make(net.IP, net.IPv4len)
						copy(ip, meta[8:8+net.IPv4len])
						rAddr = &net.UDPAddr{IP: ip, Port: port}
						x.lastAddr = rAddr
					}
				case AtypIPv6:
					if metaLen >= 8+net.IPv6len {
						ip := make(net.IP, net.IPv6len)
						copy(ip, meta[8:8+net.IPv6len])
						rAddr = &net.UDPAddr{IP: ip, Port: port}
						x.lastAddr = rAddr
					}
				case AtypDomainName:
					if metaLen >= 9 {
						dLen := int(meta[8])
						if metaLen >= 9+dLen {
							domain := string(meta[9 : 9+dLen])
							if ip := net.ParseIP(domain); ip != nil {
								rAddr = &net.UDPAddr{IP: ip, Port: port}
								x.lastAddr = rAddr
							}
						}
					}
				}
			}
		}
		pool.Put(meta)

		if status == xudpStatusEnd {
			return 0, nil, io.EOF
		}

		if opt&xudpOptData == 0 {
			// KeepAlive / empty frame
			continue
		}

		var dataLenBuf [2]byte
		if _, err := io.ReadFull(x.Conn, dataLenBuf[:]); err != nil {
			return 0, nil, err
		}
		dataLen := int(binary.BigEndian.Uint16(dataLenBuf[:]))
		if dataLen == 0 {
			continue
		}

		if dataLen <= len(b) {
			if _, err := io.ReadFull(x.Conn, b[:dataLen]); err != nil {
				return 0, nil, err
			}
			return dataLen, rAddr, nil
		}

		tmp := pool.Get(dataLen)
		if _, err := io.ReadFull(x.Conn, tmp[:dataLen]); err != nil {
			pool.Put(tmp)
			return 0, nil, err
		}
		n := copy(b, tmp[:dataLen])
		pool.Put(tmp)
		return n, rAddr, nil
	}
}
