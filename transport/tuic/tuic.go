package tuic

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dreamacro/clash/common/pool"

	"github.com/apernet/quic-go"
	"github.com/gofrs/uuid/v5"
)

const (
	Version4 byte = 0x04
	Version5 byte = 0x05

	CmdAuthenticate byte = 0x00
	CmdConnect      byte = 0x01
	CmdPacket       byte = 0x02
	CmdDissociate   byte = 0x03
	CmdHeartbeat    byte = 0x04

	AddrTypeNone   byte = 0xff
	AddrTypeDomain byte = 0x00
	AddrTypeIPv4   byte = 0x01
	AddrTypeIPv6   byte = 0x02
)

type Config struct {
	Version        byte
	UUID           uuid.UUID
	Password       string
	Token          string // v4
	UDPRelayMode   string // "native" or "quic"
	ReduceRTT      bool
	RequestTimeout time.Duration
	Heartbeat      time.Duration
	TLSConfig      *tls.Config
	DialPacket     func(ctx context.Context) (net.PacketConn, net.Addr, error)
}

// Client manages a lazily-established QUIC connection for TUIC v4/v5.
type Client struct {
	cfg      Config
	mu       sync.Mutex
	conn     *quic.Conn
	pc       net.PacketConn
	closed   bool
	assocSeq atomic.Uint32
	pktSeq   atomic.Uint32

	udpMu    sync.RWMutex
	sessions map[uint16]*udpSession
}

func NewClient(cfg Config) *Client {
	if cfg.UDPRelayMode == "" {
		cfg.UDPRelayMode = "native"
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 8 * time.Second
	}
	return &Client{
		cfg:      cfg,
		sessions: make(map[uint16]*udpSession),
	}
}

func (c *Client) getConn(ctx context.Context) (*quic.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, net.ErrClosed
	}
	if c.conn != nil {
		select {
		case <-c.conn.Context().Done():
			c.resetConnLocked()
		default:
			return c.conn, nil
		}
	}

	pc, rAddr, err := c.cfg.DialPacket(ctx)
	if err != nil {
		return nil, err
	}

	quicCfg := &quic.Config{
		InitialStreamReceiveWindow:     512 * 1024,
		MaxStreamReceiveWindow:         2 * 1024 * 1024,
		InitialConnectionReceiveWindow: 1024 * 1024,
		MaxConnectionReceiveWindow:     4 * 1024 * 1024,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                c.cfg.Heartbeat,
		EnableDatagrams:                true,
	}

	var qConn *quic.Conn
	if c.cfg.ReduceRTT {
		qConn, err = quic.DialEarly(ctx, pc, rAddr, c.cfg.TLSConfig, quicCfg)
	} else {
		qConn, err = quic.Dial(ctx, pc, rAddr, c.cfg.TLSConfig, quicCfg)
	}
	if err != nil {
		_ = pc.Close()
		return nil, err
	}

	if err := c.authenticate(ctx, qConn); err != nil {
		_ = qConn.CloseWithError(0, "auth failed")
		_ = pc.Close()
		return nil, err
	}

	c.conn = qConn
	c.pc = pc

	go c.recvDatagrams(qConn)
	go c.recvUniStreams(qConn)

	return qConn, nil
}

func (c *Client) resetConnLocked() {
	if c.conn != nil {
		_ = c.conn.CloseWithError(0, "")
		c.conn = nil
	}
	if c.pc != nil {
		_ = c.pc.Close()
		c.pc = nil
	}
}

func (c *Client) authenticate(ctx context.Context, qConn *quic.Conn) error {
	stream, err := qConn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()

	if c.cfg.Version == Version5 {
		state := qConn.ConnectionState().TLS
		token, err := state.ExportKeyingMaterial(string(c.cfg.UUID[:]), []byte(c.cfg.Password), 32)
		if err != nil {
			return fmt.Errorf("tuic v5 export keying material: %w", err)
		}
		var hdr [2 + 16 + 32]byte
		hdr[0] = Version5
		hdr[1] = CmdAuthenticate
		copy(hdr[2:18], c.cfg.UUID[:])
		copy(hdr[18:50], token)
		_, err = stream.Write(hdr[:])
		return err
	}

	// TUIC v4: version(1) + cmd(1) + sha256(token)(32)
	sum := sha256.Sum256([]byte(c.cfg.Token))
	var hdr [2 + 32]byte
	hdr[0] = Version4
	hdr[1] = CmdAuthenticate
	copy(hdr[2:], sum[:])
	_, err = stream.Write(hdr[:])
	return err
}

func (c *Client) DialTCP(ctx context.Context, host string, ip net.IP, port uint16) (net.Conn, error) {
	qConn, err := c.getConn(ctx)
	if err != nil {
		return nil, err
	}

	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}

	buf := pool.GetBytesBuffer()
	buf.PutUint8(c.cfg.Version)
	buf.PutUint8(CmdConnect)
	encodeAddr(buf, host, ip, port)
	_, err = stream.Write(buf.Bytes())
	pool.PutBytesBuffer(buf)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}

	if c.cfg.Version == Version4 {
		var resp [2]byte
		if _, err := io.ReadFull(stream, resp[:]); err != nil {
			_ = stream.Close()
			return nil, err
		}
		if resp[0] != Version4 || resp[1] != 0x00 {
			_ = stream.Close()
			return nil, fmt.Errorf("tuic v4 connect failed: status=%d", resp[1])
		}
	}

	return &streamConn{
		Stream: stream,
		lAddr:  qConn.LocalAddr(),
		rAddr:  qConn.RemoteAddr(),
	}, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	qConn, err := c.getConn(ctx)
	if err != nil {
		return nil, err
	}

	assocID := uint16(c.assocSeq.Add(1))
	sess := &udpSession{
		client:  c,
		qConn:   qConn,
		assocID: assocID,
		ch:      make(chan udpPacket, 64),
		done:    make(chan struct{}),
	}

	c.udpMu.Lock()
	c.sessions[assocID] = sess
	c.udpMu.Unlock()

	return sess, nil
}

func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	c.resetConnLocked()
	c.mu.Unlock()

	c.udpMu.Lock()
	for id, s := range c.sessions {
		s.closeNoRemove()
		delete(c.sessions, id)
	}
	c.udpMu.Unlock()
	return nil
}

func (c *Client) recvDatagrams(qConn *quic.Conn) {
	ctx := qConn.Context()
	for {
		data, err := qConn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		c.handleIncomingPacket(data)
	}
}

func (c *Client) recvUniStreams(qConn *quic.Conn) {
	ctx := qConn.Context()
	for {
		stream, err := qConn.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		go func(s *quic.ReceiveStream) {
			data, err := io.ReadAll(io.LimitReader(s, 64*1024))
			if err != nil || len(data) < 4 {
				return
			}
			c.handleIncomingPacket(data)
		}(stream)
	}
}

func (c *Client) handleIncomingPacket(data []byte) {
	if len(data) < 6 {
		return
	}
	ver := data[0]
	cmd := data[1]
	if cmd != CmdPacket {
		return
	}

	var assocID uint16
	var payload []byte
	var addr *net.UDPAddr

	if ver == Version5 {
		if len(data) < 10 {
			return
		}
		assocID = binary.BigEndian.Uint16(data[2:4])
		// data[4:6] pktID, data[6] fragTotal, data[7] fragID
		size := int(binary.BigEndian.Uint16(data[8:10]))
		parsedAddr, consumed, err := decodeAddr(data[10:])
		if err != nil {
			return
		}
		addr = parsedAddr
		rest := data[10+consumed:]
		if size > len(rest) {
			size = len(rest)
		}
		payload = make([]byte, size)
		copy(payload, rest[:size])
	} else if ver == Version4 {
		assocID = binary.BigEndian.Uint16(data[2:4])
		size := int(binary.BigEndian.Uint16(data[4:6]))
		parsedAddr, consumed, err := decodeAddr(data[6:])
		if err != nil {
			return
		}
		addr = parsedAddr
		rest := data[6+consumed:]
		if size > len(rest) {
			size = len(rest)
		}
		payload = make([]byte, size)
		copy(payload, rest[:size])
	} else {
		return
	}

	c.udpMu.RLock()
	sess := c.sessions[assocID]
	c.udpMu.RUnlock()
	if sess == nil {
		return
	}

	select {
	case sess.ch <- udpPacket{data: payload, addr: addr}:
	default:
	}
}

type udpPacket struct {
	data []byte
	addr *net.UDPAddr
}

type udpSession struct {
	client  *Client
	qConn   *quic.Conn
	assocID uint16
	ch      chan udpPacket
	done    chan struct{}
	once    sync.Once
}

func (u *udpSession) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-u.ch:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-u.done:
		return 0, nil, net.ErrClosed
	case <-u.qConn.Context().Done():
		return 0, nil, io.EOF
	}
}

func (u *udpSession) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("tuic: destination must be *net.UDPAddr")
	}

	buf := pool.GetBytesBuffer()
	defer pool.PutBytesBuffer(buf)

	buf.PutUint8(u.client.cfg.Version)
	buf.PutUint8(CmdPacket)
	buf.PutUint16be(u.assocID)
	if u.client.cfg.Version == Version5 {
		buf.PutUint16be(uint16(u.client.pktSeq.Add(1)))
		buf.PutUint8(1) // fragTotal
		buf.PutUint8(0) // fragID
	}
	buf.PutUint16be(uint16(len(p)))
	encodeAddr(buf, "", udpAddr.IP, uint16(udpAddr.Port))
	buf.PutSlice(p)

	pkt := buf.Bytes()
	if u.client.cfg.UDPRelayMode == "quic" {
		s, err := u.qConn.OpenUniStream()
		if err != nil {
			return 0, err
		}
		defer s.Close()
		if _, err := s.Write(pkt); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if err := u.qConn.SendDatagram(pkt); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *udpSession) closeNoRemove() {
	u.once.Do(func() {
		close(u.done)
	})
}

func (u *udpSession) Close() error {
	u.client.udpMu.Lock()
	delete(u.client.sessions, u.assocID)
	u.client.udpMu.Unlock()
	u.closeNoRemove()

	// Best-effort dissociate packet.
	if s, err := u.qConn.OpenUniStream(); err == nil {
		var hdr [4]byte
		hdr[0] = u.client.cfg.Version
		hdr[1] = CmdDissociate
		binary.BigEndian.PutUint16(hdr[2:4], u.assocID)
		_, _ = s.Write(hdr[:])
		_ = s.Close()
	}
	return nil
}

func (u *udpSession) LocalAddr() net.Addr                { return u.qConn.LocalAddr() }
func (u *udpSession) SetDeadline(t time.Time) error      { return nil }
func (u *udpSession) SetReadDeadline(t time.Time) error  { return nil }
func (u *udpSession) SetWriteDeadline(t time.Time) error { return nil }

type streamConn struct {
	*quic.Stream
	lAddr net.Addr
	rAddr net.Addr
}

func (s *streamConn) LocalAddr() net.Addr  { return s.lAddr }
func (s *streamConn) RemoteAddr() net.Addr { return s.rAddr }

type bytesWriter interface {
	PutUint8(uint8)
	PutUint16be(uint16)
	PutString(string)
	PutSlice([]byte)
}

func encodeAddr(buf bytesWriter, host string, ip net.IP, port uint16) {
	if host != "" {
		buf.PutUint8(AddrTypeDomain)
		buf.PutUint8(uint8(len(host)))
		buf.PutString(host)
		buf.PutUint16be(port)
		return
	}
	if ip4 := ip.To4(); ip4 != nil {
		buf.PutUint8(AddrTypeIPv4)
		buf.PutSlice(ip4)
		buf.PutUint16be(port)
		return
	}
	if ip16 := ip.To16(); ip16 != nil {
		buf.PutUint8(AddrTypeIPv6)
		buf.PutSlice(ip16)
		buf.PutUint16be(port)
		return
	}
	buf.PutUint8(AddrTypeNone)
}

func decodeAddr(b []byte) (*net.UDPAddr, int, error) {
	if len(b) < 1 {
		return nil, 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case AddrTypeNone:
		return &net.UDPAddr{}, 1, nil
	case AddrTypeIPv4:
		if len(b) < 1+4+2 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		ip := make(net.IP, 4)
		copy(ip, b[1:5])
		port := int(binary.BigEndian.Uint16(b[5:7]))
		return &net.UDPAddr{IP: ip, Port: port}, 7, nil
	case AddrTypeIPv6:
		if len(b) < 1+16+2 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		ip := make(net.IP, 16)
		copy(ip, b[1:17])
		port := int(binary.BigEndian.Uint16(b[17:19]))
		return &net.UDPAddr{IP: ip, Port: port}, 19, nil
	case AddrTypeDomain:
		if len(b) < 2 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		dLen := int(b[1])
		if len(b) < 2+dLen+2 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		host := string(b[2 : 2+dLen])
		port := int(binary.BigEndian.Uint16(b[2+dLen : 4+dLen]))
		return &net.UDPAddr{IP: net.ParseIP(host), Port: port}, 4 + dLen, nil
	default:
		return nil, 0, fmt.Errorf("tuic: unknown address type %d", b[0])
	}
}
