package hysteria

import (
	"context"
	"crypto/rand"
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
)

const (
	ProtocolVersion byte = 3
)

type Config struct {
	Auth           []byte
	SendBPS        uint64
	RecvBPS        uint64
	FastOpen       bool
	RecvWindowConn uint64
	RecvWindow     uint64
	TLSConfig      *tls.Config
	DialPacket     func(ctx context.Context) (net.PacketConn, net.Addr, error)
}

// Client is a lightweight Hysteria v1 (protocol v3) client built on the shared quic-go stack.
type Client struct {
	cfg    Config
	mu     sync.Mutex
	conn   *quic.Conn
	pc     net.PacketConn
	ctrl   *quic.Stream
	closed bool

	udpMu    sync.RWMutex
	sessions map[uint32]*udpSession
	msgID    atomic.Uint32
}

func NewClient(cfg Config) *Client {
	if cfg.RecvWindowConn == 0 {
		cfg.RecvWindowConn = 4 * 1024 * 1024
	}
	if cfg.RecvWindow == 0 {
		cfg.RecvWindow = 1024 * 1024
	}
	return &Client{
		cfg:      cfg,
		sessions: make(map[uint32]*udpSession),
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
		InitialStreamReceiveWindow:     min(512*1024, c.cfg.RecvWindow),
		MaxStreamReceiveWindow:         c.cfg.RecvWindow,
		InitialConnectionReceiveWindow: min(1024*1024, c.cfg.RecvWindowConn),
		MaxConnectionReceiveWindow:     c.cfg.RecvWindowConn,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		EnableDatagrams:                true,
	}

	qConn, err := quic.Dial(ctx, pc, rAddr, c.cfg.TLSConfig, quicCfg)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}

	ctrl, err := c.handshake(ctx, qConn)
	if err != nil {
		_ = qConn.CloseWithError(0, "handshake failed")
		_ = pc.Close()
		return nil, err
	}

	c.conn = qConn
	c.pc = pc
	c.ctrl = ctrl

	go c.recvDatagrams(qConn)

	return qConn, nil
}

func (c *Client) resetConnLocked() {
	if c.ctrl != nil {
		_ = c.ctrl.Close()
		c.ctrl = nil
	}
	if c.conn != nil {
		_ = c.conn.CloseWithError(0, "")
		c.conn = nil
	}
	if c.pc != nil {
		_ = c.pc.Close()
		c.pc = nil
	}
}

func (c *Client) handshake(ctx context.Context, qConn *quic.Conn) (*quic.Stream, error) {
	ctrl, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}

	// clientHello: SendBPS(8) + RecvBPS(8) + AuthLen(2) + Auth
	buf := pool.GetBytesBuffer()
	buf.PutUint64be(c.cfg.SendBPS)
	buf.PutUint64be(c.cfg.RecvBPS)
	buf.PutUint16be(uint16(len(c.cfg.Auth)))
	buf.PutSlice(c.cfg.Auth)
	_, err = ctrl.Write(buf.Bytes())
	pool.PutBytesBuffer(buf)
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}

	// serverHello: OK(1) + SendBPS(8) + RecvBPS(8) + MsgLen(2) + Msg
	var hdr [1 + 8 + 8 + 2]byte
	if _, err := io.ReadFull(ctrl, hdr[:]); err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	ok := hdr[0] != 0
	msgLen := int(binary.BigEndian.Uint16(hdr[17:19]))
	var msg string
	if msgLen > 0 {
		msgBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(ctrl, msgBuf); err != nil {
			_ = ctrl.Close()
			return nil, err
		}
		msg = string(msgBuf)
	}
	if !ok {
		_ = ctrl.Close()
		return nil, fmt.Errorf("hysteria v1 auth rejected: %s", msg)
	}
	return ctrl, nil
}

func (c *Client) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	qConn, err := c.getConn(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}

	// clientRequest: UDP(1=0) + HostLen(2) + Host + Port(2)
	buf := pool.GetBytesBuffer()
	buf.PutUint8(0)
	buf.PutUint16be(uint16(len(host)))
	buf.PutString(host)
	buf.PutUint16be(port)
	_, err = stream.Write(buf.Bytes())
	pool.PutBytesBuffer(buf)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}

	sc := &tcpStreamConn{
		Stream:   stream,
		lAddr:    qConn.LocalAddr(),
		rAddr:    qConn.RemoteAddr(),
		fastOpen: c.cfg.FastOpen,
	}
	if !c.cfg.FastOpen {
		if err := sc.readResponse(); err != nil {
			_ = stream.Close()
			return nil, err
		}
	}
	return sc, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	qConn, err := c.getConn(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := qConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}

	// clientRequest: UDP(1=1) + HostLen(2=0) + Port(2=0)
	var req [5]byte
	req[0] = 1
	if _, err := stream.Write(req[:]); err != nil {
		_ = stream.Close()
		return nil, err
	}

	// serverResponse: OK(1) + UDPSessionID(4) + MsgLen(2) + Msg
	ok, sessionID, msg, err := readServerResponse(stream)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if !ok {
		_ = stream.Close()
		return nil, fmt.Errorf("hysteria v1 udp rejected: %s", msg)
	}

	sess := &udpSession{
		client:    c,
		qConn:     qConn,
		stream:    stream,
		sessionID: sessionID,
		ch:        make(chan udpPacket, 64),
		done:      make(chan struct{}),
	}

	c.udpMu.Lock()
	c.sessions[sessionID] = sess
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
		// udpMessage: SessionID(4) + HostLen(2) + Host + Port(2) + MsgID(2) + FragID(1) + FragCount(1) + DataLen(2) + Data
		if len(data) < 14 {
			continue
		}
		sessionID := binary.BigEndian.Uint32(data[0:4])
		hostLen := int(binary.BigEndian.Uint16(data[4:6]))
		if len(data) < 6+hostLen+8 {
			continue
		}
		host := string(data[6 : 6+hostLen])
		off := 6 + hostLen
		port := int(binary.BigEndian.Uint16(data[off : off+2]))
		// msgID := data[off+2:off+4], fragID := data[off+4], fragCount := data[off+5]
		dataLen := int(binary.BigEndian.Uint16(data[off+6 : off+8]))
		payloadStart := off + 8
		if payloadStart+dataLen > len(data) {
			dataLen = len(data) - payloadStart
		}
		payload := make([]byte, dataLen)
		copy(payload, data[payloadStart:payloadStart+dataLen])

		c.udpMu.RLock()
		sess := c.sessions[sessionID]
		c.udpMu.RUnlock()
		if sess == nil {
			continue
		}
		select {
		case sess.ch <- udpPacket{data: payload, addr: &net.UDPAddr{IP: net.ParseIP(host), Port: port}}:
		default:
		}
	}
}

func readServerResponse(r io.Reader) (ok bool, sessionID uint32, msg string, err error) {
	var hdr [1 + 4 + 2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return false, 0, "", err
	}
	ok = hdr[0] != 0
	sessionID = binary.BigEndian.Uint32(hdr[1:5])
	msgLen := int(binary.BigEndian.Uint16(hdr[5:7]))
	if msgLen > 0 {
		mb := make([]byte, msgLen)
		if _, err = io.ReadFull(r, mb); err != nil {
			return false, 0, "", err
		}
		msg = string(mb)
	}
	return ok, sessionID, msg, nil
}

type tcpStreamConn struct {
	*quic.Stream
	lAddr    net.Addr
	rAddr    net.Addr
	fastOpen bool
	respDone bool
	rMux     sync.Mutex
}

func (t *tcpStreamConn) readResponse() error {
	if t.respDone {
		return nil
	}
	ok, _, msg, err := readServerResponse(t.Stream)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("hysteria v1 tcp rejected: %s", msg)
	}
	t.respDone = true
	return nil
}

func (t *tcpStreamConn) Read(p []byte) (int, error) {
	t.rMux.Lock()
	if !t.respDone {
		if err := t.readResponse(); err != nil {
			t.rMux.Unlock()
			return 0, err
		}
	}
	t.rMux.Unlock()
	return t.Stream.Read(p)
}

func (t *tcpStreamConn) LocalAddr() net.Addr  { return t.lAddr }
func (t *tcpStreamConn) RemoteAddr() net.Addr { return t.rAddr }

type udpPacket struct {
	data []byte
	addr *net.UDPAddr
}

type udpSession struct {
	client    *Client
	qConn     *quic.Conn
	stream    *quic.Stream
	sessionID uint32
	ch        chan udpPacket
	done      chan struct{}
	once      sync.Once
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
		return 0, errors.New("hysteria v1: destination must be *net.UDPAddr")
	}
	host := udpAddr.IP.String()
	buf := pool.GetBytesBuffer()
	defer pool.PutBytesBuffer(buf)

	buf.PutUint32be(u.sessionID)
	buf.PutUint16be(uint16(len(host)))
	buf.PutString(host)
	buf.PutUint16be(uint16(udpAddr.Port))
	buf.PutUint16be(uint16(u.client.msgID.Add(1)))
	buf.PutUint8(0) // fragID
	buf.PutUint8(1) // fragCount
	buf.PutUint16be(uint16(len(p)))
	buf.PutSlice(p)

	if err := u.qConn.SendDatagram(buf.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *udpSession) closeNoRemove() {
	u.once.Do(func() {
		close(u.done)
		if u.stream != nil {
			_ = u.stream.Close()
		}
	})
}

func (u *udpSession) Close() error {
	u.client.udpMu.Lock()
	delete(u.client.sessions, u.sessionID)
	u.client.udpMu.Unlock()
	u.closeNoRemove()
	return nil
}

func (u *udpSession) LocalAddr() net.Addr                { return u.qConn.LocalAddr() }
func (u *udpSession) SetDeadline(t time.Time) error      { return nil }
func (u *udpSession) SetReadDeadline(t time.Time) error  { return nil }
func (u *udpSession) SetWriteDeadline(t time.Time) error { return nil }

// XPlusPacketConn implements Hysteria v1 XPlus SHA-256 XOR obfuscator over net.PacketConn.
type XPlusPacketConn struct {
	net.PacketConn
	key     []byte
	saltLen int
}

func NewXPlusPacketConn(pc net.PacketConn, key []byte) *XPlusPacketConn {
	return &XPlusPacketConn{
		PacketConn: pc,
		key:        key,
		saltLen:    16,
	}
}

func (x *XPlusPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := pool.Get(len(p) + x.saltLen)
	defer pool.Put(buf)
	n, addr, err := x.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, addr, err
	}
	if n <= x.saltLen {
		return 0, addr, errors.New("hysteria xplus: packet too short")
	}
	h := sha256.New()
	h.Write(x.key)
	h.Write(buf[:x.saltLen])
	mask := h.Sum(nil)
	payload := buf[x.saltLen:n]
	copyLen := min(len(payload), len(p))
	for i := range copyLen {
		p[i] = payload[i] ^ mask[i%len(mask)]
	}
	return copyLen, addr, nil
}

func (x *XPlusPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buf := pool.Get(len(p) + x.saltLen)
	defer pool.Put(buf)
	salt := buf[:x.saltLen]
	_, _ = rand.Read(salt)
	h := sha256.New()
	h.Write(x.key)
	h.Write(salt)
	mask := h.Sum(nil)
	for i := range p {
		buf[x.saltLen+i] = p[i] ^ mask[i%len(mask)]
	}
	if _, err := x.PacketConn.WriteTo(buf[:x.saltLen+len(p)], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}
