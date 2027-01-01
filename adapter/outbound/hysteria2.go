package outbound

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Dreamacro/clash/common/pool"
	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	ctls "github.com/Dreamacro/clash/component/tls"
	C "github.com/Dreamacro/clash/constant"

	hy2client "github.com/apernet/hysteria/core/v2/client"
	"golang.org/x/crypto/blake2b"
)

const (
	hy2DefaultInitialStreamWindow = 512 * 1024
	hy2DefaultMaxStreamWindow     = 2 * 1024 * 1024
	hy2DefaultInitialConnWindow   = 1024 * 1024
	hy2DefaultMaxConnWindow       = 4 * 1024 * 1024
	hy2DefaultMaxIdleTimeout      = 30 * time.Second
)

type Hysteria2 struct {
	*Base
	option          *Hysteria2Option
	ports           []uint16
	client          hy2client.Client
	transportDialer TransportDialer
	mu              sync.Mutex
	closed          bool
}

// SetTransportDialer implements TransportDialerSetter for dialer-proxy chaining.
func (h *Hysteria2) SetTransportDialer(d TransportDialer) {
	h.mu.Lock()
	h.transportDialer = d
	h.mu.Unlock()
}

func (h *Hysteria2) getTransportDialer() TransportDialer {
	h.mu.Lock()
	d := h.transportDialer
	h.mu.Unlock()
	return d
}

type Hysteria2Option struct {
	BasicOption
	Name           string   `proxy:"name"`
	Server         string   `proxy:"server"`
	Port           int      `proxy:"port,omitempty"`
	Ports          string   `proxy:"ports,omitempty"`
	HopInterval    int      `proxy:"hop-interval,omitempty"`
	Up             string   `proxy:"up,omitempty"`
	Down           string   `proxy:"down,omitempty"`
	Password       string   `proxy:"password,omitempty"`
	Obfs           string   `proxy:"obfs,omitempty"`
	ObfsPassword   string   `proxy:"obfs-password,omitempty"`
	SNI            string   `proxy:"sni,omitempty"`
	SkipCertVerify bool     `proxy:"skip-cert-verify,omitempty"`
	Fingerprint    string   `proxy:"fingerprint,omitempty"`
	ALPN           []string `proxy:"alpn,omitempty"`
	UDP            bool     `proxy:"udp,omitempty"`
	CWND           int      `proxy:"cwnd,omitempty"`
	InitialStream  uint64   `proxy:"initial-stream-receive-window,omitempty"`
	MaxStream      uint64   `proxy:"max-stream-receive-window,omitempty"`
	InitialConn    uint64   `proxy:"initial-connection-receive-window,omitempty"`
	MaxConn        uint64   `proxy:"max-connection-receive-window,omitempty"`
}

func NewHysteria2(option Hysteria2Option) (*Hysteria2, error) {
	ports, err := parsePortSpec(option.Port, option.Ports)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 %s: %w", option.Name, err)
	}
	if option.Obfs != "" && !strings.EqualFold(option.Obfs, "salamander") {
		return nil, fmt.Errorf("hysteria2 %s: unsupported obfs %q", option.Name, option.Obfs)
	}
	if strings.EqualFold(option.Obfs, "salamander") && option.ObfsPassword == "" {
		return nil, fmt.Errorf("hysteria2 %s: salamander obfs requires obfs-password", option.Name)
	}
	if option.Fingerprint != "" {
		if _, err := ctls.VerifyPeerCertificateByFingerprint(option.Fingerprint); err != nil {
			return nil, fmt.Errorf("hysteria2 %s: %w", option.Name, err)
		}
	}

	// Default UDP enabled if not explicitly set false? In Clash YAML, udp defaults to false unless set;
	// keep exact option.UDP so behavior matches other Clash adapters.
	addr := net.JoinHostPort(option.Server, strconv.Itoa(int(ports[0])))

	h := &Hysteria2{
		Base: &Base{
			name:  option.Name,
			addr:  addr,
			tp:    C.Hysteria2,
			udp:   option.UDP,
			iface: option.Interface,
			rmark: option.RoutingMark,
		},
		option: &option,
		ports:  ports,
	}

	// Official apernet/hysteria reconnectable client with lazy=true:
	// allocates zero sockets/sessions/goroutines until the first DialContext/ListenPacketContext call.
	cli, err := hy2client.NewReconnectableClient(h.buildClientConfig, nil, true)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 %s: %w", option.Name, err)
	}
	h.client = cli
	return h, nil
}

func (h *Hysteria2) buildClientConfig() (*hy2client.Config, error) {
	td := h.getTransportDialer()
	port := h.ports[0]
	if len(h.ports) > 1 {
		port = h.ports[mrand.IntN(len(h.ports))]
	}

	var serverAddr net.Addr
	if ip := net.ParseIP(h.option.Server); ip != nil {
		serverAddr = &net.UDPAddr{IP: ip, Port: int(port)}
	} else if td != nil {
		// Delegate hostname resolution to the upstream dialer-proxy to avoid local DNS stalls or leaks.
		serverAddr = &domainUDPAddr{host: h.option.Server, port: int(port)}
	} else if ip, err := resolver.ResolveIP(h.option.Server); err == nil {
		serverAddr = &net.UDPAddr{IP: ip, Port: int(port)}
	} else {
		return nil, fmt.Errorf("hysteria2 resolve %s: %w", h.option.Server, err)
	}

	sni := h.option.SNI
	if sni == "" {
		sni = h.option.Server
	}

	tlsCfg := hy2client.TLSConfig{
		ServerName:         sni,
		InsecureSkipVerify: h.option.SkipCertVerify,
	}
	if h.option.Fingerprint != "" {
		verifyFn, err := ctls.VerifyPeerCertificateByFingerprint(h.option.Fingerprint)
		if err != nil {
			return nil, err
		}
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = verifyFn
	}

	upBPS := parseBandwidthBPS(h.option.Up)
	downBPS := parseBandwidthBPS(h.option.Down)

	initStream := h.option.InitialStream
	if initStream == 0 {
		initStream = hy2DefaultInitialStreamWindow
	}
	maxStream := h.option.MaxStream
	if maxStream == 0 {
		maxStream = hy2DefaultMaxStreamWindow
	}
	initConn := h.option.InitialConn
	if initConn == 0 {
		initConn = hy2DefaultInitialConnWindow
	}
	maxConn := h.option.MaxConn
	if maxConn == 0 {
		maxConn = hy2DefaultMaxConnWindow
	}

	return &hy2client.Config{
		ConnFactory: &hy2ConnFactory{
			base:            h.Base,
			transportDialer: td,
			obfs:            h.option.Obfs,
			obfsPassword:    h.option.ObfsPassword,
		},
		ServerAddr: serverAddr,
		Auth:       h.option.Password,
		TLSConfig:  tlsCfg,
		QUICConfig: hy2client.QUICConfig{
			InitialStreamReceiveWindow:     initStream,
			MaxStreamReceiveWindow:         maxStream,
			InitialConnectionReceiveWindow: initConn,
			MaxConnectionReceiveWindow:     maxConn,
			MaxIdleTimeout:                 hy2DefaultMaxIdleTimeout,
			KeepAlivePeriod:                10 * time.Second,
			DisablePathMTUDiscovery:        td != nil,
			DisableGSO:                     td != nil,
		},
		BandwidthConfig: hy2client.BandwidthConfig{
			MaxTx: upBPS,
			MaxRx: downBPS,
		},
	}, nil
}

// DialContext implements C.ProxyAdapter
func (h *Hysteria2) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	h.mu.Lock()
	cli := h.client
	h.mu.Unlock()
	if cli == nil {
		return nil, net.ErrClosed
	}

	type dialResult struct {
		conn net.Conn
		err  error
	}
	ch := make(chan dialResult, 1)
	go func() {
		conn, err := cli.TCP(metadata.RemoteAddress())
		ch <- dialResult{conn: conn, err: err}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return NewConn(res.conn, h), nil
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// ListenPacketContext implements C.ProxyAdapter
func (h *Hysteria2) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	h.mu.Lock()
	cli := h.client
	h.mu.Unlock()
	if cli == nil {
		return nil, net.ErrClosed
	}

	type udpResult struct {
		uc  hy2client.HyUDPConn
		err error
	}
	ch := make(chan udpResult, 1)
	go func() {
		uc, err := cli.UDP()
		ch <- udpResult{uc: uc, err: err}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return newPacketConn(&hy2PacketConn{HyUDPConn: res.uc}, h), nil
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.uc != nil {
				_ = res.uc.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// Close implements io.Closer for clean config reload without blocking on in-flight QUIC handshakes.
func (h *Hysteria2) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	cli := h.client
	h.client = nil
	h.mu.Unlock()
	if cli != nil {
		go func() {
			_ = cli.Close()
		}()
	}
	return nil
}

type hy2ConnFactory struct {
	base            *Base
	transportDialer TransportDialer
	obfs            string
	obfsPassword    string
}

func (f *hy2ConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	var (
		pc  net.PacketConn
		err error
	)
	if f.transportDialer != nil {
		dialCtx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
		defer cancel()
		raddr := ""
		if addr != nil {
			raddr = addr.String()
		}
		pc, err = f.transportDialer.ListenPacket(dialCtx, "udp", raddr)
	} else {
		pc, err = dialer.ListenPacket(context.Background(), "udp", "", f.base.DialOptions()...)
	}
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(f.obfs, "salamander") {
		return newSalamanderPacketConn(pc, []byte(f.obfsPassword)), nil
	}
	return pc, nil
}

// salamanderPacketConn implements Hysteria2 Salamander BLAKE2b obfuscation over net.PacketConn.
type salamanderPacketConn struct {
	net.PacketConn
	psk []byte
}

func newSalamanderPacketConn(pc net.PacketConn, psk []byte) *salamanderPacketConn {
	return &salamanderPacketConn{PacketConn: pc, psk: psk}
}

func (s *salamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := pool.Get(len(p) + 8)
	defer pool.Put(buf)
	n, addr, err := s.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, addr, err
	}
	if n <= 8 {
		return 0, addr, errors.New("salamander: packet too short")
	}
	salt := buf[:8]
	payload := buf[8:n]
	h, _ := blake2b.New256(nil)
	h.Write(s.psk)
	h.Write(salt)
	key := h.Sum(nil)
	copyLen := min(len(payload), len(p))
	for i := range copyLen {
		p[i] = payload[i] ^ key[i%len(key)]
	}
	return copyLen, addr, nil
}

func (s *salamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buf := pool.Get(len(p) + 8)
	defer pool.Put(buf)
	salt := buf[:8]
	_, _ = crand.Read(salt)
	h, _ := blake2b.New256(nil)
	h.Write(s.psk)
	h.Write(salt)
	key := h.Sum(nil)
	for i := range p {
		buf[8+i] = p[i] ^ key[i%len(key)]
	}
	if _, err := s.PacketConn.WriteTo(buf[:8+len(p)], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

type hy2PacketConn struct {
	hy2client.HyUDPConn
}

func (pc *hy2PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	data, addrStr, err := pc.HyUDPConn.Receive()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, data)
	udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
	if err != nil {
		return n, &net.UDPAddr{}, nil
	}
	return n, udpAddr, nil
}

func (pc *hy2PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := pc.HyUDPConn.Send(p, addr.String()); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (pc *hy2PacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (pc *hy2PacketConn) SetDeadline(t time.Time) error      { return nil }
func (pc *hy2PacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (pc *hy2PacketConn) SetWriteDeadline(t time.Time) error { return nil }

// parsePortSpec parses either single port or Clash Meta "ports" range string like "443,1000-1010".
func parsePortSpec(singlePort int, portsStr string) ([]uint16, error) {
	var ports []uint16
	if portsStr != "" {
		for _, part := range strings.Split(portsStr, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if idx := strings.IndexAny(part, "-/"); idx != -1 {
				start, err1 := strconv.Atoi(strings.TrimSpace(part[:idx]))
				end, err2 := strconv.Atoi(strings.TrimSpace(part[idx+1:]))
				if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
					return nil, fmt.Errorf("invalid port range %q", part)
				}
				// Cap expanded slice to avoid excessive memory for giant ranges like 1-65535.
				for p := start; p <= end && len(ports) < 1024; p++ {
					ports = append(ports, uint16(p))
				}
			} else {
				p, err := strconv.Atoi(part)
				if err != nil || p < 1 || p > 65535 {
					return nil, fmt.Errorf("invalid port %q", part)
				}
				ports = append(ports, uint16(p))
			}
		}
	}
	if len(ports) == 0 {
		if singlePort < 1 || singlePort > 65535 {
			return nil, fmt.Errorf("invalid port %d", singlePort)
		}
		ports = append(ports, uint16(singlePort))
	}
	return ports, nil
}

// parseBandwidthBPS converts Meta bandwidth strings like "100 Mbps", "50", "1 Gbps" into bytes/sec.
func parseBandwidthBPS(s string) uint64 {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0
	}
	mult := uint64(1000 * 1000 / 8) // default Mbps -> B/s
	switch {
	case strings.HasSuffix(s, "gbps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "gbps"))
		mult = 1000 * 1000 * 1000 / 8
	case strings.HasSuffix(s, "mbps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "mbps"))
		mult = 1000 * 1000 / 8
	case strings.HasSuffix(s, "kbps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "kbps"))
		mult = 1000 / 8
	case strings.HasSuffix(s, "bps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "bps"))
		mult = 1
	}
	val, err := strconv.ParseFloat(s, 64)
	if err != nil || val <= 0 {
		return 0
	}
	return uint64(val * float64(mult))
}
