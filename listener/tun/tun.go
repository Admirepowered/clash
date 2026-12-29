package tun

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Dreamacro/clash/adapter/inbound"
	"github.com/Dreamacro/clash/common/pool"
	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/log"
	"github.com/Dreamacro/clash/transport/socks5"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const defaultNICID = tcpip.NICID(1)

// Config configures the minimal TUN listener (wintun or tap-windows6).
type Config struct {
	Enable              bool     `yaml:"enable" json:"enable"`
	Driver              string   `yaml:"driver" json:"driver"`
	Device              string   `yaml:"device" json:"device"`
	MTU                 int      `yaml:"mtu" json:"mtu"`
	Inet4Address        string   `yaml:"inet4-address" json:"inet4-address"`
	AutoRoute           bool     `yaml:"auto-route" json:"auto-route"`
	AutoDetectInterface bool     `yaml:"auto-detect-interface" json:"auto-detect-interface"`
	DNSHijack           []string `yaml:"dns-hijack" json:"dns-hijack"`
	DNSListen           string   `yaml:"-" json:"-"`
}

func (c *Config) fillDefaults() {
	if c.Driver == "" {
		c.Driver = "wintun"
	}
	if c.Device == "" {
		c.Device = "Clash"
	}
	if c.MTU <= 0 {
		c.MTU = 9000
	}
	if c.Inet4Address == "" {
		c.Inet4Address = "198.18.0.1/30"
	}
}

type tunDevice interface {
	ReadPacket() ([]byte, func(), error)
	WritePacket(pkt []byte) error
	Close() error
}

type instance struct {
	cfg    Config
	dev    tunDevice
	stk    *stack.Stack
	ep     *channel.Endpoint
	cancel context.CancelFunc
	once   sync.Once
}

var (
	mu      sync.Mutex
	current *instance
	lastCfg Config
)

// GetConfig returns the last applied TUN config.
func GetConfig() Config {
	mu.Lock()
	defer mu.Unlock()
	return lastCfg
}

// ReCreate starts, updates, or stops the TUN listener based on cfg.
func ReCreate(cfg Config, tcpIn chan<- C.ConnContext, udpIn chan<- *inbound.PacketAdapter) error {
	cfg.fillDefaults()

	mu.Lock()
	defer mu.Unlock()

	lastCfg = cfg

	if current != nil {
		current.close()
		current = nil
	}
	if !cfg.Enable {
		return nil
	}

	inst, err := startInstance(cfg, tcpIn, udpIn)
	if err != nil {
		lastCfg.Enable = false
		return err
	}
	current = inst
	log.Infoln("TUN (%s) listening on %s (%s, mtu=%d)", cfg.Driver, cfg.Device, cfg.Inet4Address, cfg.MTU)
	return nil
}

// Close tears down the active TUN device and cleans up routes.
func Close() {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		current.close()
		current = nil
	}
	lastCfg.Enable = false
}

func startInstance(cfg Config, tcpIn chan<- C.ConnContext, udpIn chan<- *inbound.PacketAdapter) (*instance, error) {
	dev, err := openTunDevice(cfg)
	if err != nil {
		return nil, err
	}

	ep := channel.New(256, uint32(cfg.MTU), "")
	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	if tcpipErr := stk.CreateNIC(defaultNICID, ep); tcpipErr != nil {
		_ = dev.Close()
		stk.Close()
		return nil, fmt.Errorf("tun create nic: %s", tcpipErr)
	}
	// Accept all destination IPs (promiscuous + spoofing) so we intercept routed traffic.
	_ = stk.SetPromiscuousMode(defaultNICID, true)
	_ = stk.SetSpoofing(defaultNICID, true)
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNICID},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNICID},
	})

	// TCP forwarder -> Clash tunnel.TCPIn()
	tcpFwd := tcp.NewForwarder(stk, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		epConn, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)

		conn := gonet.NewTCPConn(&wq, epConn)
		dstIP := net.IP(id.LocalAddress.AsSlice())
		dst := net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", id.LocalPort))
		tcpIn <- inbound.NewSocket(socks5.ParseAddr(dst), conn, C.TUN)
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP forwarder -> DNS hijack or Clash tunnel.UDPIn()
	udpFwd := udp.NewForwarder(stk, func(r *udp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		epConn, tcpipErr := r.CreateEndpoint(&wq)
		if tcpipErr != nil {
			return
		}
		uc := gonet.NewUDPConn(&wq, epConn)
		dstIP := net.IP(id.LocalAddress.AsSlice())
		dstPort := int(id.LocalPort)
		srcIP := net.IP(id.RemoteAddress.AsSlice())
		srcPort := int(id.RemotePort)

		go handleUDPConn(uc, &net.UDPAddr{IP: srcIP, Port: srcPort}, &net.UDPAddr{IP: dstIP, Port: dstPort}, cfg, udpIn)
	})
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	ctx, cancel := context.WithCancel(context.Background())
	inst := &instance{
		cfg:    cfg,
		dev:    dev,
		stk:    stk,
		ep:     ep,
		cancel: cancel,
	}

	go inst.readLoop(ctx)
	go inst.writeLoop(ctx)

	return inst, nil
}

func (i *instance) readLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		pkt, release, err := i.dev.ReadPacket()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if len(pkt) < 1 {
			release()
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch pkt[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			release()
			continue
		}
		raw := make([]byte, len(pkt))
		copy(raw, pkt)
		release()

		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		})
		i.ep.InjectInbound(proto, pb)
		pb.DecRef()
	}
}

func (i *instance) writeLoop(ctx context.Context) {
	for {
		pb := i.ep.ReadContext(ctx)
		if pb == nil {
			return
		}
		v := pb.ToView()
		data := v.AsSlice()
		if len(data) > 0 {
			_ = i.dev.WritePacket(data)
		}
		v.Release()
		pb.DecRef()
	}
}

func (i *instance) close() {
	i.once.Do(func() {
		i.cancel()
		i.ep.Close()
		i.stk.Close()
		_ = i.dev.Close()
		log.Infoln("TUN (%s) closed", i.cfg.Driver)
	})
}

func shouldHijackDNS(dst *net.UDPAddr, cfg Config) bool {
	if cfg.DNSListen == "" || len(cfg.DNSHijack) == 0 {
		return false
	}
	for _, entry := range cfg.DNSHijack {
		entry = strings.TrimSpace(entry)
		entry = strings.TrimPrefix(entry, "udp://")
		host, portStr, err := net.SplitHostPort(entry)
		if err != nil {
			continue
		}
		if portStr != fmt.Sprintf("%d", dst.Port) {
			continue
		}
		if host == "any" || host == "0.0.0.0" || host == "::" || host == dst.IP.String() {
			return true
		}
	}
	return false
}

func handleUDPConn(uc *gonet.UDPConn, srcAddr, dstAddr *net.UDPAddr, cfg Config, udpIn chan<- *inbound.PacketAdapter) {
	defer uc.Close()

	// Fast-path DNS hijack directly to local Clash DNS listener.
	if shouldHijackDNS(dstAddr, cfg) {
		dnsTarget := cfg.DNSListen
		if strings.HasPrefix(dnsTarget, ":") {
			dnsTarget = "127.0.0.1" + dnsTarget
		}
		dnsConn, err := net.DialTimeout("udp", dnsTarget, 3*time.Second)
		if err == nil {
			defer dnsConn.Close()
			buf := pool.Get(pool.UDPBufferSize)
			defer pool.Put(buf)
			_ = uc.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := uc.Read(buf)
			if err != nil || n == 0 {
				return
			}
			_ = dnsConn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := dnsConn.Write(buf[:n]); err != nil {
				return
			}
			rn, err := dnsConn.Read(buf)
			if err != nil || rn == 0 {
				return
			}
			_, _ = uc.Write(buf[:rn])
			return
		}
	}

	target := socks5.ParseAddr(dstAddr.String())
	if target == nil {
		return
	}

	for {
		buf := pool.Get(pool.UDPBufferSize)
		_ = uc.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := uc.Read(buf)
		if err != nil {
			pool.Put(buf)
			if err != io.EOF {
				return
			}
			return
		}
		pkt := &tunUDPPacket{
			uc:      uc,
			srcAddr: srcAddr,
			payload: buf[:n],
			raw:     buf,
		}
		udpIn <- inbound.NewPacket(target, dstAddr, pkt, C.TUN)
	}
}

type tunUDPPacket struct {
	uc      *gonet.UDPConn
	srcAddr *net.UDPAddr
	payload []byte
	raw     []byte
}

func (p *tunUDPPacket) Data() []byte {
	return p.payload
}

func (p *tunUDPPacket) WriteBack(b []byte, _ net.Addr) (int, error) {
	return p.uc.Write(b)
}

func (p *tunUDPPacket) Drop() {
	if p.raw != nil {
		_ = pool.Put(p.raw)
		p.raw = nil
	}
}

func (p *tunUDPPacket) LocalAddr() net.Addr {
	return p.srcAddr
}

func parsePrefixIPv4(cidr string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid tun inet4-address %q: %w", cidr, err)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("tun inet4-address %q must be IPv4", cidr)
	}
	return p, nil
}
