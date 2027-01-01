package outbound

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	C "github.com/Dreamacro/clash/constant"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

type Mieru struct {
	*Base
	option          *MieruOption
	cfg             *mieruclient.ClientConfig
	tcpDialer       *mieruDialer
	packetDialer    *mieruPacketDialer

	mu     sync.Mutex
	client mieruclient.Client
	closed bool
}

// SetTransportDialer implements TransportDialerSetter for dialer-proxy chaining.
func (m *Mieru) SetTransportDialer(d TransportDialer) {
	m.mu.Lock()
	if m.tcpDialer != nil {
		m.tcpDialer.setTransportDialer(d)
	}
	if m.packetDialer != nil {
		m.packetDialer.setTransportDialer(d)
	}
	m.mu.Unlock()
}

type MieruOption struct {
	BasicOption
	Name          string `proxy:"name"`
	Server        string `proxy:"server"`
	Port          int    `proxy:"port,omitempty"`
	PortRange     string `proxy:"port-range,omitempty"`
	Transport     string `proxy:"transport"`
	UDP           bool   `proxy:"udp,omitempty"`
	Username      string `proxy:"username"`
	Password      string `proxy:"password"`
	Multiplexing  string `proxy:"multiplexing,omitempty"`
	HandshakeMode string `proxy:"handshake-mode,omitempty"`
}

func NewMieru(option MieruOption) (*Mieru, error) {
	if option.Server == "" {
		return nil, fmt.Errorf("mieru %s: server is required", option.Name)
	}
	if option.Port == 0 && option.PortRange == "" {
		return nil, fmt.Errorf("mieru %s: port or port-range is required", option.Name)
	}
	if option.Port != 0 && option.PortRange != "" {
		return nil, fmt.Errorf("mieru %s: port and port-range cannot be set at the same time", option.Name)
	}
	if option.Username == "" || option.Password == "" {
		return nil, fmt.Errorf("mieru %s: username and password are required", option.Name)
	}

	var proto appctlpb.TransportProtocol
	switch strings.ToUpper(option.Transport) {
	case "", "TCP":
		proto = appctlpb.TransportProtocol_TCP
	case "UDP":
		proto = appctlpb.TransportProtocol_UDP
	default:
		return nil, fmt.Errorf("mieru %s: unsupported transport %q", option.Name, option.Transport)
	}

	var muxLevel appctlpb.MultiplexingLevel
	switch strings.ToUpper(option.Multiplexing) {
	case "", "MULTIPLEXING_DEFAULT":
		muxLevel = appctlpb.MultiplexingLevel_MULTIPLEXING_LOW
	case "MULTIPLEXING_OFF":
		muxLevel = appctlpb.MultiplexingLevel_MULTIPLEXING_OFF
	case "MULTIPLEXING_LOW":
		muxLevel = appctlpb.MultiplexingLevel_MULTIPLEXING_LOW
	case "MULTIPLEXING_MIDDLE":
		muxLevel = appctlpb.MultiplexingLevel_MULTIPLEXING_MIDDLE
	case "MULTIPLEXING_HIGH":
		muxLevel = appctlpb.MultiplexingLevel_MULTIPLEXING_HIGH
	default:
		return nil, fmt.Errorf("mieru %s: unsupported multiplexing %q", option.Name, option.Multiplexing)
	}

	var handshakeMode appctlpb.HandshakeMode
	switch strings.ToUpper(option.HandshakeMode) {
	case "", "HANDSHAKE_DEFAULT", "HANDSHAKE_STANDARD":
		handshakeMode = appctlpb.HandshakeMode_HANDSHAKE_STANDARD
	case "HANDSHAKE_NO_WAIT":
		handshakeMode = appctlpb.HandshakeMode_HANDSHAKE_NO_WAIT
	default:
		return nil, fmt.Errorf("mieru %s: unsupported handshake-mode %q", option.Name, option.HandshakeMode)
	}

	binding := &appctlpb.PortBinding{
		Protocol: &proto,
	}
	displayPort := strconv.Itoa(option.Port)
	if option.PortRange != "" {
		pr := option.PortRange
		binding.PortRange = &pr
		displayPort = pr
	} else {
		p32 := int32(option.Port)
		binding.Port = &p32
	}

	endpoint := &appctlpb.ServerEndpoint{
		PortBindings: []*appctlpb.PortBinding{binding},
	}
	if ip := net.ParseIP(option.Server); ip != nil {
		s := ip.String()
		endpoint.IpAddress = &s
	} else {
		s := option.Server
		endpoint.DomainName = &s
	}

	profileName := option.Name
	username := option.Username
	password := option.Password
	profile := &appctlpb.ClientProfile{
		ProfileName: &profileName,
		User: &appctlpb.User{
			Name:     &username,
			Password: &password,
		},
		Servers: []*appctlpb.ServerEndpoint{endpoint},
		Multiplexing: &appctlpb.MultiplexingConfig{
			Level: &muxLevel,
		},
		HandshakeMode: &handshakeMode,
	}

	base := &Base{
		name:  option.Name,
		addr:  net.JoinHostPort(option.Server, displayPort),
		tp:    C.Mieru,
		udp:   option.UDP,
		iface: option.Interface,
		rmark: option.RoutingMark,
	}

	tcpDialer := &mieruDialer{base: base}
	packetDialer := &mieruPacketDialer{base: base}
	clientCfg := &mieruclient.ClientConfig{
		Profile:      profile,
		Dialer:       tcpDialer,
		PacketDialer: packetDialer,
		Resolver:     &mieruResolver{},
	}

	// Validate config eagerly without starting goroutines/sessions (lazy start on first dial).
	testCli := mieruclient.NewClient()
	if err := testCli.Store(clientCfg); err != nil {
		return nil, fmt.Errorf("mieru %s: invalid config: %w", option.Name, err)
	}

	return &Mieru{
		Base:         base,
		option:       &option,
		cfg:          clientCfg,
		tcpDialer:    tcpDialer,
		packetDialer: packetDialer,
		client:       testCli,
	}, nil
}

func (m *Mieru) ensureStarted() (mieruclient.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil, net.ErrClosed
	}
	if m.client != nil && m.client.IsRunning() {
		return m.client, nil
	}
	if m.client == nil {
		c := mieruclient.NewClient()
		if err := c.Store(m.cfg); err != nil {
			return nil, err
		}
		m.client = c
	}
	if err := m.client.Start(); err != nil {
		return nil, err
	}
	return m.client, nil
}

func toMieruAddr(network string, metadata *C.Metadata) mierumodel.NetAddrSpec {
	spec := mierumodel.AddrSpec{
		Port: int(metadata.DstPort),
	}
	if metadata.Host != "" {
		spec.FQDN = metadata.Host
	} else if metadata.DstIP != nil {
		spec.IP = metadata.DstIP
	}
	return mierumodel.NetAddrSpec{
		AddrSpec: spec,
		Net:      network,
	}
}

// DialContext implements C.ProxyAdapter
func (m *Mieru) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	cli, err := m.ensureStarted()
	if err != nil {
		return nil, err
	}
	conn, err := cli.DialContext(ctx, toMieruAddr("tcp", metadata))
	if err != nil {
		return nil, err
	}
	return NewConn(conn, m), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (m *Mieru) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	cli, err := m.ensureStarted()
	if err != nil {
		return nil, err
	}
	conn, err := cli.DialContext(ctx, toMieruAddr("udp", metadata))
	if err != nil {
		return nil, err
	}
	tunnel := mierucommon.NewPacketOverStreamTunnel(conn)
	pc := mierucommon.NewUDPAssociateWrapper(tunnel)
	return newPacketConn(pc, m), nil
}

// Close implements io.Closer
func (m *Mieru) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	if m.client != nil && m.client.IsRunning() {
		return m.client.Stop()
	}
	return nil
}

type mieruDialer struct {
	base            *Base
	mu              sync.RWMutex
	transportDialer TransportDialer
}

func (d *mieruDialer) setTransportDialer(td TransportDialer) {
	d.mu.Lock()
	d.transportDialer = td
	d.mu.Unlock()
}

func (d *mieruDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.RLock()
	td := d.transportDialer
	d.mu.RUnlock()
	if td != nil {
		return td.DialContext(ctx, network, address)
	}
	return dialer.DialContext(ctx, network, address, d.base.DialOptions()...)
}

type mieruPacketDialer struct {
	base            *Base
	mu              sync.RWMutex
	transportDialer TransportDialer
}

func (d *mieruPacketDialer) setTransportDialer(td TransportDialer) {
	d.mu.Lock()
	d.transportDialer = td
	d.mu.Unlock()
}

func (d *mieruPacketDialer) ListenPacket(ctx context.Context, network, laddr, raddr string) (net.PacketConn, error) {
	d.mu.RLock()
	td := d.transportDialer
	d.mu.RUnlock()
	if td != nil {
		return td.ListenPacket(ctx, network, raddr)
	}
	return dialer.ListenPacket(ctx, network, laddr, d.base.DialOptions()...)
}

type mieruResolver struct{}

func (r *mieruResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	var (
		ip  net.IP
		err error
	)
	switch network {
	case "ip4":
		ip, err = resolver.ResolveIPv4(host)
	case "ip6":
		ip, err = resolver.ResolveIPv6(host)
	default:
		ip, err = resolver.ResolveIP(host)
	}
	if err != nil {
		return nil, err
	}
	return []net.IP{ip}, nil
}
