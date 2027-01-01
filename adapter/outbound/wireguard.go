package outbound

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	C "github.com/Dreamacro/clash/constant"

	wgconn "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type WireGuard struct {
	*Base
	option     *WireGuardOption
	localAddrs []netip.Addr
	dnsAddrs   []netip.Addr
	privKeyHex string
	peers      []wgPeerParsed

	mu     sync.Mutex
	dev    *device.Device
	tnet   *netstack.Net
	closed bool
}

type WireGuardPeerOption struct {
	Server       string   `proxy:"server"`
	Port         int      `proxy:"port"`
	PublicKey    string   `proxy:"public-key,omitempty"`
	PreSharedKey string   `proxy:"pre-shared-key,omitempty"`
	Reserved     []uint8  `proxy:"reserved,omitempty"`
	AllowedIPs   []string `proxy:"allowed-ips,omitempty"`
}

type WireGuardOption struct {
	BasicOption
	Name             string                `proxy:"name"`
	Server           string                `proxy:"server,omitempty"`
	Port             int                   `proxy:"port,omitempty"`
	IP               string                `proxy:"ip,omitempty"`
	IPv6             string                `proxy:"ipv6,omitempty"`
	PrivateKey       string                `proxy:"private-key"`
	PublicKey        string                `proxy:"public-key,omitempty"`
	PreSharedKey     string                `proxy:"pre-shared-key,omitempty"`
	Reserved         []uint8               `proxy:"reserved,omitempty"`
	Peers            []WireGuardPeerOption `proxy:"peers,omitempty"`
	MTU              int                   `proxy:"mtu,omitempty"`
	UDP              bool                  `proxy:"udp,omitempty"`
	RemoteDNSResolve bool                  `proxy:"remote-dns-resolve,omitempty"`
	DNS              []string              `proxy:"dns,omitempty"`
}

type wgPeerParsed struct {
	server       string
	port         int
	pubKeyHex    string
	pskHex       string
	allowedIPs   []string
	keepaliveSec int
}

func decodeWGKeyHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("invalid wireguard key length %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func parseLocalAddr(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '/'); idx != -1 {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, err
		}
		return p.Addr(), nil
	}
	return netip.ParseAddr(s)
}

func NewWireGuard(option WireGuardOption) (*WireGuard, error) {
	privHex, err := decodeWGKeyHex(option.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("wireguard %s: invalid private-key: %w", option.Name, err)
	}

	var localAddrs []netip.Addr
	if option.IP != "" {
		a, err := parseLocalAddr(option.IP)
		if err != nil {
			return nil, fmt.Errorf("wireguard %s: invalid ip %q: %w", option.Name, option.IP, err)
		}
		localAddrs = append(localAddrs, a)
	}
	if option.IPv6 != "" {
		a, err := parseLocalAddr(option.IPv6)
		if err != nil {
			return nil, fmt.Errorf("wireguard %s: invalid ipv6 %q: %w", option.Name, option.IPv6, err)
		}
		localAddrs = append(localAddrs, a)
	}
	if len(localAddrs) == 0 {
		return nil, fmt.Errorf("wireguard %s: at least one of ip or ipv6 is required", option.Name)
	}

	var dnsAddrs []netip.Addr
	for _, d := range option.DNS {
		if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
			dnsAddrs = append(dnsAddrs, a)
		}
	}
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}

	rawPeers := option.Peers
	if len(rawPeers) == 0 {
		if option.Server == "" || option.Port < 1 || option.Port > 65535 {
			return nil, fmt.Errorf("wireguard %s: server and valid port are required", option.Name)
		}
		rawPeers = []WireGuardPeerOption{{
			Server:       option.Server,
			Port:         option.Port,
			PublicKey:    option.PublicKey,
			PreSharedKey: option.PreSharedKey,
			Reserved:     option.Reserved,
			AllowedIPs:   []string{"0.0.0.0/0", "::/0"},
		}}
	}

	peers := make([]wgPeerParsed, 0, len(rawPeers))
	for _, p := range rawPeers {
		pubHex, err := decodeWGKeyHex(p.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("wireguard %s: invalid peer public-key: %w", option.Name, err)
		}
		var pskHex string
		if p.PreSharedKey != "" {
			pskHex, err = decodeWGKeyHex(p.PreSharedKey)
			if err != nil {
				return nil, fmt.Errorf("wireguard %s: invalid peer pre-shared-key: %w", option.Name, err)
			}
		}
		allowed := p.AllowedIPs
		if len(allowed) == 0 {
			allowed = []string{"0.0.0.0/0", "::/0"}
		}
		peers = append(peers, wgPeerParsed{
			server:       p.Server,
			port:         p.Port,
			pubKeyHex:    pubHex,
			pskHex:       pskHex,
			allowedIPs:   allowed,
			keepaliveSec: 25,
		})
	}

	if option.MTU <= 0 {
		option.MTU = 1420
	}

	addr := net.JoinHostPort(peers[0].server, strconv.Itoa(peers[0].port))
	// Strictly lazy: do NOT instantiate gVisor netstack or WireGuard device here.
	// Unused WireGuard proxies occupy ~0 bytes of runtime memory and 0 goroutines.
	return &WireGuard{
		Base: &Base{
			name:  option.Name,
			addr:  addr,
			tp:    C.WireGuard,
			udp:   option.UDP,
			iface: option.Interface,
			rmark: option.RoutingMark,
		},
		option:     &option,
		localAddrs: localAddrs,
		dnsAddrs:   dnsAddrs,
		privKeyHex: privHex,
		peers:      peers,
	}, nil
}

func (w *WireGuard) ensureDevice() (*netstack.Net, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil, net.ErrClosed
	}
	if w.tnet != nil {
		return w.tnet, nil
	}

	tunDev, tnet, err := netstack.CreateNetTUN(w.localAddrs, w.dnsAddrs, w.option.MTU)
	if err != nil {
		return nil, fmt.Errorf("wireguard create netstack tun: %w", err)
	}

	dev := device.NewDevice(tunDev, wgconn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))

	var ipc strings.Builder
	fmt.Fprintf(&ipc, "private_key=%s\n", w.privKeyHex)
	for _, p := range w.peers {
		ip, err := resolver.ResolveIP(p.server)
		if err != nil {
			dev.Close()
			return nil, fmt.Errorf("wireguard resolve peer %s: %w", p.server, err)
		}
		fmt.Fprintf(&ipc, "public_key=%s\n", p.pubKeyHex)
		if p.pskHex != "" {
			fmt.Fprintf(&ipc, "preshared_key=%s\n", p.pskHex)
		}
		fmt.Fprintf(&ipc, "endpoint=%s\n", net.JoinHostPort(ip.String(), strconv.Itoa(p.port)))
		for _, cidr := range p.allowedIPs {
			fmt.Fprintf(&ipc, "allowed_ip=%s\n", cidr)
		}
		if p.keepaliveSec > 0 {
			fmt.Fprintf(&ipc, "persistent_keepalive_interval=%d\n", p.keepaliveSec)
		}
	}

	if err := dev.IpcSet(ipc.String()); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard ipc set: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard device up: %w", err)
	}

	w.dev = dev
	w.tnet = tnet
	return tnet, nil
}

func (w *WireGuard) resolveDestination(ctx context.Context, tnet *netstack.Net, metadata *C.Metadata) (string, error) {
	if metadata.Resolved() {
		return net.JoinHostPort(metadata.DstIP.String(), metadata.DstPort.String()), nil
	}
	if metadata.Host == "" {
		return "", errors.New("wireguard: empty destination")
	}
	if w.option.RemoteDNSResolve {
		addrs, err := tnet.LookupContextHost(ctx, metadata.Host)
		if err != nil || len(addrs) == 0 {
			return "", fmt.Errorf("wireguard remote dns resolve %s: %w", metadata.Host, err)
		}
		return net.JoinHostPort(addrs[0], metadata.DstPort.String()), nil
	}
	ip, err := resolver.ResolveIP(metadata.Host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), metadata.DstPort.String()), nil
}

// DialContext implements C.ProxyAdapter
func (w *WireGuard) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	tnet, err := w.ensureDevice()
	if err != nil {
		return nil, err
	}
	target, err := w.resolveDestination(ctx, tnet, metadata)
	if err != nil {
		return nil, err
	}
	c, err := tnet.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	return NewConn(c, w), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (w *WireGuard) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	tnet, err := w.ensureDevice()
	if err != nil {
		return nil, err
	}
	pc, err := tnet.ListenUDP(nil)
	if err != nil {
		return nil, err
	}
	return newPacketConn(pc, w), nil
}

// StreamConn implements C.ProxyAdapter
func (w *WireGuard) StreamConn(c net.Conn, metadata *C.Metadata) (net.Conn, error) {
	return c, errors.New("wireguard does not support dialer-proxy chaining")
}

// Close implements io.Closer
func (w *WireGuard) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.dev != nil {
		w.dev.Close()
		w.dev = nil
		w.tnet = nil
	}
	return nil
}
