package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/Dreamacro/clash/adapter/outbound"
	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	C "github.com/Dreamacro/clash/constant"
)

const maxDialerProxyDepth = 8

type dialerProxyDepthKey struct{}

// StreamPacketAdapter is optionally implemented by outbounds that tunnel UDP
// over an established stream connection (e.g., Trojan, VLESS).
type StreamPacketAdapter interface {
	StreamPacketConn(c net.Conn, metadata *C.Metadata) (net.PacketConn, error)
}

// DialerProxyAdapter wraps any ProxyAdapter to dial its upstream server through
// another proxy or proxy-group named by `dialer-proxy`.
type DialerProxyAdapter struct {
	inner              C.ProxyAdapter
	dialerProxyName    string
	useTransportDialer bool

	mu        sync.RWMutex
	lookup    func(name string) C.Proxy
	hopChains C.Chain
}

func NewDialerProxy(inner C.ProxyAdapter, dialerProxyName string) *DialerProxyAdapter {
	d := &DialerProxyAdapter{
		inner:           inner,
		dialerProxyName: strings.TrimSpace(dialerProxyName),
	}
	if setter, ok := inner.(outbound.TransportDialerSetter); ok {
		d.useTransportDialer = true
		setter.SetTransportDialer(&dialerProxyTransport{parent: d})
	}
	return d
}

func (d *DialerProxyAdapter) DialerProxyName() string {
	return d.dialerProxyName
}

func (d *DialerProxyAdapter) SetProxyLookup(fn func(name string) C.Proxy) {
	d.mu.Lock()
	d.lookup = fn
	d.mu.Unlock()
}

func (d *DialerProxyAdapter) resolveDialerProxy() (C.Proxy, error) {
	d.mu.RLock()
	fn := d.lookup
	d.mu.RUnlock()
	if fn == nil {
		return nil, fmt.Errorf("dialer-proxy %q resolver not initialized", d.dialerProxyName)
	}
	p := fn(d.dialerProxyName)
	if p == nil {
		return nil, fmt.Errorf("dialer-proxy %q not found", d.dialerProxyName)
	}
	return p, nil
}

func (d *DialerProxyAdapter) Name() string               { return d.inner.Name() }
func (d *DialerProxyAdapter) Type() C.AdapterType        { return d.inner.Type() }
func (d *DialerProxyAdapter) SupportUDP() bool           { return d.inner.SupportUDP() }
func (d *DialerProxyAdapter) Addr() string               { return d.inner.Addr() }
func (d *DialerProxyAdapter) Unwrap(m *C.Metadata) C.Proxy { return d.inner.Unwrap(m) }
func (d *DialerProxyAdapter) MarshalJSON() ([]byte, error) { return d.inner.MarshalJSON() }

func (d *DialerProxyAdapter) StreamConn(c net.Conn, metadata *C.Metadata) (net.Conn, error) {
	return d.inner.StreamConn(c, metadata)
}

func (d *DialerProxyAdapter) Close() error {
	if closer, ok := d.inner.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

func (d *DialerProxyAdapter) setHopChains(chains C.Chain) {
	cp := make(C.Chain, len(chains))
	copy(cp, chains)
	d.mu.Lock()
	d.hopChains = cp
	d.mu.Unlock()
}

func (d *DialerProxyAdapter) getHopChains() C.Chain {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.hopChains) > 0 {
		cp := make(C.Chain, len(d.hopChains))
		copy(cp, d.hopChains)
		return cp
	}
	return C.Chain{d.dialerProxyName}
}

func (d *DialerProxyAdapter) dialHopAddress(ctx context.Context, rawAddr string, opts ...dialer.Option) (C.Conn, error) {
	depth, _ := ctx.Value(dialerProxyDepthKey{}).(int)
	if depth >= maxDialerProxyDepth {
		return nil, fmt.Errorf("dialer-proxy loop or max depth (%d) exceeded at %q -> %q", maxDialerProxyDepth, d.Name(), d.dialerProxyName)
	}

	dialerProxy, err := d.resolveDialerProxy()
	if err != nil {
		return nil, err
	}

	hopMeta, err := addrToHopMetadata(rawAddr, C.TCP)
	if err != nil {
		return nil, fmt.Errorf("dialer-proxy invalid target %q: %w", rawAddr, err)
	}

	hopCtx := context.WithValue(ctx, dialerProxyDepthKey{}, depth+1)
	conn, err := dialerProxy.DialContext(hopCtx, hopMeta, opts...)
	if err != nil {
		return nil, fmt.Errorf("dialer-proxy %s -> %s: %w", d.dialerProxyName, rawAddr, err)
	}
	d.setHopChains(conn.Chains())
	return conn, nil
}

func (d *DialerProxyAdapter) listenHopPacket(ctx context.Context, rawAddr string) (net.PacketConn, error) {
	depth, _ := ctx.Value(dialerProxyDepthKey{}).(int)
	if depth >= maxDialerProxyDepth {
		return nil, fmt.Errorf("dialer-proxy loop or max depth (%d) exceeded at %q -> %q", maxDialerProxyDepth, d.Name(), d.dialerProxyName)
	}

	dialerProxy, err := d.resolveDialerProxy()
	if err != nil {
		return nil, err
	}
	if !dialerProxy.SupportUDP() {
		return nil, fmt.Errorf("dialer-proxy %q does not support UDP (required by %s)", d.dialerProxyName, d.Name())
	}

	target := rawAddr
	if target == "" {
		target = d.inner.Addr()
	}
	hopMeta, err := addrToHopMetadata(target, C.UDP)
	if err != nil {
		return nil, fmt.Errorf("dialer-proxy invalid UDP target %q: %w", target, err)
	}

	hopCtx := context.WithValue(ctx, dialerProxyDepthKey{}, depth+1)
	pc, err := dialerProxy.ListenPacketContext(hopCtx, hopMeta)
	if err != nil {
		return nil, fmt.Errorf("dialer-proxy %s (udp) -> %s: %w", d.dialerProxyName, target, err)
	}
	d.setHopChains(pc.Chains())
	return &dialerPacketConn{
		PacketConn:        pc,
		overrideForDomain: hopMeta.DstIP == nil && hopMeta.Host != "",
	}, nil
}

func (d *DialerProxyAdapter) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	if d.useTransportDialer {
		depth, _ := ctx.Value(dialerProxyDepthKey{}).(int)
		if depth >= maxDialerProxyDepth {
			return nil, fmt.Errorf("dialer-proxy loop or max depth (%d) exceeded at %q -> %q", maxDialerProxyDepth, d.Name(), d.dialerProxyName)
		}
		if _, err := d.resolveDialerProxy(); err != nil {
			return nil, err
		}
		hopCtx := context.WithValue(ctx, dialerProxyDepthKey{}, depth+1)
		c, err := d.inner.DialContext(hopCtx, metadata, opts...)
		if err != nil {
			return nil, err
		}
		hopChains := d.getHopChains()
		chain := make(C.Chain, 0, len(c.Chains())+len(hopChains))
		chain = append(chain, c.Chains()...)
		chain = append(chain, hopChains...)
		return &chainedConn{Conn: c, chain: chain}, nil
	}

	hopConn, err := d.dialHopAddress(ctx, d.inner.Addr(), opts...)
	if err != nil {
		return nil, err
	}

	streamConn, err := d.inner.StreamConn(hopConn, metadata)
	if err != nil {
		_ = hopConn.Close()
		return nil, err
	}

	chain := make(C.Chain, 0, 1+len(hopConn.Chains()))
	chain = append(chain, d.inner.Name())
	chain = append(chain, hopConn.Chains()...)
	return &chainedConn{Conn: streamConn, chain: chain}, nil
}

func (d *DialerProxyAdapter) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	if d.useTransportDialer {
		depth, _ := ctx.Value(dialerProxyDepthKey{}).(int)
		if depth >= maxDialerProxyDepth {
			return nil, fmt.Errorf("dialer-proxy loop or max depth (%d) exceeded at %q -> %q", maxDialerProxyDepth, d.Name(), d.dialerProxyName)
		}
		if _, err := d.resolveDialerProxy(); err != nil {
			return nil, err
		}
		hopCtx := context.WithValue(ctx, dialerProxyDepthKey{}, depth+1)
		pc, err := d.inner.ListenPacketContext(hopCtx, metadata, opts...)
		if err != nil {
			return nil, err
		}
		hopChains := d.getHopChains()
		chain := make(C.Chain, 0, len(pc.Chains())+len(hopChains))
		chain = append(chain, pc.Chains()...)
		chain = append(chain, hopChains...)
		return &chainedPacketConn{PacketConn: pc, chain: chain}, nil
	}

	spa, ok := d.inner.(StreamPacketAdapter)
	if !ok {
		return nil, fmt.Errorf("proxy %s does not support UDP over dialer-proxy %s", d.inner.Name(), d.dialerProxyName)
	}

	hopConn, err := d.dialHopAddress(ctx, d.inner.Addr(), opts...)
	if err != nil {
		return nil, err
	}

	pc, err := spa.StreamPacketConn(hopConn, metadata)
	if err != nil {
		_ = hopConn.Close()
		return nil, err
	}

	chain := make(C.Chain, 0, 1+len(hopConn.Chains()))
	chain = append(chain, d.inner.Name())
	chain = append(chain, hopConn.Chains()...)
	return &chainedPacketConn{PacketConn: pc, chain: chain}, nil
}

type dialerProxyTransport struct {
	parent *DialerProxyAdapter
}

func (t *dialerProxyTransport) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.parent.dialHopAddress(ctx, address)
}

func (t *dialerProxyTransport) ListenPacket(ctx context.Context, network, raddr string) (net.PacketConn, error) {
	return t.parent.listenHopPacket(ctx, raddr)
}

// dialerPacketConn normalizes a proxied C.PacketConn for QUIC/UDP transports:
// LocalAddr is always a *net.UDPAddr, WriteTo returns len(p) on success, and
// domain-targeted dials preserve the peer addr expected by quic-go.
type dialerPacketConn struct {
	net.PacketConn
	overrideForDomain bool

	mu            sync.RWMutex
	lastWriteAddr net.Addr
}

func (c *dialerPacketConn) LocalAddr() net.Addr {
	if addr, ok := c.PacketConn.LocalAddr().(*net.UDPAddr); ok && addr != nil {
		return addr
	}
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *dialerPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.overrideForDomain && addr != nil {
		c.mu.Lock()
		c.lastWriteAddr = addr
		c.mu.Unlock()
	}
	n, err := c.PacketConn.WriteTo(p, addr)
	if err != nil {
		return n, err
	}
	return len(p), nil
}

func (c *dialerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	if c.overrideForDomain {
		c.mu.RLock()
		override := c.lastWriteAddr
		c.mu.RUnlock()
		if override != nil {
			return n, override, nil
		}
	}
	return n, addr, nil
}

func addrToHopMetadata(rawAddr string, network C.NetWork) (*C.Metadata, error) {
	host, portStr, err := net.SplitHostPort(rawAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	meta := &C.Metadata{
		NetWork: network,
		DstPort: C.Port(port),
	}
	if ip := net.ParseIP(host); ip != nil {
		meta.DstIP = ip
	} else if host != "" {
		if ips, alias, matched := resolver.ResolveHosts(resolver.DefaultHosts, host); matched {
			if len(ips) > 0 {
				if resolver.DisableIPv6 {
					if v4 := resolver.FilterIPv4(ips); len(v4) > 0 {
						ips = v4
					}
				}
				meta.DstIP = ips[0]
				return meta, nil
			}
			if alias != "" {
				host = alias
			}
		}
		meta.Host = host
	} else {
		return nil, errors.New("empty host")
	}
	return meta, nil
}

type chainedConn struct {
	net.Conn
	chain C.Chain
}

func (c *chainedConn) Chains() C.Chain {
	return c.chain
}

func (c *chainedConn) AppendToChains(a C.ProxyAdapter) {
	c.chain = append(c.chain, a.Name())
}

type chainedPacketConn struct {
	net.PacketConn
	chain C.Chain
}

func (c *chainedPacketConn) Chains() C.Chain {
	return c.chain
}

func (c *chainedPacketConn) AppendToChains(a C.ProxyAdapter) {
	c.chain = append(c.chain, a.Name())
}

// ensure compile-time interface compliance with outbound types
var _ C.ProxyAdapter = (*DialerProxyAdapter)(nil)
var _ = outbound.NewConn
