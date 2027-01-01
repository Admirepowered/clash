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
	inner           C.ProxyAdapter
	dialerProxyName string

	mu     sync.RWMutex
	lookup func(name string) C.Proxy
}

func NewDialerProxy(inner C.ProxyAdapter, dialerProxyName string) *DialerProxyAdapter {
	return &DialerProxyAdapter{
		inner:           inner,
		dialerProxyName: strings.TrimSpace(dialerProxyName),
	}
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

func (d *DialerProxyAdapter) dialHop(ctx context.Context, opts ...dialer.Option) (C.Conn, error) {
	depth, _ := ctx.Value(dialerProxyDepthKey{}).(int)
	if depth >= maxDialerProxyDepth {
		return nil, fmt.Errorf("dialer-proxy loop or max depth (%d) exceeded at %q -> %q", maxDialerProxyDepth, d.Name(), d.dialerProxyName)
	}

	dialerProxy, err := d.resolveDialerProxy()
	if err != nil {
		return nil, err
	}

	hopMeta, err := addrToHopMetadata(d.inner.Addr())
	if err != nil {
		return nil, fmt.Errorf("dialer-proxy invalid target %q: %w", d.inner.Addr(), err)
	}

	hopCtx := context.WithValue(ctx, dialerProxyDepthKey{}, depth+1)
	return dialerProxy.DialContext(hopCtx, hopMeta, opts...)
}

func (d *DialerProxyAdapter) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	hopConn, err := d.dialHop(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("dialer-proxy %s -> %s: %w", d.dialerProxyName, d.inner.Addr(), err)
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
	spa, ok := d.inner.(StreamPacketAdapter)
	if !ok {
		return nil, fmt.Errorf("proxy %s does not support UDP over dialer-proxy %s", d.inner.Name(), d.dialerProxyName)
	}

	hopConn, err := d.dialHop(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("dialer-proxy %s -> %s: %w", d.dialerProxyName, d.inner.Addr(), err)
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

func addrToHopMetadata(rawAddr string) (*C.Metadata, error) {
	host, portStr, err := net.SplitHostPort(rawAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	meta := &C.Metadata{
		NetWork: C.TCP,
		DstPort: C.Port(port),
	}
	if ip := net.ParseIP(host); ip != nil {
		meta.DstIP = ip
	} else if host != "" {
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
