package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	ctls "github.com/Dreamacro/clash/component/tls"
	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/transport/gun"
	"github.com/Dreamacro/clash/transport/socks5"
	"github.com/Dreamacro/clash/transport/vless"
	"github.com/Dreamacro/clash/transport/vmess"

	"golang.org/x/net/http2"
)

type Vless struct {
	*Base
	client  *vless.Client
	option  *VlessOption
	reality *ctls.RealityConfig

	// for gun mux
	gunTLSConfig *ctls.Config
	gunConfig    *gun.Config
	transport    *http2.Transport
}

type VlessOption struct {
	BasicOption
	Name              string         `proxy:"name"`
	Server            string         `proxy:"server"`
	Port              int            `proxy:"port"`
	UUID              string         `proxy:"uuid"`
	Flow              string         `proxy:"flow,omitempty"`
	TLS               bool           `proxy:"tls,omitempty"`
	ALPN              []string       `proxy:"alpn,omitempty"`
	UDP               bool           `proxy:"udp,omitempty"`
	PacketEncoding    string         `proxy:"packet-encoding,omitempty"`
	Network           string         `proxy:"network,omitempty"`
	RealityOpts       RealityOptions `proxy:"reality-opts,omitempty"`
	HTTPOpts          HTTPOptions    `proxy:"http-opts,omitempty"`
	HTTP2Opts         HTTP2Options   `proxy:"h2-opts,omitempty"`
	GrpcOpts          GrpcOptions    `proxy:"grpc-opts,omitempty"`
	WSOpts            WSOptions      `proxy:"ws-opts,omitempty"`
	ServerName        string         `proxy:"servername,omitempty"`
	SkipCertVerify    bool           `proxy:"skip-cert-verify,omitempty"`
	Fingerprint       string         `proxy:"fingerprint,omitempty"`
	ClientFingerprint string         `proxy:"client-fingerprint,omitempty"`
}

func (v *Vless) tlsConfig(defaultSNI string, defaultALPN []string) *ctls.Config {
	sni := defaultSNI
	if v.option.ServerName != "" {
		sni = v.option.ServerName
	}
	alpn := v.option.ALPN
	if len(alpn) == 0 {
		alpn = defaultALPN
	}
	return &ctls.Config{
		ServerName:        sni,
		SkipCertVerify:    v.option.SkipCertVerify,
		NextProtos:        alpn,
		Fingerprint:       v.option.Fingerprint,
		ClientFingerprint: v.option.ClientFingerprint,
		Reality:           v.reality,
	}
}

func (v *Vless) streamTransport(c net.Conn) (net.Conn, net.Conn, error) {
	rawConn := c
	var err error
	host, port, _ := net.SplitHostPort(v.addr)

	switch v.option.Network {
	case "ws":
		wsOpts := &vmess.WebsocketConfig{
			Host:                host,
			Port:                port,
			Path:                v.option.WSOpts.Path,
			MaxEarlyData:        v.option.WSOpts.MaxEarlyData,
			EarlyDataHeaderName: v.option.WSOpts.EarlyDataHeaderName,
		}
		if len(v.option.WSOpts.Headers) != 0 {
			header := http.Header{}
			for key, value := range v.option.WSOpts.Headers {
				header.Add(key, value)
			}
			wsOpts.Headers = header
		}
		if v.option.TLS || v.reality != nil {
			sni := host
			if v.option.ServerName != "" {
				sni = v.option.ServerName
			} else if wsOpts.Headers != nil && wsOpts.Headers.Get("Host") != "" {
				sni = wsOpts.Headers.Get("Host")
			}
			c, err = ctls.StreamTLSConn(nil, c, v.tlsConfig(sni, []string{"http/1.1"}))
			if err != nil {
				return nil, nil, err
			}
		}
		c, err = vmess.StreamWebsocketConn(c, wsOpts)
	case "http":
		if v.option.TLS || v.reality != nil {
			c, err = ctls.StreamTLSConn(nil, c, v.tlsConfig(host, nil))
			if err != nil {
				return nil, nil, err
			}
		}
		httpOpts := &vmess.HTTPConfig{
			Host:    host,
			Method:  v.option.HTTPOpts.Method,
			Path:    v.option.HTTPOpts.Path,
			Headers: v.option.HTTPOpts.Headers,
		}
		c = vmess.StreamHTTPConn(c, httpOpts)
	case "h2":
		c, err = ctls.StreamTLSConn(nil, c, v.tlsConfig(host, []string{"h2"}))
		if err != nil {
			return nil, nil, err
		}
		h2Opts := &vmess.H2Config{
			Hosts: v.option.HTTP2Opts.Host,
			Path:  v.option.HTTP2Opts.Path,
		}
		c, err = vmess.StreamH2Conn(c, h2Opts)
	case "grpc":
		c, err = gun.StreamGunWithConnTLS(c, v.gunTLSConfig, v.gunConfig)
	default:
		if v.option.TLS || v.reality != nil {
			c, err = ctls.StreamTLSConn(nil, c, v.tlsConfig(host, nil))
		}
	}

	return c, rawConn, err
}

// StreamConn implements C.ProxyAdapter
func (v *Vless) StreamConn(c net.Conn, metadata *C.Metadata) (net.Conn, error) {
	c, rawConn, err := v.streamTransport(c)
	if err != nil {
		return nil, err
	}
	return v.client.StreamConn(c, rawConn, parseVlessAddr(metadata, false))
}

// DialContext implements C.ProxyAdapter
func (v *Vless) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (_ C.Conn, err error) {
	if v.transport != nil && len(opts) == 0 {
		c, err := gun.StreamGunWithTransport(v.transport, v.gunConfig)
		if err != nil {
			return nil, err
		}
		defer func(c net.Conn) {
			safeConnClose(c, err)
		}(c)

		c, err = v.client.StreamConn(c, nil, parseVlessAddr(metadata, false))
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}

	c, err := dialer.DialContext(ctx, "tcp", v.addr, v.Base.DialOptions(opts...)...)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", v.addr, err)
	}
	tcpKeepAlive(c)
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = v.StreamConn(c, metadata)
	return NewConn(c, v), err
}

// ListenPacketContext implements C.ProxyAdapter
func (v *Vless) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (_ C.PacketConn, err error) {
	if !metadata.Resolved() {
		ip, err := resolver.ResolveIP(metadata.Host)
		if err != nil {
			return nil, errors.New("can't resolve ip")
		}
		metadata.DstIP = ip
	}

	useXUDP := strings.EqualFold(v.option.PacketEncoding, "xudp")
	dst := parseVlessAddr(metadata, useXUDP)

	var c net.Conn
	if v.transport != nil && len(opts) == 0 {
		c, err = gun.StreamGunWithTransport(v.transport, v.gunConfig)
		if err != nil {
			return nil, err
		}
		defer func(c net.Conn) {
			safeConnClose(c, err)
		}(c)
		c, err = v.client.StreamConn(c, nil, dst)
	} else {
		c, err = dialer.DialContext(ctx, "tcp", v.addr, v.Base.DialOptions(opts...)...)
		if err != nil {
			return nil, fmt.Errorf("%s connect error: %w", v.addr, err)
		}
		tcpKeepAlive(c)
		defer func(c net.Conn) {
			safeConnClose(c, err)
		}(c)

		var rawConn net.Conn
		c, rawConn, err = v.streamTransport(c)
		if err == nil {
			c, err = v.client.StreamConn(c, rawConn, dst)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("new vless client error: %w", err)
	}

	if useXUDP {
		return newPacketConn(vless.NewXUDPPacketConn(c), v), nil
	}
	return newPacketConn(vless.NewPacketConn(c, metadata.UDPAddr()), v), nil
}

func NewVless(option VlessOption) (*Vless, error) {
	if !ctls.IsValidClientFingerprint(option.ClientFingerprint) {
		return nil, fmt.Errorf("vless unsupported client-fingerprint: %s", option.ClientFingerprint)
	}
	realityCfg, err := option.RealityOpts.Parse()
	if err != nil {
		return nil, fmt.Errorf("vless %w", err)
	}
	if realityCfg != nil {
		option.TLS = true
	}

	client, err := vless.NewClient(vless.Config{
		UUID: option.UUID,
		Flow: option.Flow,
	})
	if err != nil {
		return nil, err
	}

	switch option.Network {
	case "", "tcp", "ws", "http", "h2", "grpc":
	default:
		return nil, fmt.Errorf("vless unsupported network: %s", option.Network)
	}

	switch option.Network {
	case "h2", "grpc":
		if !option.TLS {
			return nil, fmt.Errorf("TLS must be true with h2/grpc network")
		}
	}

	v := &Vless{
		Base: &Base{
			name:  option.Name,
			addr:  net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			tp:    C.Vless,
			udp:   option.UDP,
			iface: option.Interface,
			rmark: option.RoutingMark,
		},
		client:  client,
		option:  &option,
		reality: realityCfg,
	}

	switch option.Network {
	case "h2":
		if len(option.HTTP2Opts.Host) == 0 {
			option.HTTP2Opts.Host = append(option.HTTP2Opts.Host, "www.example.com")
		}
	case "grpc":
		dialFn := func(network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(context.Background(), "tcp", v.addr, v.Base.DialOptions()...)
			if err != nil {
				return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
			}
			tcpKeepAlive(c)
			return c, nil
		}

		host, _, _ := net.SplitHostPort(v.addr)
		sni := option.ServerName
		if sni == "" {
			sni = host
		}
		gunConfig := &gun.Config{
			ServiceName: option.GrpcOpts.GrpcServiceName,
			Host:        sni,
		}
		tlsConfig := v.tlsConfig(sni, []string{http2.NextProtoTLS})

		v.gunTLSConfig = tlsConfig
		v.gunConfig = gunConfig
		v.transport = gun.NewHTTP2ClientWithTLS(dialFn, tlsConfig)
	}

	return v, nil
}

func parseVlessAddr(metadata *C.Metadata, mux bool) *vless.DstAddr {
	if mux {
		return &vless.DstAddr{Mux: true}
	}
	var addrType byte
	var addr []byte
	switch metadata.AddrType() {
	case socks5.AtypIPv4:
		addrType = vless.AtypIPv4
		addr = make([]byte, net.IPv4len)
		copy(addr, metadata.DstIP.To4())
	case socks5.AtypIPv6:
		addrType = vless.AtypIPv6
		addr = make([]byte, net.IPv6len)
		copy(addr, metadata.DstIP.To16())
	case socks5.AtypDomainName:
		addrType = vless.AtypDomainName
		addr = make([]byte, len(metadata.Host)+1)
		addr[0] = byte(len(metadata.Host))
		copy(addr[1:], metadata.Host)
	}
	return &vless.DstAddr{
		UDP:      metadata.NetWork == C.UDP,
		AddrType: addrType,
		Addr:     addr,
		Port:     uint16(metadata.DstPort),
	}
}
