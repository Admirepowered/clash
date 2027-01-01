package outbound

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Dreamacro/clash/component/dialer"
	ctls "github.com/Dreamacro/clash/component/tls"
	C "github.com/Dreamacro/clash/constant"

	anytls "github.com/anytls/sing-anytls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

type AnyTLS struct {
	*Base
	option          *AnyTLSOption
	tlsCfg          *ctls.Config
	transportDialer TransportDialer

	mu     sync.Mutex
	client *anytls.Client
	closed bool
}

// SetTransportDialer implements TransportDialerSetter for dialer-proxy chaining.
func (a *AnyTLS) SetTransportDialer(d TransportDialer) {
	a.mu.Lock()
	a.transportDialer = d
	a.mu.Unlock()
}

type AnyTLSOption struct {
	BasicOption
	Name                     string   `proxy:"name"`
	Server                   string   `proxy:"server"`
	Port                     int      `proxy:"port"`
	Password                 string   `proxy:"password"`
	ALPN                     []string `proxy:"alpn,omitempty"`
	SNI                      string   `proxy:"sni,omitempty"`
	SkipCertVerify           bool     `proxy:"skip-cert-verify,omitempty"`
	Fingerprint              string   `proxy:"fingerprint,omitempty"`
	ClientFingerprint        string   `proxy:"client-fingerprint,omitempty"`
	UDP                      bool     `proxy:"udp,omitempty"`
	IdleSessionCheckInterval int      `proxy:"idle-session-check-interval,omitempty"`
	IdleSessionTimeout       int      `proxy:"idle-session-timeout,omitempty"`
	MinIdleSession           int      `proxy:"min-idle-session,omitempty"`
}

func NewAnyTLS(option AnyTLSOption) (*AnyTLS, error) {
	if option.Port < 1 || option.Port > 65535 {
		return nil, fmt.Errorf("anytls %s: invalid port %d", option.Name, option.Port)
	}
	if !ctls.IsValidClientFingerprint(option.ClientFingerprint) {
		return nil, fmt.Errorf("anytls %s: unsupported client-fingerprint %q", option.Name, option.ClientFingerprint)
	}
	if option.Fingerprint != "" {
		if _, err := ctls.VerifyPeerCertificateByFingerprint(option.Fingerprint); err != nil {
			return nil, fmt.Errorf("anytls %s: %w", option.Name, err)
		}
	}

	sni := option.SNI
	if sni == "" {
		sni = option.Server
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	return &AnyTLS{
		Base: &Base{
			name:  option.Name,
			addr:  addr,
			tp:    C.AnyTLS,
			udp:   option.UDP,
			iface: option.Interface,
			rmark: option.RoutingMark,
		},
		option: &option,
		tlsCfg: &ctls.Config{
			ServerName:        sni,
			SkipCertVerify:    option.SkipCertVerify,
			NextProtos:        option.ALPN,
			Fingerprint:       option.Fingerprint,
			ClientFingerprint: option.ClientFingerprint,
		},
	}, nil
}

func (a *AnyTLS) getClient() (*anytls.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return nil, net.ErrClosed
	}
	if a.client != nil {
		return a.client, nil
	}

	checkInterval := time.Duration(a.option.IdleSessionCheckInterval) * time.Second
	if checkInterval <= 0 {
		checkInterval = 30 * time.Second
	}
	idleTimeout := time.Duration(a.option.IdleSessionTimeout) * time.Second
	if idleTimeout <= 0 {
		idleTimeout = 30 * time.Second
	}

	cli, err := anytls.NewClient(context.Background(), anytls.ClientConfig{
		Password:                 a.option.Password,
		IdleSessionCheckInterval: checkInterval,
		IdleSessionTimeout:       idleTimeout,
		MinIdleSession:           a.option.MinIdleSession,
		DialOut: func(ctx context.Context) (net.Conn, error) {
			a.mu.Lock()
			td := a.transportDialer
			a.mu.Unlock()
			var (
				c   net.Conn
				err error
			)
			if td != nil {
				c, err = td.DialContext(ctx, "tcp", a.addr)
			} else {
				c, err = dialer.DialContext(ctx, "tcp", a.addr, a.Base.DialOptions()...)
			}
			if err != nil {
				return nil, err
			}
			tcpKeepAlive(c)
			tlsConn, err := ctls.StreamTLSConn(ctx, c, a.tlsCfg)
			if err != nil {
				_ = c.Close()
				return nil, err
			}
			return tlsConn, nil
		},
		Logger: logger.NOP(),
	})
	if err != nil {
		return nil, err
	}
	a.client = cli
	return cli, nil
}

// DialContext implements C.ProxyAdapter
func (a *AnyTLS) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	cli, err := a.getClient()
	if err != nil {
		return nil, err
	}
	conn, err := cli.CreateProxy(ctx, parseSingAddr(metadata))
	if err != nil {
		return nil, err
	}
	return NewConn(conn, a), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (a *AnyTLS) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	cli, err := a.getClient()
	if err != nil {
		return nil, err
	}
	conn, err := cli.CreateProxy(ctx, M.Socksaddr{Fqdn: uot.MagicAddress})
	if err != nil {
		return nil, err
	}
	pc := uot.NewLazyConn(conn, uot.Request{
		IsConnect:   false,
		Destination: parseSingAddr(metadata),
	})
	return newPacketConn(pc, a), nil
}

// Close implements io.Closer
func (a *AnyTLS) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	if a.client != nil {
		err := a.client.Close()
		a.client = nil
		return err
	}
	return nil
}
