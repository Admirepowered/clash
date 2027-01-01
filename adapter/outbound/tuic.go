package outbound

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	ctls "github.com/Dreamacro/clash/component/tls"
	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/transport/tuic"

	"github.com/gofrs/uuid/v5"
)

type Tuic struct {
	*Base
	option          *TuicOption
	client          *tuic.Client
	mu              sync.Mutex
	transportDialer TransportDialer
}

// SetTransportDialer implements TransportDialerSetter for dialer-proxy chaining.
func (t *Tuic) SetTransportDialer(d TransportDialer) {
	t.mu.Lock()
	t.transportDialer = d
	t.mu.Unlock()
}

func (t *Tuic) getTransportDialer() TransportDialer {
	t.mu.Lock()
	d := t.transportDialer
	t.mu.Unlock()
	return d
}

type TuicOption struct {
	BasicOption
	Name                 string   `proxy:"name"`
	Server               string   `proxy:"server"`
	Port                 int      `proxy:"port"`
	Token                string   `proxy:"token,omitempty"`
	UUID                 string   `proxy:"uuid,omitempty"`
	Password             string   `proxy:"password,omitempty"`
	IP                   string   `proxy:"ip,omitempty"`
	HeartbeatInterval    int      `proxy:"heartbeat-interval,omitempty"`
	ALPN                 []string `proxy:"alpn,omitempty"`
	ReduceRTT            bool     `proxy:"reduce-rtt,omitempty"`
	RequestTimeout       int      `proxy:"request-timeout,omitempty"`
	UDPRelayMode         string   `proxy:"udp-relay-mode,omitempty"`
	CongestionController string   `proxy:"congestion-controller,omitempty"`
	DisableSNI           bool     `proxy:"disable-sni,omitempty"`
	SNI                  string   `proxy:"sni,omitempty"`
	SkipCertVerify       bool     `proxy:"skip-cert-verify,omitempty"`
	Fingerprint          string   `proxy:"fingerprint,omitempty"`
	UDP                  bool     `proxy:"udp,omitempty"`
}

func NewTuic(option TuicOption) (*Tuic, error) {
	if option.Port < 1 || option.Port > 65535 {
		return nil, fmt.Errorf("tuic %s: invalid port %d", option.Name, option.Port)
	}

	var version byte
	var id uuid.UUID
	var err error
	if option.UUID != "" {
		version = tuic.Version5
		id, err = uuid.FromString(option.UUID)
		if err != nil {
			return nil, fmt.Errorf("tuic %s: invalid uuid: %w", option.Name, err)
		}
	} else if option.Token != "" {
		version = tuic.Version4
	} else {
		return nil, fmt.Errorf("tuic %s: uuid (v5) or token (v4) is required", option.Name)
	}

	sni := option.SNI
	if sni == "" && !option.DisableSNI {
		sni = option.Server
	}
	if option.DisableSNI {
		sni = ""
	}
	alpn := option.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: option.SkipCertVerify,
		NextProtos:         alpn,
	}
	if option.Fingerprint != "" {
		verifyFn, err := ctls.VerifyPeerCertificateByFingerprint(option.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("tuic %s: %w", option.Name, err)
		}
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = verifyFn
	}

	heartbeat := time.Duration(option.HeartbeatInterval) * time.Millisecond
	if heartbeat <= 0 {
		heartbeat = 10 * time.Second
	}
	reqTimeout := time.Duration(option.RequestTimeout) * time.Millisecond
	if reqTimeout <= 0 {
		reqTimeout = 8 * time.Second
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	t := &Tuic{
		Base: &Base{
			name:  option.Name,
			addr:  addr,
			tp:    C.Tuic,
			udp:   option.UDP,
			iface: option.Interface,
			rmark: option.RoutingMark,
		},
		option: &option,
	}

	t.client = tuic.NewClient(tuic.Config{
		Version:        version,
		UUID:           id,
		Password:       option.Password,
		Token:          option.Token,
		UDPRelayMode:   option.UDPRelayMode,
		ReduceRTT:      option.ReduceRTT,
		RequestTimeout: reqTimeout,
		Heartbeat:      heartbeat,
		TLSConfig:      tlsCfg,
		DialPacket: func(ctx context.Context) (net.PacketConn, net.Addr, error) {
			td := t.getTransportDialer()
			var targetAddr net.Addr
			if option.IP != "" {
				if ip := net.ParseIP(option.IP); ip != nil {
					targetAddr = &net.UDPAddr{IP: ip, Port: option.Port}
				}
			}
			if targetAddr == nil {
				if ip := net.ParseIP(option.Server); ip != nil {
					targetAddr = &net.UDPAddr{IP: ip, Port: option.Port}
				} else if td != nil {
					targetAddr = &domainUDPAddr{host: option.Server, port: option.Port}
				} else if ip, err := resolver.ResolveIP(option.Server); err == nil {
					targetAddr = &net.UDPAddr{IP: ip, Port: option.Port}
				} else {
					return nil, nil, err
				}
			}
			var (
				pc  net.PacketConn
				err error
			)
			if td != nil {
				pc, err = td.ListenPacket(ctx, "udp", targetAddr.String())
			} else {
				pc, err = dialer.ListenPacket(ctx, "udp", "", t.Base.DialOptions()...)
			}
			if err != nil {
				return nil, nil, err
			}
			return pc, targetAddr, nil
		},
	})

	return t, nil
}

// DialContext implements C.ProxyAdapter
func (t *Tuic) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	conn, err := t.client.DialTCP(ctx, metadata.Host, metadata.DstIP, uint16(metadata.DstPort))
	if err != nil {
		return nil, err
	}
	return NewConn(conn, t), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (t *Tuic) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	pc, err := t.client.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return newPacketConn(pc, t), nil
}

// Close implements io.Closer
func (t *Tuic) Close() error {
	if t.client != nil {
		return t.client.Close()
	}
	return nil
}
