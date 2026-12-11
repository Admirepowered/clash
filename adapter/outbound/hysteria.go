package outbound

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"

	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/resolver"
	ctls "github.com/Dreamacro/clash/component/tls"
	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/transport/hysteria"
)

type Hysteria struct {
	*Base
	option *HysteriaOption
	ports  []uint16
	client *hysteria.Client
}

type HysteriaOption struct {
	BasicOption
	Name                string   `proxy:"name"`
	Server              string   `proxy:"server"`
	Port                int      `proxy:"port,omitempty"`
	Ports               string   `proxy:"ports,omitempty"`
	Protocol            string   `proxy:"protocol,omitempty"`
	ObfsProtocol        string   `proxy:"obfs-protocol,omitempty"`
	Up                  string   `proxy:"up"`
	Down                string   `proxy:"down"`
	Auth                string   `proxy:"auth,omitempty"`
	AuthString          string   `proxy:"auth-str,omitempty"`
	Obfs                string   `proxy:"obfs,omitempty"`
	SNI                 string   `proxy:"sni,omitempty"`
	SkipCertVerify      bool     `proxy:"skip-cert-verify,omitempty"`
	Fingerprint         string   `proxy:"fingerprint,omitempty"`
	ALPN                []string `proxy:"alpn,omitempty"`
	RecvWindowConn      uint64   `proxy:"recv-window-conn,omitempty"`
	RecvWindow          uint64   `proxy:"recv-window,omitempty"`
	FastOpen            bool     `proxy:"fast-open,omitempty"`
	UDP                 bool     `proxy:"udp,omitempty"`
}

func NewHysteria(option HysteriaOption) (*Hysteria, error) {
	ports, err := parsePortSpec(option.Port, option.Ports)
	if err != nil {
		return nil, fmt.Errorf("hysteria %s: %w", option.Name, err)
	}

	var auth []byte
	if option.AuthString != "" {
		auth = []byte(option.AuthString)
	} else if option.Auth != "" {
		auth, err = base64.StdEncoding.DecodeString(option.Auth)
		if err != nil {
			return nil, fmt.Errorf("hysteria %s: invalid base64 auth: %w", option.Name, err)
		}
	}

	upBPS := parseBandwidthBPS(option.Up)
	downBPS := parseBandwidthBPS(option.Down)
	if upBPS == 0 || downBPS == 0 {
		return nil, fmt.Errorf("hysteria %s: up and down bandwidth must be specified", option.Name)
	}

	sni := option.SNI
	if sni == "" {
		sni = option.Server
	}
	alpn := option.ALPN
	if len(alpn) == 0 {
		alpn = []string{"hysteria"}
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: option.SkipCertVerify,
		NextProtos:         alpn,
	}
	if option.Fingerprint != "" {
		verifyFn, err := ctls.VerifyPeerCertificateByFingerprint(option.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("hysteria %s: %w", option.Name, err)
		}
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = verifyFn
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(int(ports[0])))
	h := &Hysteria{
		Base: &Base{
			name:  option.Name,
			addr:  addr,
			tp:    C.Hysteria,
			udp:   option.UDP,
			iface: option.Interface,
			rmark: option.RoutingMark,
		},
		option: &option,
		ports:  ports,
	}

	h.client = hysteria.NewClient(hysteria.Config{
		Auth:           auth,
		SendBPS:        upBPS,
		RecvBPS:        downBPS,
		FastOpen:       option.FastOpen,
		RecvWindowConn: option.RecvWindowConn,
		RecvWindow:     option.RecvWindow,
		TLSConfig:      tlsCfg,
		DialPacket: func(ctx context.Context) (net.PacketConn, net.Addr, error) {
			ip, err := resolver.ResolveIP(option.Server)
			if err != nil {
				return nil, nil, err
			}
			port := h.ports[0]
			if len(h.ports) > 1 {
				port = h.ports[rand.IntN(len(h.ports))]
			}
			pc, err := dialer.ListenPacket(ctx, "udp", "", h.Base.DialOptions()...)
			if err != nil {
				return nil, nil, err
			}
			if option.Obfs != "" {
				pc = hysteria.NewXPlusPacketConn(pc, []byte(option.Obfs))
			}
			return pc, &net.UDPAddr{IP: ip, Port: int(port)}, nil
		},
	})

	return h, nil
}

// DialContext implements C.ProxyAdapter
func (h *Hysteria) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	conn, err := h.client.DialTCP(ctx, metadata.String(), uint16(metadata.DstPort))
	if err != nil {
		return nil, err
	}
	return NewConn(conn, h), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (h *Hysteria) ListenPacketContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.PacketConn, error) {
	pc, err := h.client.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return newPacketConn(pc, h), nil
}

// Close implements io.Closer
func (h *Hysteria) Close() error {
	if h.client != nil {
		return h.client.Close()
	}
	return nil
}
