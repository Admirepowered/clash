package outbound

import (
	"net"
	"net/netip"
	"time"

	"github.com/Dreamacro/clash/component/resolver"
	ctls "github.com/Dreamacro/clash/component/tls"
	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/transport/socks5"

	"github.com/Dreamacro/protobytes"
	M "github.com/sagernet/sing/common/metadata"
)

type RealityOptions struct {
	PublicKey            string `proxy:"public-key,omitempty"`
	ShortID              string `proxy:"short-id,omitempty"`
	SupportX25519MLKEM768 bool  `proxy:"support-x25519mlkem768,omitempty"`
}

func (r RealityOptions) Parse() (*ctls.RealityConfig, error) {
	return ctls.ParseRealityConfig(r.PublicKey, r.ShortID, r.SupportX25519MLKEM768)
}

func parseSingAddr(metadata *C.Metadata) M.Socksaddr {
	if metadata.Host != "" {
		return M.Socksaddr{
			Fqdn: metadata.Host,
			Port: uint16(metadata.DstPort),
		}
	}
	if addr, ok := netip.AddrFromSlice(metadata.DstIP); ok {
		return M.Socksaddr{
			Addr: addr.Unmap(),
			Port: uint16(metadata.DstPort),
		}
	}
	return M.Socksaddr{Port: uint16(metadata.DstPort)}
}

func tcpKeepAlive(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(30 * time.Second)
	}
}

func serializesSocksAddr(metadata *C.Metadata) []byte {
	buf := protobytes.BytesWriter{}

	addrType := metadata.AddrType()
	buf.PutUint8(uint8(addrType))

	switch addrType {
	case socks5.AtypDomainName:
		buf.PutUint8(uint8(len(metadata.Host)))
		buf.PutString(metadata.Host)
	case socks5.AtypIPv4:
		buf.PutSlice(metadata.DstIP.To4())
	case socks5.AtypIPv6:
		buf.PutSlice(metadata.DstIP.To16())
	}

	buf.PutUint16be(uint16(metadata.DstPort))
	return buf.Bytes()
}

func resolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}

	ip, err := resolver.ResolveIP(host)
	if err != nil {
		return nil, err
	}
	return net.ResolveUDPAddr(network, net.JoinHostPort(ip.String(), port))
}

func safeConnClose(c net.Conn, err error) {
	if err != nil {
		c.Close()
	}
}
