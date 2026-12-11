package vless

import (
	"fmt"
	"net"

	"github.com/gofrs/uuid/v5"
)

const (
	Version byte = 0

	CommandTCP byte = 1
	CommandUDP byte = 2
	CommandMux byte = 3

	AtypIPv4       byte = 1
	AtypDomainName byte = 2
	AtypIPv6       byte = 3

	XRV = "xtls-rprx-vision"
)

// DstAddr describes a VLESS destination target.
type DstAddr struct {
	UDP      bool
	Mux      bool
	AddrType byte
	Addr     []byte
	Port     uint16
}

// Config configures a VLESS client.
type Config struct {
	UUID string
	Flow string
}

// Client creates VLESS protocol connections.
type Client struct {
	uuid   uuid.UUID
	addons []byte
	vision bool
}

// NewClient parses UUID and pre-encodes optional VLESS addons protobuf bytes.
func NewClient(cfg Config) (*Client, error) {
	id, err := uuid.FromString(cfg.UUID)
	if err != nil {
		return nil, fmt.Errorf("invalid vless uuid %q: %w", cfg.UUID, err)
	}

	var addons []byte
	vision := false
	switch cfg.Flow {
	case "":
	case XRV, XRV + "-udp443":
		// Protobuf Addons { string Flow = 1; } -> tag 0x0A, len, bytes
		flowBytes := []byte(XRV)
		addons = make([]byte, 0, 2+len(flowBytes))
		addons = append(addons, 0x0A, byte(len(flowBytes)))
		addons = append(addons, flowBytes...)
		vision = true
	default:
		return nil, fmt.Errorf("unsupported vless flow: %s", cfg.Flow)
	}

	return &Client{
		uuid:   id,
		addons: addons,
		vision: vision,
	}, nil
}

// UUID returns the 16-byte client UUID.
func (c *Client) UUID() [16]byte {
	return c.uuid
}

// IsVision reports whether xtls-rprx-vision flow is enabled.
func (c *Client) IsVision() bool {
	return c.vision
}

// StreamConn wraps an established transport net.Conn with VLESS framing.
// rawConn is the underlying TCP conn before TLS/uTLS/REALITY wrapping (used by XTLS-Vision direct copy).
func (c *Client) StreamConn(conn net.Conn, rawConn net.Conn, dst *DstAddr) (net.Conn, error) {
	useVision := c.vision && !dst.UDP && !dst.Mux
	var addons []byte
	if useVision {
		addons = c.addons
	}

	vc := newConn(conn, c.uuid, addons, dst)
	if useVision {
		return newVisionConn(vc, conn, rawConn, c.uuid), nil
	}
	return vc, nil
}
