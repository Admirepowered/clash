package rules

import (
	"fmt"
	"strings"

	C "github.com/Dreamacro/clash/constant"
)

type Network struct {
	network C.NetWork
	adapter string
}

func (n *Network) RuleType() C.RuleType {
	return C.Network
}

func (n *Network) Match(metadata *C.Metadata) bool {
	return metadata.NetWork == n.network
}

func (n *Network) Adapter() string {
	return n.adapter
}

func (n *Network) Payload() string {
	return n.network.String()
}

func (n *Network) ShouldResolveIP() bool {
	return false
}

func (n *Network) ShouldFindProcess() bool {
	return false
}

func NewNetwork(payload, adapter string) (*Network, error) {
	switch strings.ToLower(strings.TrimSpace(payload)) {
	case "tcp":
		return &Network{network: C.TCP, adapter: adapter}, nil
	case "udp":
		return &Network{network: C.UDP, adapter: adapter}, nil
	default:
		return nil, fmt.Errorf("invalid network type: %s", payload)
	}
}
