package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseSkipsUnsupportedProxies(t *testing.T) {
	yml := `
mixed-port: 7890
mode: rule
proxies:
  - name: good-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: bad-proto
    type: nonexistent-protocol
    server: 1.2.3.4
    port: 443
  - name: bad-vless-net
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 0941d896-7835-4d4d-bcae-087ebd0fd1dd
    network: future-net
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - good-socks
      - bad-proto
      - bad-vless-net
      - DIRECT
  - name: OnlyBad
    type: select
    proxies:
      - bad-proto
rules:
  - DOMAIN,skip.example.com,bad-proto
  - MATCH,Proxy
`
	cfg, err := Parse([]byte(yml))
	require.NoError(t, err)
	defer cfg.Close()
	require.Contains(t, cfg.Proxies, "good-socks")
	require.NotContains(t, cfg.Proxies, "bad-proto")
	require.NotContains(t, cfg.Proxies, "bad-vless-net")
	require.Contains(t, cfg.Proxies, "Proxy")
	require.Contains(t, cfg.Proxies, "OnlyBad")
	require.Len(t, cfg.Rules, 1)
}

func TestParseFailsWhenAllProxiesUnsupported(t *testing.T) {
	yml := `
mixed-port: 7890
mode: rule
proxies:
  - name: bad-only
    type: nonexistent-protocol
    server: 1.2.3.4
    port: 443
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - bad-only
rules:
  - MATCH,Proxy
`
	_, err := Parse([]byte(yml))
	require.Error(t, err)
	require.Contains(t, err.Error(), "no supported proxies available")
}
