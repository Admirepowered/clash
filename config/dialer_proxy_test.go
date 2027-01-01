package config

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Dreamacro/clash/adapter"
	C "github.com/Dreamacro/clash/constant"
	"github.com/Dreamacro/clash/transport/socks5"
	"github.com/Dreamacro/clash/transport/trojan"
	"github.com/stretchr/testify/require"
)

func TestDialerProxyChainLoopback(t *testing.T) {
	// Target HTTP server
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()

	// Hop 1: local HTTP CONNECT proxy
	hop1Hits := 0
	hop1Ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer hop1Ln.Close()
	go serveMinimalHTTPConnect(hop1Ln, &hop1Hits)

	// Hop 2: local HTTP CONNECT proxy (reached through Hop 1!)
	hop2Hits := 0
	hop2Ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer hop2Ln.Close()
	go serveMinimalHTTPConnect(hop2Ln, &hop2Hits)

	h1Host, h1Port, _ := net.SplitHostPort(hop1Ln.Addr().String())
	h2Host, h2Port, _ := net.SplitHostPort(hop2Ln.Addr().String())

	yml := fmt.Sprintf(`
mixed-port: 7890
mode: rule
proxies:
  - name: hop1
    type: http
    server: %s
    port: %s
  - name: hop2-chained
    type: http
    server: %s
    port: %s
    dialer-proxy: hop1
proxy-groups:
  - name: ChainGroup
    type: select
    proxies:
      - hop2-chained
rules:
  - MATCH,ChainGroup
`, h1Host, h1Port, h2Host, h2Port)

	require.NoError(t, Validate([]byte(yml)))

	cfg, err := Parse([]byte(yml))
	require.NoError(t, err)
	defer cfg.Close()

	chainProxy := cfg.Proxies["hop2-chained"]
	require.NotNil(t, chainProxy)

	ap, ok := chainProxy.(*adapter.Proxy)
	require.True(t, ok)
	_, isDialer := ap.ProxyAdapter.(*adapter.DialerProxyAdapter)
	require.True(t, isDialer, "expected DialerProxyAdapter wrapper")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	delay, _, err := chainProxy.URLTest(ctx, targetSrv.URL)
	require.NoError(t, err)
	require.Greater(t, int(delay), 0)
	require.GreaterOrEqual(t, hop1Hits, 1, "traffic must pass through hop1 (dialer-proxy)")
	require.GreaterOrEqual(t, hop2Hits, 1, "traffic must pass through hop2")

	// Also verify Chains() reports both hops!
	tHost, tPortStr, _ := net.SplitHostPort(targetSrv.Listener.Addr().String())
	var tPort uint16
	fmt.Sscanf(tPortStr, "%d", &tPort)
	conn, err := chainProxy.DialContext(ctx, &C.Metadata{
		NetWork: C.TCP,
		DstIP:   net.ParseIP(tHost),
		DstPort: C.Port(tPort),
	})
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, C.Chain{"hop2-chained", "hop1"}, conn.Chains())
}

func serveMinimalHTTPConnect(ln net.Listener, hits *int) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(client net.Conn) {
			defer client.Close()
			buf := make([]byte, 4096)
			n, err := client.Read(buf)
			if err != nil || n == 0 {
				return
			}
			// Parse "CONNECT host:port HTTP/1.1\r\n..."
			line := string(buf[:n])
			var method, target string
			fmt.Sscanf(line, "%s %s", &method, &target)
			if method != "CONNECT" || target == "" {
				return
			}
			*hits++
			upstream, err := net.DialTimeout("tcp", target, 3*time.Second)
			if err != nil {
				_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
				return
			}
			defer upstream.Close()
			_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go io.Copy(upstream, client)
			_, _ = io.Copy(client, upstream)
		}(c)
	}
}

func TestDialerProxyHysteria2RequiresUDPOnHop1(t *testing.T) {
	yml := `
mixed-port: 7890
mode: rule
proxies:
  - name: tcp-only-hop1
    type: http
    server: 127.0.0.1
    port: 1
  - name: hy2-chained
    type: hysteria2
    server: example.com
    port: 443
    password: secret
    skip-cert-verify: true
    dialer-proxy: tcp-only-hop1
proxy-groups:
  - name: G
    type: select
    proxies:
      - hy2-chained
rules:
  - MATCH,G
`
	require.NoError(t, Validate([]byte(yml)))

	cfg, err := Parse([]byte(yml))
	require.NoError(t, err)
	defer cfg.Close()

	p := cfg.Proxies["hy2-chained"]
	require.NotNil(t, p)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = p.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "www.gstatic.com", DstPort: 443})
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not support UDP")
}

func TestTrojanReadPacketDomainAddr(t *testing.T) {
	var wire bytes.Buffer
	addr := socks5.ParseAddr("pq.us1.globals-download.com:35000")
	require.NotNil(t, addr)
	payload := []byte("quic-reply-bytes")
	_, err := trojan.WritePacket(&wire, addr, payload)
	require.NoError(t, err)

	buf := make([]byte, 512)
	gotAddr, n, remain, err := trojan.ReadPacket(&wire, buf)
	require.NoError(t, err)
	require.Equal(t, 0, remain)
	require.Equal(t, payload, buf[:n])
	require.Equal(t, "udp", gotAddr.Network())
	require.Equal(t, "pq.us1.globals-download.com:35000", gotAddr.String())
}
