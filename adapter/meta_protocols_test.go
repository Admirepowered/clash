package adapter_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/Dreamacro/clash/adapter"
	"github.com/Dreamacro/clash/adapter/outbound"
	C "github.com/Dreamacro/clash/constant"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

func parseYAMLProxy(t *testing.T, yml string) C.Proxy {
	t.Helper()
	var m map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(yml), &m))
	p, err := adapter.ParseProxy(m)
	require.NoError(t, err)
	require.NotNil(t, p)
	return p
}

func TestParseAllMetaProtocols(t *testing.T) {
	// Generate valid 32-byte keys for SS2022, Reality, WireGuard
	key16 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	key32 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	realityPub := base64.RawURLEncoding.EncodeToString(make([]byte, 32))

	// Generate valid ED25519 SSH key pair
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	sshPrivPEM := string(pem.EncodeToMemory(pemBlock))
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	sshHostKey := string(ssh.MarshalAuthorizedKey(sshPub))

	cases := []struct {
		name     string
		yaml     string
		wantType C.AdapterType
		closer   bool
	}{
		{
			name: "vless-reality-vision",
			yaml: `
name: vless-reality
type: vless
server: 1.2.3.4
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: tcp
tls: true
udp: true
flow: xtls-rprx-vision
servername: www.microsoft.com
client-fingerprint: chrome
packet-encoding: xudp
reality-opts:
  public-key: ` + realityPub + `
  short-id: 0123456789abcdef
`,
			wantType: C.Vless,
		},
		{
			name: "vless-ws",
			yaml: `
name: vless-ws
type: vless
server: example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: ws
tls: true
ws-opts:
  path: /ws
  headers:
    Host: example.com
`,
			wantType: C.Vless,
		},
		{
			name: "vless-xhttp-stream-one",
			yaml: `
name: vless-xhttp
type: vless
server: hk-river.example.com
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
network: xhttp
tls: true
udp: true
skip-cert-verify: true
client-fingerprint: firefox
servername: www.bing.com
xhttp-opts:
  path: hk-river
  mode: stream-one
`,
			wantType: C.Vless,
			closer:   true,
		},
		{
			name: "hysteria2-salamander",
			yaml: `
name: hy2
type: hysteria2
server: 1.2.3.4
port: 443
ports: 443,1000-1010
password: secret
up: 50 Mbps
down: 200 Mbps
obfs: salamander
obfs-password: obfspassword
sni: example.com
skip-cert-verify: true
udp: true
`,
			wantType: C.Hysteria2,
			closer:   true,
		},
		{
			name: "tuic-v5",
			yaml: `
name: tuic5
type: tuic
server: 1.2.3.4
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
password: secret
alpn: [h3]
udp-relay-mode: native
congestion-controller: bbr
reduce-rtt: true
udp: true
`,
			wantType: C.Tuic,
			closer:   true,
		},
		{
			name: "tuic-v4",
			yaml: `
name: tuic4
type: tuic
server: 1.2.3.4
port: 443
token: my-v4-token
udp-relay-mode: quic
udp: true
`,
			wantType: C.Tuic,
			closer:   true,
		},
		{
			name: "hysteria-v1",
			yaml: `
name: hy1
type: hysteria
server: 1.2.3.4
port: 443
auth-str: myauth
obfs: myobfs
up: 30 Mbps
down: 100 Mbps
sni: example.com
fast-open: true
udp: true
`,
			wantType: C.Hysteria,
			closer:   true,
		},
		{
			name: "wireguard-lazy",
			yaml: `
name: wg
type: wireguard
server: 1.2.3.4
port: 51820
ip: 10.0.0.2/32
ipv6: fd00::2/128
private-key: ` + key32 + `
public-key: ` + key32 + `
pre-shared-key: ` + key32 + `
mtu: 1420
udp: true
remote-dns-resolve: true
dns: [1.1.1.1, 8.8.8.8]
`,
			wantType: C.WireGuard,
			closer:   true,
		},
		{
			name: "ssh-password",
			yaml: `
name: ssh1
type: ssh
server: 1.2.3.4
port: 22
username: root
password: secret
`,
			wantType: C.Ssh,
			closer:   true,
		},
		{
			name: "ssh-key",
			yaml: "name: ssh2\ntype: ssh\nserver: 1.2.3.4\nport: 22\nusername: root\nprivate-key: |\n  " +
				replaceNewlines(sshPrivPEM, "\n  ") +
				"\nhost-key:\n  - " + strconv.Quote(sshHostKey) + "\n",
			wantType: C.Ssh,
			closer:   true,
		},
		{
			name: "anytls",
			yaml: `
name: anytls1
type: anytls
server: 1.2.3.4
port: 443
password: secret
client-fingerprint: chrome
sni: example.com
alpn: [h2, http/1.1]
udp: true
idle-session-check-interval: 30
idle-session-timeout: 30
min-idle-session: 0
`,
			wantType: C.AnyTLS,
			closer:   true,
		},
		{
			name: "mieru-tcp",
			yaml: `
name: mieru1
type: mieru
server: 1.2.3.4
port: 2012
transport: TCP
username: alice
password: secret
multiplexing: MULTIPLEXING_LOW
handshake-mode: HANDSHAKE_STANDARD
udp: true
`,
			wantType: C.Mieru,
			closer:   true,
		},
		{
			name: "mieru-port-range",
			yaml: `
name: mieru2
type: mieru
server: example.com
port-range: 2000-2010
transport: UDP
username: alice
password: secret
`,
			wantType: C.Mieru,
			closer:   true,
		},
		{
			name: "ss2022-aes-128",
			yaml: `
name: ss2022-128
type: ss
server: 1.2.3.4
port: 8388
cipher: 2022-blake3-aes-128-gcm
password: ` + key16 + `
udp: true
`,
			wantType: C.Shadowsocks,
		},
		{
			name: "ss2022-aes-256",
			yaml: `
name: ss2022-256
type: ss
server: 1.2.3.4
port: 8388
cipher: 2022-blake3-aes-256-gcm
password: ` + key32 + `
udp: true
`,
			wantType: C.Shadowsocks,
		},
		{
			name: "ss2022-chacha20",
			yaml: `
name: ss2022-chacha
type: ss
server: 1.2.3.4
port: 8388
cipher: 2022-blake3-chacha20-poly1305
password: ` + key32 + `
udp: true
`,
			wantType: C.Shadowsocks,
		},
		{
			name: "snell-v4",
			yaml: `
name: snell4
type: snell
server: 1.2.3.4
port: 44046
psk: my-psk-value
version: 4
udp: true
`,
			wantType: C.Snell,
		},
		{
			name: "vmess-meta-extensions",
			yaml: `
name: vmess-meta
type: vmess
server: 1.2.3.4
port: 443
uuid: b831381d-6324-4d53-ad4f-8cda48b30811
alterId: 0
cipher: auto
tls: true
alpn: [h2, http/1.1]
client-fingerprint: firefox
packet-encoding: xudp
udp: true
`,
			wantType: C.Vmess,
		},
		{
			name: "trojan-meta-extensions",
			yaml: `
name: trojan-meta
type: trojan
server: 1.2.3.4
port: 443
password: secret
client-fingerprint: chrome
reality-opts:
  public-key: ` + realityPub + `
  short-id: abcd
udp: true
`,
			wantType: C.Trojan,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := parseYAMLProxy(t, tc.yaml)
			require.Equal(t, tc.wantType, p.Type())
			if tc.closer {
				ap, ok := p.(*adapter.Proxy)
				require.True(t, ok)
				closer, ok := ap.ProxyAdapter.(io.Closer)
				require.True(t, ok, "adapter %s should implement io.Closer", tc.name)
				require.NoError(t, closer.Close())
			}
		})
	}
}

func TestSSHLoopbackDial(t *testing.T) {
	// Start local echo target server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Start local SSH server accepting direct-tcpip
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	require.NoError(t, err)

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "tester" && string(pass) == "pw123" {
				return nil, nil
			}
			return nil, io.EOF
		},
	}
	srvCfg.AddHostKey(hostSigner)

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer sshLn.Close()

	go func() {
		for {
			nc, err := sshLn.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				_, chans, reqs, err := ssh.NewServerConn(raw, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "direct-tcpip" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					var payload struct {
						Host       string
						Port       uint32
						OriginAddr string
						OriginPort uint32
					}
					if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
						_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					target, err := net.Dial("tcp", net.JoinHostPort(payload.Host, strconv.Itoa(int(payload.Port))))
					if err != nil {
						_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						_ = target.Close()
						continue
					}
					go ssh.DiscardRequests(chReqs)
					go func() {
						defer ch.Close()
						defer target.Close()
						go io.Copy(target, ch)
						_, _ = io.Copy(ch, target)
					}()
				}
			}(nc)
		}
	}()

	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	sshProxy, err := outbound.NewSsh(outbound.SshOption{
		Name:     "local-ssh",
		Server:   "127.0.0.1",
		Port:     sshPort,
		UserName: "tester",
		Password: "pw123",
	})
	require.NoError(t, err)
	defer sshProxy.Close()

	echoAddr := echoLn.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := sshProxy.DialContext(ctx, &C.Metadata{
		DstIP:   echoAddr.IP,
		DstPort: C.Port(echoAddr.Port),
	})
	require.NoError(t, err)
	defer conn.Close()

	_, err = conn.Write([]byte("ping-ssh"))
	require.NoError(t, err)
	buf := make([]byte, 8)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "ping-ssh", string(buf))
}

func replaceNewlines(s, repl string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, repl...)
		} else {
			out = append(out, s[i])
		}
	}
	return string(out)
}
