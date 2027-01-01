package outbound

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Dreamacro/clash/component/dialer"
	C "github.com/Dreamacro/clash/constant"

	"golang.org/x/crypto/ssh"
)

type Ssh struct {
	*Base
	option          *SshOption
	sshConfig       *ssh.ClientConfig
	transportDialer TransportDialer

	mu     sync.Mutex
	client *ssh.Client
	closed bool
}

// SetTransportDialer implements TransportDialerSetter for dialer-proxy chaining.
func (s *Ssh) SetTransportDialer(d TransportDialer) {
	s.mu.Lock()
	s.transportDialer = d
	s.mu.Unlock()
}

type SshOption struct {
	BasicOption
	Name                 string   `proxy:"name"`
	Server               string   `proxy:"server"`
	Port                 int      `proxy:"port"`
	UserName             string   `proxy:"username"`
	Password             string   `proxy:"password,omitempty"`
	PrivateKey           string   `proxy:"private-key,omitempty"`
	PrivateKeyPassphrase string   `proxy:"private-key-passphrase,omitempty"`
	HostKey              []string `proxy:"host-key,omitempty"`
	HostKeyAlgorithms    []string `proxy:"host-key-algorithms,omitempty"`
}

func NewSsh(option SshOption) (*Ssh, error) {
	if option.Port < 1 || option.Port > 65535 {
		return nil, fmt.Errorf("ssh %s: invalid port %d", option.Name, option.Port)
	}
	if option.UserName == "" {
		return nil, fmt.Errorf("ssh %s: username is required", option.Name)
	}

	var authMethods []ssh.AuthMethod
	if option.Password != "" {
		authMethods = append(authMethods, ssh.Password(option.Password))
	}
	if option.PrivateKey != "" {
		keyData := []byte(option.PrivateKey)
		// If PrivateKey looks like a file path rather than PEM block, read the file.
		if !strings.Contains(option.PrivateKey, "-----BEGIN") {
			if data, err := os.ReadFile(option.PrivateKey); err == nil {
				keyData = data
			}
		}
		var (
			signer ssh.Signer
			err    error
		)
		if option.PrivateKeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyData, []byte(option.PrivateKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyData)
		}
		if err != nil {
			return nil, fmt.Errorf("ssh %s: parse private-key: %w", option.Name, err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if len(authMethods) == 0 {
		return nil, fmt.Errorf("ssh %s: password or private-key is required", option.Name)
	}

	hostKeyCallback := ssh.InsecureIgnoreHostKey()
	if len(option.HostKey) > 0 {
		var allowedKeys []ssh.PublicKey
		for _, hk := range option.HostKey {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hk))
			if err != nil {
				return nil, fmt.Errorf("ssh %s: parse host-key: %w", option.Name, err)
			}
			allowedKeys = append(allowedKeys, pub)
		}
		hostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			marshaled := key.Marshal()
			for _, allowed := range allowedKeys {
				if bytes.Equal(allowed.Marshal(), marshaled) {
					return nil
				}
			}
			return errors.New("ssh: host key mismatch")
		}
	}

	sshCfg := &ssh.ClientConfig{
		User:              option.UserName,
		Auth:              authMethods,
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: option.HostKeyAlgorithms,
		Timeout:           C.DefaultTCPTimeout,
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	return &Ssh{
		Base: &Base{
			name:  option.Name,
			addr:  addr,
			tp:    C.Ssh,
			udp:   false,
			iface: option.Interface,
			rmark: option.RoutingMark,
		},
		option:    &option,
		sshConfig: sshCfg,
	}, nil
}

func (s *Ssh) getClient(ctx context.Context, opts ...dialer.Option) (*ssh.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, net.ErrClosed
	}
	if s.client != nil {
		return s.client, nil
	}

	var (
		rawConn net.Conn
		err     error
	)
	if s.transportDialer != nil {
		rawConn, err = s.transportDialer.DialContext(ctx, "tcp", s.addr)
	} else {
		rawConn, err = dialer.DialContext(ctx, "tcp", s.addr, s.Base.DialOptions(opts...)...)
	}
	if err != nil {
		return nil, err
	}
	tcpKeepAlive(rawConn)

	c, chans, reqs, err := ssh.NewClientConn(rawConn, s.addr, s.sshConfig)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	cli := ssh.NewClient(c, chans, reqs)
	s.client = cli

	// Clear cached client automatically when underlying SSH transport closes.
	go func(target *ssh.Client) {
		_ = target.Wait()
		s.mu.Lock()
		if s.client == target {
			s.client = nil
		}
		s.mu.Unlock()
	}(cli)

	return cli, nil
}

// DialContext implements C.ProxyAdapter
func (s *Ssh) DialContext(ctx context.Context, metadata *C.Metadata, opts ...dialer.Option) (C.Conn, error) {
	cli, err := s.getClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	conn, err := cli.DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		// Retry once on stale SSH connection.
		s.mu.Lock()
		if s.client == cli {
			_ = cli.Close()
			s.client = nil
		}
		s.mu.Unlock()

		cli, err = s.getClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		conn, err = cli.DialContext(ctx, "tcp", metadata.RemoteAddress())
		if err != nil {
			return nil, err
		}
	}
	return NewConn(conn, s), nil
}

// Close implements io.Closer
func (s *Ssh) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.client != nil {
		err := s.client.Close()
		s.client = nil
		return err
	}
	return nil
}
