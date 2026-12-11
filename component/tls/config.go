package tls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	C "github.com/Dreamacro/clash/constant"
)

// RealityConfig holds parsed REALITY client parameters.
type RealityConfig struct {
	PublicKey            []byte
	ShortID              []byte
	SupportX25519MLKEM768 bool
}

// ParseRealityConfig decodes base64url public-key and hex short-id.
func ParseRealityConfig(publicKey, shortID string, supportX25519MLKEM768 bool) (*RealityConfig, error) {
	if publicKey == "" {
		return nil, nil
	}
	pub, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(publicKey, "="))
	if err != nil {
		return nil, fmt.Errorf("invalid reality public-key: %w", err)
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("invalid reality public-key length: %d", len(pub))
	}
	var sid []byte
	if shortID != "" {
		sid, err = hex.DecodeString(shortID)
		if err != nil {
			return nil, fmt.Errorf("invalid reality short-id: %w", err)
		}
		if len(sid) > 8 {
			return nil, fmt.Errorf("invalid reality short-id length: %d", len(sid))
		}
	}
	return &RealityConfig{
		PublicKey:            pub,
		ShortID:              sid,
		SupportX25519MLKEM768: supportX25519MLKEM768,
	}, nil
}

// Config is the unified outbound TLS configuration used by proxy adapters.
type Config struct {
	ServerName        string
	SkipCertVerify    bool
	NextProtos        []string
	MinVersion        uint16
	Fingerprint       string // SHA-256 cert fingerprint pinning
	ClientFingerprint string // uTLS ClientHello fingerprint (e.g. chrome, firefox, ios)
	Reality           *RealityConfig
}

// VerifyPeerCertificateByFingerprint returns a TLS VerifyPeerCertificate callback
// that checks the leaf certificate SHA-256 hash matches the given hex fingerprint.
func VerifyPeerCertificateByFingerprint(fingerprint string) (func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error, error) {
	fp := strings.TrimSpace(strings.ReplaceAll(fingerprint, ":", ""))
	if fp == "" {
		return nil, nil
	}
	expected, err := hex.DecodeString(fp)
	if err != nil || len(expected) != sha256.Size {
		return nil, fmt.Errorf("invalid sha256 certificate fingerprint: %q", fingerprint)
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("empty server certificate")
		}
		sum := sha256.Sum256(rawCerts[0])
		if !bytes.Equal(sum[:], expected) {
			return errors.New("certificate fingerprint mismatch")
		}
		return nil
	}, nil
}

// StdTLSConfig builds a standard library *tls.Config from Config.
func (c *Config) StdTLSConfig() (*tls.Config, error) {
	tlsCfg := &tls.Config{
		ServerName:         c.ServerName,
		InsecureSkipVerify: c.SkipCertVerify,
		NextProtos:         c.NextProtos,
		MinVersion:         c.MinVersion,
	}
	if c.Fingerprint != "" {
		verifyFn, err := VerifyPeerCertificateByFingerprint(c.Fingerprint)
		if err != nil {
			return nil, err
		}
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = verifyFn
	}
	return tlsCfg, nil
}

// StreamTLSConn wraps conn with standard TLS, uTLS, or REALITY depending on cfg.
func StreamTLSConn(ctx context.Context, conn net.Conn, cfg *Config) (net.Conn, error) {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), C.DefaultTLSTimeout)
		defer cancel()
	}

	if cfg.Reality != nil {
		return StreamRealityConn(ctx, conn, cfg)
	}

	if cfg.ClientFingerprint != "" && !strings.EqualFold(cfg.ClientFingerprint, "none") {
		return StreamUTLSConn(ctx, conn, cfg)
	}

	tlsCfg, err := cfg.StdTLSConfig()
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tlsConn, nil
}
