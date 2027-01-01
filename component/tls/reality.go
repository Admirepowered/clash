package tls

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

// RealityConn wraps a uTLS connection authenticated with the XTLS REALITY handshake.
type RealityConn struct {
	*utls.UConn
}

// StreamRealityConn performs a client-side XTLS REALITY handshake using official uTLS + Go stdlib crypto.
func StreamRealityConn(ctx context.Context, conn net.Conn, cfg *Config) (*RealityConn, error) {
	if cfg.Reality == nil || len(cfg.Reality.PublicKey) != 32 {
		return nil, errors.New("invalid reality config")
	}

	helloID := utls.HelloChrome_Auto
	if cfg.ClientFingerprint != "" {
		if parsed, ok := ParseClientFingerprint(cfg.ClientFingerprint); ok {
			helloID = parsed
		} else {
			return nil, fmt.Errorf("unsupported reality client-fingerprint: %s", cfg.ClientFingerprint)
		}
	}

	var authKey []byte
	var verified bool

	uCfg := &utls.Config{
		ServerName:                         cfg.ServerName,
		InsecureSkipVerify:                 true,
		SessionTicketsDisabled:             true,
		NextProtos:                         cfg.NextProtos,
		PreferSkipResumptionOnNilExtension: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || len(authKey) == 0 {
				return errors.New("reality: missing certificate or auth key")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("reality: parse certificate: %w", err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return errors.New("reality: server certificate is not temporary ed25519 (fallback detected)")
			}
			h := hmac.New(sha512.New, authKey)
			h.Write(pub)
			if !bytes.Equal(h.Sum(nil), cert.Signature) {
				return errors.New("reality: server certificate signature verification failed")
			}
			verified = true
			return nil
		},
	}

	// ApplyPreset requires utls.HelloCustom so BuildHandshakeState does not overwrite
	// our stripped MLKEM key shares or ALPN overrides.
	var uConn *utls.UConn
	targetID := helloID
	if helloID == utls.HelloRandomized && len(cfg.NextProtos) > 0 {
		targetID = utls.HelloRandomizedALPN
	}
	needsCustomSpec := !cfg.Reality.SupportX25519MLKEM768 || len(cfg.NextProtos) > 0 || helloID == utls.HelloRandomized
	if needsCustomSpec {
		if spec, err := utls.UTLSIdToSpec(targetID); err == nil {
			if !cfg.Reality.SupportX25519MLKEM768 {
				stripMLKEM(&spec)
			} else {
				sanitizeSpecCurves(&spec)
			}
			if len(cfg.NextProtos) > 0 {
				setSpecALPN(&spec, cfg.NextProtos)
			}
			uConn = utls.UClient(conn, uCfg, utls.HelloCustom)
			if err := uConn.ApplyPreset(&spec); err != nil {
				return nil, fmt.Errorf("reality: apply preset: %w", err)
			}
		}
	}
	if uConn == nil {
		uConn = utls.UClient(conn, uCfg, targetID)
	}

	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality: build handshake state: %w", err)
	}

	hello := uConn.HandshakeState.Hello
	// Ensure 32-byte zeroed SessionId in hello.Raw for AEAD AAD calculation.
	hello.SessionId = make([]byte, 32)
	if err := uConn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("reality: marshal client hello: %w", err)
	}

	if len(hello.Raw) < 71 {
		return nil, errors.New("reality: client hello too short")
	}

	ecdheKey := extractX25519Key(uConn)
	if ecdheKey == nil {
		return nil, errors.New("reality: client hello does not contain an X25519 key share")
	}

	serverPub, err := ecdh.X25519().NewPublicKey(cfg.Reality.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("reality: invalid server public key: %w", err)
	}

	sharedSecret, err := ecdheKey.ECDH(serverPub)
	if err != nil {
		return nil, fmt.Errorf("reality: ecdh failed: %w", err)
	}

	authKey, err = hkdf.Key(sha256.New, sharedSecret, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, fmt.Errorf("reality: hkdf failed: %w", err)
	}

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Build 16-byte REALITY auth payload inside hello.SessionId:
	// [0..2]: client version (1.8.4), [3]: reserved, [4..7]: unix timestamp, [8..15]: short-id
	var plain [16]byte
	plain[0] = 1
	plain[1] = 8
	plain[2] = 4
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], cfg.Reality.ShortID)

	// Zero the 32-byte SessionId in hello.Raw before using hello.Raw as AAD.
	clear(hello.Raw[39:71])
	sealed := aead.Seal(hello.SessionId[:0], hello.Random[20:], plain[:], hello.Raw)
	copy(hello.Raw[39:71], sealed)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("reality: handshake failed: %w", err)
	}
	if !verified {
		_ = uConn.Close()
		return nil, errors.New("reality: server did not present valid reality certificate")
	}
	return &RealityConn{UConn: uConn}, nil
}

func extractX25519Key(uConn *utls.UConn) *ecdh.PrivateKey {
	if uConn.HandshakeState.State13.KeyShareKeys != nil {
		if k := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe; k != nil && k.Curve() == ecdh.X25519() {
			return k
		}
		if k := uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe; k != nil && k.Curve() == ecdh.X25519() {
			return k
		}
	}
	if k := uConn.HandshakeState.State13.EcdheKey; k != nil && k.Curve() == ecdh.X25519() {
		return k
	}
	return nil
}

func stripMLKEM(spec *utls.ClientHelloSpec) {
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.KeyShareExtension:
			filtered := e.KeyShares[:0]
			for _, ks := range e.KeyShares {
				if ks.Group == utls.X25519MLKEM768 || ks.Group == utls.X25519Kyber768Draft00 {
					continue
				}
				filtered = append(filtered, ks)
			}
			hasX25519 := false
			for _, ks := range filtered {
				if ks.Group == utls.X25519 {
					hasX25519 = true
					break
				}
			}
			if !hasX25519 {
				filtered = append(filtered, utls.KeyShare{Group: utls.X25519})
			}
			e.KeyShares = filtered
		case *utls.SupportedCurvesExtension:
			filtered := e.Curves[:0]
			for _, c := range e.Curves {
				if c == utls.X25519MLKEM768 || c == utls.X25519Kyber768Draft00 {
					continue
				}
				filtered = append(filtered, c)
			}
			e.Curves = filtered
		}
	}
}

func setSpecALPN(spec *utls.ClientHelloSpec, alpn []string) {
	cloned := append([]string(nil), alpn...)
	for _, ext := range spec.Extensions {
		if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
			alpnExt.AlpnProtocols = cloned
			return
		}
	}
	spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: cloned})
}
