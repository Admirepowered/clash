package tls

import (
	"context"
	"crypto/tls"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"

	utls "github.com/refraction-networking/utls"
)

var randomFingerprints = []utls.ClientHelloID{
	utls.HelloChrome_Auto,
	utls.HelloFirefox_Auto,
	utls.HelloSafari_Auto,
	utls.HelloIOS_Auto,
	utls.HelloEdge_Auto,
}

// ParseClientFingerprint maps a Meta client-fingerprint name to a uTLS ClientHelloID.
func ParseClientFingerprint(name string) (utls.ClientHelloID, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "none":
		return utls.ClientHelloID{}, false
	case "chrome":
		return utls.HelloChrome_Auto, true
	case "firefox":
		return utls.HelloFirefox_Auto, true
	case "safari":
		return utls.HelloSafari_Auto, true
	case "ios":
		return utls.HelloIOS_Auto, true
	case "android":
		return utls.HelloAndroid_11_OkHttp, true
	case "edge":
		return utls.HelloEdge_Auto, true
	case "360":
		return utls.Hello360_Auto, true
	case "qq":
		return utls.HelloQQ_Auto, true
	case "randomized":
		return utls.HelloRandomized, true
	case "random":
		return randomFingerprints[rand.IntN(len(randomFingerprints))], true
	default:
		return utls.ClientHelloID{}, false
	}
}

// IsValidClientFingerprint reports whether name is empty, "none", or a supported uTLS fingerprint.
func IsValidClientFingerprint(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "none" {
		return true
	}
	_, ok := ParseClientFingerprint(n)
	return ok
}

// StreamUTLSConn wraps conn using official refraction-networking/utls.
func StreamUTLSConn(ctx context.Context, conn net.Conn, cfg *Config) (net.Conn, error) {
	helloID, ok := ParseClientFingerprint(cfg.ClientFingerprint)
	if !ok {
		return nil, fmt.Errorf("unsupported client-fingerprint: %s", cfg.ClientFingerprint)
	}

	uCfg := &utls.Config{
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: cfg.SkipCertVerify,
		NextProtos:         cfg.NextProtos,
		MinVersion:         cfg.MinVersion,
	}
	if uCfg.MinVersion == 0 {
		uCfg.MinVersion = tls.VersionTLS12
	}
	if cfg.Fingerprint != "" {
		verifyFn, err := VerifyPeerCertificateByFingerprint(cfg.Fingerprint)
		if err != nil {
			return nil, err
		}
		uCfg.InsecureSkipVerify = true
		uCfg.VerifyPeerCertificate = verifyFn
	}

	uConn := utls.UClient(conn, uCfg, helloID)

	// Apply ALPN overrides to the preset spec if NextProtos is explicitly configured.
	if len(cfg.NextProtos) > 0 && helloID != utls.HelloRandomized {
		if spec, err := utls.UTLSIdToSpec(helloID); err == nil {
			for _, ext := range spec.Extensions {
				if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
					alpnExt.AlpnProtocols = cfg.NextProtos
					break
				}
			}
			_ = uConn.ApplyPreset(&spec)
		}
	}

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}
