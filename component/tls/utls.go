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
		ServerName:                         cfg.ServerName,
		InsecureSkipVerify:                 cfg.SkipCertVerify,
		NextProtos:                         cfg.NextProtos,
		MinVersion:                         cfg.MinVersion,
		PreferSkipResumptionOnNilExtension: true,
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

	// ApplyPreset only takes effect with utls.HelloCustom; otherwise BuildHandshakeState
	// overwrites the custom spec with applyPresetByID(helloID) and ignores NextProtos.
	// Also sanitize randomized specs so SupportedCurves never advertises a PQ hybrid curve
	// absent from KeyShares (which triggers an unsupported HRR curve error in utls v1.8.2).
	var uConn *utls.UConn
	targetID := helloID
	if helloID == utls.HelloRandomized && len(cfg.NextProtos) > 0 {
		targetID = utls.HelloRandomizedALPN
	}
	if len(cfg.NextProtos) > 0 || helloID == utls.HelloRandomized {
		if spec, err := utls.UTLSIdToSpec(targetID); err == nil {
			sanitizeSpecCurves(&spec)
			if len(cfg.NextProtos) > 0 {
				setSpecALPN(&spec, cfg.NextProtos)
			}
			uConn = utls.UClient(conn, uCfg, utls.HelloCustom)
			if err := uConn.ApplyPreset(&spec); err != nil {
				return nil, fmt.Errorf("utls apply preset: %w", err)
			}
		} else {
			uConn = utls.UClient(conn, uCfg, targetID)
		}
	} else {
		uConn = utls.UClient(conn, uCfg, helloID)
	}

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}

// sanitizeSpecCurves removes post-quantum hybrid groups from SupportedCurves if they
// are not also offered in KeyShares, preventing TLS 1.3 HelloRetryRequest failures
// in utls when a server selects a PQ group that was not pre-shared.
func sanitizeSpecCurves(spec *utls.ClientHelloSpec) {
	keyShareGroups := make(map[utls.CurveID]bool)
	for _, ext := range spec.Extensions {
		if ks, ok := ext.(*utls.KeyShareExtension); ok {
			for _, share := range ks.KeyShares {
				keyShareGroups[share.Group] = true
			}
		}
	}
	for _, ext := range spec.Extensions {
		sc, ok := ext.(*utls.SupportedCurvesExtension)
		if !ok {
			continue
		}
		filtered := sc.Curves[:0]
		for _, c := range sc.Curves {
			if (c == utls.X25519MLKEM768 || c == utls.X25519Kyber768Draft00) && !keyShareGroups[c] {
				continue
			}
			filtered = append(filtered, c)
		}
		sc.Curves = filtered
	}
}
