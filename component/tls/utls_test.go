package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func selfSignedCert(t *testing.T) stdtls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return stdtls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestStreamUTLSConnRespectsNextProtos(t *testing.T) {
	cert := selfSignedCert(t)
	srvCfg := &stdtls.Config{
		Certificates: []stdtls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	for _, fp := range []string{"ios", "chrome", "safari", "firefox", "edge", "randomized"} {
		t.Run(fp, func(t *testing.T) {
			runs := 1
			if fp == "randomized" {
				runs = 25
			}
			for range runs {
				srvErr := make(chan error, 1)
				srvProto := make(chan string, 1)
				go func() {
					serverRaw, err := ln.Accept()
					if err != nil {
						srvErr <- err
						return
					}
					defer serverRaw.Close()
					sc := stdtls.Server(serverRaw, srvCfg)
					err = sc.Handshake()
					if err == nil {
						srvProto <- sc.ConnectionState().NegotiatedProtocol
					}
					srvErr <- err
				}()

				clientRaw, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				cc, err := StreamUTLSConn(ctx, clientRaw, &Config{
					ServerName:        "localhost",
					SkipCertVerify:    true,
					NextProtos:        []string{"http/1.1"},
					ClientFingerprint: fp,
				})
				cancel()
				if err != nil {
					_ = clientRaw.Close()
					t.Fatalf("StreamUTLSConn(%s) failed: %v", fp, err)
				}
				_ = cc.Close()
				_ = clientRaw.Close()

				if err := <-srvErr; err != nil {
					t.Fatalf("server handshake failed: %v", err)
				}
				gotSrv := <-srvProto
				if gotSrv != "http/1.1" {
					t.Fatalf("fingerprint %s negotiated %q on server, want %q", fp, gotSrv, "http/1.1")
				}
				uConn, ok := cc.(*utls.UConn)
				if !ok {
					t.Fatalf("expected *utls.UConn")
				}
				if got := uConn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
					t.Fatalf("fingerprint %s negotiated %q on client, want %q", fp, got, "http/1.1")
				}
			}
		})
	}
}
