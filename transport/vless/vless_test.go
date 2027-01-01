package vless

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVLESSStreamAndUDPRoundTrip(t *testing.T) {
	cli, err := NewClient(Config{UUID: "b831381d-6324-4d53-ad4f-8cda48b30811"})
	require.NoError(t, err)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	dst := &DstAddr{
		AddrType: AtypIPv4,
		Addr:     []byte{1, 1, 1, 1},
		Port:     443,
	}
	vc, err := cli.StreamConn(c1, nil, dst)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		// Read VLESS v0 header: ver(1) + uuid(16) + addonsLen(1) + cmd(1) + port(2) + atyp(1) + ip4(4)
		hdr := make([]byte, 1+16+1+1+2+1+4)
		if _, err := io.ReadFull(c2, hdr); err != nil {
			done <- err
			return
		}
		if hdr[0] != Version || hdr[18] != CommandTCP {
			done <- io.ErrUnexpectedEOF
			return
		}
		// Read payload
		payload := make([]byte, 5)
		if _, err := io.ReadFull(c2, payload); err != nil {
			done <- err
			return
		}
		// Write VLESS response header (ver=0, addonsLen=0) + echo
		_, err := c2.Write(append([]byte{0x00, 0x00}, bytes.ToUpper(payload)...))
		done <- err
	}()

	_, err = vc.Write([]byte("hello"))
	require.NoError(t, err)

	resp := make([]byte, 5)
	_, err = io.ReadFull(vc, resp)
	require.NoError(t, err)
	require.Equal(t, "HELLO", string(resp))
	require.NoError(t, <-done)
}

func TestXUDPPacketRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	clientPC := NewXUDPPacketConn(c1)

	errCh := make(chan error, 1)
	go func() {
		var metaLenBuf [2]byte
		if _, err := io.ReadFull(c2, metaLenBuf[:]); err != nil {
			errCh <- err
			return
		}
		metaLen := int(binary.BigEndian.Uint16(metaLenBuf[:]))
		meta := make([]byte, metaLen)
		if _, err := io.ReadFull(c2, meta); err != nil {
			errCh <- err
			return
		}
		var dataLenBuf [2]byte
		if _, err := io.ReadFull(c2, dataLenBuf[:]); err != nil {
			errCh <- err
			return
		}
		dataLen := int(binary.BigEndian.Uint16(dataLenBuf[:]))
		data := make([]byte, dataLen)
		if _, err := io.ReadFull(c2, data); err != nil {
			errCh <- err
			return
		}
		// Echo back an XUDP reply frame (meta without globalID)
		replyMeta := meta[:8+4]
		var out bytes.Buffer
		_ = binary.Write(&out, binary.BigEndian, uint16(len(replyMeta)))
		out.Write(replyMeta)
		_ = binary.Write(&out, binary.BigEndian, uint16(len(data)))
		out.Write(data)
		_, err := c2.Write(out.Bytes())
		errCh <- err
	}()

	target := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	n, err := clientPC.WriteTo([]byte("dns-query"), target)
	require.NoError(t, err)
	require.Equal(t, 9, n)

	buf := make([]byte, 64)
	n, addr, err := clientPC.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "dns-query", string(buf[:n]))
	require.Equal(t, "8.8.8.8:53", addr.String())
	require.NoError(t, <-errCh)
}

func TestVisionExtractTLSBuffersOnGo126(t *testing.T) {
	// Verify reflect/unsafe TLS buffer extraction succeeds cleanly on current Go runtime.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	sConn, cConn := net.Pipe()
	defer sConn.Close()
	defer cConn.Close()

	go func() {
		srv := tls.Server(sConn, &tls.Config{Certificates: []tls.Certificate{cert}})
		_ = srv.Handshake()
		_ = srv.Close()
	}()

	cli := tls.Client(cConn, &tls.Config{InsecureSkipVerify: true})
	require.NoError(t, cli.Handshake())
	in, rawIn, ok := extractTLSBuffers(cli)
	require.True(t, ok, "extractTLSBuffers must work on Go 1.26 *tls.Conn")
	require.NotNil(t, in)
	require.NotNil(t, rawIn)
}

func TestVisionPaddingReadOrderAndZeroPadTransition(t *testing.T) {
	cli, err := NewClient(Config{UUID: "b831381d-6324-4d53-ad4f-8cda48b30811", Flow: XRV})
	require.NoError(t, err)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	vc, err := cli.StreamConn(c1, nil, &DstAddr{
		AddrType: AtypIPv4,
		Addr:     []byte{1, 1, 1, 1},
		Port:     443,
	})
	require.NoError(t, err)

	uid := cli.UUID()
	errCh := make(chan error, 1)
	go func() {
		// Drain client request so Write doesn't block
		tmp := make([]byte, 2048)
		_, _ = c2.Read(tmp)

		// Write VLESS response header (ver=0, addonsLen=0)
		// + Block 1: UUID(16) + cmd=Continue(0x00) + contentLen=5 + padLen=12 + "HELLO" + 12 random padding bytes
		// + Block 2: cmd=End(0x01) + contentLen=6 + padLen=0 + "-WORLD" (zero padding!)
		// + Unpadded trailing raw bytes: "!"
		var wire bytes.Buffer
		wire.Write([]byte{0x00, 0x00})
		wire.Write(uid[:])
		wire.WriteByte(visionPaddingContinue)
		_ = binary.Write(&wire, binary.BigEndian, uint16(5))
		_ = binary.Write(&wire, binary.BigEndian, uint16(12))
		wire.WriteString("HELLO")
		wire.Write(bytes.Repeat([]byte{0xAA}, 12))
		wire.WriteByte(visionPaddingEnd)
		_ = binary.Write(&wire, binary.BigEndian, uint16(6))
		_ = binary.Write(&wire, binary.BigEndian, uint16(0))
		wire.WriteString("-WORLD")
		wire.WriteString("!")
		_, err := c2.Write(wire.Bytes())
		errCh <- err
	}()

	_, err = vc.Write([]byte("ping"))
	require.NoError(t, err)

	got := make([]byte, 12)
	_, err = io.ReadFull(vc, got)
	require.NoError(t, err)
	require.Equal(t, "HELLO-WORLD!", string(got))
	require.NoError(t, <-errCh)
}
