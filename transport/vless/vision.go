package vless

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/Dreamacro/clash/common/pool"
	ctls "github.com/Dreamacro/clash/component/tls"

	"github.com/gofrs/uuid/v5"
	utls "github.com/refraction-networking/utls"
)

const (
	visionPaddingContinue byte = 0x00
	visionPaddingEnd      byte = 0x01
	visionPaddingDirect   byte = 0x02

	visionMaxChunk = 8192
)

var (
	tlsClientHandshakeStart = []byte{0x16, 0x03}
	tlsServerHandshakeStart = []byte{0x16, 0x03, 0x03}
	tlsApplicationDataStart = []byte{0x17, 0x03, 0x03}
	tls13SupportedVersions  = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
)

// visionConn implements the client-side XTLS-Vision (xtls-rprx-vision) padding and direct-copy state machine.
type visionConn struct {
	net.Conn // *vless.Conn
	tlsConn  net.Conn
	rawConn  net.Conn
	uuid     uuid.UUID

	wMux              sync.Mutex
	writeFilterUUID   bool
	writePadding      bool
	writeDirect       bool
	writeFilterCount  int
	innerTLS          bool
	innerTLS13        atomic.Bool
	writeHandshakeRem int

	rMux             sync.Mutex
	readFilterUUID   bool
	readPadding      bool
	readDirect       bool
	readDirectReader io.Reader
	readInBlock      bool
	readFilterCount  int
	readCmd          byte
	readContentRem   int
	readPaddingRem   int
	readBuf          bytes.Buffer
}

func newVisionConn(vlessConn *Conn, tlsConn, rawConn net.Conn, id uuid.UUID) *visionConn {
	return &visionConn{
		Conn:             vlessConn,
		tlsConn:          tlsConn,
		rawConn:          rawConn,
		uuid:             id,
		writeFilterUUID:  true,
		writePadding:     true,
		writeFilterCount: 8,
		readFilterUUID:   true,
		readPadding:      true,
		readFilterCount:  8,
		readCmd:          visionPaddingContinue,
	}
}

func (v *visionConn) inspectInnerTLS(p []byte) {
	if v.writeFilterCount <= 0 {
		return
	}
	v.writeFilterCount--
	if len(p) >= 6 && bytes.HasPrefix(p, tlsClientHandshakeStart) && p[5] == 0x01 {
		v.innerTLS = true
	}
	if len(p) >= 6 && bytes.HasPrefix(p, tlsServerHandshakeStart) && p[5] == 0x02 {
		v.innerTLS = true
		if bytes.Contains(p, tls13SupportedVersions) {
			v.innerTLS13.Store(true)
		}
	}
}

func (v *visionConn) inspectServerTLS(p []byte) {
	if v.readFilterCount <= 0 || v.innerTLS13.Load() {
		return
	}
	v.readFilterCount--
	if bytes.Contains(p, tls13SupportedVersions) {
		v.innerTLS13.Store(true)
	}
}

func (v *visionConn) canDirectCopy() bool {
	if v.rawConn == nil {
		return false
	}
	_, _, ok := extractTLSBuffers(v.tlsConn)
	return ok
}

func (v *visionConn) Write(p []byte) (int, error) {
	v.wMux.Lock()
	defer v.wMux.Unlock()

	if v.writeDirect {
		return v.rawConn.Write(p)
	}
	if !v.writePadding {
		return v.Conn.Write(p)
	}

	v.inspectInnerTLS(p)

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > visionMaxChunk {
			chunk = p[:visionMaxChunk]
		}
		p = p[len(chunk):]

		cmd := visionPaddingContinue
		switchDirect := false

		if v.innerTLS && bytes.HasPrefix(chunk, tlsApplicationDataStart) {
			if v.innerTLS13.Load() && v.canDirectCopy() {
				cmd = visionPaddingDirect
				switchDirect = true
			} else {
				cmd = visionPaddingEnd
			}
			v.writePadding = false
		} else if !v.innerTLS && len(p) == 0 {
			cmd = visionPaddingEnd
			v.writePadding = false
		}

		padLen := visionPaddingLen(len(chunk), cmd == visionPaddingContinue && v.innerTLS)
		var out []byte
		buf := pool.GetBytesBuffer()
		if v.writeFilterUUID {
			buf.PutSlice(v.uuid[:])
			v.writeFilterUUID = false
		}
		buf.PutUint8(cmd)
		buf.PutUint16be(uint16(len(chunk)))
		buf.PutUint16be(uint16(padLen))
		buf.PutSlice(chunk)
		if padLen > 0 {
			pad := make([]byte, padLen)
			_, _ = rand.Read(pad)
			buf.PutSlice(pad)
		}
		out = buf.Bytes()

		if _, err := v.Conn.Write(out); err != nil {
			pool.PutBytesBuffer(buf)
			return total, err
		}
		pool.PutBytesBuffer(buf)
		total += len(chunk)

		if switchDirect {
			v.writeDirect = true
			if len(p) > 0 {
				n, err := v.rawConn.Write(p)
				return total + n, err
			}
		}
	}
	return total, nil
}

func (v *visionConn) Read(p []byte) (int, error) {
	v.rMux.Lock()
	defer v.rMux.Unlock()

	if v.readBuf.Len() > 0 {
		return v.readBuf.Read(p)
	}
	if v.readDirect {
		return v.readDirectReader.Read(p)
	}
	if !v.readPadding {
		return v.Conn.Read(p)
	}

	for {
		// 1. Read content bytes of the current block FIRST (wire order: header -> content -> padding).
		if v.readContentRem > 0 {
			toRead := v.readContentRem
			if toRead > len(p) {
				toRead = len(p)
			}
			n, err := v.Conn.Read(p[:toRead])
			v.readContentRem -= n
			if n > 0 {
				v.inspectServerTLS(p[:n])
			}
			return n, err
		}

		// 2. Drain trailing padding bytes after all content of the current block has been read.
		if v.readPaddingRem > 0 {
			discard := pool.Get(v.readPaddingRem)
			n, err := io.ReadFull(v.Conn, discard[:v.readPaddingRem])
			pool.Put(discard)
			v.readPaddingRem -= n
			if err != nil {
				return 0, err
			}
		}

		// 3. Finalize block command (handles both padLen > 0 and padLen == 0).
		if v.readInBlock {
			v.readInBlock = false
			if v.readCmd == visionPaddingEnd {
				v.readPadding = false
				return v.Conn.Read(p)
			}
			if v.readCmd == visionPaddingDirect {
				v.switchReadDirect()
				return v.readDirectReader.Read(p)
			}
		}

		// 4. Start of a new Vision padded block: optional 16-byte UUID on first block.
		if v.readFilterUUID {
			var idBuf [16]byte
			if _, err := io.ReadFull(v.Conn, idBuf[:]); err != nil {
				return 0, err
			}
			v.readFilterUUID = false
			if idBuf != v.uuid {
				// Peer sent unpadded data directly (fallback compatibility).
				v.readPadding = false
				v.readBuf.Write(idBuf[:])
				return v.readBuf.Read(p)
			}
		}

		// 5-byte Vision block header: cmd(1) + contentLen(2) + paddingLen(2)
		var hdr [5]byte
		if _, err := io.ReadFull(v.Conn, hdr[:]); err != nil {
			return 0, err
		}
		v.readCmd = hdr[0]
		v.readContentRem = int(binary.BigEndian.Uint16(hdr[1:3]))
		v.readPaddingRem = int(binary.BigEndian.Uint16(hdr[3:5]))
		v.readInBlock = true
	}
}

func (v *visionConn) switchReadDirect() {
	v.readPadding = false
	v.readDirect = true

	var readers []io.Reader
	if input, rawInput, ok := extractTLSBuffers(v.tlsConn); ok {
		if input != nil && input.Len() > 0 {
			data, _ := io.ReadAll(input)
			if len(data) > 0 {
				readers = append(readers, bytes.NewReader(data))
			}
		}
		if rawInput != nil && rawInput.Len() > 0 {
			data := make([]byte, rawInput.Len())
			_, _ = rawInput.Read(data)
			if len(data) > 0 {
				readers = append(readers, bytes.NewReader(data))
			}
		}
	}
	if v.rawConn != nil {
		readers = append(readers, v.rawConn)
	} else {
		readers = append(readers, v.Conn)
	}
	if len(readers) == 1 {
		v.readDirectReader = readers[0]
	} else {
		v.readDirectReader = io.MultiReader(readers...)
	}
}

func visionPaddingLen(contentLen int, longPad bool) int {
	if longPad && contentLen < 900 {
		n, _ := rand.Int(rand.Reader, big.NewInt(500))
		return int(n.Int64()) + 900 - contentLen
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(256))
	return int(n.Int64())
}

// extractTLSBuffers safely locates Go crypto/tls or uTLS internal input/rawInput buffers
// for XTLS-Vision direct-copy handoff.
func extractTLSBuffers(c net.Conn) (input *bytes.Reader, rawInput *bytes.Buffer, ok bool) {
	var v reflect.Value
	switch tc := c.(type) {
	case *tls.Conn:
		v = reflect.ValueOf(tc).Elem()
	case *utls.UConn:
		if tc.Conn == nil {
			return nil, nil, false
		}
		v = reflect.ValueOf(tc.Conn).Elem()
	case *ctls.RealityConn:
		if tc.UConn == nil || tc.UConn.Conn == nil {
			return nil, nil, false
		}
		v = reflect.ValueOf(tc.UConn.Conn).Elem()
	default:
		return nil, nil, false
	}

	rawField := v.FieldByName("rawInput")
	inField := v.FieldByName("input")
	if !rawField.IsValid() || !inField.IsValid() {
		return nil, nil, false
	}
	if rawField.Type() != reflect.TypeOf(bytes.Buffer{}) || inField.Type() != reflect.TypeOf(bytes.Reader{}) {
		return nil, nil, false
	}

	rawPtr := (*bytes.Buffer)(unsafe.Pointer(rawField.UnsafeAddr()))
	inPtr := (*bytes.Reader)(unsafe.Pointer(inField.UnsafeAddr()))
	return inPtr, rawPtr, true
}
