//go:build windows

package tun

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEmbeddedTapInstallerValidPE(t *testing.T) {
	gr, err := gzip.NewReader(bytes.NewReader(embeddedTapInstallerGZ))
	require.NoError(t, err)
	defer gr.Close()

	data, err := io.ReadAll(gr)
	require.NoError(t, err)
	require.Greater(t, len(data), 500*1024)
	// Windows PE header starts with "MZ"
	require.Equal(t, []byte("MZ"), data[:2])
}

func TestTapIOCTLConstants(t *testing.T) {
	require.Equal(t, uint32(0x00220018), tapIOCTLSetMediaStatus)
	require.Equal(t, uint32(0x00220028), tapIOCTLConfigTun)
}
