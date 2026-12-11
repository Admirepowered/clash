//go:build windows && amd64

package tun

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

//go:embed wintun_amd64.dll.gz
var embeddedWintunGZ []byte

var extractWintunOnce sync.Once
var extractWintunErr error

// ensureWintunDLL extracts the embedded official WHQL-signed wintun.dll next to the
// executable if it is not already present on disk.
func ensureWintunDLL() error {
	extractWintunOnce.Do(func() {
		dir := "."
		if exe, err := os.Executable(); err == nil {
			dir = filepath.Dir(exe)
		}
		target := filepath.Join(dir, "wintun.dll")
		if st, err := os.Stat(target); err == nil && st.Size() > 0 {
			return
		}

		gr, err := gzip.NewReader(bytes.NewReader(embeddedWintunGZ))
		if err != nil {
			extractWintunErr = fmt.Errorf("decompress embedded wintun.dll: %w", err)
			return
		}
		defer gr.Close()

		data, err := io.ReadAll(gr)
		if err != nil {
			extractWintunErr = fmt.Errorf("read embedded wintun.dll: %w", err)
			return
		}

		if err := os.WriteFile(target, data, 0o644); err != nil {
			// Fallback to current working directory if executable directory is read-only.
			if err2 := os.WriteFile("wintun.dll", data, 0o644); err2 != nil {
				extractWintunErr = fmt.Errorf("write wintun.dll: %w", err)
				return
			}
		}
	})
	return extractWintunErr
}
