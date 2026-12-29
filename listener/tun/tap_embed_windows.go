//go:build windows

package tun

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

//go:embed tap_windows_installer.exe.gz
var embeddedTapInstallerGZ []byte

// installEmbeddedTapWindows extracts the embedded official OpenVPN WHQL-signed
// TAP-Windows6 installer to a temporary path and runs a silent install (/S).
func installEmbeddedTapWindows() error {
	gr, err := gzip.NewReader(bytes.NewReader(embeddedTapInstallerGZ))
	if err != nil {
		return fmt.Errorf("decompress embedded tap-windows installer: %w", err)
	}
	defer gr.Close()

	data, err := io.ReadAll(gr)
	if err != nil {
		return fmt.Errorf("read embedded tap-windows installer: %w", err)
	}

	tmpPath := filepath.Join(os.TempDir(), "clash-tap-windows-9.24.7-I601-Win10.exe")
	if err := os.WriteFile(tmpPath, data, 0o700); err != nil {
		return fmt.Errorf("write temp tap-windows installer: %w", err)
	}
	defer os.Remove(tmpPath)

	if err := runHiddenCmd(tmpPath, "/S"); err != nil {
		return fmt.Errorf("silent install tap-windows driver (requires Administrator): %w", err)
	}
	return nil
}
