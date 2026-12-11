//go:build windows && !amd64

package tun

func ensureWintunDLL() error {
	return nil
}
