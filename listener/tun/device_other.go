//go:build !windows

package tun

import "errors"

func openTunDevice(_ Config) (tunDevice, error) {
	return nil, errors.New("TUN (wintun/tap-windows6) driver is only supported on Windows")
}
