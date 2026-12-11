//go:build !windows

package tun

import "errors"

func openWintunDevice(_ Config) (tunDevice, error) {
	return nil, errors.New("wintun TUN driver is only supported on Windows")
}
