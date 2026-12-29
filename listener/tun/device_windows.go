//go:build windows

package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/iface"
	"github.com/Dreamacro/clash/log"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

const wintunRingCapacity = 0x400000 // 4 MiB ring buffer (low memory)

type wintunDevice struct {
	adapter     *wintun.Adapter
	session     wintun.Session
	readWait    windows.Handle
	ifaceName   string
	ifIndex     int
	autoRoute   bool
	prevDefault string
	autoDetect  bool
	closeOnce   sync.Once
	closed      chan struct{}
}

func openTunDevice(cfg Config) (tunDevice, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Driver)) {
	case "", "wintun":
		return openWintunDevice(cfg)
	case "tap", "tap-windows", "tap-windows6":
		return openTapWindowsDevice(cfg)
	default:
		return nil, fmt.Errorf("unsupported tun driver %q (supported: wintun, tap)", cfg.Driver)
	}
}

func openWintunDevice(cfg Config) (tunDevice, error) {
	if err := ensureWintunDLL(); err != nil {
		return nil, err
	}

	prefix, err := parsePrefixIPv4(cfg.Inet4Address)
	if err != nil {
		return nil, err
	}

	var prevDefault string
	if cfg.AutoDetectInterface {
		prevDefault = dialer.DefaultInterface.Load()
		if prevDefault == "" {
			if physName := detectDefaultPhysicalInterface(cfg.Device); physName != "" {
				dialer.DefaultInterface.Store(physName)
				iface.FlushCache()
				log.Infoln("TUN auto-detected outbound interface: %s", physName)
			}
		}
	}

	adapter, err := wintun.CreateAdapter(cfg.Device, "Clash", nil)
	if err != nil {
		return nil, fmt.Errorf("wintun create adapter (requires Administrator & wintun.dll): %w", err)
	}

	session, err := adapter.StartSession(wintunRingCapacity)
	if err != nil {
		_ = adapter.Close()
		return nil, fmt.Errorf("wintun start session: %w", err)
	}

	dev := &wintunDevice{
		adapter:     adapter,
		session:     session,
		readWait:    session.ReadWaitEvent(),
		ifaceName:   cfg.Device,
		autoRoute:   cfg.AutoRoute,
		prevDefault: prevDefault,
		autoDetect:  cfg.AutoDetectInterface,
		closed:      make(chan struct{}),
	}

	ifIndex, err := configureTunNetwork(dev.ifaceName, prefix, cfg.MTU, cfg.AutoRoute)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	dev.ifIndex = ifIndex

	return dev, nil
}

func configureTunNetwork(ifaceName string, prefix netip.Prefix, mtu int, autoRoute bool) (int, error) {
	ip := prefix.Addr().String()
	mask := net.IP(net.CIDRMask(prefix.Bits(), 32)).String()

	// Set IPv4 address on TUN adapter.
	if err := runHiddenCmd("netsh", "interface", "ip", "set", "address",
		fmt.Sprintf("name=%s", ifaceName), "static", ip, mask); err != nil {
		return 0, fmt.Errorf("tun set ip: %w", err)
	}

	// Set MTU (best effort).
	_ = runHiddenCmd("netsh", "interface", "ipv4", "set", "subinterface",
		ifaceName, fmt.Sprintf("mtu=%d", mtu), "store=active")

	// Set DNS on TUN interface to peer IP (e.g. 198.18.0.2) so Windows sends DNS queries into TUN.
	dnsIP := prefix.Addr().Next().String()
	_ = runHiddenCmd("netsh", "interface", "ip", "set", "dns",
		fmt.Sprintf("name=%s", ifaceName), "static", dnsIP, "validate=no")

	// Find interface index for routing.
	var ifIndex int
	if netIf, err := net.InterfaceByName(ifaceName); err == nil {
		ifIndex = netIf.Index
	}

	if autoRoute {
		if ifIndex == 0 {
			return 0, errors.New("tun auto-route: failed to resolve tun interface index")
		}
		ifStr := strconv.Itoa(ifIndex)
		// Split default route 0.0.0.0/1 + 128.0.0.0/1 overrides default gateway cleanly without deleting it.
		if err := runHiddenCmd("route", "add", "0.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "metric", "5", "if", ifStr); err != nil {
			return 0, fmt.Errorf("tun add route 0.0.0.0/1: %w", err)
		}
		if err := runHiddenCmd("route", "add", "128.0.0.0", "mask", "128.0.0.0", "0.0.0.0", "metric", "5", "if", ifStr); err != nil {
			_ = runHiddenCmd("route", "delete", "0.0.0.0", "mask", "128.0.0.0", "if", ifStr)
			return 0, fmt.Errorf("tun add route 128.0.0.0/1: %w", err)
		}
	}
	return ifIndex, nil
}

func cleanupTunRoutes(ifIndex int) {
	ifStr := strconv.Itoa(ifIndex)
	_ = runHiddenCmd("route", "delete", "0.0.0.0", "mask", "128.0.0.0", "if", ifStr)
	_ = runHiddenCmd("route", "delete", "128.0.0.0", "mask", "128.0.0.0", "if", ifStr)
}

func (d *wintunDevice) ReadPacket() ([]byte, func(), error) {
	for {
		pkt, err := d.session.ReceivePacket()
		if err == nil {
			return pkt, func() { d.session.ReleaseReceivePacket(pkt) }, nil
		}
		if err == windows.ERROR_NO_MORE_ITEMS {
			select {
			case <-d.closed:
				return nil, nil, net.ErrClosed
			default:
			}
			_, _ = windows.WaitForSingleObject(d.readWait, 200)
			continue
		}
		return nil, nil, err
	}
}

func (d *wintunDevice) WritePacket(pkt []byte) error {
	buf, err := d.session.AllocateSendPacket(len(pkt))
	if err != nil {
		return err
	}
	copy(buf, pkt)
	d.session.SendPacket(buf)
	return nil
}

func (d *wintunDevice) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		if d.autoRoute && d.ifIndex != 0 {
			cleanupTunRoutes(d.ifIndex)
		}
		d.session.End()
		_ = d.adapter.Close()
		if d.autoDetect && d.prevDefault == "" {
			dialer.DefaultInterface.Store("")
			iface.FlushCache()
		}
	})
	return nil
}

func detectDefaultPhysicalInterface(excludeName string) string {
	conn, err := net.Dial("udp4", "8.8.8.8:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	localIP := conn.LocalAddr().(*net.UDPAddr).IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if strings.EqualFold(ifc.Name, excludeName) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.Equal(localIP) {
				return ifc.Name
			}
		}
	}
	return ""
}

func runHiddenCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v failed: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
