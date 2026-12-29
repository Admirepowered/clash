//go:build windows

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/Dreamacro/clash/common/pool"
	"github.com/Dreamacro/clash/component/dialer"
	"github.com/Dreamacro/clash/component/iface"
	"github.com/Dreamacro/clash/log"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	tapAdapterClassKey = `SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}`
	tapNetworkConnKey  = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}`

	// TAP-Windows6 IOCTL codes: CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, fn, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
	tapIOCTLSetMediaStatus uint32 = (0x22 << 16) | (6 << 2)
	tapIOCTLConfigTun      uint32 = (0x22 << 16) | (10 << 2)
)

type tapAdapterInfo struct {
	guid string
	name string
}

type tapWindowsDevice struct {
	handle      windows.Handle
	readEvent   windows.Handle
	writeEvent  windows.Handle
	wMu         sync.Mutex
	ifaceName   string
	ifIndex     int
	autoRoute   bool
	prevDefault string
	autoDetect  bool
	closeOnce   sync.Once
	closed      chan struct{}
}

func openTapWindowsDevice(cfg Config) (tunDevice, error) {
	prefix, err := parsePrefixIPv4(cfg.Inet4Address)
	if err != nil {
		return nil, err
	}

	adapter, err := findTapAdapter(cfg.Device)
	if err != nil {
		log.Infoln("TAP-Windows6 adapter not found, installing embedded OpenVPN TAP-Windows6 driver...")
		if installErr := installEmbeddedTapWindows(); installErr != nil {
			return nil, installErr
		}
		// Wait up to 6s for Windows PnP to register the newly created tap0901 adapter.
		for range 12 {
			time.Sleep(500 * time.Millisecond)
			adapter, err = findTapAdapter(cfg.Device)
			if err == nil {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("tap-windows6 adapter not found after install: %w", err)
		}
	}

	var prevDefault string
	if cfg.AutoDetectInterface {
		prevDefault = dialer.DefaultInterface.Load()
		if prevDefault == "" {
			if physName := detectDefaultPhysicalInterface(adapter.name); physName != "" {
				dialer.DefaultInterface.Store(physName)
				iface.FlushCache()
				log.Infoln("TUN auto-detected outbound interface: %s", physName)
			}
		}
	}

	devPath := fmt.Sprintf(`\\.\Global\%s.tap`, adapter.guid)
	devPathPtr, err := windows.UTF16PtrFromString(devPath)
	if err != nil {
		return nil, err
	}

	handle, err := windows.CreateFile(
		devPathPtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_SYSTEM|windows.FILE_FLAG_OVERLAPPED,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("open tap-windows6 device %s (requires Administrator): %w", adapter.name, err)
	}

	readEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	writeEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(readEvent)
		_ = windows.CloseHandle(handle)
		return nil, err
	}

	dev := &tapWindowsDevice{
		handle:      handle,
		readEvent:   readEvent,
		writeEvent:  writeEvent,
		ifaceName:   adapter.name,
		autoRoute:   cfg.AutoRoute,
		prevDefault: prevDefault,
		autoDetect:  cfg.AutoDetectInterface,
		closed:      make(chan struct{}),
	}

	// Switch TAP-Windows6 kernel driver into L3 TUN mode (localIP, networkIP, netmask).
	if err := dev.ioctlConfigTun(prefix); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("tap-windows6 config tun ioctl: %w", err)
	}

	// Bring TAP link UP.
	if err := dev.ioctlSetMediaStatus(true); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("tap-windows6 set media status ioctl: %w", err)
	}

	ifIndex, err := configureTunNetwork(adapter.name, prefix, cfg.MTU, cfg.AutoRoute)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	dev.ifIndex = ifIndex

	log.Infoln("TAP-Windows6 adapter ready: %s (%s)", adapter.name, adapter.guid)
	return dev, nil
}

func (d *tapWindowsDevice) ioctl(code uint32, inBuf []byte) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev

	var outBuf [16]byte
	var returned uint32
	var inPtr *byte
	if len(inBuf) > 0 {
		inPtr = &inBuf[0]
	}
	err = windows.DeviceIoControl(
		d.handle,
		code,
		inPtr,
		uint32(len(inBuf)),
		&outBuf[0],
		uint32(len(outBuf)),
		&returned,
		&ov,
	)
	if err == windows.ERROR_IO_PENDING {
		_, err = windows.WaitForSingleObject(ev, windows.INFINITE)
		if err != nil {
			return err
		}
		err = windows.GetOverlappedResult(d.handle, &ov, &returned, false)
	}
	return err
}

func (d *tapWindowsDevice) ioctlConfigTun(prefix netip.Prefix) error {
	localIP := prefix.Addr().As4()
	netIP := prefix.Masked().Addr().As4()
	mask := net.CIDRMask(prefix.Bits(), 32)

	var buf [12]byte
	copy(buf[0:4], localIP[:])
	copy(buf[4:8], netIP[:])
	copy(buf[8:12], mask)
	return d.ioctl(tapIOCTLConfigTun, buf[:])
}

func (d *tapWindowsDevice) ioctlSetMediaStatus(connected bool) error {
	var buf [4]byte
	if connected {
		binary.LittleEndian.PutUint32(buf[:], 1)
	}
	return d.ioctl(tapIOCTLSetMediaStatus, buf[:])
}

func (d *tapWindowsDevice) ReadPacket() ([]byte, func(), error) {
	buf := pool.Get(pool.UDPBufferSize)
	_ = windows.ResetEvent(d.readEvent)

	var ov windows.Overlapped
	ov.HEvent = d.readEvent
	var done uint32

	err := windows.ReadFile(d.handle, buf, &done, &ov)
	if err == windows.ERROR_IO_PENDING {
		_, waitErr := windows.WaitForSingleObject(d.readEvent, windows.INFINITE)
		if waitErr != nil {
			pool.Put(buf)
			return nil, nil, waitErr
		}
		err = windows.GetOverlappedResult(d.handle, &ov, &done, false)
	}
	if err != nil {
		pool.Put(buf)
		select {
		case <-d.closed:
			return nil, nil, net.ErrClosed
		default:
			return nil, nil, err
		}
	}
	return buf[:done], func() { _ = pool.Put(buf) }, nil
}

func (d *tapWindowsDevice) WritePacket(pkt []byte) error {
	d.wMu.Lock()
	defer d.wMu.Unlock()

	select {
	case <-d.closed:
		return net.ErrClosed
	default:
	}

	_ = windows.ResetEvent(d.writeEvent)
	var ov windows.Overlapped
	ov.HEvent = d.writeEvent
	var done uint32

	err := windows.WriteFile(d.handle, pkt, &done, &ov)
	if err == windows.ERROR_IO_PENDING {
		_, waitErr := windows.WaitForSingleObject(d.writeEvent, windows.INFINITE)
		if waitErr != nil {
			return waitErr
		}
		err = windows.GetOverlappedResult(d.handle, &ov, &done, false)
	}
	return err
}

func (d *tapWindowsDevice) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		if d.autoRoute && d.ifIndex != 0 {
			cleanupTunRoutes(d.ifIndex)
		}
		_ = d.ioctlSetMediaStatus(false)
		_ = windows.CancelIoEx(d.handle, (*windows.Overlapped)(unsafe.Pointer(nil)))
		_ = windows.CloseHandle(d.handle)
		_ = windows.CloseHandle(d.readEvent)
		_ = windows.CloseHandle(d.writeEvent)
		if d.autoDetect && d.prevDefault == "" {
			dialer.DefaultInterface.Store("")
			iface.FlushCache()
		}
	})
	return nil
}

func findTapAdapter(preferredName string) (*tapAdapterInfo, error) {
	classKey, err := registry.OpenKey(registry.LOCAL_MACHINE, tapAdapterClassKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer classKey.Close()

	subkeys, err := classKey.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}

	var first *tapAdapterInfo
	for _, sub := range subkeys {
		k, err := registry.OpenKey(classKey, sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		compID, _, err := k.GetStringValue("ComponentId")
		if err != nil {
			k.Close()
			continue
		}
		if !strings.EqualFold(compID, "tap0901") && !strings.EqualFold(compID, `root\tap0901`) {
			k.Close()
			continue
		}
		guid, _, err := k.GetStringValue("NetCfgInstanceId")
		k.Close()
		if err != nil || guid == "" {
			continue
		}

		name := lookupAdapterName(guid)
		if name == "" {
			continue
		}
		info := &tapAdapterInfo{guid: guid, name: name}
		if preferredName != "" && strings.EqualFold(name, preferredName) {
			return info, nil
		}
		if first == nil {
			first = info
		}
	}

	if first != nil {
		return first, nil
	}
	return nil, errors.New("no tap0901 adapter found in registry")
}

func lookupAdapterName(guid string) string {
	connPath := fmt.Sprintf(`%s\%s\Connection`, tapNetworkConnKey, guid)
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, connPath, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	name, _, err := k.GetStringValue("Name")
	if err != nil {
		return ""
	}
	return name
}
