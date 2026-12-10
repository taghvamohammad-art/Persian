//go:build windows

package pvcore

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const WinSstpName = "Persian VPN SSTP"

// sstpOn: the running SSTP session (for the counters and Check).
var sstpOn *SstpConn

// StartSstpWindows: the engine's own SSTP client (sstpclient.go) on a
// Wintun adapter, set up as for AmneziaWG: the address the router gave, two
// half-default routes, a host route to the router on the real network, and
// the router's DNS (or public ones).
func StartSstpWindows(host string, port int, pins []string, user, pass string) error {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ips, lerr := net.LookupIP(host)
		if lerr != nil || len(ips) == 0 {
			return fmt.Errorf("sstp: %s: %v", host, lerr)
		}
		for _, a := range ips {
			if a4 := a.To4(); a4 != nil {
				ip = netip.AddrFrom4([4]byte(a4))
				break
			}
		}
	}
	if !ip.Is4() {
		return fmt.Errorf("sstp: no IPv4 address for %s", host)
	}
	family := winipcfg.AddressFamily(windows.AF_INET)
	realLUID, gateway, err := realDefaultRoute()
	if err != nil {
		return fmt.Errorf("sstp: %w", err)
	}
	s, err := DialSstp(ip.String(), port, pins, user, pass, 25*time.Second, nil)
	if err != nil {
		return err
	}
	tdev, err := tun.CreateTUN(WinSstpName, sstpMRU)
	if err != nil {
		s.Close()
		return fmt.Errorf("sstp adapter: %w", err)
	}
	luid := winipcfg.LUID(tdev.(*tun.NativeTun).LUID())
	hostRoute := netip.PrefixFrom(ip, 32)
	cleanup := func() {
		s.Close()
		tdev.Close()
		realLUID.DeleteRoute(hostRoute, gateway)
		sstpOn = nil
	}
	fail := func(what string, err error) error {
		cleanup()
		return fmt.Errorf("sstp %s: %w", what, err)
	}
	if err := luid.SetIPAddresses([]netip.Prefix{netip.PrefixFrom(s.LocalIP, 32)}); err != nil {
		return fail("address", err)
	}
	if ipif, err := luid.IPInterface(family); err == nil {
		ipif.UseAutomaticMetric = false
		ipif.Metric = 1
		ipif.NLMTU = sstpMRU
		ipif.Set()
	}
	if err := realLUID.AddRoute(hostRoute, gateway, 0); err != nil && err != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return fail("router route", err)
	}
	zero := netip.IPv4Unspecified()
	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := luid.AddRoute(netip.MustParsePrefix(half), zero, 0); err != nil {
			return fail("route", err)
		}
	}
	var dns []netip.Addr
	for _, d := range s.DNS {
		if d.IsValid() && !d.IsUnspecified() {
			dns = append(dns, d)
		}
	}
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}
	if err := luid.SetDNS(family, dns, nil); err != nil {
		return fail("dns", err)
	}

	// adapter -> router
	go func() {
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			n, err := tdev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				p := bufs[i][:sizes[i]]
				if len(p) == 0 || p[0]>>4 != 4 {
					continue // IPv4 only
				}
				if s.WriteIP(p) != nil {
					return
				}
			}
		}
	}()
	// router -> adapter
	go func() {
		for {
			p, err := s.ReadIP()
			if err != nil {
				return
			}
			tdev.Write([][]byte{p}, 0)
		}
	}()
	sstpOn = s
	running = "sstp"
	extraStop = cleanup
	return nil
}

// SstpAlive: false once the running SSTP session has ended.
func SstpAlive() bool {
	mu.Lock()
	s := sstpOn
	mu.Unlock()
	if s == nil {
		return false
	}
	select {
	case <-s.Done():
		return false
	default:
		return true
	}
}
