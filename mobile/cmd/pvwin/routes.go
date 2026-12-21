//go:build windows

package main

import (
	"net"
	"strings"
)

// routeVia: the network adapter Windows sends internet traffic through now
// (the source address it picks for 8.8.8.8; nothing is sent).
func routeVia() (string, error) {
	c, err := net.Dial("udp4", "8.8.8.8:53")
	if err != nil {
		return "", err
	}
	ip := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	return adapterOf(ip, net.Interfaces)
}

// adapterOf: the name of the interface that has ip.
func adapterOf(ip net.IP, list func() ([]net.Interface, error)) (string, error) {
	ifs, err := list()
	if err != nil {
		return "", err
	}
	for _, in := range ifs {
		addrs, _ := in.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return in.Name, nil
			}
		}
	}
	return ip.String(), nil
}

// routesThrough: Windows' internet traffic goes through the VPN adapter.
// After a tunnel was built again Windows sometimes kept sending through the
// real adapter while the app said "connected" (the health check goes to the
// engine directly, so it did not notice). Unknown counts as fine.
func routesThrough(adapter string) (bool, string) {
	if adapter == "" {
		return true, ""
	}
	via, err := routeVia()
	if err != nil || via == "" {
		return true, ""
	}
	return sameAdapter(via, adapter), via
}

func sameAdapter(via, adapter string) bool {
	v, a := strings.ToLower(via), strings.ToLower(adapter)
	return v == a || strings.Contains(v, a)
}
