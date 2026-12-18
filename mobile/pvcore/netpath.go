package pvcore

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Path memory: on a network where no Linux protocol worked last time and the
// connection ended up on SSTP, the next connect starts SSTP at once (about
// 2 s) instead of first waiting for every Linux protocol to fail; Linux is
// tried again shortly after, in the background, and when it works the
// network is forgotten. A remembered network is forgotten after PathTTL too,
// so a filter that has gone is noticed even without that.

// PathTTL is how long "SSTP on this network" is remembered.
const PathTTL = 6 * time.Hour

// NetIface is one local interface as NetKey needs it.
type NetIface struct {
	Name  string
	Addrs []string // CIDR, e.g. "192.168.1.23/24"
}

// NetKey names the network this device is on from its local interfaces:
// each one's IPv4 network (the address with the host part cut to /24 at
// most). Interfaces whose name contains one of skip (the VPN's own
// adapters), loopback and link-local addresses are left out. "" when
// nothing is left (no network yet).
func NetKey(ifaces []NetIface, skip []string) string {
	var parts []string
next:
	for _, in := range ifaces {
		low := strings.ToLower(in.Name)
		for _, s := range skip {
			if s != "" && strings.Contains(low, strings.ToLower(s)) {
				continue next
			}
		}
		for _, a := range in.Addrs {
			ip, n, err := net.ParseCIDR(a)
			if err != nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := n.Mask.Size()
			if ones > 24 {
				ones = 24
			}
			parts = append(parts, (&net.IPNet{IP: ip.Mask(net.CIDRMask(ones, 32)), Mask: net.CIDRMask(ones, 32)}).String())
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// LocalNetKey is NetKey of this device's interfaces that are up.
func LocalNetKey(skip []string) string {
	list, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var ifaces []NetIface
	for _, in := range list {
		if in.Flags&net.FlagUp == 0 || in.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := in.Addrs()
		if err != nil {
			continue
		}
		one := NetIface{Name: in.Name}
		for _, a := range addrs {
			one.Addrs = append(one.Addrs, a.String())
		}
		ifaces = append(ifaces, one)
	}
	return NetKey(ifaces, skip)
}

// PathMemory keeps, per network, when SSTP was last the only way; in a
// small JSON file (nothing else is kept: no names, no addresses outside the
// key).
type PathMemory struct {
	mu   sync.Mutex
	file string
	m    map[string]int64 // key -> unix seconds
}

// OpenPathMemory reads the file (a missing or broken one is empty).
func OpenPathMemory(file string) *PathMemory {
	p := &PathMemory{file: file, m: map[string]int64{}}
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, &p.m)
	}
	return p
}

// SstpFirst: on network key, start SSTP at once.
func (p *PathMemory) SstpFirst(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	at, ok := p.m[key]
	return ok && now.Sub(time.Unix(at, 0)) < PathTTL && !time.Unix(at, 0).After(now.Add(time.Minute))
}

// Remember what worked on network key: sstp true = only SSTP did.
func (p *PathMemory) Remember(key string, sstp bool, now time.Time) {
	if key == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, had := p.m[key]
	if sstp {
		p.m[key] = now.Unix()
	} else if had {
		delete(p.m, key)
	} else {
		return
	}
	for k, at := range p.m { // old networks go
		if now.Sub(time.Unix(at, 0)) >= PathTTL {
			delete(p.m, k)
		}
	}
	if p.file == "" {
		return
	}
	b, _ := json.Marshal(p.m)
	_ = os.MkdirAll(filepath.Dir(p.file), 0o755)
	tmp := p.file + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, p.file)
	}
}
