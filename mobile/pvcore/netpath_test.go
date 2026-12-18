package pvcore

import (
	"path/filepath"
	"testing"
	"time"
)

func TestNetKey(t *testing.T) {
	ifaces := []NetIface{
		{Name: "Wi-Fi", Addrs: []string{"192.168.1.23/24", "fe80::1/64", "169.254.3.4/16"}},
		{Name: "PersianVPN", Addrs: []string{"10.8.0.2/32"}},
		{Name: "Ethernet 2", Addrs: []string{"10.20.30.40/16"}},
		{Name: "lo", Addrs: []string{"127.0.0.1/8"}},
	}
	got := NetKey(ifaces, []string{"persianvpn"})
	if want := "10.20.0.0/16,192.168.1.0/24"; got != want {
		t.Fatalf("NetKey = %q, want %q", got, want)
	}
	// the host part does not matter (a new DHCP lease is the same network)
	ifaces[0].Addrs[0] = "192.168.1.77/24"
	if NetKey(ifaces, []string{"persianvpn"}) != got {
		t.Fatal("same network, other address: other key")
	}
	if NetKey(nil, nil) != "" {
		t.Fatal("no network: key not empty")
	}
}

func TestPathMemory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "paths.json")
	now := time.Unix(1_800_000_000, 0)
	p := OpenPathMemory(file)
	if p.SstpFirst("home", now) {
		t.Fatal("unknown network: SSTP first")
	}
	p.Remember("home", true, now)
	if !p.SstpFirst("home", now.Add(time.Hour)) {
		t.Fatal("remembered network: not SSTP first")
	}
	if p.SstpFirst("office", now) || p.SstpFirst("", now) {
		t.Fatal("other network: SSTP first")
	}
	// survives a restart
	if !OpenPathMemory(file).SstpFirst("home", now.Add(time.Hour)) {
		t.Fatal("not kept in the file")
	}
	if p.SstpFirst("home", now.Add(PathTTL)) {
		t.Fatal("not forgotten after PathTTL")
	}
	// Linux worked again: forgotten
	p.Remember("home", false, now.Add(time.Hour))
	if p.SstpFirst("home", now.Add(time.Hour)) || OpenPathMemory(file).SstpFirst("home", now.Add(time.Hour)) {
		t.Fatal("not forgotten after Linux worked")
	}
}
