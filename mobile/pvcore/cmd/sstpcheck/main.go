// sstpcheck logs in with the engine's own SSTP client and pings the router
// through the tunnel (CI, against a CHR).
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"persianvpn/mobile/pvcore"
)

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func main() {
	host := flag.String("host", "127.0.0.1", "")
	port := flag.Int("port", 443, "")
	user := flag.String("user", "", "")
	pass := flag.String("pass", "", "")
	flag.Parse()
	// the pin: the certificate the router shows now (a test router)
	// (RouterOS refuses Go's default hello: the engine's own TLS settings)
	tc := pvcore.SstpTLS(nil)
	tc.VerifyConnection = nil
	c, err := tls.Dial("tcp", net.JoinHostPort(*host, strconv.Itoa(*port)), tc)
	if err != nil {
		fmt.Println("tls:", err)
		os.Exit(1)
	}
	sum := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
	c.Close()

	// a wrong password must be refused
	if _, err := pvcore.DialSstp(*host, *port, []string{hex.EncodeToString(sum[:])}, *user, *pass+"x", 20*time.Second, nil); err == nil {
		fmt.Println("FAIL: a wrong password was accepted")
		os.Exit(1)
	} else {
		fmt.Println("wrong password refused:", err)
	}
	s, err := pvcore.DialSstp(*host, *port, []string{hex.EncodeToString(sum[:])}, *user, *pass, 20*time.Second, nil)
	if err != nil {
		fmt.Println("FAIL:", err)
		os.Exit(1)
	}
	defer s.Close()
	fmt.Println("connected: local", s.LocalIP, "peer", s.PeerIP, "dns", s.DNS)

	// ICMP echo to the router's end, through the tunnel
	pkt := make([]byte, 28)
	pkt[0], pkt[8], pkt[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(pkt[2:], 28)
	src, dst := s.LocalIP.As4(), s.PeerIP.As4()
	copy(pkt[12:], src[:])
	copy(pkt[16:], dst[:])
	binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[:20]))
	icmp := pkt[20:]
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:], 0x7077)
	binary.BigEndian.PutUint16(icmp[6:], 1)
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	got := make(chan bool, 1)
	go func() {
		for {
			p, err := s.ReadIP()
			if err != nil {
				return
			}
			if len(p) >= 28 && p[9] == 1 && p[20] == 0 && binary.BigEndian.Uint16(p[24:]) == 0x7077 {
				got <- true
				return
			}
		}
	}()
	for i := 0; i < 5; i++ {
		s.WriteIP(pkt)
		select {
		case <-got:
			fmt.Println("OK: ping through the engine's own SSTP")
			return
		case <-time.After(2 * time.Second):
		}
	}
	fmt.Println("FAIL: no ping reply through the tunnel")
	os.Exit(1)
}
