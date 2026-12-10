package pvcore

// An SSTP client of our own (MS-SSTP over TLS, PPP with MS-CHAPv2 and IPCP),
// the same steps as the Android app's: Windows' own SSTP client has a hello
// that some networks pick out and drop, while this one looks like any TLS
// connection to an address. It carries IPv4 packets; the platform part
// (sstp_windows.go) puts them on an adapter.

import (
	"bufio"
	"bytes"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	sstpMRU = 1400

	pppLCP  = 0xC021
	pppCHAP = 0xC223
	pppIPCP = 0x8021
	pppIP   = 0x0021
)

// SstpConn is an SSTP session after PPP is up.
type SstpConn struct {
	conn             *tls.Conn
	r                *bufio.Reader
	wmu              sync.Mutex
	magic            uint32
	LocalIP          netip.Addr
	PeerIP           netip.Addr // the router's end of the link
	DNS              []netip.Addr
	closed           chan struct{}
	once             sync.Once
	nonce            []byte // for the crypto binding
	sha256           bool
	RxBytes, TxBytes int64
}

// SstpTLS: the router's certificate is self-signed and checked against the
// signed pins; every suite and version is offered (Go's own defaults left
// out what some routers need), and the classic curves only.
func SstpTLS(pins []string) *tls.Config {
	var suites []uint16
	for _, c := range tls.CipherSuites() {
		suites = append(suites, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		suites = append(suites, c.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		VerifyConnection: func(st tls.ConnectionState) error {
			if len(st.PeerCertificates) == 0 {
				return errors.New("sstp: no certificate")
			}
			sum := sha256.Sum256(st.PeerCertificates[0].Raw)
			got := hex.EncodeToString(sum[:])
			for _, p := range pins {
				if strings.EqualFold(strings.ReplaceAll(p, ":", ""), got) {
					return nil
				}
			}
			return fmt.Errorf("sstp: certificate %s… not in the signed pins", got[:16])
		},
	}
}

// DialSstp connects, logs in and negotiates IPv4. dial makes the TCP
// connection (nil: the system's own).
func DialSstp(host string, port int, pins []string, user, pass string, timeout time.Duration,
	dial func(network, addr string) (net.Conn, error)) (*SstpConn, error) {
	if dial == nil {
		d := &net.Dialer{Timeout: timeout}
		dial = d.Dial
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	raw, err := dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("sstp connect: %w", err)
	}
	deadline := time.Now().Add(timeout)
	raw.SetDeadline(deadline)
	conn := tls.Client(raw, SstpTLS(pins))
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("sstp tls: %w", err)
	}
	s := &SstpConn{conn: conn, r: bufio.NewReaderSize(conn, 64<<10), closed: make(chan struct{})}
	var m [4]byte
	rand.Read(m[:])
	s.magic = binary.BigEndian.Uint32(m[:]) | 1
	if err := s.handshake(host, user, pass); err != nil {
		conn.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return s, nil
}

func newGUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (s *SstpConn) handshake(host, user, pass string) error {
	// HTTP layer
	req := "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n" +
		"Content-Length: 18446744073709551615\r\n" +
		"Host: " + host + "\r\n" +
		"SSTPCORRELATIONID: {" + newGUID() + "}\r\n\r\n"
	if _, err := s.conn.Write([]byte(req)); err != nil {
		return fmt.Errorf("sstp http: %w", err)
	}
	status, err := s.r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("sstp http: %w", err)
	}
	if f := strings.Fields(status); len(f) < 2 || f[1] != "200" {
		return fmt.Errorf("sstp http: %s", strings.TrimSpace(status))
	}
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("sstp http: %w", err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}

	// SSTP: Call Connect Request -> Ack (with the nonce for the binding)
	if err := s.writeControl(1, []byte{0, 1, 0, 6, 0, 1}); err != nil {
		return err
	}
	var nonce []byte
	var hashSHA256 bool
	for nonce == nil {
		ctl, typ, body, err := s.readPacket()
		if err != nil {
			return fmt.Errorf("sstp: %w", err)
		}
		if !ctl {
			continue
		}
		switch typ {
		case 2: // ack: attribute crypto binding request
			// body: the attributes; [reserved, id 4, length 40, 3 reserved, bitmask, nonce 32]
			if len(body) < 40 || body[1] != 4 {
				return fmt.Errorf("sstp: bad connect ack (%d bytes, attribute %d)", len(body), body[min(1, len(body)-1)])
			}
			a := body
			bitmask := a[7]
			nonce = append([]byte(nil), a[8:40]...)
			hashSHA256 = bitmask&2 != 0
			if bitmask&3 == 0 {
				return fmt.Errorf("sstp: unknown hash protocol %d", bitmask)
			}
		case 3:
			return errors.New("sstp: connect refused (nak)")
		case 5, 6:
			return errors.New("sstp: server ended the call")
		case 8:
			s.writeControl(9, nil)
		}
	}

	// PPP (the call is reported connected between the login and IPCP)
	s.nonce, s.sha256 = nonce, hashSHA256
	p := &pppNeg{s: s, user: user, pass: pass}
	if err := p.run(); err != nil {
		return err
	}
	s.LocalIP, s.PeerIP, s.DNS = p.ip, p.peer, p.dns
	return nil
}

// sendConnected: the crypto binding, which ties the TLS session to the login.
func (s *SstpConn) sendConnected(hlak []byte) error {
	nonce, sha256Hash := s.nonce, s.sha256
	pkt := make([]byte, 112)
	pkt[0], pkt[1] = 0x10, 0x01
	binary.BigEndian.PutUint16(pkt[2:], 112)
	binary.BigEndian.PutUint16(pkt[4:], 4) // call connected
	binary.BigEndian.PutUint16(pkt[6:], 1)
	a := pkt[8:]
	a[1] = 3 // crypto binding
	binary.BigEndian.PutUint16(a[2:], 104)
	var hf func() hash.Hash
	size := 32
	if sha256Hash {
		a[7], hf = 2, sha256.New
	} else {
		a[7], hf, size = 1, sha1.New, 20
	}
	copy(a[8:40], nonce)
	h := hf()
	h.Write(s.conn.ConnectionState().PeerCertificates[0].Raw)
	copy(a[40:72], h.Sum(nil))
	if hlak == nil {
		hlak = make([]byte, 32)
	}
	seed := append([]byte("SSTP inner method derived CMK"), byte(size), 0, 1)
	m := hmac.New(hf, hlak)
	m.Write(seed)
	cmk := m.Sum(nil)
	m = hmac.New(hf, cmk)
	m.Write(pkt)
	copy(a[72:104], m.Sum(nil))
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.conn.Write(pkt)
	return err
}

// ---- packets

func (s *SstpConn) readPacket() (ctl bool, typ uint16, body []byte, err error) {
	var h [4]byte
	if _, err = io.ReadFull(s.r, h[:]); err != nil {
		return
	}
	if h[0] != 0x10 {
		err = fmt.Errorf("sstp: version %#x", h[0])
		return
	}
	n := int(binary.BigEndian.Uint16(h[2:]) & 0x0fff)
	if n < 4 {
		err = errors.New("sstp: short packet")
		return
	}
	body = make([]byte, n)
	copy(body, h[:])
	if _, err = io.ReadFull(s.r, body[4:]); err != nil {
		return
	}
	ctl = h[1]&1 == 1
	if ctl {
		if n < 8 {
			err = errors.New("sstp: short control packet")
			return
		}
		typ = binary.BigEndian.Uint16(body[4:])
		body = body[8:]
		return
	}
	body = body[4:]
	return
}

func (s *SstpConn) writeControl(typ uint16, attrs []byte) error {
	pkt := make([]byte, 8+len(attrs))
	pkt[0], pkt[1] = 0x10, 0x01
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:], typ)
	if len(attrs) > 0 {
		pkt[7] = 1
	}
	copy(pkt[8:], attrs)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.conn.Write(pkt)
	return err
}

func (s *SstpConn) writePPP(proto uint16, payload []byte) error {
	n := 4 + 4 + len(payload)
	if n > 0x0fff {
		return errors.New("sstp: packet too big")
	}
	pkt := make([]byte, n)
	pkt[0] = 0x10
	binary.BigEndian.PutUint16(pkt[2:], uint16(n))
	pkt[4], pkt[5] = 0xff, 0x03
	binary.BigEndian.PutUint16(pkt[6:], proto)
	copy(pkt[8:], payload)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.conn.Write(pkt)
	return err
}

// pppOf splits a data packet into protocol and payload.
func pppOf(b []byte) (uint16, []byte, bool) {
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0x03 {
		b = b[2:]
	}
	if len(b) >= 1 && b[0]&1 == 1 { // compressed protocol field
		return uint16(b[0]), b[1:], true
	}
	if len(b) < 2 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint16(b), b[2:], true
}

// ---- data phase

// ReadIP returns the next IPv4 packet; control traffic is answered here.
func (s *SstpConn) ReadIP() ([]byte, error) {
	for {
		ctl, typ, body, err := s.readPacket()
		if err != nil {
			s.Close()
			return nil, err
		}
		if ctl {
			switch typ {
			case 8:
				s.writeControl(9, nil)
			case 5:
				s.Close()
				return nil, errors.New("sstp: server aborted the call")
			case 6:
				s.writeControl(7, nil)
				s.Close()
				return nil, errors.New("sstp: server disconnected")
			}
			continue
		}
		proto, p, ok := pppOf(body)
		if !ok {
			continue
		}
		switch proto {
		case pppIP:
			s.RxBytes += int64(len(p))
			return p, nil
		case pppLCP:
			if len(p) >= 4 {
				switch p[0] {
				case 9: // echo request
					r := append([]byte(nil), p...)
					r[0] = 10
					if len(r) >= 8 {
						binary.BigEndian.PutUint32(r[4:], s.magic)
					}
					s.writePPP(pppLCP, r)
				case 5: // terminate request
					r := []byte{6, p[1], 0, 4}
					s.writePPP(pppLCP, r)
					s.Close()
					return nil, errors.New("sstp: server ended the PPP link")
				}
			}
		}
	}
}

// WriteIP sends one IPv4 packet.
func (s *SstpConn) WriteIP(p []byte) error {
	s.TxBytes += int64(len(p))
	return s.writePPP(pppIP, p)
}

// Close ends the call (best effort) and the connection.
func (s *SstpConn) Close() {
	s.once.Do(func() {
		close(s.closed)
		s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		s.writeControl(6, nil)
		s.conn.Close()
	})
}

// Done is closed when the session ended.
func (s *SstpConn) Done() <-chan struct{} { return s.closed }

// ---- PPP negotiation (LCP, MS-CHAPv2, IPCP)

type pppNeg struct {
	s          *SstpConn
	user, pass string
	id         byte

	lcpOurs, lcpTheirs bool
	ourMRU             bool // MRU still in our request (not rejected)
	authed             bool
	hlak               []byte
	ipcpOurs, ipcpThey bool
	ip, peer           netip.Addr
	dns                []netip.Addr
	dnsAsk             [2]bool
	chap               *mschap
}

func (p *pppNeg) nextID() byte { p.id++; return p.id }

func (p *pppNeg) sendLCPRequest() error {
	var opts []byte
	if p.ourMRU {
		opts = append(opts, 1, 4, byte(sstpMRU>>8), byte(sstpMRU&0xff))
	}
	m := make([]byte, 6)
	m[0], m[1] = 5, 6
	binary.BigEndian.PutUint32(m[2:], p.s.magic)
	opts = append(opts, m...)
	return p.s.writePPP(pppLCP, cp(1, p.nextID(), opts))
}

func (p *pppNeg) sendIPCPRequest() error {
	var opts []byte
	opts = append(opts, 3, 6)
	ip := p.ip
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	b := ip.As4()
	opts = append(opts, b[:]...)
	for i, code := range []byte{129, 131} {
		if !p.dnsAsk[i] {
			continue
		}
		var a [4]byte
		if i < len(p.dns) {
			a = p.dns[i].As4()
		}
		opts = append(opts, code, 6)
		opts = append(opts, a[:]...)
	}
	return p.s.writePPP(pppIPCP, cp(1, p.nextID(), opts))
}

// cp builds a control packet (code, id, length, data).
func cp(code, id byte, data []byte) []byte {
	b := make([]byte, 4+len(data))
	b[0], b[1] = code, id
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[4:], data)
	return b
}

// options splits configure options; nil when malformed.
func options(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		if len(b) < 2 || int(b[1]) < 2 || int(b[1]) > len(b) {
			return nil
		}
		out = append(out, b[:b[1]])
		b = b[b[1]:]
	}
	return out
}

func (p *pppNeg) run() error {
	p.ourMRU = true
	p.dnsAsk = [2]bool{true, true}
	if err := p.sendLCPRequest(); err != nil {
		return err
	}
	lastLCP := time.Now()
	for {
		if p.ipcpOurs && p.ipcpThey {
			if !p.ip.IsValid() || p.ip.IsUnspecified() {
				return errors.New("ppp: no address from the server")
			}
			return nil
		}
		ctl, typ, body, err := p.s.readPacket()
		if err != nil {
			return fmt.Errorf("ppp: %w", err)
		}
		if ctl {
			switch typ {
			case 8:
				p.s.writeControl(9, nil)
			case 5, 6:
				return errors.New("ppp: the server ended the call")
			}
			continue
		}
		proto, pkt, ok := pppOf(body)
		if !ok || len(pkt) < 4 {
			continue
		}
		code, id := pkt[0], pkt[1]
		n := int(binary.BigEndian.Uint16(pkt[2:]))
		if n < 4 || n > len(pkt) {
			continue
		}
		data := pkt[4:n]
		switch proto {
		case pppLCP:
			if err := p.lcp(code, id, data); err != nil {
				return err
			}
			if !p.lcpOurs && time.Since(lastLCP) > 3*time.Second {
				lastLCP = time.Now()
				p.sendLCPRequest()
			}
		case pppCHAP:
			if err := p.chapPacket(code, id, data); err != nil {
				return err
			}
		case pppIPCP:
			if err := p.ipcp(code, id, data); err != nil {
				return err
			}
		case pppIP:
		default:
			// another protocol (IPv6CP, CCP...): LCP Protocol-Reject
			if p.lcpOurs && p.lcpTheirs {
				rej := make([]byte, 2+len(pkt))
				binary.BigEndian.PutUint16(rej, proto)
				copy(rej[2:], pkt)
				p.s.writePPP(pppLCP, cp(8, p.nextID(), rej))
			}
		}
	}
}

func (p *pppNeg) lcp(code, id byte, data []byte) error {
	switch code {
	case 1: // their request
		opts := options(data)
		if opts == nil {
			return errors.New("ppp: bad LCP request")
		}
		var rej, nak []byte
		for _, o := range opts {
			switch o[0] {
			case 1, 5: // MRU, magic number
			case 3: // authentication protocol
				if len(o) >= 4 {
					ap := binary.BigEndian.Uint16(o[2:])
					if ap == pppCHAP && len(o) == 5 && o[4] == 0x81 {
						continue
					}
				}
				nak = append(nak, 3, 5, 0xc2, 0x23, 0x81) // MS-CHAPv2 instead
			default:
				rej = append(rej, o...)
			}
		}
		switch {
		case rej != nil:
			return p.s.writePPP(pppLCP, cp(4, id, rej))
		case nak != nil:
			return p.s.writePPP(pppLCP, cp(3, id, nak))
		}
		p.lcpTheirs = true
		return p.s.writePPP(pppLCP, cp(2, id, data))
	case 2: // ack of ours
		p.lcpOurs = true
	case 3, 4: // nak or reject of ours: without the MRU
		if !p.ourMRU {
			return errors.New("ppp: LCP options refused")
		}
		p.ourMRU = false
		return p.sendLCPRequest()
	case 5:
		p.s.writePPP(pppLCP, cp(6, id, nil))
		return errors.New("ppp: the server ended the link")
	case 9:
		r := make([]byte, 4)
		binary.BigEndian.PutUint32(r, p.s.magic)
		if len(data) > 4 {
			r = append(r, data[4:]...)
		}
		p.s.writePPP(pppLCP, cp(10, id, r))
	}
	return nil
}

func (p *pppNeg) chapPacket(code, id byte, data []byte) error {
	switch code {
	case 1: // challenge
		if len(data) < 1+16 || data[0] != 16 {
			return errors.New("ppp: bad MS-CHAPv2 challenge")
		}
		p.chap = newMschap(p.user, p.pass, data[1:17])
		val := make([]byte, 49)
		copy(val, p.chap.peerChallenge)
		copy(val[24:48], p.chap.ntResponse)
		body := append([]byte{49}, val...)
		body = append(body, []byte(p.user)...)
		return p.s.writePPP(pppCHAP, cp(2, id, body))
	case 3: // success
		if p.chap == nil {
			return errors.New("ppp: success before a challenge")
		}
		msg := string(data)
		if i := strings.Index(msg, "S="); i < 0 || len(msg) < i+42 ||
			!strings.EqualFold(msg[i:i+42], p.chap.authenticatorResponse()) {
			return errors.New("ppp: the server's answer did not prove it knows the password")
		}
		p.hlak = p.chap.hlak()
		p.authed = true
		if err := p.s.sendConnected(p.hlak); err != nil {
			return err
		}
		return p.sendIPCPRequest()
	case 4: // failure
		msg := string(data)
		if strings.Contains(msg, "E=691") {
			return errors.New("ppp: user or password refused (691)")
		}
		return fmt.Errorf("ppp: login failed (%s)", strings.TrimSpace(msg))
	}
	return nil
}

func (p *pppNeg) ipcp(code, id byte, data []byte) error {
	switch code {
	case 1: // their request: their address, accepted as it is
		opts := options(data)
		if opts == nil {
			return errors.New("ppp: bad IPCP request")
		}
		var rej []byte
		for _, o := range opts {
			if o[0] != 3 {
				rej = append(rej, o...)
			} else if len(o) == 6 {
				p.peer = netip.AddrFrom4([4]byte{o[2], o[3], o[4], o[5]})
			}
		}
		if rej != nil {
			return p.s.writePPP(pppIPCP, cp(4, id, rej))
		}
		p.ipcpThey = true
		return p.s.writePPP(pppIPCP, cp(2, id, data))
	case 2:
		p.ipcpOurs = true
	case 3: // nak: the values to use
		for _, o := range options(data) {
			if len(o) != 6 {
				continue
			}
			a := netip.AddrFrom4([4]byte{o[2], o[3], o[4], o[5]})
			switch o[0] {
			case 3:
				p.ip = a
			case 129:
				p.setDNS(0, a)
			case 131:
				p.setDNS(1, a)
			}
		}
		return p.sendIPCPRequest()
	case 4: // reject: without those
		for _, o := range options(data) {
			switch o[0] {
			case 129:
				p.dnsAsk[0] = false
			case 131:
				p.dnsAsk[1] = false
			case 3:
				return errors.New("ppp: the server refused to give an address")
			}
		}
		return p.sendIPCPRequest()
	case 5:
		p.s.writePPP(pppIPCP, cp(6, id, nil))
		return errors.New("ppp: the server ended IPCP")
	}
	return nil
}

func (p *pppNeg) setDNS(i int, a netip.Addr) {
	for len(p.dns) <= i {
		p.dns = append(p.dns, netip.IPv4Unspecified())
	}
	p.dns[i] = a
}

// ---- MS-CHAPv2 (RFC 2759) and its keys (RFC 3079)

type mschap struct {
	user, pass                   string
	authChallenge, peerChallenge []byte
	ntResponse                   []byte
}

func newMschap(user, pass string, authChallenge []byte) *mschap {
	m := &mschap{user: user, pass: pass, authChallenge: append([]byte(nil), authChallenge...)}
	m.peerChallenge = make([]byte, 16)
	rand.Read(m.peerChallenge)
	m.ntResponse = m.response()
	return m
}

func ntHash(pass string) []byte {
	u := utf16.Encode([]rune(pass))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return md4Of(b)
}

// md4Of: MD4 (RFC 1320), only for the NT password hash of MS-CHAPv2.
func md4Of(msg []byte) []byte {
	n := len(msg)
	pad := append(append([]byte(nil), msg...), 0x80)
	for len(pad)%64 != 56 {
		pad = append(pad, 0)
	}
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], uint64(n)*8)
	pad = append(pad, l[:]...)
	a, b, c, d := uint32(0x67452301), uint32(0xefcdab89), uint32(0x98badcfe), uint32(0x10325476)
	rot := func(x uint32, s uint) uint32 { return x<<s | x>>(32-s) }
	var x [16]uint32
	for off := 0; off < len(pad); off += 64 {
		for i := range x {
			x[i] = binary.LittleEndian.Uint32(pad[off+4*i:])
		}
		aa, bb, cc, dd := a, b, c, d
		f := func(x, y, z uint32) uint32 { return x&y | ^x&z }
		g := func(x, y, z uint32) uint32 { return x&y | x&z | y&z }
		h := func(x, y, z uint32) uint32 { return x ^ y ^ z }
		for _, i := range []int{0, 4, 8, 12} {
			a = rot(a+f(b, c, d)+x[i], 3)
			d = rot(d+f(a, b, c)+x[i+1], 7)
			c = rot(c+f(d, a, b)+x[i+2], 11)
			b = rot(b+f(c, d, a)+x[i+3], 19)
		}
		for _, i := range []int{0, 1, 2, 3} {
			a = rot(a+g(b, c, d)+x[i]+0x5a827999, 3)
			d = rot(d+g(a, b, c)+x[i+4]+0x5a827999, 5)
			c = rot(c+g(d, a, b)+x[i+8]+0x5a827999, 9)
			b = rot(b+g(c, d, a)+x[i+12]+0x5a827999, 13)
		}
		for _, i := range []int{0, 2, 1, 3} {
			a = rot(a+h(b, c, d)+x[i]+0x6ed9eba1, 3)
			d = rot(d+h(a, b, c)+x[i+8]+0x6ed9eba1, 9)
			c = rot(c+h(d, a, b)+x[i+4]+0x6ed9eba1, 11)
			b = rot(b+h(c, d, a)+x[i+12]+0x6ed9eba1, 15)
		}
		a, b, c, d = a+aa, b+bb, c+cc, d+dd
	}
	out := make([]byte, 16)
	binary.LittleEndian.PutUint32(out, a)
	binary.LittleEndian.PutUint32(out[4:], b)
	binary.LittleEndian.PutUint32(out[8:], c)
	binary.LittleEndian.PutUint32(out[12:], d)
	return out
}

func (m *mschap) challengeHash() []byte {
	h := sha1.New()
	h.Write(m.peerChallenge)
	h.Write(m.authChallenge)
	h.Write([]byte(m.user))
	return h.Sum(nil)[:8]
}

// desKey spreads 7 bytes over the 8 of a DES key (parity bits unused).
func desKey(k []byte) []byte {
	out := make([]byte, 8)
	out[0] = k[0]
	out[1] = k[0]<<7 | k[1]>>1
	out[2] = k[1]<<6 | k[2]>>2
	out[3] = k[2]<<5 | k[3]>>3
	out[4] = k[3]<<4 | k[4]>>4
	out[5] = k[4]<<3 | k[5]>>5
	out[6] = k[5]<<2 | k[6]>>6
	out[7] = k[6] << 1
	return out
}

func (m *mschap) response() []byte {
	z := make([]byte, 21)
	copy(z, ntHash(m.pass))
	ch := m.challengeHash()
	out := make([]byte, 24)
	for i := 0; i < 3; i++ {
		c, _ := des.NewCipher(desKey(z[7*i : 7*i+7]))
		c.Encrypt(out[8*i:], ch)
	}
	return out
}

var (
	chapMagic1 = []byte("Magic server to client signing constant")
	chapMagic2 = []byte("Pad to make it do more than one iteration")
	mppeMaster = []byte("This is the MPPE Master Key")
	mppeSend   = []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	mppeRecv   = []byte("On the client side, this is the receive key; on the server side, it is the send key.")
)

func (m *mschap) authenticatorResponse() string {
	hh := md4Of(ntHash(m.pass))
	h := sha1.New()
	h.Write(hh)
	h.Write(m.ntResponse)
	h.Write(chapMagic1)
	d := h.Sum(nil)
	h = sha1.New()
	h.Write(d)
	h.Write(m.challengeHash())
	h.Write(chapMagic2)
	return "S=" + strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

func (m *mschap) masterKey() []byte {
	h := sha1.New()
	h.Write(md4Of(ntHash(m.pass)))
	h.Write(m.ntResponse)
	h.Write(mppeMaster)
	return h.Sum(nil)[:16]
}

func asymKey(master, magic []byte) []byte {
	h := sha1.New()
	h.Write(master)
	h.Write(make([]byte, 40))
	h.Write(magic)
	h.Write(bytes.Repeat([]byte{0xf2}, 40))
	return h.Sum(nil)[:16]
}

// hlak: the client's send key, then its receive key (MS-SSTP 3.2.5.2).
func (m *mschap) hlak() []byte {
	mk := m.masterKey()
	return append(asymKey(mk, mppeSend), asymKey(mk, mppeRecv)...)
}
