package pvcore

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// ProbeURL answers 204 quickly from anywhere; used to test a protocol.
var ProbeURL = "https://www.gstatic.com/generate_204"

var (
	mu       sync.Mutex
	xrayInst *core.Instance
	tunOn    bool
	awgDev   *device.Device
	awgLive  *liveTun
	running  string
	socksAt  int
	// AmneziaWG byte counters at the last Check: sending without receiving
	// anything back means the tunnel is up on paper only
	awgRx, awgTx int64

	extraStop func()
)

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func startXrayInstance(cfg string) (*core.Instance, error) {
	c, err := serial.LoadJSONConfig(strings.NewReader(cfg))
	if err != nil {
		return nil, fmt.Errorf("xray config: %w", err)
	}
	inst, err := core.New(c)
	if err != nil {
		return nil, fmt.Errorf("xray: %w", err)
	}
	if err := inst.Start(); err != nil {
		inst.Close()
		return nil, fmt.Errorf("xray start: %w", err)
	}
	return inst, nil
}

func stopLocked() {
	if tunOn {
		stopNetstack()
		tunOn = false
	}
	if xrayInst != nil {
		xrayInst.Close()
		xrayInst = nil
	}
	if awgDev != nil {
		awgDev.Close()
		awgDev = nil
		awgLive = nil
		awgRoamMu.Lock()
		awgRoaming = nil
		awgRoamMu.Unlock()
	}
	if extraStop != nil { // system routes of the Windows AmneziaWG tunnel
		extraStop()
		extraStop = nil
	}
	running = ""
	socksAt = 0
	awgRx, awgTx = -1, -1
}

// Stop ends whatever engine is running.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

// TunnelBytes: "up down", payload bytes the apps sent into the tunnel and
// got back (all tunnels so far; the caller looks at the change), or
// "-1 -1" when no TUN bridge runs (AmneziaWG, Windows). Apps that keep
// sending and get nothing at all back while the health check still passes
// mean the tunnel is stuck for them.
func TunnelBytes() string {
	mu.Lock()
	on := tunOn
	mu.Unlock()
	if !on {
		return "-1 -1"
	}
	return bridgeBytes()
}

// AppBytes: "up down", what the apps sent into and got out of the Linux
// tunnels so far (all of them, Xray and AmneziaWG; the caller counts the
// change). The same as the servers count for the user's volume, unlike the
// phone's own network counters, which add the tunnel's overhead and this
// app's own checks.
func AppBytes() string {
	up, down := awgAppUp.Load(), awgAppDown.Load()
	var xu, xd int64
	if _, err := fmt.Sscanf(bridgeBytes(), "%d %d", &xu, &xd); err == nil && xu >= 0 && xd >= 0 {
		up, down = up+xu, down+xd
	}
	return fmt.Sprintf("%d %d", up, down)
}

// Running is the protocol type in use ("" when stopped).
func Running() string {
	mu.Lock()
	defer mu.Unlock()
	return running
}

// StartXray runs one Xray protocol of a server behind the VPN's TUN (fd).
// The app's own sockets bypass the VPN (its package is excluded), so the
// engine's connections to the server go out directly.
// The descriptor belongs to the engine: it is closed on failure too.
func StartXray(serverJSON, kind, user, pass string, tunFd, mtu int) error {
	return startXrayWith(func(port int) (string, error) {
		return XrayConfig(serverJSON, kind, user, pass, port)
	}, kind, tunFd, mtu)
}

// StartXrayPool runs several protocols (of one or more servers) at once:
// Xray measures them every minute and sends new connections over the
// fastest working one, so a slower or blocked protocol is left without the
// tunnel ever going down. choicesJSON: [{"server": {...}, "kind": "..."}],
// best first.
func StartXrayPool(choicesJSON, user, pass string, tunFd, mtu int) error {
	return startXrayWith(func(port int) (string, error) {
		return PoolConfig(choicesJSON, user, pass, port)
	}, "pool", tunFd, mtu)
}

func startXrayWith(build func(port int) (string, error), kind string, tunFd, mtu int) error {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
	fail := func(err error) error {
		closeFd(tunFd)
		return err
	}
	port, err := freePort()
	if err != nil {
		return fail(err)
	}
	cfg, err := build(port)
	if err != nil {
		return fail(err)
	}
	inst, err := startXrayInstance(cfg)
	if err != nil {
		return fail(err)
	}
	if err := startNetstack(tunFd, mtu, port); err != nil {
		inst.Close()
		return fail(err)
	}
	xrayInst = inst
	checkDown = -1
	tunOn = true
	running = kind
	socksAt = port
	return nil
}

// StartAwg runs AmneziaWG on the VPN's TUN (fd).
func StartAwg(serverJSON, user, pass string, tunFd int) error {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
	uapi, err := AwgUAPI(serverJSON, user, pass)
	if err != nil {
		closeFd(tunFd)
		return err
	}
	tdev, err := tunFromFd(tunFd)
	if err != nil {
		closeFd(tunFd)
		return fmt.Errorf("awg tun: %w", err)
	}
	return awgOnLocked(tdev, uapi, awgPortsOf(serverJSON), user)
}

// awgStartUAPI: the UAPI with the port the last probe found working.
func awgStartUAPI(uapi string) string {
	host := awgHostOf(uapi)
	if port := awgPortFor(host); port > 0 {
		return withAwgPort(uapi, host, port)
	}
	return uapi
}

// awgOnLocked runs AmneziaWG on a TUN (which it closes on failure).
func awgOnLocked(tdev tun.Device, uapi string, ports []int, user string) error {
	uapi = awgStartUAPI(uapi)
	live := newLiveTun(tdev, user)
	dev := device.NewDevice(live, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "awg: "))
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return fmt.Errorf("awg config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("awg up: %w", err)
	}
	awgDev = dev
	awgLive = live
	running = "amneziawg"
	r := newAwgRoam(uapi, ports)
	awgRoamMu.Lock()
	awgRoaming = r
	awgRoamMu.Unlock()
	if r != nil {
		go r.run(dev)
	}
	return nil
}

// Check tells whether the running engine still reaches the internet:
// milliseconds of a test request through it, or -1. For AmneziaWG it is
// the age of the last handshake (servers answer every 2 minutes at most
// while keepalives flow), so no extra traffic is made.
func Check(timeoutMs int) int {
	mu.Lock()
	kind, port, dev, live := running, socksAt, awgDev, awgLive
	mu.Unlock()
	switch {
	case kind == "":
		return -1
	case dev != nil:
		state, err := dev.IpcGet()
		if err != nil {
			return -1
		}
		ms := awgHealth(state)
		if ms < 0 || live == nil {
			return ms
		}
		// the counters cannot tell a throttled or filtered tunnel from a quiet
		// one: a ping through it, alongside the apps' own traffic
		if live.ping(4*time.Second) != pingLost {
			return ms
		}
		// a network that cut this flow: the same session on another pair of
		// ports, checked again (no reconnect when that brings it back)
		r := currentRoam()
		if r == nil {
			return -1
		}
		r.cutNow(dev)
		if live.ping(4*time.Second) == pingLost {
			return -1
		}
		return ms
	default:
		// the tunnel just brought the apps' data: it works, no request needed
		// (each one is upload, and a request every 25 s is a pattern)
		if delivered() {
			return 0
		}
		ms, err := getThrough(port, time.Duration(timeoutMs)*time.Millisecond)
		if err != nil {
			return -1
		}
		return ms
	}
}

// CheckSkipBytes: downloaded through Xray since the last Check, so much
// that the next Check needs no request of its own.
const CheckSkipBytes = 256 << 10

var checkDown int64 = -1 // Xray's download at the last Check; -1: none yet (guarded by mu)

// xrayDownlink: what Xray's outbounds have downloaded, -1 when unknown.
func xrayDownlink() int64 {
	mu.Lock()
	inst := xrayInst
	mu.Unlock()
	if inst == nil {
		return -1
	}
	m, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok || m == nil {
		return -1
	}
	var sum int64
	found := false
	for _, tag := range outboundTags {
		if c := m.GetCounter("outbound>>>" + tag + ">>>traffic>>>downlink"); c != nil {
			sum += c.Value()
			found = true
		}
	}
	if !found {
		return -1
	}
	return sum
}

// the tags this package gives proxy outbounds
var outboundTags = func() []string {
	t := []string{"proxy"}
	for i := 0; i < 16; i++ {
		t = append(t, fmt.Sprintf("p-%d", i), fmt.Sprintf("v-%d", i))
	}
	return t
}()

// delivered: at least CheckSkipBytes came through since the last call.
func delivered() bool {
	down := xrayDownlink()
	mu.Lock()
	prev := checkDown
	checkDown = down
	mu.Unlock()
	return down >= 0 && prev >= 0 && down-prev >= CheckSkipBytes
}

const (
	awgStallSent = 64 << 10 // bytes sent between two checks...
	awgStallBack = 512      // ...with less than this back: data is lost
)

// awgHealth: a recent handshake, and replies to what was sent since the
// last check (a filtered path can keep handshakes alive while data is lost).
func awgHealth(state string) int {
	var sec, rx, tx int64 = -1, 0, 0
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			fmt.Sscan(v, &sec)
		} else if v, ok := strings.CutPrefix(line, "rx_bytes="); ok {
			fmt.Sscan(v, &rx)
		} else if v, ok := strings.CutPrefix(line, "tx_bytes="); ok {
			fmt.Sscan(v, &tx)
		}
	}
	mu.Lock()
	prx, ptx := awgRx, awgTx
	awgRx, awgTx = rx, tx
	mu.Unlock()
	if sec <= 0 {
		return -1
	}
	// apps sent a lot since the last check and nothing came back: the
	// network passes the handshakes but drops the data (TCP alone would
	// have brought acknowledgements)
	if prx >= 0 && ptx >= 0 && rx >= prx && tx-ptx >= awgStallSent && rx-prx < awgStallBack {
		return -1
	}
	age := time.Since(time.Unix(sec, 0))
	if age > 175*time.Second { // keys stop working at 180s; awgRoam tries other ports before that
		return -1
	}
	return int(age.Milliseconds())
}

func getThrough(port int, timeout time.Duration) (int, error) {
	proxy, _ := url.Parse(fmt.Sprintf("socks5h://127.0.0.1:%d", port))
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	start := time.Now()
	resp, err := client.Get(ProbeURL)
	if err != nil {
		return -1, err
	}
	resp.Body.Close()
	if resp.StatusCode != 204 && resp.StatusCode != 200 {
		return -1, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return int(time.Since(start).Milliseconds()), nil
}

// ---------------------------------------------------------------- probing

func probeXray(serverJSON, kind, user, pass string, timeout time.Duration) (int, error) {
	if kind == "vless-xhttp-cdn" {
		return probeCdn(serverJSON, user, pass, timeout)
	}
	return probeXrayWith(serverJSON, kind, user, pass, timeout, nil)
}

func probeXrayWith(serverJSON, kind, user, pass string, timeout time.Duration, mod func(*Protocol)) (int, error) {
	port, err := freePort()
	if err != nil {
		return -1, err
	}
	cfg, err := xrayConfigWith(serverJSON, kind, user, pass, port, mod)
	if err != nil {
		return -1, err
	}
	inst, err := startXrayInstance(cfg)
	if err != nil {
		return -1, err
	}
	defer inst.Close()
	return getThrough(port, timeout)
}

// ProbePool runs the pool of all Xray protocols of a server (as the app
// does when connected) and fetches the test page through it twice: right
// away and after Xray's first measurements. Tests and support.
func ProbePool(serverJSON, user, pass string, timeoutMs int) string {
	s, err := parseServer(serverJSON)
	if err != nil {
		return err.Error()
	}
	var choices []map[string]any
	for _, p := range s.Protocols {
		if p.Type != "amneziawg" && p.Type != "vless-dns" {
			choices = append(choices, map[string]any{"server": json.RawMessage(serverJSON), "kind": p.Type})
		}
	}
	cj, _ := json.Marshal(choices)
	port, err := freePort()
	if err != nil {
		return err.Error()
	}
	cfg, err := PoolConfig(string(cj), user, pass, port)
	if err != nil {
		return err.Error()
	}
	inst, err := startXrayInstance(cfg)
	if err != nil {
		return err.Error()
	}
	defer inst.Close()
	timeout := time.Duration(timeoutMs) * time.Millisecond
	first, err1 := getThrough(port, timeout)
	time.Sleep(5 * time.Second)
	second, err2 := getThrough(port, timeout)
	return fmt.Sprintf("pool: %d %v / %d %v", first, err1, second, err2)
}

// ServeSocks runs the app's own client config for one protocol of a server
// with a SOCKS inbound on 127.0.0.1:port for the given seconds (tests: data
// through exactly what the app sends).
func ServeSocks(serverJSON, kind, user, pass string, port, seconds int) error {
	cfg, err := XrayConfig(serverJSON, kind, user, pass, port)
	if err != nil {
		return err
	}
	inst, err := startXrayInstance(cfg)
	if err != nil {
		return err
	}
	defer inst.Close()
	time.Sleep(time.Duration(seconds) * time.Second)
	return nil
}

// ProbeConns runs the pool of the given protocols of a server (all its Xray
// ones when kinds is empty) and makes n requests through it, each a new
// connection from an "app", as browsing does: how many connections and how
// much upload that costs on the server's side (tests). Returns the number of
// requests that worked.
func ProbeConns(serverJSON, user, pass string, kinds []string, n, timeoutMs int) (int, error) {
	s, err := parseServer(serverJSON)
	if err != nil {
		return 0, err
	}
	want := map[string]bool{}
	for _, k := range kinds {
		want[k] = true
	}
	var choices []map[string]any
	for _, p := range s.Protocols {
		if p.Type != "amneziawg" && p.Type != "vless-dns" && (len(want) == 0 || want[p.Type]) {
			choices = append(choices, map[string]any{"server": json.RawMessage(serverJSON), "kind": p.Type})
		}
	}
	cj, _ := json.Marshal(choices)
	port, err := freePort()
	if err != nil {
		return 0, err
	}
	cfg, err := PoolConfig(string(cj), user, pass, port)
	if err != nil {
		return 0, err
	}
	inst, err := startXrayInstance(cfg)
	if err != nil {
		return 0, err
	}
	defer inst.Close()
	ok := 0
	for i := 0; i < n; i++ {
		if _, err := getThrough(port, time.Duration(timeoutMs)*time.Millisecond); err == nil {
			ok++
		}
	}
	return ok, nil
}

// nullTun is a TUN that carries nothing: enough to see whether the
// AmneziaWG handshake with the server succeeds.
type nullTun struct {
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newNullTun() *nullTun {
	t := &nullTun{events: make(chan tun.Event, 1), closed: make(chan struct{})}
	t.events <- tun.EventUp
	return t
}

func (t *nullTun) File() *os.File { return nil }
func (t *nullTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}
func (t *nullTun) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (t *nullTun) MTU() (int, error)                            { return 1420, nil }
func (t *nullTun) Name() (string, error)                        { return "probe", nil }
func (t *nullTun) Events() <-chan tun.Event                     { return t.events }
func (t *nullTun) BatchSize() int                               { return 1 }
func (t *nullTun) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}

// probeAwg tries the main port and two of the server's hop ports at once (a
// network may have cut the flow to one port only) and remembers the one that
// answered first, for the connection that follows.
func probeAwg(serverJSON, user, pass string, timeout time.Duration) (int, error) {
	uapi, err := AwgUAPI(serverJSON, user, pass)
	if err != nil {
		return -1, err
	}
	ports := awgPortsOf(serverJSON)
	host := awgHostOf(uapi)
	if len(ports) < 2 || host == "" {
		return probeAwgAt(uapi, user, timeout, nil)
	}
	try := []int{ports[0]}
	for _, i := range rand.Perm(len(ports) - 1)[:min(2, len(ports)-1)] {
		try = append(try, ports[1+i])
	}
	type res struct {
		port, ms int
		err      error
	}
	out := make(chan res, len(try))
	// the first port that works is taken at once: waiting for a port the
	// network never answers cost the whole timeout on every connect. The
	// others are stopped, and waited for (closing takes milliseconds), so
	// no probe of ours still talks to the server once the tunnel starts.
	stop := make(chan struct{})
	for _, port := range try {
		port := port
		go func() {
			ms, err := probeAwgAt(withAwgPort(uapi, host, port), user, timeout, stop)
			out <- res{port, ms, err}
		}()
	}
	var first error
	best := res{ms: -1}
	for range try {
		r := <-out
		if r.err != nil {
			if r.port == ports[0] || first == nil {
				first = r.err
			}
			continue
		}
		if best.ms < 0 {
			best = r
			close(stop)
		}
	}
	if best.ms < 0 {
		setAwgPort(host, 0)
		return -1, first
	}
	setAwgPort(host, best.port)
	return best.ms, nil
}

// probeAwgAt: a handshake and a ping through a probe tunnel. A closed stop
// ends it early (another port already works).
func probeAwgAt(uapi, user string, timeout time.Duration, stop <-chan struct{}) (int, error) {
	src, err := netip.ParseAddr(AwgAddress(user))
	if err != nil {
		return -1, err
	}
	uapi = strings.Replace(uapi, "persistent_keepalive_interval=25", "persistent_keepalive_interval=1", 1)
	ptun := newPingTun(src)
	dev := device.NewDevice(ptun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(uapi); err != nil {
		return -1, err
	}
	start := time.Now()
	if err := dev.Up(); err != nil {
		return -1, err
	}
	shook := -1
	for time.Since(start) < timeout {
		select {
		case <-stop:
			return -1, errStopped
		default:
		}
		state, err := dev.IpcGet()
		if err == nil && strings.Contains(state, "last_handshake_time_sec=") &&
			!strings.Contains(state, "last_handshake_time_sec=0\n") {
			shook = int(time.Since(start).Milliseconds())
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if shook < 0 {
		return -1, fmt.Errorf("no handshake")
	}
	// A handshake is small and can pass where data does not (a filter that
	// lets it through and drops or throttles what follows, or a path that
	// loses large packets): ping through the tunnel, a small and a full-size
	// packet, before calling AmneziaWG usable. A filter that lets data
	// through makes this one round trip longer, nothing else.
	left := timeout - time.Since(start)
	if left < 1500*time.Millisecond {
		left = 1500 * time.Millisecond
	}
	small, big := ptun.pingBoth(left, stop)
	switch {
	case !small && !big:
		return -1, fmt.Errorf("handshake ok but no data comes back (filtered?)")
	case !big:
		return -1, fmt.Errorf("handshake ok but large packets are lost (MTU %d)", awgProbeBig)
	}
	// handshake plus a round trip through the tunnel: comparable with the
	// Xray protocols' time, which is a whole request (a handshake alone is
	// one round trip and made AmneziaWG look three times faster than it is)
	return int(time.Since(start).Milliseconds()), nil
}

// ---------------------------------------------------------------- data probe

// awgProbeBig is the size of the large test packet: the app's AmneziaWG MTU.
const awgProbeBig = 1280

// pingTargets: the server's own address in the AmneziaWG network first
// (answers without the internet; some hosts, GitHub's runners among them,
// drop pings to the outside), then the internet.
var pingTargets = []netip.Addr{netip.MustParseAddr("10.64.0.1"), netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("8.8.8.8")}

// pingTun is a TUN that only carries our own pings: echo requests go into
// the device, the replies it decrypts come back to Write.
type pingTun struct {
	src     netip.Addr
	out     chan []byte
	replies chan uint16 // sequence numbers answered
	events  chan tun.Event
	closed  chan struct{}
	once    sync.Once
}

func newPingTun(src netip.Addr) *pingTun {
	t := &pingTun{src: src, out: make(chan []byte, 16), replies: make(chan uint16, 16),
		events: make(chan tun.Event, 1), closed: make(chan struct{})}
	t.events <- tun.EventUp
	return t
}

func (t *pingTun) File() *os.File { return nil }
func (t *pingTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.out:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}
func (t *pingTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if seq, ok := echoReplySeq(b[offset:], pingID); ok {
			select {
			case t.replies <- seq:
			default:
			}
		}
	}
	return len(bufs), nil
}
func (t *pingTun) MTU() (int, error)        { return 1420, nil }
func (t *pingTun) Name() (string, error)    { return "probe", nil }
func (t *pingTun) Events() <-chan tun.Event { return t.events }
func (t *pingTun) BatchSize() int           { return 1 }
func (t *pingTun) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}

const pingID = 0x7076

// pingBoth sends small (seq 1xx) and full-size (seq 2xx) pings, a few times,
// and tells which sizes got an answer.
// errStopped: a probe stopped because another one already works.
var errStopped = errors.New("stopped (another port works)")

func (t *pingTun) pingBoth(wait time.Duration, stop <-chan struct{}) (small, big bool) {
	deadline := time.After(wait)
	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()
	n := 0
	send := func() {
		for i, dst := range pingTargets {
			seq := uint16(n*10 + i)
			select {
			case t.out <- echoRequest(t.src, dst, pingID, 100+seq, 64):
			default:
			}
			select {
			case t.out <- echoRequest(t.src, dst, pingID, 200+seq, awgProbeBig):
			default:
			}
		}
		n++
	}
	send()
	for {
		select {
		case seq := <-t.replies:
			if seq >= 200 {
				big = true
			} else if seq >= 100 {
				small = true
			}
			if small && big {
				return
			}
		case <-tick.C:
			if n < 5 {
				send()
			}
		case <-deadline:
			return
		case <-stop:
			return
		}
	}
}

// echoRequest: an IPv4 ICMP echo request of the given total size, with
// "don't fragment" so a path that cannot carry it shows.
func echoRequest(src, dst netip.Addr, id, seq uint16, size int) []byte {
	if size < 28 {
		size = 28
	}
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	binary.BigEndian.PutUint16(p[4:], seq)
	binary.BigEndian.PutUint16(p[6:], 0x4000)
	p[8] = 64
	p[9] = 1
	s4, d4 := src.As4(), dst.As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	binary.BigEndian.PutUint16(p[10:], inetChecksum(p[:20]))
	icmp := p[20:]
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	for i := 8; i < len(icmp); i++ {
		icmp[i] = byte(i)
	}
	binary.BigEndian.PutUint16(icmp[2:], inetChecksum(icmp))
	return p
}

func echoReplySeq(p []byte, id uint16) (uint16, bool) {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 1 {
		return 0, false
	}
	ihl := int(p[0]&0x0F) * 4
	if len(p) < ihl+8 || p[ihl] != 0 || binary.BigEndian.Uint16(p[ihl+4:]) != id {
		return 0, false
	}
	return binary.BigEndian.Uint16(p[ihl+6:]), true
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xFFFF + sum>>16
	}
	return ^uint16(sum)
}

// ProbeGrace: once one protocol works, how long the others still get. A
// blocked protocol only ends at the timeout (seconds); waiting for it made
// every connect that slow.
var ProbeGrace = 600 * time.Millisecond

// XhttpWait: when Reality-Vision works first, how long XHTTP (Reality) still
// gets: the pool uses Vision only as a fallback (PoolConfig), and XHTTP
// usually answers a round trip later.
var XhttpWait = 1500 * time.Millisecond

// Probe tries every protocol of a server at once and returns JSON
// {"<type>": milliseconds or -1, ...}; "errors" holds the reasons. It
// returns ProbeGrace after the first protocol that works; the ones still
// running then count as -1 ("not waited").
func Probe(serverJSON, user, pass string, timeoutMs int) string {
	return probe(serverJSON, user, pass, timeoutMs, ProbeGrace)
}

// ProbeEvery waits for every protocol (diagnostics: the state of each one).
func ProbeEvery(serverJSON, user, pass string, timeoutMs int) string {
	return probe(serverJSON, user, pass, timeoutMs, 0)
}

func probe(serverJSON, user, pass string, timeoutMs int, graceFor time.Duration) string {
	s, err := parseServer(serverJSON)
	out := map[string]any{}
	errs := map[string]string{}
	if err != nil {
		errs["config"] = err.Error()
		out["errors"] = errs
		b, _ := json.Marshal(out)
		return string(b)
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	var lock sync.Mutex
	anyOK := false
	tunnel := make(chan struct{})
	hasTunnel := false
	type result struct {
		kind  string
		works bool
	}
	finished := make(chan result, len(s.Protocols)) // one per fast protocol
	fast := 0
	hasXhttp := false
	for _, p := range s.Protocols {
		if p.Type == "vless-xhttp-reality" {
			hasXhttp = true
		}
	}
	for _, p := range s.Protocols {
		kind := p.Type
		slow := kind == "vless-dns" // the DNS tunnel is the last resort and slow to answer
		if slow {
			hasTunnel = true
		} else {
			fast++
		}
		go func() {
			ok := false
			if slow {
				defer close(tunnel)
			} else {
				defer func() { finished <- result{kind, ok} }()
			}
			var ms int
			var err error
			switch {
			case kind == "amneziawg":
				ms, err = probeAwg(serverJSON, user, pass, timeout)
			case slow:
				ms, err = probeXray(serverJSON, kind, user, pass, 3*timeout)
			default:
				ms, err = probeXray(serverJSON, kind, user, pass, timeout)
			}
			lock.Lock()
			out[kind] = ms
			if err != nil {
				errs[kind] = err.Error()
			}
			if ms >= 0 {
				anyOK = true
				ok = true
			}
			lock.Unlock()
		}()
	}
	var grace <-chan time.Time
	waitXhttp := false
	for left := fast; left > 0; {
		select {
		case r := <-finished:
			left--
			switch {
			case !r.works || graceFor <= 0:
			case grace == nil && r.kind == "vless-reality-vision" && hasXhttp:
				grace, waitXhttp = time.After(max(graceFor, XhttpWait)), true
			case grace == nil, waitXhttp && r.kind == "vless-xhttp-reality":
				grace, waitXhttp = time.After(graceFor), false
			}
			continue
		case <-grace:
		}
		break
	}
	lock.Lock()
	for _, p := range s.Protocols {
		if _, done := out[p.Type]; !done && p.Type != "vless-dns" {
			out[p.Type] = -1
			errs[p.Type] = "not waited (another protocol works)"
		}
	}
	lock.Unlock()
	if hasTunnel {
		lock.Lock()
		ok := anyOK
		lock.Unlock()
		if ok {
			// something faster works: do not wait for the tunnel
			select {
			case <-tunnel:
			case <-time.After(200 * time.Millisecond):
			}
		} else {
			<-tunnel
		}
		lock.Lock()
		if _, done := out["vless-dns"]; !done {
			out["vless-dns"] = -1
			errs["vless-dns"] = "skipped"
		}
		lock.Unlock()
	}
	lock.Lock()
	defer lock.Unlock()
	out["errors"] = errs
	b, _ := json.Marshal(out)
	return string(b)
}

// Best is the fastest working protocol of a Probe result ("" if none).
func Best(probeJSON string) string {
	var m map[string]any
	if json.Unmarshal([]byte(probeJSON), &m) != nil {
		return ""
	}
	best, bestMs := "", 1<<30
	for k, v := range m {
		ms, ok := v.(float64)
		if !ok || ms < 0 {
			continue
		}
		if int(ms) < bestMs {
			best, bestMs = k, int(ms)
		}
	}
	return best
}
