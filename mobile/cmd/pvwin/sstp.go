//go:build windows

package main

// SSTP through Windows' own VPN client, the last resort when no Linux
// protocol works. Windows only accepts the router's certificate when it
// trusts it, so the certificate the router presents is checked against the
// signed config's pins and, being a self-signed leaf (not a CA: it cannot
// vouch for anything else), added to the machine's trusted roots.

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"persianvpn/mobile/pvcore"
)

const sstpName = "Persian VPN SSTP"

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func powershell(script string) (string, error) {
	out, err := hidden("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	return string(out), err
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// trustRouter fetches the certificate, checks the pins, trusts it.
// routerTLS: only to read the router's certificate (it is checked against
// the signed pins below), so every suite and version Windows' own SSTP client
// could use is offered. Go's defaults leave out RSA key exchange and offer a
// post-quantum key share, and the router refused that hello ("handshake
// failure"), so the certificate was never read and SSTP never started.
func routerTLS() *tls.Config {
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
	}
}

func routerCertPath(host string) string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "PersianVPN", "router-"+strings.NewReplacer(":", "_", "/", "_").Replace(host)+".cer")
}

func saveRouterCert(host string, leaf *x509.Certificate) {
	p := routerCertPath(host)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, leaf.Raw, 0o644)
}

// savedRouterCert: the one saved by saveRouterCert, if still in the pins.
func savedRouterCert(host string, pins []string) *x509.Certificate {
	raw, err := os.ReadFile(routerCertPath(host))
	if err != nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(leaf.Raw)
	for _, p := range pins {
		if strings.EqualFold(strings.ReplaceAll(p, ":", ""), hex.EncodeToString(sum[:])) {
			return leaf
		}
	}
	return nil
}

func trustRouter(host string, port int, pins []string) (*x509.Certificate, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp",
		net.JoinHostPort(host, strconv.Itoa(port)), routerTLS())
	if err != nil {
		return nil, err
	}
	certs := conn.ConnectionState().PeerCertificates
	conn.Close()
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificate")
	}
	leaf := certs[0]
	sum := sha256.Sum256(leaf.Raw)
	ok := false
	for _, p := range pins {
		if strings.EqualFold(strings.ReplaceAll(p, ":", ""), hex.EncodeToString(sum[:])) {
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("certificate not in the signed pins")
	}
	if leaf.IsCA {
		return nil, fmt.Errorf("router certificate is a CA; not trusting it system-wide")
	}
	path := filepath.Join(os.TempDir(), "pv-sstp.cer")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(path)
	if out, err := hidden("certutil", "-f", "-addstore", "Root", path).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("certutil: %s", strings.TrimSpace(string(out)))
	}
	return leaf, nil
}

// sstpAddress is the name Windows must dial so the certificate matches.
func sstpAddress(host string, leaf *x509.Certificate) string {
	for _, ip := range leaf.IPAddresses {
		if ip.String() == host {
			return host
		}
	}
	if len(leaf.DNSNames) > 0 {
		return leaf.DNSNames[0]
	}
	if leaf.Subject.CommonName != "" {
		return leaf.Subject.CommonName
	}
	return host
}

// pinHostsEntry makes a certificate name resolve to the router's IP.
func pinHostsEntry(name, ip string) {
	if net.ParseIP(name) != nil || name == ip {
		return
	}
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
	data, _ := os.ReadFile(path)
	var keep []string
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if !strings.HasSuffix(line, "# persian-vpn") {
			keep = append(keep, line)
		}
	}
	for len(keep) > 0 && keep[len(keep)-1] == "" {
		keep = keep[:len(keep)-1]
	}
	keep = append(keep, fmt.Sprintf("%s %s # persian-vpn", ip, name), "")
	os.WriteFile(path, []byte(strings.Join(keep, "\r\n")), 0o644)
}

// allPhonebook: where an -AllUserConnection entry lives; rasdial looks in the
// caller's own phonebook unless told, and the service runs as SYSTEM.
func allPhonebook() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "Microsoft", "Network", "Connections", "Pbk", "rasphone.pbk")
}

// noRevocationCheck: Windows' SSTP client refuses a certificate whose
// revocation it cannot check (0x80092013), and the router's self-signed one
// names no list to check. Set once (only for SSTP); the SSTP service is
// restarted so it takes effect.
var revocationDone bool

func noRevocationCheck() {
	if revocationDone {
		return
	}
	revocationDone = true
	const key = `HKLM\SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters`
	out, _ := hidden("reg", "query", key, "/v", "NoCertRevocationCheck").CombinedOutput()
	if strings.Contains(string(out), "0x1") {
		return
	}
	if out, err := hidden("reg", "add", key, "/v", "NoCertRevocationCheck", "/t", "REG_DWORD", "/d", "1", "/f").CombinedOutput(); err != nil {
		note("sstp: registry: %s", strings.TrimSpace(string(out)))
		return
	}
	powershell("Restart-Service SstpSvc -Force -ErrorAction SilentlyContinue")
	note("sstp: certificate revocation check off for SSTP")
}

func startSstp(cfg *pvcore.SignedConfig, user, pass string) (string, error) {
	var lastErr error = fmt.Errorf("no SSTP server")
	noRevocationCheck()
	for _, sv := range cfg.Servers {
		port := sv.Port
		if port == 0 {
			port = 443
		}
		note("sstp: trying %s (%s:%d)", sv.Name, sv.Host, port)
		// the engine's own SSTP client first (some networks drop Windows'
		// own one, while the phones' client gets through)
		err := pvcore.StartSstpWindows(sv.Host, port, cfg.SstpPins, user, pass)
		if err == nil {
			sstpOwn = true
			note("sstp: connected to %s (own client)", sv.Name)
			return sv.Name + "/sstp", nil
		}
		lastErr = err
		note("sstp: %s: own client: %s", sv.Name, err)
		if strings.Contains(err.Error(), "(691)") {
			continue // the login itself was refused: Windows' client would be too
		}
		leaf, err := trustRouter(sv.Host, port, cfg.SstpPins)
		if err != nil {
			// the certificate from an earlier connection (Windows already
			// trusts it): Windows' own SSTP client says hello differently,
			// so it may still get through where this check did not
			note("sstp: %s: certificate: %s", sv.Name, err)
			if leaf = savedRouterCert(sv.Host, cfg.SstpPins); leaf == nil {
				lastErr = err
				continue
			}
			note("sstp: %s: using the certificate saved from an earlier connection", sv.Name)
		} else {
			saveRouterCert(sv.Host, leaf)
		}
		addr := sstpAddress(sv.Host, leaf)
		pinHostsEntry(addr, sv.Host)
		if port != 443 {
			addr = net.JoinHostPort(addr, strconv.Itoa(port))
		}
		hidden("rasdial", sstpName, "/disconnect", "/phonebook:"+allPhonebook()).Run()
		script := fmt.Sprintf("Remove-VpnConnection -Name %[1]s -AllUserConnection -Force -ErrorAction SilentlyContinue; "+
			"Add-VpnConnection -Name %[1]s -ServerAddress %[2]s -TunnelType Sstp -EncryptionLevel Required "+
			"-AuthenticationMethod MSChapv2 -AllUserConnection -RememberCredential:$false -Force",
			psQuote(sstpName), psQuote(addr))
		if out, err := powershell(script); err != nil {
			lastErr = fmt.Errorf("vpn connection: %s", strings.TrimSpace(out))
			note("sstp: %s: %s", sv.Name, lastErr)
			continue
		}
		out, err := hidden("rasdial", sstpName, user, pass, "/phonebook:"+allPhonebook()).CombinedOutput()
		if err != nil {
			// the password is not in rasdial's output; the error number is
			// (691: user or password refused by User Manager, 0x80092013 and
			// 0x800B0109: certificate, 807/809: network or port)
			lastErr = fmt.Errorf("rasdial: %s", strings.TrimSpace(string(out)))
			note("sstp: %s: %s", sv.Name, lastErr)
			continue
		}
		sstpOwn = false
		note("sstp: connected to %s (Windows' client)", sv.Name)
		return sv.Name + "/sstp", nil
	}
	return "", lastErr
}

// sstpOwn: the SSTP in use is the engine's own client (not rasdial).
var sstpOwn bool

func stopSstp() { hidden("rasdial", sstpName, "/disconnect", "/phonebook:"+allPhonebook()).Run() }
