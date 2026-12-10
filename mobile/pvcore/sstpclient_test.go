package pvcore

import (
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(s string) []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	return b
}

// RFC 2759 section 9.2 and RFC 3079 section 3.5.3.
func TestMschapVectors(t *testing.T) {
	m := &mschap{user: "User", pass: "clientPass",
		authChallenge: unhex("5B5D7C7D7B3F2F3E3C2C602132262628"),
		peerChallenge: unhex("21402324255E262A28295F2B3A337C7E")}
	m.ntResponse = m.response()
	if got := strings.ToUpper(hex.EncodeToString(m.ntResponse)); got != "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF" {
		t.Fatalf("NT-Response %s", got)
	}
	if got := m.authenticatorResponse(); got != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatalf("authenticator %s", got)
	}
	if got := strings.ToUpper(hex.EncodeToString(m.masterKey())); got != "FDECE3717A8C838CB388E527AE3CDD31" {
		t.Fatalf("master key %s", got)
	}
	// RFC 3079's SendStartKey128 is the server's send key: the client's receive key
	if got := strings.ToUpper(hex.EncodeToString(m.hlak()[16:])); got != "8B7CDC149B993A1BA118CB153F56DCCB" {
		t.Fatalf("receive key %s", got)
	}
}

func TestPppOf(t *testing.T) {
	p, b, ok := pppOf([]byte{0xff, 0x03, 0x00, 0x21, 9})
	if !ok || p != pppIP || len(b) != 1 {
		t.Fatal(p, b, ok)
	}
	p, _, ok = pppOf([]byte{0x21, 9})
	if !ok || p != pppIP {
		t.Fatal("compressed", p)
	}
}

func TestMd4(t *testing.T) {
	for in, want := range map[string]string{"": "31d6cfe0d16ae931b73c59d7e0c089c0",
		"abc": "a448017aaf21d8525fc10ae87aa6729d",
		"12345678901234567890123456789012345678901234567890123456789012345678901234567890": "e33b4ddc9c38f2199c3e7b164fcc0536"} {
		if got := hex.EncodeToString(md4Of([]byte(in))); got != want {
			t.Fatalf("md4(%q) = %s", in, got)
		}
	}
}
