//go:build windows

package main

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Hotspot sharing: only while the user has it on in the app (never by
// itself, and off again when the service starts). Windows' Mobile hotspot
// is turned on and its Internet comes from the VPN adapter through
// Internet Connection Sharing. The VPN adapter is made anew on every
// connect, so the sharing is put on the new one each time; with the VPN
// down nothing is shared, so hotspot devices never get Internet outside it.

//go:embed hotspot.ps1
var hotspotScript string

type hotspotState struct {
	mu      sync.Mutex
	wanted  bool
	adapter string // the VPN adapter up now ("" when not connected)
	applied string // what the last run did: "off", or "apply:<adapter>"
	last    map[string]any
	kick    chan struct{}
}

var hot = &hotspotState{kick: make(chan struct{}, 1), applied: "off"}

func (h *hotspotState) poke() {
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// set: the app's switch.
func (h *hotspotState) set(on bool) {
	h.mu.Lock()
	h.wanted = on
	if !on {
		h.last = nil
	}
	h.mu.Unlock()
	note("hotspot sharing %s", map[bool]string{true: "on", false: "off"}[on])
	h.poke()
}

// vpn: the session's adapter changed (connected, or "" for anything else).
func (h *hotspotState) vpn(adapter string) {
	h.mu.Lock()
	changed := h.adapter != adapter
	h.adapter = adapter
	wanted := h.wanted
	h.mu.Unlock()
	if changed && wanted {
		h.poke()
	}
}

// status: what the app shows.
func (h *hotspotState) status() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]any{"on": h.wanted}
	for k, v := range h.last {
		out[k] = v
	}
	return out
}

// loop: runs the script on every change, and every minute while on (the
// Windows hotspot service may put its own sharing back, e.g. after the
// hotspot was switched in the Windows settings).
func (h *hotspotState) loop() {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-h.kick:
		case <-tick.C:
		}
		h.mu.Lock()
		wanted, adapter, applied := h.wanted, h.adapter, h.applied
		h.mu.Unlock()
		var mode string
		switch {
		case wanted:
			mode = "apply"
		case applied != "off":
			mode = "off"
		default:
			continue // never on: Windows' own sharing is none of our business
		}
		res := runHotspot(mode, adapter)
		h.mu.Lock()
		if mode == "off" {
			h.applied = "off"
		} else {
			h.applied = "apply:" + adapter
		}
		if h.wanted {
			h.last = res
		}
		h.mu.Unlock()
		if e, _ := res["error"].(string); e != "" {
			note("hotspot %s (%s): %s", mode, adapter, e)
		} else if mode == "apply" {
			note("hotspot: %s shared to the hotspot", map[bool]string{true: adapter, false: "nothing (VPN not connected)"}[adapter != ""])
		}
		// a new adapter is sometimes not ready for sharing yet: once more soon
		if mode == "apply" && adapter != "" && res["shared"] != adapter {
			time.AfterFunc(10*time.Second, h.poke)
		}
	}
}

// runHotspot: the script with its two settings, one JSON line back.
func runHotspot(mode, adapter string) map[string]any {
	script := "$Mode = '" + mode + "'; $Vpn = '" + strings.ReplaceAll(adapter, "'", "''") + "'\n" + hotspotScript
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, len(u)*2)
	for _, r := range u {
		b = append(b, byte(r), byte(r>>8))
	}
	out, err := hidden("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b)).CombinedOutput()
	res := map[string]any{}
	text := strings.TrimSpace(string(out))
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &res) == nil {
			return res
		}
	}
	msg := text
	if err != nil {
		msg = err.Error() + ": " + text
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return map[string]any{"ok": false, "error": msg}
}

// hotspotOff: when the service stops or restarts (the switch is off again
// afterwards, so the sharing must not stay behind).
func hotspotOff() {
	hot.mu.Lock()
	need := hot.wanted || hot.applied != "off"
	hot.wanted = false
	hot.mu.Unlock()
	if need {
		runHotspot("off", "")
	}
}
