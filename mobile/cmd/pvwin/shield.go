//go:build windows

package main

// "سپر VPN" (shield): programs that may reach the internet only through
// the VPN adapter. The filters go straight into the Windows Filtering
// Platform (wfp_windows.go), so they hold whatever firewall or antivirus
// runs (ESET, Kaspersky… replace Windows Firewall, and netsh rules then do
// nothing). Off, probing, retrying, or connected while Windows sends
// traffic out of another adapter: the program has no internet. The list
// survives restarts in ProgramData; the filters are persistent, so if the
// service dies the door stays closed, not open.
//
// If WFP refuses (it should not), the old Windows Firewall rules are put
// instead and the status says so.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const shieldRule = "PersianVPN Shield"

type shield struct {
	mu       sync.Mutex
	programs []string
	applied  string // what WFP holds now (key of programs + adapter)
	adapter  string // the VPN adapter while connected, "" otherwise
	mode     string // "wfp", "netsh" (WFP refused) or "" (nothing to do)
	result   wfpResult
	netshOld bool // the old Windows Firewall rules were removed
}

var guard shield

func shieldFile() string {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		dir = `C:\ProgramData`
	}
	return filepath.Join(dir, "PersianVPN", "shield.json")
}

// cleanPrograms keeps absolute .exe paths, once each.
func cleanPrograms(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		p = strings.TrimSpace(p)
		if !filepath.IsAbs(p) || !strings.EqualFold(filepath.Ext(p), ".exe") || strings.ContainsAny(p, "\"\r\n") {
			continue
		}
		k := strings.ToLower(filepath.Clean(p))
		if !seen[k] {
			seen[k] = true
			out = append(out, filepath.Clean(p))
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

// shieldRules: the netsh "add rule" argument lists (only if WFP refuses).
func shieldRules(programs []string, connected bool) [][]string {
	var out [][]string
	for _, p := range programs {
		base := []string{"advfirewall", "firewall", "add", "rule", "name=" + shieldRule, "dir=out",
			"action=block", "enable=yes", "program=" + p}
		if connected {
			out = append(out, append(base, "remoteip=2000::/3"))
		} else {
			out = append(out, base)
		}
	}
	return out
}

func deleteNetshRules() {
	hidden("netsh", "advfirewall", "firewall", "delete", "rule", "name="+shieldRule).Run()
}

func (g *shield) load() {
	data, err := os.ReadFile(shieldFile())
	if err != nil {
		return
	}
	var list []string
	if json.Unmarshal(data, &list) == nil {
		g.mu.Lock()
		g.programs = cleanPrograms(list)
		g.mu.Unlock()
	}
}

// set replaces the list (from the app) and applies it at once.
func (g *shield) set(programs []string) error {
	list := cleanPrograms(programs)
	if err := os.MkdirAll(filepath.Dir(shieldFile()), 0o755); err != nil {
		return err
	}
	data, _ := json.Marshal(list)
	if err := os.WriteFile(shieldFile(), data, 0o644); err != nil {
		return err
	}
	g.mu.Lock()
	g.programs = list
	g.mu.Unlock()
	g.apply()
	return nil
}

func (g *shield) list() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string{}, g.programs...)
}

// state follows the tunnel: called on every state change of the session
// with the VPN adapter ("" when not connected).
func (g *shield) state(adapter string) {
	g.mu.Lock()
	g.adapter = adapter
	g.mu.Unlock()
	g.apply()
}

// loop applies again now and then: after a failure (WFP not started yet
// at boot), and when the VPN adapter was made again (a new LUID).
func (g *shield) loop() {
	for range time.Tick(10 * time.Second) {
		g.apply()
	}
}

func (g *shield) apply() {
	g.mu.Lock()
	defer g.mu.Unlock()
	luid, _ := luidOf(g.adapter) // not there (yet): 0, nothing gets through
	key := strings.Join(g.programs, "|") + fmt.Sprintf("|%x", luid)
	if key == g.applied {
		return
	}
	if len(g.programs) == 0 && g.applied == "" && g.netshOld {
		return
	}
	res := wfpApply(g.programs, luid)
	g.result = res
	if res.Error == "" {
		if !g.netshOld || g.mode == "netsh" {
			deleteNetshRules() // the rules of older versions (and of a fallback)
			g.netshOld = true
		}
		g.mode = "wfp"
		g.applied = key
		return
	}
	// WFP refused: Windows Firewall rules, and try WFP again on the next loop
	deleteNetshRules()
	for _, args := range shieldRules(g.programs, g.adapter != "") {
		hidden("netsh", args...).Run()
	}
	g.mode = "netsh"
	g.applied = ""
}

// report: what the status and the test screen show.
func (g *shield) report() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]any{"mode": g.mode, "filters": g.result.Filters, "programs": g.result.Programs}
	if g.result.Error != "" {
		out["error"] = g.result.Error
	}
	if len(g.result.Skipped) > 0 {
		out["skipped"] = g.result.Skipped
	}
	return out
}

// clear: everything of the shield off (uninstall).
func (g *shield) clear() error {
	deleteNetshRules()
	return wfpClear()
}
