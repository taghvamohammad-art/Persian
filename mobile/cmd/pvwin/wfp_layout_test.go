//go:build windows

package main

import (
	"testing"
	"unsafe"
)

// The C structures of fwpuclnt.dll on amd64 (sizes and offsets from the SDK headers).
func TestWfpLayout(t *testing.T) {
	check := func(name string, got, want uintptr) {
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	check("provider", unsafe.Sizeof(fwpmProvider0{}), 64)
	check("sublayer", unsafe.Sizeof(fwpmSubLayer0{}), 72)
	check("cond", unsafe.Sizeof(fwpmFilterCondition0{}), 40)
	check("filter", unsafe.Sizeof(fwpmFilter0{}), 200)
	var f fwpmFilter0
	check("layerKey", unsafe.Offsetof(f.LayerKey), 64)
	check("weight", unsafe.Offsetof(f.Weight), 96)
	check("numCond", unsafe.Offsetof(f.NumFilterConditions), 112)
	check("cond ptr", unsafe.Offsetof(f.FilterCondition), 120)
	check("action", unsafe.Offsetof(f.Action), 128)
	check("ctx", unsafe.Offsetof(f.ProviderContext), 152)
	check("reserved", unsafe.Offsetof(f.Reserved), 168)
	check("filterId", unsafe.Offsetof(f.FilterID), 176)
	check("effw", unsafe.Offsetof(f.EffectiveWeight), 184)
}
