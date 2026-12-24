//go:build windows

package main

// The shield's filters, put straight into the Windows Filtering Platform
// (WFP): the kernel layer that Windows Firewall, ESET, Kaspersky and the
// rest are all built on. A block in our own sublayer holds whatever
// firewall is on or off: in WFP a permit in another sublayer cannot undo
// it. (The same way WireGuard's Windows kill switch works.)
//
// For each shielded program, in the connect and accept layers (IPv4 and
// IPv6), three filters of our sublayer:
//
//	permit  loopback (the program talking to this computer)
//	permit  local interface = the VPN adapter (only while connected)
//	block   everything else
//
// So it reaches the internet only through the VPN adapter: off, or
// connected while Windows sends traffic out of Wi-Fi, it has none.
// Provider, sublayer and filters are persistent: they stay if the service
// dies and across a restart of Windows (a closed door, not a leak); each
// apply deletes ours and adds them again in one transaction.

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")
	iphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")

	procEngineOpen        = fwpuclnt.NewProc("FwpmEngineOpen0")
	procEngineClose       = fwpuclnt.NewProc("FwpmEngineClose0")
	procTransactionBegin  = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procTransactionCommit = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procTransactionAbort  = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procProviderAdd       = fwpuclnt.NewProc("FwpmProviderAdd0")
	procProviderDelete    = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procSubLayerAdd       = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procSubLayerDelete    = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFilterAdd         = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFilterDeleteByKey = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFilterGetByKey    = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procGetAppId          = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFreeMemory        = fwpuclnt.NewProc("FwpmFreeMemory0")
	procIndexToLuid       = iphlpapi.NewProc("ConvertInterfaceIndexToLuid")
)

const (
	rpcCAuthnWinNT = 10

	fwpEAlreadyExists  = 0x80320009
	fwpEFilterNotFound = 0x80320003
	fwpESubLayerNotFnd = 0x80320007
	fwpEProviderNotFnd = 0x80320005
	fwpEInUse          = 0x8032000A

	flagPersistent = 1 // FWPM_PROVIDER/SUBLAYER/FILTER_FLAG_PERSISTENT

	fwpEmpty        = 0
	fwpUint8        = 1
	fwpUint32       = 3
	fwpUint64       = 4
	fwpByteBlobType = 12
	matchEqual      = 0
	matchFlagsAll   = 6

	actionBlock  = 0x1001 // FWP_ACTION_BLOCK | FWP_ACTION_FLAG_TERMINATING
	actionPermit = 0x1002 // FWP_ACTION_PERMIT | FWP_ACTION_FLAG_TERMINATING

	conditionFlagIsLoopback = 0x1
	maxShieldFilters        = 4096
)

var (
	// our own keys
	wfpProviderKey = windows.GUID{Data1: 0x5c1e7a41, Data2: 0x2b6d, Data3: 0x4e0f, Data4: [8]byte{0x9a, 0x31, 0x70, 0x5e, 0x88, 0x14, 0xc2, 0x01}}
	wfpSubLayerKey = windows.GUID{Data1: 0x5c1e7a42, Data2: 0x2b6d, Data3: 0x4e0f, Data4: [8]byte{0x9a, 0x31, 0x70, 0x5e, 0x88, 0x14, 0xc2, 0x02}}

	layerConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	layerAcceptV4  = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	layerAcceptV6  = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}

	condAppID          = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	condLocalInterface = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	condFlags          = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}

	shieldLayers = []windows.GUID{layerConnectV4, layerConnectV6, layerAcceptV4, layerAcceptV6}
)

// the C structures (amd64 layout; checked in wfp_layout_test.go)

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpByteBlob struct {
	Size uint32
	Data *byte
}

type fwpmProvider0 struct {
	ProviderKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	ProviderData fwpByteBlob
	ServiceName  *uint16
}

type fwpmSubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData fwpByteBlob
	Weight       uint16
}

type fwpValue0 struct {
	Type  uint32
	Value uintptr // the union: a number or a pointer
}

type fwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue fwpValue0
}

type fwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

type fwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        fwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	ProviderContext     [2]uint64 // union of rawContext (UINT64) and providerContextKey (GUID)
	Reserved            *windows.GUID
	FilterID            uint64
	EffectiveWeight     fwpValue0
}

type wfpError struct {
	op   string
	code uintptr
}

func (e wfpError) Error() string { return fmt.Sprintf("WFP %s: 0x%08x", e.op, uint32(e.code)) }

func wfpCall(op string, p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return fmt.Errorf("WFP %s: %w", op, err)
	}
	r, _, _ := p.Call(args...)
	if r != 0 {
		return wfpError{op, r}
	}
	return nil
}

func isCode(err error, code uintptr) bool {
	var w wfpError
	return errors.As(err, &w) && w.code == code
}

// shieldFilterKey: the key of our n-th filter. Ours are numbered from 0
// with no gap, so deleting goes up to the first one missing.
func shieldFilterKey(n int) windows.GUID {
	return windows.GUID{Data1: 0x5c1e7b00 + uint32(n), Data2: 0x2b6d, Data3: 0x4e0f,
		Data4: [8]byte{0x9a, 0x31, 0x70, 0x5e, 0x88, 0x14, 0xc3, 0x00}}
}

type wfpEngine struct{ h uintptr }

func openWfp() (*wfpEngine, error) {
	var h uintptr
	if err := wfpCall("open", procEngineOpen, 0, rpcCAuthnWinNT, 0, 0, uintptr(unsafe.Pointer(&h))); err != nil {
		return nil, err
	}
	return &wfpEngine{h}, nil
}

func (e *wfpEngine) close() { procEngineClose.Call(e.h) }

func (e *wfpEngine) ensureOwn() error {
	name, _ := windows.UTF16PtrFromString("Persian VPN")
	desc, _ := windows.UTF16PtrFromString("Persian VPN shield")
	prov := fwpmProvider0{ProviderKey: wfpProviderKey, DisplayData: fwpmDisplayData0{name, desc}, Flags: flagPersistent}
	if err := wfpCall("provider", procProviderAdd, e.h, uintptr(unsafe.Pointer(&prov)), 0); err != nil && !isCode(err, fwpEAlreadyExists) {
		return err
	}
	sub := fwpmSubLayer0{SubLayerKey: wfpSubLayerKey, DisplayData: fwpmDisplayData0{name, desc}, Flags: flagPersistent,
		ProviderKey: &wfpProviderKey, Weight: 0xffff}
	if err := wfpCall("sublayer", procSubLayerAdd, e.h, uintptr(unsafe.Pointer(&sub)), 0); err != nil && !isCode(err, fwpEAlreadyExists) {
		return err
	}
	return nil
}

// deleteOwn removes our filters (numbered keys, up to the first missing).
func (e *wfpEngine) deleteOwn() (int, error) {
	for n := 0; n < maxShieldFilters; n++ {
		k := shieldFilterKey(n)
		err := wfpCall("delete", procFilterDeleteByKey, e.h, uintptr(unsafe.Pointer(&k)))
		if isCode(err, fwpEFilterNotFound) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
	return maxShieldFilters, nil
}

// countOwn: how many of our filters WFP holds now (the check after apply).
func (e *wfpEngine) countOwn() int {
	for n := 0; n < maxShieldFilters; n++ {
		k := shieldFilterKey(n)
		var f *fwpmFilter0
		if wfpCall("get", procFilterGetByKey, e.h, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&f))) != nil {
			return n
		}
		procFreeMemory.Call(uintptr(unsafe.Pointer(&f)))
	}
	return maxShieldFilters
}

func (e *wfpEngine) inTransaction(f func() error) error {
	if err := wfpCall("begin", procTransactionBegin, e.h, 0); err != nil {
		return err
	}
	if err := f(); err != nil {
		procTransactionAbort.Call(e.h)
		return err
	}
	return wfpCall("commit", procTransactionCommit, e.h)
}

func (e *wfpEngine) addFilter(n int, layer windows.GUID, weight uint8, action uint32, conds []fwpmFilterCondition0) error {
	name, _ := windows.UTF16PtrFromString("Persian VPN shield")
	f := fwpmFilter0{
		FilterKey:           shieldFilterKey(n),
		DisplayData:         fwpmDisplayData0{Name: name},
		Flags:               flagPersistent,
		ProviderKey:         &wfpProviderKey,
		LayerKey:            layer,
		SubLayerKey:         wfpSubLayerKey,
		Weight:              fwpValue0{Type: fwpUint8, Value: uintptr(weight)},
		NumFilterConditions: uint32(len(conds)),
		Action:              fwpmAction0{Type: action},
	}
	if len(conds) > 0 {
		f.FilterCondition = &conds[0]
	}
	var id uint64
	return wfpCall("add filter", procFilterAdd, e.h, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
}

// appID: WFP's id of a program file (the file must exist).
type appID struct{ blob *fwpByteBlob }

func appIDOf(path string) (appID, error) {
	path = longPath(path)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return appID{}, err
	}
	var blob *fwpByteBlob
	if err := wfpCall("app id", procGetAppId, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob))); err != nil {
		return appID{}, err
	}
	return appID{blob}, nil
}

func (a appID) free() {
	if a.blob != nil {
		procFreeMemory.Call(uintptr(unsafe.Pointer(&a.blob)))
	}
}

// longPath: the full form of a path with short (8.3) names in it, such as
// C:\Users\RUNNER~1: Windows matches a program by the path it was started
// from, in full, and the app id of a short path never matches.
func longPath(path string) string {
	p, err := windows.UTF16FromString(path)
	if err != nil {
		return path
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetLongPathName(&p[0], &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return path
	}
	return windows.UTF16ToString(buf[:n])
}

// luidOf: the LUID of a network adapter by its name ("" or not found: 0).
func luidOf(adapter string) (uint64, error) {
	if adapter == "" {
		return 0, nil
	}
	in, err := net.InterfaceByName(adapter)
	if err != nil {
		return 0, err
	}
	var luid uint64
	if err := procIndexToLuid.Find(); err != nil {
		return 0, err
	}
	if r, _, _ := procIndexToLuid.Call(uintptr(in.Index), uintptr(unsafe.Pointer(&luid))); r != 0 {
		return 0, fmt.Errorf("adapter %s: 0x%x", adapter, r)
	}
	return luid, nil
}

var (
	wfpMu   sync.Mutex
	wfpLuid uint64
)

// wfpResult: what the last apply did (the status and the test screen show it).
type wfpResult struct {
	Filters  int      `json:"filters"`  // ours that WFP holds after the apply
	Programs int      `json:"programs"` // programs that got filters
	Skipped  []string `json:"skipped,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// wfpApply replaces our filters: programs may reach the internet only
// through the adapter with luid (0: not at all).
func wfpApply(programs []string, luid uint64) wfpResult {
	wfpMu.Lock()
	defer wfpMu.Unlock()
	wfpLuid = luid // a global: WFP reads it through a pointer kept as a number
	var res wfpResult
	e, err := openWfp()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer e.close()
	var ids []appID
	defer func() {
		for _, a := range ids {
			a.free()
		}
	}()
	err = e.inTransaction(func() error {
		if err := e.ensureOwn(); err != nil {
			return err
		}
		if _, err := e.deleteOwn(); err != nil {
			return err
		}
		n := 0
		for _, p := range programs {
			id, err := appIDOf(p)
			if err != nil {
				res.Skipped = append(res.Skipped, p)
				continue
			}
			ids = append(ids, id)
			app := fwpmFilterCondition0{FieldKey: condAppID, MatchType: matchEqual,
				ConditionValue: fwpValue0{Type: fwpByteBlobType, Value: uintptr(unsafe.Pointer(id.blob))}}
			for _, layer := range shieldLayers {
				loop := []fwpmFilterCondition0{app, {FieldKey: condFlags, MatchType: matchFlagsAll,
					ConditionValue: fwpValue0{Type: fwpUint32, Value: conditionFlagIsLoopback}}}
				if err := e.addFilter(n, layer, 15, actionPermit, loop); err != nil {
					return err
				}
				n++
				if luid != 0 {
					through := []fwpmFilterCondition0{app, {FieldKey: condLocalInterface, MatchType: matchEqual,
						ConditionValue: fwpValue0{Type: fwpUint64, Value: uintptr(unsafe.Pointer(&wfpLuid))}}}
					if err := e.addFilter(n, layer, 14, actionPermit, through); err != nil {
						return err
					}
					n++
				}
				if err := e.addFilter(n, layer, 10, actionBlock, []fwpmFilterCondition0{app}); err != nil {
					return err
				}
				n++
			}
			res.Programs++
		}
		return nil
	})
	if err != nil {
		res.Error = err.Error()
	}
	res.Filters = e.countOwn()
	return res
}

// wfpClear removes ours entirely: filters, sublayer, provider (uninstall).
func wfpClear() error {
	wfpMu.Lock()
	defer wfpMu.Unlock()
	e, err := openWfp()
	if err != nil {
		return err
	}
	defer e.close()
	return e.inTransaction(func() error {
		if _, err := e.deleteOwn(); err != nil {
			return err
		}
		if err := wfpCall("sublayer delete", procSubLayerDelete, e.h, uintptr(unsafe.Pointer(&wfpSubLayerKey))); err != nil && !isCode(err, fwpESubLayerNotFnd) {
			return err
		}
		if err := wfpCall("provider delete", procProviderDelete, e.h, uintptr(unsafe.Pointer(&wfpProviderKey))); err != nil && !isCode(err, fwpEProviderNotFnd) && !isCode(err, fwpEInUse) {
			return err
		}
		return nil
	})
}
