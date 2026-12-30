//go:build windows && (amd64 || arm64)

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 *
 * Taken from golang.zx2c4.com/wireguard/windows v1.1.1, package tunnel/firewall (types_windows.go,
 * types_windows_64.go, helpers.go, zsyscall_windows.go), and shortened to what rules_windows.go needs.
 * Changed: errors are the ones the functions return, and a rule is given up after 5 seconds.
 * The licence is in COPYING beside this file.
 */

package firewall

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	actionBlock  = 0x1001
	actionPermit = 0x1002

	matchEqual       = 0
	matchFlagsAllSet = 6

	typeUint8              = 1
	typeUint16             = 2
	typeUint32             = 3
	typeUint64             = 4
	typeByteBlob           = 12
	typeSecurityDescriptor = 14
	typeV4AddrMask         = 256
	typeV6AddrMask         = 257

	sessionDynamic   = 1 // Windows removes every rule when the session or this process ends
	persistent       = 1 // FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_FILTER_FLAG_PERSISTENT: it stays until it is deleted
	clearActionRight = 8
	isLoopback       = 1
	authnWinNT       = 10
	matchFilter      = 1 // FWP_ACTRL_MATCH_FILTER
)

var (
	// d78e1e87-8644-4ea5-9437-d809ecefc971
	conditionAppID = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	// af043a0a-b34d-4f86-979c-c90371af6e66
	conditionUser = windows.GUID{Data1: 0xaf043a0a, Data2: 0xb34d, Data3: 0x4f86, Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66}}
	// 4cd62a49-59c3-4969-b7f3-bda5d32890a4
	conditionInterface = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	// b235ae9a-1d64-49b8-a44c-5ff3d9095045
	conditionRemoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	// 3971ef2b-623e-4f9a-8cb1-6e79b806b9a7
	conditionProtocol = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	// 0c1ba1af-5765-453f-af22-a8f791ac775b; for ICMP this is the type
	conditionLocalPort = windows.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
	// c35a604d-d22b-4e1a-91b4-68f674ee674b; for ICMP this is the code
	conditionRemotePort = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	// 632ce23b-5167-435c-86d7-e903684aa80c
	conditionFlags = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}

	// c38d57d1-05a7-4c33-904f-7fbceee60e82
	outV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	// e1cd9fe7-f4b5-4273-96c0-592e487b8650
	inV4 = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	// 4a72393b-319f-44bc-84c3-ba54dcb3b6b4
	outV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	// a3b42c97-9f04-4672-b87e-cee9c483257f
	inV6 = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}
)

type byteBlob struct {
	size uint32
	data *byte
}

type value struct {
	kind uint32
	data uintptr
}

type displayData struct{ name, description *uint16 }

type condition struct {
	field windows.GUID
	match uint32
	value value
}

type action struct {
	kind   uint32
	filter windows.GUID
}

type v4AddrMask struct{ addr, mask uint32 }

type v6AddrMask struct {
	addr   [16]byte
	prefix uint8
}

type session0 struct {
	key        windows.GUID
	display    displayData
	flags      uint32
	waitMS     uint32
	process    uint32
	sid        *windows.SID
	username   *uint16
	kernelMode uint8
}

type provider0 struct {
	key     windows.GUID
	display displayData
	flags   uint32
	data    byteBlob
	service *uint16
}

type sublayer0 struct {
	key      windows.GUID
	display  displayData
	flags    uint32
	provider *windows.GUID
	data     byteBlob
	weight   uint16
}

type filter0 struct {
	key             windows.GUID
	display         displayData
	flags           uint32
	provider        *windows.GUID
	providerData    byteBlob
	layer           windows.GUID
	sublayer        windows.GUID
	weight          value
	count           uint32
	conditions      *condition
	action          action
	_               [4]byte
	providerContext windows.GUID
	reserved        *windows.GUID
	id              uint64
	effectiveWeight value
}

// The sizes and places Windows expects on 64-bit PCs, checked by the compiler.
var (
	_ [200]byte = [unsafe.Sizeof(filter0{})]byte{}
	_ [128]byte = [unsafe.Offsetof(filter0{}.action)]byte{}
	_ [152]byte = [unsafe.Offsetof(filter0{}.providerContext)]byte{}
	_ [40]byte  = [unsafe.Sizeof(condition{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(session0{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(sublayer0{})]byte{}
	_ [64]byte  = [unsafe.Sizeof(provider0{})]byte{}
	_ [17]byte  = [unsafe.Sizeof(v6AddrMask{})]byte{}
)

// What Windows answers when something is there already, or was not there.
const (
	filterNotFound   = syscall.Errno(0x80320003)
	providerNotFound = syscall.Errno(0x80320005)
	sublayerNotFound = syscall.Errno(0x80320007)
	alreadyExists    = syscall.Errno(0x80320009)
	inUse            = syscall.Errno(0x8032000A)
)

var (
	fwpuclnt         = windows.NewLazySystemDLL("fwpuclnt.dll")
	engineOpen       = fwpuclnt.NewProc("FwpmEngineOpen0")
	engineClose      = fwpuclnt.NewProc("FwpmEngineClose0")
	transactionBegin = fwpuclnt.NewProc("FwpmTransactionBegin0")
	transactionDone  = fwpuclnt.NewProc("FwpmTransactionCommit0")
	providerAdd      = fwpuclnt.NewProc("FwpmProviderAdd0")
	sublayerAdd      = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	filterAdd        = fwpuclnt.NewProc("FwpmFilterAdd0")
	filterDelete     = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	sublayerDelete   = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	providerDelete   = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	appIDFromFile    = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	freeMemory       = fwpuclnt.NewProc("FwpmFreeMemory0")
)

// call runs one of them. They return the error itself.
//
//go:uintptrescapes
func call(p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return err
	}
	if r, _, _ := p.Call(args...); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func display(name string) displayData {
	p, _ := windows.UTF16PtrFromString(name)
	return displayData{p, p}
}

// ownAppID is this program as the firewall knows it. The caller frees it.
func ownAppID() (*byteBlob, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	var id *byteBlob
	err = call(appIDFromFile, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&id)))
	return id, err
}

// ownService is the account Windows gave this very service, so that another program with the same
// file is not let through.
func ownService() (*windows.SID, error) {
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range groups.AllGroups() {
		if g.Attributes != windows.SE_GROUP_ENABLED|windows.SE_GROUP_ENABLED_BY_DEFAULT|windows.SE_GROUP_OWNER {
			continue
		}
		if g.Sid.IsValid() && g.Sid.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && g.Sid.SubAuthorityCount() >= 6 && g.Sid.SubAuthority(0) == 80 {
			return g.Sid.Copy()
		}
	}
	return nil, windows.ERROR_NO_SUCH_GROUP
}

// only is a security descriptor that matches one account.
func only(sid *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	// The entry holds the account as a bare number: unpinned, Go may reuse its memory before Windows has read it.
	var pin runtime.Pinner
	pin.Pin(sid)
	defer pin.Unpin()
	dacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: matchFilter,
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, nil)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, err
	}
	return sd.ToSelfRelative()
}
