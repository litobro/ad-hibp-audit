//go:build windows

package ad

import (
	"context"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DsGetDcName flags.
const (
	dsDirectoryServiceRequired = 0x00000010
	dsIsDNSName                = 0x00020000
	dsTryNextClosestSite       = 0x00040000
	dsReturnDNSName            = 0x40000000
)

var procDsGetDcNameW = windows.NewLazySystemDLL("netapi32.dll").NewProc("DsGetDcNameW")

// domainControllerInfo is DOMAIN_CONTROLLER_INFOW.
type domainControllerInfo struct {
	DomainControllerName    *uint16
	DomainControllerAddress *uint16
	DomainControllerAddrTyp uint32
	DomainGUID              windows.GUID
	DomainName              *uint16
	DNSForestName           *uint16
	Flags                   uint32
	DCSiteName              *uint16
	ClientSiteName          *uint16
}

// locateNearest calls DsGetDcName for a directory-service DC of realm in
// this host's site, or the next closest site, returning its DNS name.
func locateNearest(ctx context.Context, realm string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dom, err := windows.UTF16PtrFromString(realm)
	if err != nil {
		return "", err
	}
	var info *domainControllerInfo
	r, _, _ := procDsGetDcNameW.Call(0, uintptr(unsafe.Pointer(dom)), 0, 0,
		uintptr(dsDirectoryServiceRequired|dsIsDNSName|dsTryNextClosestSite|dsReturnDNSName),
		uintptr(unsafe.Pointer(&info)))
	if r != 0 {
		return "", fmt.Errorf("DsGetDcName(%s): %w", realm, windows.Errno(r))
	}
	if info == nil {
		return "", fmt.Errorf("DsGetDcName(%s): no result", realm)
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(info)))
	name := strings.TrimPrefix(windows.UTF16PtrToString(info.DomainControllerName), `\\`)
	return strings.TrimSuffix(name, "."), nil
}
