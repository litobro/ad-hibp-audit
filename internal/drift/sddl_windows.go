//go:build windows

package drift

import (
	"bytes"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SDBytes copies a self-relative security descriptor out of Windows memory.
func SDBytes(sd *windows.SECURITY_DESCRIPTOR) []byte {
	return bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length()))
}

// SDDLOf renders normalized descriptor bytes as SDDL.
func SDDLOf(b []byte) string {
	return (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&b[0])).String()
}

// NormalizeSDDL renders sddl the way the host reports ACLs (owner kept only
// when sddl starts with "O:"), so two can be compared as strings. It is the
// one implementation plan's apply and the drift readers share.
func NormalizeSDDL(s string) (string, error) {
	sd, err := windows.SecurityDescriptorFromString(s)
	if err != nil {
		return "", err
	}
	n, err := NormalizeSD(SDBytes(sd), strings.HasPrefix(s, "O:"))
	if err != nil {
		return "", err
	}
	return SDDLOf(n), nil
}
