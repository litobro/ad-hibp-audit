//go:build windows

package hashstore

import "golang.org/x/sys/windows"

// FreeSpace returns the bytes available to the caller on the volume holding
// path. It is the free func passed to Update in production.
func FreeSpace(path string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var avail uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, nil, nil); err != nil {
		return 0, err
	}
	return avail, nil
}
