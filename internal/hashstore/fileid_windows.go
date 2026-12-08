//go:build windows

package hashstore

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// fileIdentity reads the size, last write time, volume serial number and
// file index of path.
func fileIdentity(path string) (FileIdentity, error) {
	f, err := os.Open(path)
	if err != nil {
		return FileIdentity{}, err
	}
	defer f.Close()
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &bi); err != nil {
		return FileIdentity{}, fmt.Errorf("hashstore: file identity of %s: %w", path, err)
	}
	size := int64(bi.FileSizeHigh)<<32 | int64(bi.FileSizeLow)
	mt := windows.Filetime{LowDateTime: bi.LastWriteTime.LowDateTime, HighDateTime: bi.LastWriteTime.HighDateTime}
	return FileIdentity{
		Size:    size,
		ModTime: mt.Nanoseconds(),
		ID:      fmt.Sprintf("%08x:%08x%08x", bi.VolumeSerialNumber, bi.FileIndexHigh, bi.FileIndexLow),
	}, nil
}
