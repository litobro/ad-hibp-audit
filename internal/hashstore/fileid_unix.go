//go:build unix

package hashstore

import (
	"fmt"
	"os"
	"syscall"
)

// fileIdentity reads the size, modification time, device and inode of path.
func fileIdentity(path string) (FileIdentity, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return FileIdentity{}, err
	}
	id := statIdentity(fi)
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		id.ID = fmt.Sprintf("%x:%x", uint64(st.Dev), uint64(st.Ino))
	}
	return id, nil
}
