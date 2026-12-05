//go:build !windows

package hashstore

import "golang.org/x/sys/unix"

// FreeSpace returns the bytes available to unprivileged users on the file
// system holding path. It is the free func passed to Update in production.
func FreeSpace(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}
