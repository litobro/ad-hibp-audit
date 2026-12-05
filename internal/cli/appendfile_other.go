//go:build !windows

package cli

import (
	"os"
	"syscall"
)

// appendNoFollow appends b to path, refusing a symbolic link.
func appendNoFollow(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
