//go:build !windows

package plan

import "os"

// createAdminOwned creates an empty file that must not exist yet. Off
// Windows there is no owner to set (tests and development).
func createAdminOwned(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
