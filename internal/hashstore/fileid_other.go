//go:build !unix && !windows

package hashstore

import "os"

// fileIdentity has no file system identity here: size and time only.
func fileIdentity(path string) (FileIdentity, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return FileIdentity{}, err
	}
	return statIdentity(fi), nil
}
