//go:build !windows

package service

// grantSnapshotRead is a no-op off Windows (tests and development).
func grantSnapshotRead(string, string) error { return nil }
