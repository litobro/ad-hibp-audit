//go:build !windows

package cli

import (
	"context"
	"errors"
	"io"
	"os"
)

var errWindowsOnly = errors.New("this operation is only supported on Windows")

// currentCaller is $USER off Windows.
func currentCaller() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}

// processIsAdmin: there is no Administrators group off Windows.
func processIsAdmin() bool { return false }

func domainJoined() (string, error) { return "", errWindowsOnly }

func dialStatusPipe() (io.ReadWriteCloser, error) { return nil, errWindowsOnly }

func startAuditService(context.Context) error { return errWindowsOnly }

func startSyncService(context.Context) error { return errWindowsOnly }

func restartSyncService(context.Context) (bool, error) { return false, errWindowsOnly }

// platformEventLog: there is no Event Log off Windows; CLI events are
// printed to stderr as CEF instead.
const platformEventLog = false
