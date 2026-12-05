//go:build !windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/litobro/ad-hibp-audit/internal/events"
)

var errWindowsOnly = errors.New("this operation is only supported on Windows")

// currentCaller is $USER off Windows.
func currentCaller() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}

func domainJoined() (string, error) { return "", errWindowsOnly }

func dialStatusPipe() (io.ReadWriteCloser, error) { return nil, errWindowsOnly }

func startAuditService(context.Context) error { return errWindowsOnly }

func startSyncService(context.Context) error { return errWindowsOnly }

// defaultEmitter has no Event Log off Windows: events go to stderr as CEF.
func defaultEmitter(errOut io.Writer) func(events.Event) {
	return func(e events.Event) { fmt.Fprintln(errOut, events.CEF(e, "cli")) }
}
