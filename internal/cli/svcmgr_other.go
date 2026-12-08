//go:build !windows

package cli

import "context"

// otherSvcManager: there is no Service Control Manager off Windows.
type otherSvcManager struct{}

func newSvcManager() svcManager { return otherSvcManager{} }

func (otherSvcManager) State(string) (string, error)        { return "", errWindowsOnly }
func (otherSvcManager) Stop(context.Context, string) error  { return errWindowsOnly }
func (otherSvcManager) Start(context.Context, string) error { return errWindowsOnly }
func (otherSvcManager) BinaryPath(string) (string, error)   { return "", errWindowsOnly }

// copySecurity has nothing to copy off Windows: file modes are left as the
// copy made them.
func copySecurity(from, to string) error { return nil }
