//go:build !windows

package drift

import "errors"

var errWindowsOnly = errors.New("drift: host rows can only be read on Windows")

// NewSyncHostReader returns a reader whose every read fails: services, ACLs
// and the Event Log exist only on Windows.
func NewSyncHostReader() HostReader { return otherReader{} }

type otherReader struct{}

func (otherReader) Service(string) (ServiceWant, error) { return ServiceWant{}, errWindowsOnly }
func (otherReader) PathSDDL(string) (string, error)     { return "", errWindowsOnly }
func (otherReader) HasLogonRight(string) (bool, error)  { return false, errWindowsOnly }
func (otherReader) EventChannelExists(string) (bool, error) {
	return false, errWindowsOnly
}
func (otherReader) EventSourceExists(string) (bool, error) {
	return false, errWindowsOnly
}
